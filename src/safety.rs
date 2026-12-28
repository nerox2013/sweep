use crate::models::DeletionMode;
use crate::platform::{self, KnownDirs};
use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use std::fs;
use std::path::{Path, PathBuf};

/// Safety guard enforcing protected Windows roots, user exclusions,
/// symlink/junction non-traversal, and OneDrive placeholder protection.
#[derive(Debug, Clone)]
pub struct SafetyGuard {
    protected_exact: Vec<String>,
    exclusion_globs: GlobSet,
    exclusion_prefixes: Vec<String>,
}

impl SafetyGuard {
    pub fn new(dirs: &KnownDirs, exclusions: &[String]) -> Result<Self> {
        let mut protected_exact = vec![
            normalize_path_str(Path::new("/")),
            normalize_path_str(Path::new(r"C:\")),
            normalize_path_str(&dirs.windows_dir),
            normalize_path_str(&dirs.windows_dir.join("System32")),
            normalize_path_str(&dirs.windows_dir.join("SysWOW64")),
            normalize_path_str(&dirs.windows_dir.join("WinSxS")),
            normalize_path_str(Path::new(r"C:\Program Files")),
            normalize_path_str(Path::new(r"C:\Program Files (x86)")),
            normalize_path_str(Path::new(r"C:\Users")),
            normalize_path_str(&dirs.user_profile),
            normalize_path_str(&dirs.app_data),
            normalize_path_str(&dirs.local_app_data),
            normalize_path_str(&dirs.documents),
            normalize_path_str(&dirs.downloads),
            normalize_path_str(&dirs.desktop),
            normalize_path_str(&dirs.program_data),
        ];
        protected_exact.sort();
        protected_exact.dedup();

        let mut glob_builder = GlobSetBuilder::new();
        let mut exclusion_prefixes = Vec::new();

        for raw in exclusions {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let normalized = trimmed.replace('\\', "/");
            if normalized.contains('*') || normalized.contains('?') || normalized.contains('[') {
                if let Ok(glob) = Glob::new(&normalized) {
                    glob_builder.add(glob);
                }
            } else {
                exclusion_prefixes.push(normalize_path_str(Path::new(trimmed)));
            }
        }

        let exclusion_globs = glob_builder
            .build()
            .context("Motif d'exclusion glob invalide dans la configuration")?;

        Ok(Self {
            protected_exact,
            exclusion_globs,
            exclusion_prefixes,
        })
    }

    /// Returns true if the path itself is a critical root directory that must NEVER
    /// be deleted as a whole entry (note: children inside allowed cache folders are checked individually).
    pub fn is_protected_root(&self, path: &Path) -> bool {
        let norm = normalize_path_str(path);

        // Drive roots like "c:" or "c:/" or "/"
        if norm.is_empty() || norm == "/" || (norm.len() <= 3 && norm.ends_with(':')) {
            return true;
        }
        if norm.len() == 3 && norm.as_bytes().get(1) == Some(&b':') && norm.ends_with('/') {
            return true;
        }

        if self.protected_exact.iter().any(|p| p == &norm) {
            return true;
        }

        // Never touch anything inside System32, SysWOW64, or WinSxS.
        let critical_subtrees = ["/windows/system32", "/windows/syswow64", "/windows/winsxs"];
        for sub in critical_subtrees {
            if norm.ends_with(sub) || norm.contains(&format!("{sub}/")) {
                return true;
            }
        }

        false
    }

    /// Returns true if the path matches any user exclusion prefix or glob.
    pub fn is_excluded(&self, path: &Path) -> bool {
        let norm = normalize_path_str(path);

        if self.exclusion_prefixes.iter().any(|prefix| {
            norm == *prefix || norm.starts_with(&format!("{prefix}/"))
        }) {
            return true;
        }

        // Match both original slash-normalized path and lowercase path for Windows case-insensitivity.
        let slash_orig = path.to_string_lossy().replace('\\', "/");
        self.exclusion_globs.is_match(&slash_orig) || self.exclusion_globs.is_match(&norm)
    }

    /// Combined check before touching or traversing an entry.
    pub fn should_skip_entry(&self, path: &Path) -> bool {
        self.is_excluded(path)
            || platform::is_reparse_or_symlink(path)
            || platform::is_cloud_placeholder(path)
    }

    /// Final check right before deleting a path (guards against deleting roots,
    /// excluded paths, symlinks/junctions, or OneDrive cloud-only files).
    pub fn assert_safe_to_delete(&self, path: &Path) -> Result<()> {
        if self.is_protected_root(path) {
            anyhow::bail!("Chemin protégé bloqué par sécurité : {}", path.display());
        }
        if self.is_excluded(path) {
            anyhow::bail!("Chemin protégé par exclusion : {}", path.display());
        }
        if platform::is_reparse_or_symlink(path) {
            anyhow::bail!(
                "Lien symbolique ou jonction NTFS ignoré par sécurité : {}",
                path.display()
            );
        }
        if platform::is_cloud_placeholder(path) {
            anyhow::bail!(
                "Fichier OneDrive en ligne uniquement ignoré : {}",
                path.display()
            );
        }
        Ok(())
    }
}

/// Outcome of deleting a single filesystem entry (file or directory).
#[derive(Debug, Default)]
pub struct DeleteStats {
    pub bytes_freed: u64,
    pub files_removed: u64,
    pub locked_skipped: u64,
}

/// Safely delete a single file or directory according to `mode`.
pub fn delete_entry(path: &Path, mode: DeletionMode, guard: &SafetyGuard) -> Result<DeleteStats> {
    if !path.exists() {
        return Ok(DeleteStats::default());
    }

    guard.assert_safe_to_delete(path)?;

    if mode == DeletionMode::DryRun {
        let (bytes, files, locked) = measure_path(path, guard);
        return Ok(DeleteStats {
            bytes_freed: bytes,
            files_removed: files,
            locked_skipped: locked,
        });
    }

    let (est_bytes, est_files, _) = measure_path(path, guard);

    match mode {
        DeletionMode::DryRun => unreachable!(),
        DeletionMode::Trash => match trash::delete(path) {
            Ok(()) => Ok(DeleteStats {
                bytes_freed: est_bytes,
                files_removed: est_files.max(1),
                locked_skipped: 0,
            }),
            Err(err) if platform::is_locked_or_denied_trash(&err) => Ok(DeleteStats {
                bytes_freed: 0,
                files_removed: 0,
                locked_skipped: 1,
            }),
            Err(err) => Err(anyhow::anyhow!(
                "Impossible d'envoyer vers la corbeille ({}) : {err}",
                path.display()
            )),
        },
        DeletionMode::Permanent => remove_permanent_safe(path, guard),
    }
}

/// Safely delete all immediate children inside `dir`, keeping `dir` itself.
pub fn delete_dir_contents(
    dir: &Path,
    mode: DeletionMode,
    guard: &SafetyGuard,
) -> Result<DeleteStats> {
    if !dir.exists() || !dir.is_dir() {
        return Ok(DeleteStats::default());
    }
    if platform::is_reparse_or_symlink(dir) || guard.is_excluded(dir) {
        return Ok(DeleteStats::default());
    }

    let mut total = DeleteStats::default();
    let entries = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(err) if platform::is_locked_or_denied_io(&err) => {
            total.locked_skipped += 1;
            return Ok(total);
        }
        Err(err) => return Err(err.into()),
    };

    for entry in entries.flatten() {
        let child = entry.path();
        if guard.should_skip_entry(&child) || guard.is_protected_root(&child) {
            continue;
        }
        match delete_entry(&child, mode, guard) {
            Ok(stats) => {
                total.bytes_freed = total.bytes_freed.saturating_add(stats.bytes_freed);
                total.files_removed = total.files_removed.saturating_add(stats.files_removed);
                total.locked_skipped = total.locked_skipped.saturating_add(stats.locked_skipped);
            }
            Err(_) => {
                total.locked_skipped += 1;
            }
        }
    }

    Ok(total)
}

/// Permanently remove a file or directory tree bottom-up, skipping locked files,
/// symlinks/junctions, exclusions, and OneDrive placeholders.
fn remove_permanent_safe(path: &Path, guard: &SafetyGuard) -> Result<DeleteStats> {
    let mut stats = DeleteStats::default();
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(err) if platform::is_locked_or_denied_io(&err) => {
            stats.locked_skipped += 1;
            return Ok(stats);
        }
        Err(err) => return Err(err.into()),
    };

    if guard.should_skip_entry(path) || guard.is_protected_root(path) {
        return Ok(stats);
    }

    if meta.is_file() {
        let len = meta.len();
        match fs::remove_file(path) {
            Ok(()) => {
                stats.bytes_freed = len;
                stats.files_removed = 1;
            }
            Err(err) if platform::is_locked_or_denied_io(&err) => {
                stats.locked_skipped = 1;
            }
            Err(err) => return Err(err.into()),
        }
        return Ok(stats);
    }

    if meta.is_dir() {
        let rd = match fs::read_dir(path) {
            Ok(rd) => rd,
            Err(err) if platform::is_locked_or_denied_io(&err) => {
                stats.locked_skipped += 1;
                return Ok(stats);
            }
            Err(err) => return Err(err.into()),
        };

        let mut had_remaining = false;
        for entry in rd.flatten() {
            let child = entry.path();
            if guard.should_skip_entry(&child) || guard.is_protected_root(&child) {
                had_remaining = true;
                continue;
            }
            match remove_permanent_safe(&child, guard) {
                Ok(child_stats) => {
                    stats.bytes_freed = stats.bytes_freed.saturating_add(child_stats.bytes_freed);
                    stats.files_removed =
                        stats.files_removed.saturating_add(child_stats.files_removed);
                    stats.locked_skipped =
                        stats.locked_skipped.saturating_add(child_stats.locked_skipped);
                    if child_stats.locked_skipped > 0 {
                        had_remaining = true;
                    }
                }
                Err(_) => {
                    stats.locked_skipped += 1;
                    had_remaining = true;
                }
            }
        }

        if !had_remaining {
            match fs::remove_dir(path) {
                Ok(()) => {
                    if stats.files_removed == 0 {
                        stats.files_removed = 1;
                    }
                }
                Err(err) if platform::is_locked_or_denied_io(&err) => {
                    stats.locked_skipped += 1;
                }
                Err(_) => {
                    // Directory may not be empty if something was created concurrently.
                }
            }
        }
    }

    Ok(stats)
}

/// Measure total bytes, file count, and locked/unreadable entries under `path`
/// without following symlinks/junctions or touching OneDrive placeholders.
pub fn measure_path(path: &Path, guard: &SafetyGuard) -> (u64, u64, u64) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return (0, 0, 0);
    };
    if platform::is_reparse_or_symlink(path) || platform::is_cloud_placeholder(path) {
        return (0, 0, 0);
    }
    if meta.is_file() {
        return (meta.len(), 1, 0);
    }

    let mut total_bytes = 0u64;
    let mut total_files = 0u64;
    let mut locked = 0u64;

    let mut stack: Vec<PathBuf> = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let rd = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(err) => {
                if platform::is_locked_or_denied_io(&err) {
                    locked += 1;
                }
                continue;
            }
        };

        for entry in rd {
            let Ok(entry) = entry else {
                locked += 1;
                continue;
            };
            let p = entry.path();
            if guard.should_skip_entry(&p) {
                continue;
            }
            let Ok(m) = fs::symlink_metadata(&p) else {
                locked += 1;
                continue;
            };
            if m.is_file() {
                total_bytes = total_bytes.saturating_add(m.len());
                total_files += 1;
            } else if m.is_dir() {
                stack.push(p);
            }
        }
    }

    (total_bytes, total_files, locked)
}

/// Normalize path to lowercase forward-slash string without trailing slash (for comparisons).
pub fn normalize_path_str(path: &Path) -> String {
    let mut s = path.to_string_lossy().replace('\\', "/").to_lowercase();
    while s.len() > 1 && s.ends_with('/') {
        if s.len() == 3 && s.as_bytes().get(1) == Some(&b':') {
            break;
        }
        s.pop();
    }
    s
}
