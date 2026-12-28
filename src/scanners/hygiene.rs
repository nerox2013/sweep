use crate::config::SweepConfig;
use crate::models::{Category, CleanCandidate, DeletionStrategy};
use crate::platform::KnownDirs;
use crate::safety::{SafetyGuard, measure_path, normalize_path_str};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

/// Residual junk filenames / extensions that are safe to remove in user folders.
fn is_residual_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let lower = name.to_lowercase();
    lower == ".ds_store"
        || lower == "thumbs.db"
        || lower == "ehthumbs.db"
        || lower.ends_with(".tmp")
        || lower.ends_with(".bak")
        || lower.ends_with(".old")
        || lower.starts_with("~$")
}

/// Scan user folders (or custom paths) for residual junk files and empty directories.
pub fn scan_hygiene(
    dirs: &KnownDirs,
    config: &SweepConfig,
    guard: &SafetyGuard,
    custom_paths: &[PathBuf],
) -> Vec<CleanCandidate> {
    let roots = if !custom_paths.is_empty() {
        custom_paths.to_vec()
    } else {
        config.heavy_scan_roots(dirs)
    };

    let mut seen = HashSet::new();
    let mut results = Vec::new();
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();

    for root in &roots {
        if !root.exists() || !root.is_dir() || guard.should_skip_entry(root) {
            continue;
        }

        let mut it = WalkDir::new(root)
            .follow_links(false)
            .max_depth(10)
            .into_iter();

        while let Some(entry_res) = it.next() {
            let Ok(entry) = entry_res else {
                continue;
            };
            let path = entry.path();
            if guard.should_skip_entry(path) {
                if entry.file_type().is_dir() {
                    it.skip_current_dir();
                }
                continue;
            }

            if entry.file_type().is_dir() {
                let name = entry.file_name().to_string_lossy();
                if name.eq_ignore_ascii_case(".git")
                    || name.eq_ignore_ascii_case("node_modules")
                    || name.eq_ignore_ascii_case("target")
                {
                    it.skip_current_dir();
                    continue;
                }
                if entry.depth() > 0 && !guard.is_protected_root(path) {
                    candidate_dirs.push(path.to_path_buf());
                }
                continue;
            }

            if entry.file_type().is_file() && is_residual_file(path) {
                let key = normalize_path_str(path);
                if !seen.insert(key) {
                    continue;
                }
                let (size_bytes, file_count, locked_skipped) = measure_path(path, guard);
                let fname = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("fichier");
                results.push(CleanCandidate {
                    category: Category::Hygiene,
                    label: format!("Résidu ({fname})"),
                    description: "Fichier résiduel ou temporaire (.DS_Store, Thumbs.db, *.tmp, *.bak)"
                        .to_string(),
                    path: path.to_path_buf(),
                    strategy: DeletionStrategy::WholeEntry,
                    size_bytes,
                    file_count: file_count.max(1),
                    requires_admin: false,
                    locked_skipped,
                });
            }
        }
    }

    // Identify truly empty directories (checking deepest first).
    candidate_dirs.sort_by(|a, b| b.components().count().cmp(&a.components().count()));
    for dir in candidate_dirs {
        let key = normalize_path_str(&dir);
        if !seen.insert(key) {
            continue;
        }
        if is_dir_empty(&dir) {
            let dname = dir
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("dossier");
            results.push(CleanCandidate {
                category: Category::Hygiene,
                label: format!("Dossier vide ({dname})"),
                description: "Dossier complètement vide".to_string(),
                path: dir,
                strategy: DeletionStrategy::WholeEntry,
                size_bytes: 0,
                file_count: 1,
                requires_admin: false,
                locked_skipped: 0,
            });
        }
    }

    results
}

fn is_dir_empty(dir: &Path) -> bool {
    match fs::read_dir(dir) {
        Ok(mut rd) => rd.next().is_none(),
        Err(_) => false,
    }
}

/// Scan `Downloads` for top-level files/folders older than `inactivity_days`.
pub fn scan_stale_downloads(
    dirs: &KnownDirs,
    guard: &SafetyGuard,
    inactivity_days: u64,
) -> Vec<CleanCandidate> {
    let mut results = Vec::new();
    let downloads = &dirs.downloads;

    if !downloads.exists() || !downloads.is_dir() || guard.should_skip_entry(downloads) {
        return results;
    }

    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(inactivity_days.saturating_mul(86_400)))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    let Ok(entries) = fs::read_dir(downloads) else {
        return results;
    };

    for entry in entries.flatten() {
        let path = entry.path();
        if guard.should_skip_entry(&path) || guard.is_protected_root(&path) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if inactivity_days > 0 {
            let Ok(mtime) = meta.modified() else {
                continue;
            };
            if mtime > cutoff {
                continue;
            }
        }

        let (size_bytes, file_count, locked_skipped) = measure_path(&path, guard);
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("élément");

        results.push(CleanCandidate {
            category: Category::Downloads,
            label: format!("Téléchargement ancien ({name})"),
            description: format!("Non modifié depuis ≥ {inactivity_days} jours dans Téléchargements"),
            path,
            strategy: DeletionStrategy::WholeEntry,
            size_bytes,
            file_count: file_count.max(1),
            requires_admin: false,
            locked_skipped,
        });
    }

    results
}
