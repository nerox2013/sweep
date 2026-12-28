use crate::config::SweepConfig;
use crate::models::{Category, CleanCandidate, DeletionStrategy};
use crate::platform::KnownDirs;
use crate::safety::{SafetyGuard, measure_path, normalize_path_str};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};
use walkdir::WalkDir;

/// Scan configured project directories (or custom paths) for Rust `target/` directories
/// that:
/// 1. Have a sibling `Cargo.toml` (validates this is genuinely a Rust project), AND
/// 2. Have been inactive for at least `inactivity_days`.
pub fn scan_inactive_rust_targets(
    config: &SweepConfig,
    guard: &SafetyGuard,
    custom_paths: &[PathBuf],
    inactivity_days: u64,
) -> Vec<CleanCandidate> {
    let roots: Vec<PathBuf> = if !custom_paths.is_empty() {
        custom_paths.to_vec()
    } else {
        config.project_dirs.clone()
    };

    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(inactivity_days.saturating_mul(86_400)))
        .unwrap_or(SystemTime::UNIX_EPOCH);

    let mut seen = HashSet::new();
    let mut results = Vec::new();

    for root in roots {
        if !root.exists() || !root.is_dir() || guard.should_skip_entry(&root) {
            continue;
        }

        let mut it = WalkDir::new(&root)
            .follow_links(false)
            .max_depth(8)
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

            if !entry.file_type().is_dir() {
                continue;
            }

            let name = entry.file_name().to_string_lossy();
            // Skip heavy unrelated directories to stay fast
            if name.eq_ignore_ascii_case(".git") || name.eq_ignore_ascii_case("node_modules") {
                it.skip_current_dir();
                continue;
            }

            if name.eq_ignore_ascii_case("target") {
                it.skip_current_dir();
                let Some(project_root) = path.parent() else {
                    continue;
                };
                let cargo_toml = project_root.join("Cargo.toml");
                if !cargo_toml.is_file() {
                    continue;
                }

                let key = normalize_path_str(path);
                if !seen.insert(key) {
                    continue;
                }

                // Check project inactivity unless inactivity_days == 0
                if inactivity_days > 0 {
                    if let Some(latest) = latest_project_activity(project_root) {
                        if latest > cutoff {
                            continue;
                        }
                    }
                }

                let (size_bytes, file_count, locked_skipped) = measure_path(path, guard);
                if size_bytes == 0 && file_count == 0 {
                    continue;
                }

                let proj_name = project_root
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("projet");

                results.push(CleanCandidate {
                    category: Category::DevRust,
                    label: format!("Rust target/ ({proj_name})"),
                    description: format!(
                        "Artefacts de compilation Rust (inactif ≥ {inactivity_days} j, Cargo.toml vérifié)"
                    ),
                    path: path.to_path_buf(),
                    strategy: DeletionStrategy::WholeEntry,
                    size_bytes,
                    file_count,
                    requires_admin: false,
                    locked_skipped,
                });
            }
        }
    }

    results
}

/// Inspect `Cargo.toml`, `Cargo.lock`, and `src/` (shallowly) to estimate the most recent
/// developer activity inside a Rust project without traversing `target/`.
fn latest_project_activity(project_root: &Path) -> Option<SystemTime> {
    let mut latest: Option<SystemTime> = None;

    let mut consider = |p: &Path| {
        if let Ok(meta) = fs::symlink_metadata(p) {
            if let Ok(mtime) = meta.modified() {
                latest = Some(match latest {
                    Some(prev) => prev.max(mtime),
                    None => mtime,
                });
            }
        }
    };

    consider(&project_root.join("Cargo.toml"));
    consider(&project_root.join("Cargo.lock"));

    let src_dir = project_root.join("src");
    if src_dir.is_dir() {
        for entry in WalkDir::new(&src_dir)
            .follow_links(false)
            .max_depth(5)
            .into_iter()
            .flatten()
        {
            consider(entry.path());
        }
    }

    latest
}

/// Scan optional global Cargo caches under `%USERPROFILE%\.cargo` (or `$CARGO_HOME`).
pub fn scan_global_cargo_caches(dirs: &KnownDirs, guard: &SafetyGuard) -> Vec<CleanCandidate> {
    let cargo_home = std::env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| dirs.user_profile.join(".cargo"));

    let targets = [
        (
            "Cache crates Cargo (registry/cache)",
            "Archives .crate téléchargées par Cargo (retéléchargées si besoin)",
            cargo_home.join("registry").join("cache"),
        ),
        (
            "Sources extraites Cargo (registry/src)",
            "Sources décompressées des dépendances Cargo",
            cargo_home.join("registry").join("src"),
        ),
        (
            "Checkouts Git Cargo (git/checkouts)",
            "Clones Git locaux de dépendances Cargo",
            cargo_home.join("git").join("checkouts"),
        ),
    ];

    let mut results = Vec::new();
    for (label, desc, path) in targets {
        if !path.exists() || !path.is_dir() || guard.should_skip_entry(&path) {
            continue;
        }
        let (size_bytes, file_count, locked_skipped) = measure_path(&path, guard);
        if size_bytes > 0 || file_count > 0 {
            results.push(CleanCandidate {
                category: Category::DevRustGlobal,
                label: label.to_string(),
                description: desc.to_string(),
                path,
                strategy: DeletionStrategy::ContentsOnly,
                size_bytes,
                file_count,
                requires_admin: false,
                locked_skipped,
            });
        }
    }

    results
}
