use crate::models::{LargeFile, LargeFilesReport};
use crate::safety::SafetyGuard;
use chrono::{DateTime, Utc};
use std::fs;
use std::path::PathBuf;
use walkdir::WalkDir;

/// Find files larger than or equal to `min_size_bytes` under `roots`, sorted largest first.
pub fn find_large_files(
    roots: &[PathBuf],
    min_size_bytes: u64,
    limit: usize,
    guard: &SafetyGuard,
) -> LargeFilesReport {
    let mut files = Vec::new();
    let mut locked_skipped = 0u64;

    for root in roots {
        if !root.exists() || guard.should_skip_entry(root) {
            continue;
        }
        let mut it = WalkDir::new(root).follow_links(false).into_iter();
        while let Some(entry_res) = it.next() {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => {
                    locked_skipped += 1;
                    continue;
                }
            };
            let path = entry.path();
            if guard.should_skip_entry(path) {
                if entry.file_type().is_dir() {
                    it.skip_current_dir();
                }
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(path) else {
                locked_skipped += 1;
                continue;
            };
            let size = meta.len();
            if size >= min_size_bytes {
                let modified = meta.modified().ok().map(DateTime::<Utc>::from);
                files.push(LargeFile {
                    path: path.to_path_buf(),
                    size_bytes: size,
                    modified,
                });
            }
        }
    }

    files.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes).then_with(|| a.path.cmp(&b.path)));
    if limit > 0 && files.len() > limit {
        files.truncate(limit);
    }

    let total_bytes = files.iter().map(|f| f.size_bytes).sum();

    LargeFilesReport {
        timestamp: Utc::now(),
        roots: roots.to_vec(),
        min_size_bytes,
        files,
        total_bytes,
        locked_skipped,
    }
}
