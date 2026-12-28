use crate::models::{DuplicateFile, DuplicateGroup, DuplicatesReport};
use crate::platform;
use crate::safety::SafetyGuard;
use chrono::{DateTime, Utc};
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use walkdir::WalkDir;

const PARTIAL_CHUNK: usize = 4096;

/// Detect byte-identical duplicate files in 3 fast stages:
/// 1. Group files by exact byte size (skip files `< min_bytes` and zero-byte files).
/// 2. Compute partial BLAKE3 hash (first 4 KiB + last 4 KiB) in parallel.
/// 3. Compute full BLAKE3 hash in parallel only for partial-hash collisions.
pub fn find_duplicates(
    roots: &[PathBuf],
    min_bytes: u64,
    guard: &SafetyGuard,
) -> DuplicatesReport {
    let locked_skipped = AtomicU64::new(0);
    let min_effective = min_bytes.max(1);

    // Stage 1: collect files and group by exact size
    let mut by_size: HashMap<u64, Vec<PathBuf>> = HashMap::new();

    for root in roots {
        if !root.exists() || guard.should_skip_entry(root) {
            continue;
        }
        let mut it = WalkDir::new(root).follow_links(false).into_iter();
        while let Some(entry_res) = it.next() {
            let entry = match entry_res {
                Ok(e) => e,
                Err(_) => {
                    locked_skipped.fetch_add(1, Ordering::Relaxed);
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
                locked_skipped.fetch_add(1, Ordering::Relaxed);
                continue;
            };
            let size = meta.len();
            if size >= min_effective {
                by_size.entry(size).or_default().push(path.to_path_buf());
            }
        }
    }

    let size_candidates: Vec<(u64, Vec<PathBuf>)> = by_size
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .collect();

    // Stage 2: partial BLAKE3 hash (head + tail) in parallel
    let partial_groups: Vec<(u64, Vec<PathBuf>)> = size_candidates
        .into_par_iter()
        .flat_map(|(size, paths)| {
            let mut by_partial: HashMap<[u8; 32], Vec<PathBuf>> = HashMap::new();
            for p in paths {
                match partial_blake3(&p, size) {
                    Ok(h) => by_partial.entry(h).or_default().push(p),
                    Err(err) if platform::is_locked_or_denied_io(&err) => {
                        locked_skipped.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(_) => {
                        locked_skipped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            by_partial
                .into_values()
                .filter(|g| g.len() >= 2)
                .map(|g| (size, g))
                .collect::<Vec<_>>()
        })
        .collect();

    // Stage 3: full BLAKE3 hash in parallel
    let mut groups: Vec<DuplicateGroup> = partial_groups
        .into_par_iter()
        .flat_map(|(size, paths)| {
            let mut by_full: HashMap<String, Vec<DuplicateFile>> = HashMap::new();
            for p in paths {
                match full_blake3(&p) {
                    Ok(hash) => {
                        let modified = fs::symlink_metadata(&p)
                            .ok()
                            .and_then(|m| m.modified().ok())
                            .map(DateTime::<Utc>::from);
                        by_full
                            .entry(hash)
                            .or_default()
                            .push(DuplicateFile { path: p, modified });
                    }
                    Err(_) => {
                        locked_skipped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
            by_full
                .into_iter()
                .filter(|(_, files)| files.len() >= 2)
                .map(|(hash, mut files)| {
                    // Sort oldest first so user easily sees the likely original at index 0
                    files.sort_by(|a, b| a.modified.cmp(&b.modified).then_with(|| a.path.cmp(&b.path)));
                    let wasted_bytes = size.saturating_mul((files.len() - 1) as u64);
                    DuplicateGroup {
                        hash,
                        size_bytes: size,
                        wasted_bytes,
                        files,
                    }
                })
                .collect::<Vec<_>>()
        })
        .collect();

    groups.sort_by(|a, b| b.wasted_bytes.cmp(&a.wasted_bytes));

    let total_duplicate_files = groups.iter().map(|g| g.files.len().saturating_sub(1)).sum();
    let total_wasted_bytes = groups.iter().map(|g| g.wasted_bytes).sum();

    DuplicatesReport {
        timestamp: Utc::now(),
        roots: roots.to_vec(),
        groups,
        total_duplicate_files,
        total_wasted_bytes,
        locked_skipped: locked_skipped.load(Ordering::Relaxed),
    }
}

fn partial_blake3(path: &Path, size: u64) -> std::io::Result<[u8; 32]> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; PARTIAL_CHUNK];

    let n = file.read(&mut buf)?;
    hasher.update(&buf[..n]);

    if size > (PARTIAL_CHUNK as u64) * 2 {
        file.seek(SeekFrom::End(-(PARTIAL_CHUNK as i64)))?;
        let n2 = file.read(&mut buf)?;
        hasher.update(&buf[..n2]);
    }

    Ok(*hasher.finalize().as_bytes())
}

fn full_blake3(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}
