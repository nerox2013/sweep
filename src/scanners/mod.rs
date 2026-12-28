pub mod apps;
pub mod dev_rust;
pub mod dupes;
pub mod hygiene;
pub mod large;
pub mod system;

use crate::config::SweepConfig;
use crate::models::{Category, CleanCandidate, ScanReport};
use crate::platform::KnownDirs;
use crate::safety::SafetyGuard;
use rayon::prelude::*;
use std::collections::HashSet;
use std::path::PathBuf;

/// Runtime options passed to the scanner orchestrator.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub categories: Vec<Category>,
    pub custom_paths: Vec<PathBuf>,
    pub inactivity_days: u64,
}

/// Scan all requested categories in parallel and aggregate candidates into a `ScanReport`.
pub fn run_scan(
    dirs: &KnownDirs,
    config: &SweepConfig,
    guard: &SafetyGuard,
    opts: &ScanOptions,
) -> ScanReport {
    let unique_cats: Vec<Category> = {
        let mut seen = HashSet::new();
        opts.categories
            .iter()
            .copied()
            .filter(|c| seen.insert(*c))
            .collect()
    };

    let candidates: Vec<CleanCandidate> = unique_cats
        .par_iter()
        .flat_map(|cat| match cat {
            Category::SystemUser => system::scan_user_system(dirs, guard),
            Category::SystemAdmin => system::scan_admin_system(dirs, guard),
            Category::DevRust => dev_rust::scan_inactive_rust_targets(
                config,
                guard,
                &opts.custom_paths,
                opts.inactivity_days,
            ),
            Category::DevRustGlobal => dev_rust::scan_global_cargo_caches(dirs, guard),
            Category::Hygiene => hygiene::scan_hygiene(dirs, config, guard, &opts.custom_paths),
            Category::Downloads => {
                hygiene::scan_stale_downloads(dirs, guard, opts.inactivity_days)
            }
            Category::Browsers => apps::scan_browsers(dirs, guard),
            Category::Apps => apps::scan_desktop_apps(dirs, guard),
        })
        .collect();

    ScanReport::from_candidates(candidates)
}
