use crate::config::SweepConfig;
use crate::history;
use crate::models::{
    CleanCandidate, CleanOutcome, CleanReport, DeletionMode, DeletionStrategy, ElevatedPlan,
    ElevatedResult,
};
use crate::platform::{self, KnownDirs};
use crate::safety::{self, SafetyGuard};
use anyhow::{Context, Result};
use std::fs;
use std::path::Path;

/// Clean a list of selected candidates.
///
/// - If `mode == DeletionMode::DryRun`, simulates without modifying anything.
/// - If any candidate has `requires_admin == true` and the current process is NOT elevated:
///   when `config.auto_elevate` is enabled and `mode != DryRun`, automatically launches the
///   transparent UAC bridge (`ShellExecuteExW("runas")`) for admin targets and merges results.
pub fn execute_clean(
    candidates: &[CleanCandidate],
    mode: DeletionMode,
    dirs: &KnownDirs,
    config: &SweepConfig,
    guard: &SafetyGuard,
    history_path: &Path,
) -> Result<CleanReport> {
    let mut user_targets = Vec::new();
    let mut admin_targets = Vec::new();

    for c in candidates {
        if c.requires_admin {
            admin_targets.push(c.clone());
        } else {
            user_targets.push(c.clone());
        }
    }

    let mut outcomes = Vec::new();
    let mut used_uac = false;

    // 1. Clean user-level targets in-process
    for cand in &user_targets {
        outcomes.push(clean_single_candidate(cand, mode, guard, false));
    }

    // 2. Handle admin targets
    if !admin_targets.is_empty() {
        if mode == DeletionMode::DryRun || platform::is_elevated() {
            let elevated = platform::is_elevated();
            for cand in &admin_targets {
                outcomes.push(clean_single_candidate(cand, mode, guard, elevated));
            }
        } else if config.auto_elevate {
            let plan = ElevatedPlan {
                mode,
                exclusions: config.exclusions.clone(),
                candidates: admin_targets.clone(),
            };
            match platform::run_elevated_bridge(&plan) {
                Ok(elevated_res) => {
                    used_uac = true;
                    if let Some(fatal) = elevated_res.fatal_error {
                        for cand in &admin_targets {
                            outcomes.push(CleanOutcome {
                                category: cand.category,
                                label: cand.label.clone(),
                                path: cand.path.clone(),
                                bytes_freed: 0,
                                files_removed: 0,
                                locked_skipped: 0,
                                elevated: true,
                                error: Some(fatal.clone()),
                            });
                        }
                    } else {
                        outcomes.extend(elevated_res.outcomes);
                    }
                }
                Err(err) => {
                    let msg = err.to_string();
                    for cand in &admin_targets {
                        outcomes.push(CleanOutcome {
                            category: cand.category,
                            label: cand.label.clone(),
                            path: cand.path.clone(),
                            bytes_freed: 0,
                            files_removed: 0,
                            locked_skipped: 0,
                            elevated: false,
                            error: Some(msg.clone()),
                        });
                    }
                }
            }
        } else {
            for cand in &admin_targets {
                outcomes.push(CleanOutcome {
                    category: cand.category,
                    label: cand.label.clone(),
                    path: cand.path.clone(),
                    bytes_freed: 0,
                    files_removed: 0,
                    locked_skipped: 0,
                    elevated: false,
                    error: Some(
                        "Droits Administrateur requis (auto_elevate désactivé dans config.toml)"
                            .to_string(),
                    ),
                });
            }
        }
    }

    let report = CleanReport::from_outcomes(mode, used_uac, outcomes);

    // Record history only for real cleaning executions (not dry-run)
    if mode != DeletionMode::DryRun {
        let _ = history::append_report(history_path, &report);
    }

    let _ = dirs;
    Ok(report)
}

/// Execute the hidden UAC worker process (`sweep --elevated-worker --plan <p> --result <r>`).
pub fn run_elevated_worker(plan_path: &Path, result_path: &Path) -> Result<()> {
    let raw = fs::read_to_string(plan_path)
        .with_context(|| format!("Impossible de lire le plan UAC {}", plan_path.display()))?;
    let plan: ElevatedPlan = serde_json::from_str(&raw)?;

    let dirs = KnownDirs::detect();
    let result = match SafetyGuard::new(&dirs, &plan.exclusions) {
        Ok(guard) => {
            let outcomes = plan
                .candidates
                .iter()
                .map(|c| clean_single_candidate(c, plan.mode, &guard, true))
                .collect();
            ElevatedResult {
                outcomes,
                fatal_error: None,
            }
        }
        Err(err) => ElevatedResult {
            outcomes: Vec::new(),
            fatal_error: Some(err.to_string()),
        },
    };

    fs::write(result_path, serde_json::to_vec_pretty(&result)?)
        .with_context(|| format!("Impossible d'écrire le résultat UAC {}", result_path.display()))?;
    Ok(())
}

pub fn clean_single_candidate(
    cand: &CleanCandidate,
    mode: DeletionMode,
    guard: &SafetyGuard,
    elevated: bool,
) -> CleanOutcome {
    let res = match cand.strategy {
        DeletionStrategy::ContentsOnly => safety::delete_dir_contents(&cand.path, mode, guard),
        DeletionStrategy::WholeEntry => safety::delete_entry(&cand.path, mode, guard),
    };

    match res {
        Ok(stats) => CleanOutcome {
            category: cand.category,
            label: cand.label.clone(),
            path: cand.path.clone(),
            bytes_freed: stats.bytes_freed,
            files_removed: stats.files_removed,
            locked_skipped: stats.locked_skipped,
            elevated,
            error: None,
        },
        Err(err) => CleanOutcome {
            category: cand.category,
            label: cand.label.clone(),
            path: cand.path.clone(),
            bytes_freed: 0,
            files_removed: 0,
            locked_skipped: 0,
            elevated,
            error: Some(err.to_string()),
        },
    }
}
