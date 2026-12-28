use anyhow::{Context, Result};
use clap::Parser;
use sweep::cleaner;
use sweep::cli::{CategoryArg, Cli, CleanArgs, Commands, ConfigAction, DupesArgs, LargeArgs, ScanArgs};
use sweep::config::SweepConfig;
use sweep::history;
use sweep::models::{
    Category, CleanCandidate, DeletionMode, DeletionStrategy, parse_size,
};
use sweep::platform::{self, KnownDirs};
use sweep::safety::SafetyGuard;
use sweep::scanners::{self, ScanOptions, dupes, large};
use sweep::ui::{self, MenuChoice};

fn main() {
    let from_explorer = platform::launched_from_explorer();

    if let Err(err) = run() {
        eprintln!("Erreur : {err:#}");
        if from_explorer {
            ui::pause_before_exit();
        }
        std::process::exit(1);
    }

    if from_explorer {
        ui::pause_before_exit();
    }
}

fn run() -> Result<()> {
    let cli = Cli::parse();

    if cli.no_color || cli.json {
        console::set_colors_enabled(false);
        console::set_colors_enabled_stderr(false);
    }

    // Internal hidden worker path invoked via Windows UAC elevation bridge
    if cli.elevated_worker {
        let plan = cli
            .plan
            .as_deref()
            .context("--plan requis pour --elevated-worker")?;
        let result = cli
            .result
            .as_deref()
            .context("--result requis pour --elevated-worker")?;
        return cleaner::run_elevated_worker(plan, result);
    }

    let dirs = KnownDirs::detect();
    let config_path = cli
        .config
        .clone()
        .unwrap_or_else(|| dirs.default_config_path());
    let history_path = dirs.default_history_path();

    let (config, _created) = SweepConfig::load_or_create(&config_path)?;
    let guard = SafetyGuard::new(&dirs, &config.exclusions)?;

    match cli.command {
        None => run_guided_loop(&dirs, &config, &config_path, &history_path, &guard),
        Some(Commands::Scan(args)) => cmd_scan(&args, &dirs, &config, &guard, cli.json),
        Some(Commands::Clean(args)) => {
            cmd_clean(&args, &dirs, &config, &guard, &history_path, cli.json)
        }
        Some(Commands::Dupes(args)) => {
            cmd_dupes(&args, &dirs, &config, &guard, &history_path, cli.json)
        }
        Some(Commands::Large(args)) => {
            cmd_large(&args, &dirs, &config, &guard, &history_path, cli.json)
        }
        Some(Commands::Config(args)) => cmd_config(args.action, &config_path, &config, cli.json),
        Some(Commands::History(args)) => cmd_history(args.limit, &history_path, cli.json),
    }
}

fn resolve_categories(args: &[CategoryArg], all: bool, config: &SweepConfig) -> Vec<Category> {
    if all {
        Category::ALL.to_vec()
    } else if !args.is_empty() {
        args.iter().copied().map(Category::from).collect()
    } else {
        config.default_categories.clone()
    }
}

fn cmd_scan(
    args: &ScanArgs,
    dirs: &KnownDirs,
    config: &SweepConfig,
    guard: &SafetyGuard,
    json: bool,
) -> Result<()> {
    let opts = ScanOptions {
        categories: resolve_categories(&args.categories, args.all, config),
        custom_paths: args.paths.clone(),
        inactivity_days: args.days.unwrap_or(config.inactivity_days),
    };

    let pb = ui::spinner("Analyse des fichiers temporaires et caches…", json);
    let report = scanners::run_scan(dirs, config, guard, &opts);
    ui::finish_spinner(pb);

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        ui::print_scan_report(&report);
    }
    Ok(())
}

fn cmd_clean(
    args: &CleanArgs,
    dirs: &KnownDirs,
    config: &SweepConfig,
    guard: &SafetyGuard,
    history_path: &std::path::Path,
    json: bool,
) -> Result<()> {
    if args.permanent && !args.apply && !args.interactive {
        anyhow::bail!(
            "Sécurité : `--permanent` nécessite aussi `--apply` (ou `-i`) pour éviter toute suppression accidentelle."
        );
    }

    let opts = ScanOptions {
        categories: resolve_categories(&args.categories, args.all, config),
        custom_paths: args.paths.clone(),
        inactivity_days: args.days.unwrap_or(config.inactivity_days),
    };

    let pb = ui::spinner("Analyse des cibles à nettoyer…", json);
    let scan_report = scanners::run_scan(dirs, config, guard, &opts);
    ui::finish_spinner(pb);

    let selected = if args.interactive && !json {
        if scan_report.candidates.is_empty() {
            println!("Aucun élément nettoyable détecté.");
            return Ok(());
        }
        ui::select_candidates_interactive(&scan_report.candidates)?
    } else {
        scan_report.candidates
    };

    if selected.is_empty() {
        if json {
            let empty = sweep::models::CleanReport::from_outcomes(
                DeletionMode::DryRun,
                false,
                Vec::new(),
            );
            println!("{}", serde_json::to_string_pretty(&empty)?);
        } else {
            println!("Aucun élément sélectionné — rien n'a été modifié.");
        }
        return Ok(());
    }

    let mode = if !args.apply && !args.interactive {
        DeletionMode::DryRun
    } else if args.permanent {
        DeletionMode::Permanent
    } else if args.apply || args.interactive {
        DeletionMode::Trash
    } else {
        DeletionMode::DryRun
    };

    // In interactive mode, always ask explicit confirmation before deleting
    if args.interactive && !json && mode != DeletionMode::DryRun {
        let total_bytes: u64 = selected.iter().map(|c| c.size_bytes).sum();
        if !ui::confirm_deletion(selected.len(), total_bytes, mode)? {
            println!("Nettoyage annulé.");
            return Ok(());
        }
    }

    let pb = ui::spinner(
        if mode == DeletionMode::DryRun {
            "Simulation du nettoyage…"
        } else {
            "Nettoyage en cours…"
        },
        json,
    );
    let report = cleaner::execute_clean(&selected, mode, dirs, config, guard, history_path)?;
    ui::finish_spinner(pb);

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        ui::print_clean_report(&report);
    }
    Ok(())
}

fn cmd_dupes(
    args: &DupesArgs,
    dirs: &KnownDirs,
    config: &SweepConfig,
    guard: &SafetyGuard,
    history_path: &std::path::Path,
    json: bool,
) -> Result<()> {
    let roots = if !args.paths.is_empty() {
        args.paths.clone()
    } else {
        config.heavy_scan_roots(dirs)
    };
    let min_bytes = match &args.min_size {
        Some(s) => parse_size(s)?,
        None => config.dupes_min_bytes,
    };

    let pb = ui::spinner("Recherche des fichiers en double (BLAKE3)…", json);
    let report = dupes::find_duplicates(&roots, min_bytes, guard);
    ui::finish_spinner(pb);

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    ui::print_duplicates_report(&report);

    if args.interactive && !report.groups.is_empty() {
        let chosen = ui::select_duplicates_interactive(&report)?;
        if chosen.is_empty() {
            println!("Aucune copie sélectionnée.");
            return Ok(());
        }
        let mode = if args.permanent {
            DeletionMode::Permanent
        } else {
            DeletionMode::Trash
        };
        let candidates: Vec<CleanCandidate> = chosen
            .into_iter()
            .map(|p| {
                let size = std::fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0);
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("doublon")
                    .to_string();
                CleanCandidate {
                    category: Category::Hygiene,
                    label: format!("Doublon ({name})"),
                    description: "Copie en double sélectionnée manuellement".to_string(),
                    path: p,
                    strategy: DeletionStrategy::WholeEntry,
                    size_bytes: size,
                    file_count: 1,
                    requires_admin: false,
                    locked_skipped: 0,
                }
            })
            .collect();

        let total_bytes: u64 = candidates.iter().map(|c| c.size_bytes).sum();
        if !ui::confirm_deletion(candidates.len(), total_bytes, mode)? {
            println!("Suppression des doublons annulée.");
            return Ok(());
        }

        let clean_report =
            cleaner::execute_clean(&candidates, mode, dirs, config, guard, history_path)?;
        ui::print_clean_report(&clean_report);
    }

    Ok(())
}

fn cmd_large(
    args: &LargeArgs,
    dirs: &KnownDirs,
    config: &SweepConfig,
    guard: &SafetyGuard,
    history_path: &std::path::Path,
    json: bool,
) -> Result<()> {
    let roots = if !args.paths.is_empty() {
        args.paths.clone()
    } else {
        config.heavy_scan_roots(dirs)
    };
    let min_bytes = match &args.min_size {
        Some(s) => parse_size(s)?,
        None => config.large_file_min_bytes(),
    };

    let pb = ui::spinner("Recherche des gros fichiers…", json);
    let report = large::find_large_files(&roots, min_bytes, args.limit, guard);
    ui::finish_spinner(pb);

    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
        return Ok(());
    }

    ui::print_large_files_report(&report);

    if args.interactive && !report.files.is_empty() {
        let chosen = ui::select_large_files_interactive(&report)?;
        if chosen.is_empty() {
            println!("Aucun gros fichier sélectionné.");
            return Ok(());
        }
        let mode = if args.permanent {
            DeletionMode::Permanent
        } else {
            DeletionMode::Trash
        };
        let candidates: Vec<CleanCandidate> = chosen
            .into_iter()
            .map(|p| {
                let size = std::fs::symlink_metadata(&p).map(|m| m.len()).unwrap_or(0);
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("fichier")
                    .to_string();
                CleanCandidate {
                    category: Category::Hygiene,
                    label: format!("Gros fichier ({name})"),
                    description: "Gros fichier sélectionné manuellement".to_string(),
                    path: p,
                    strategy: DeletionStrategy::WholeEntry,
                    size_bytes: size,
                    file_count: 1,
                    requires_admin: false,
                    locked_skipped: 0,
                }
            })
            .collect();

        let total_bytes: u64 = candidates.iter().map(|c| c.size_bytes).sum();
        if !ui::confirm_deletion(candidates.len(), total_bytes, mode)? {
            println!("Suppression annulée.");
            return Ok(());
        }

        let clean_report =
            cleaner::execute_clean(&candidates, mode, dirs, config, guard, history_path)?;
        ui::print_clean_report(&clean_report);
    }

    Ok(())
}

fn cmd_config(
    action: Option<ConfigAction>,
    config_path: &std::path::Path,
    config: &SweepConfig,
    json: bool,
) -> Result<()> {
    match action.unwrap_or(ConfigAction::Show) {
        ConfigAction::Path => {
            if json {
                println!(
                    "{}",
                    serde_json::json!({ "config_path": config_path })
                );
            } else {
                println!("{}", config_path.display());
            }
        }
        ConfigAction::Init { force } => {
            if config_path.exists() && !force {
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "exists",
                            "config_path": config_path
                        })
                    );
                } else {
                    println!(
                        "Le fichier existe déjà : {} (ajoute `--force` pour réinitialiser).",
                        config_path.display()
                    );
                }
            } else {
                SweepConfig::default().save(config_path)?;
                if json {
                    println!(
                        "{}",
                        serde_json::json!({
                            "status": "created",
                            "config_path": config_path
                        })
                    );
                } else {
                    println!("Configuration initialisée : {}", config_path.display());
                }
            }
        }
        ConfigAction::Show => {
            if json {
                println!("{}", serde_json::to_string_pretty(config)?);
            } else {
                println!("# Fichier : {}\n", config_path.display());
                println!("{}", toml::to_string_pretty(config)?);
            }
        }
    }
    Ok(())
}

fn cmd_history(limit: usize, history_path: &std::path::Path, json: bool) -> Result<()> {
    let entries = history::read_history(history_path, limit)?;
    if json {
        println!("{}", serde_json::to_string_pretty(&entries)?);
    } else {
        ui::print_history(&entries);
    }
    Ok(())
}

fn run_guided_loop(
    dirs: &KnownDirs,
    config: &SweepConfig,
    config_path: &std::path::Path,
    history_path: &std::path::Path,
    guard: &SafetyGuard,
) -> Result<()> {
    loop {
        match ui::show_guided_menu()? {
            MenuChoice::Scan => {
                let args = ScanArgs {
                    categories: Vec::new(),
                    all: false,
                    days: None,
                    paths: Vec::new(),
                };
                cmd_scan(&args, dirs, config, guard, false)?;
            }
            MenuChoice::CleanInteractive => {
                let args = CleanArgs {
                    apply: false,
                    permanent: false,
                    interactive: true,
                    categories: Vec::new(),
                    all: false,
                    days: None,
                    paths: Vec::new(),
                };
                cmd_clean(&args, dirs, config, guard, history_path, false)?;
            }
            MenuChoice::DupesInteractive => {
                let args = DupesArgs {
                    min_size: None,
                    interactive: true,
                    permanent: false,
                    paths: Vec::new(),
                };
                cmd_dupes(&args, dirs, config, guard, history_path, false)?;
            }
            MenuChoice::LargeInteractive => {
                let args = LargeArgs {
                    min_size: None,
                    limit: 50,
                    interactive: true,
                    permanent: false,
                    paths: Vec::new(),
                };
                cmd_large(&args, dirs, config, guard, history_path, false)?;
            }
            MenuChoice::History => {
                cmd_history(20, history_path, false)?;
            }
            MenuChoice::ConfigShow => {
                cmd_config(Some(ConfigAction::Show), config_path, config, false)?;
            }
            MenuChoice::Quit => break,
        }
    }
    Ok(())
}
