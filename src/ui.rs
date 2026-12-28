use crate::models::{
    Category, CleanCandidate, CleanReport, DeletionMode, DuplicatesReport, HistoryEntry,
    LargeFilesReport, ScanReport, format_bytes,
};
use anyhow::Result;
use chrono::Local;
use console::{Term, style};
use dialoguer::{Confirm, MultiSelect, Select, theme::ColorfulTheme};
use indicatif::{ProgressBar, ProgressStyle};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::Duration;

/// Create a terminal spinner when running interactively (hidden in `--json` or non-TTY mode).
pub fn spinner(msg: &str, json_mode: bool) -> Option<ProgressBar> {
    if json_mode || !Term::stderr().is_term() {
        return None;
    }
    let pb = ProgressBar::new_spinner();
    pb.set_style(
        ProgressStyle::with_template("{spinner:.cyan} {msg}")
            .unwrap()
            .tick_chars("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏ "),
    );
    pb.enable_steady_tick(Duration::from_millis(80));
    pb.set_message(msg.to_string());
    Some(pb)
}

pub fn finish_spinner(pb: Option<ProgressBar>) {
    if let Some(pb) = pb {
        pb.finish_and_clear();
    }
}

pub fn print_scan_report(report: &ScanReport) {
    println!();
    println!(
        "{}",
        style("=== Analyse sweep — Espace récupérable ===")
            .bold()
            .cyan()
    );

    if report.candidates.is_empty() {
        println!(
            "{}",
            style("Aucun fichier inutile détecté pour les catégories sélectionnées.").green()
        );
        return;
    }

    let mut by_cat: BTreeMap<Category, Vec<&CleanCandidate>> = BTreeMap::new();
    for c in &report.candidates {
        by_cat.entry(c.category).or_default().push(c);
    }

    for (cat, items) in by_cat {
        let cat_bytes: u64 = items.iter().map(|c| c.size_bytes).sum();
        let cat_files: u64 = items.iter().map(|c| c.file_count).sum();
        let admin_badge = if cat.requires_admin() {
            format!(" {}", style("[UAC Admin]").yellow().bold())
        } else {
            String::new()
        };

        println!(
            "\n{} {} ({} — {} éléments)",
            style("▸").cyan().bold(),
            style(cat.display_name()).bold(),
            style(format_bytes(cat_bytes)).green().bold(),
            cat_files
        );
        if !admin_badge.is_empty() {
            println!("  {admin_badge}");
        }

        for item in items.iter().take(12) {
            println!(
                "  • {:<42} {:>10}  {}",
                truncate_label(&item.label, 42),
                style(format_bytes(item.size_bytes)).yellow(),
                style(item.path.display()).dim()
            );
        }
        if items.len() > 12 {
            println!(
                "  {}",
                style(format!("  … et {} autres éléments dans cette catégorie", items.len() - 12))
                    .dim()
            );
        }
    }

    println!();
    println!("{}", style("─".repeat(60)).dim());
    println!(
        "Total récupérable : {} ({} fichiers)",
        style(format_bytes(report.total_bytes)).green().bold(),
        style(report.total_files).bold()
    );
    if report.admin_candidates > 0 {
        println!(
            "Zones système     : {} cible(s) demanderont une élévation UAC lors du nettoyage.",
            style(report.admin_candidates).yellow().bold()
        );
    }
    if report.total_locked_skipped > 0 {
        println!(
            "Fichiers ignorés  : {} (verrouillés ou accès restreint)",
            style(report.total_locked_skipped).dim()
        );
    }
    println!(
        "\n{}",
        style("Conseil : lance `sweep clean -i` pour choisir à la carte, ou `sweep clean --apply` pour envoyer vers la corbeille.").dim()
    );
}

pub fn print_clean_report(report: &CleanReport) {
    println!();
    let title = match report.mode {
        DeletionMode::DryRun => style("=== Simulation (dry-run) — Aucune suppression effectuée ===")
            .yellow()
            .bold(),
        DeletionMode::Trash => style("=== Nettoyage terminé (Corbeille Windows) ===")
            .green()
            .bold(),
        DeletionMode::Permanent => style("=== Nettoyage terminé (Suppression définitive) ===")
            .red()
            .bold(),
    };
    println!("{title}");

    if report.outcomes.is_empty() {
        println!("{}", style("Aucun élément sélectionné.").dim());
        return;
    }

    for outcome in &report.outcomes {
        let uac = if outcome.elevated { " [UAC]" } else { "" };
        if let Some(err) = &outcome.error {
            println!(
                "  {} {:<40}{} — {}",
                style("✗").red().bold(),
                truncate_label(&outcome.label, 40),
                uac,
                style(err).red()
            );
        } else {
            let prefix = if report.mode == DeletionMode::DryRun {
                style("~").yellow()
            } else {
                style("✓").green().bold()
            };
            let locked_note = if outcome.locked_skipped > 0 {
                format!(" ({} verrouillé(s))", outcome.locked_skipped)
            } else {
                String::new()
            };
            println!(
                "  {} {:<40}{} {:>10} ({} fichiers){}",
                prefix,
                truncate_label(&outcome.label, 40),
                style(uac).yellow(),
                style(format_bytes(outcome.bytes_freed)).green(),
                outcome.files_removed,
                style(locked_note).dim()
            );
        }
    }

    println!();
    println!("{}", style("─".repeat(60)).dim());
    let verb = if report.mode == DeletionMode::DryRun {
        "Espace qui serait libéré"
    } else {
        "Espace libéré"
    };
    println!(
        "{verb} : {} ({} fichiers)",
        style(format_bytes(report.total_bytes_freed)).green().bold(),
        style(report.total_files_removed).bold()
    );
    if report.total_locked_skipped > 0 {
        println!(
            "Fichiers verrouillés ignorés : {}",
            style(report.total_locked_skipped).yellow()
        );
    }
    if report.used_uac {
        println!(
            "Élévation UAC               : {}",
            style("utilisée pour les zones système").cyan()
        );
    }
    if report.errors_count > 0 {
        println!(
            "Erreurs                     : {}",
            style(report.errors_count).red().bold()
        );
    }
    if report.mode == DeletionMode::DryRun {
        println!(
            "\n{}",
            style("Ajoute `--apply` pour exécuter réellement (vers la corbeille Windows).").cyan()
        );
    }
}

pub fn print_duplicates_report(report: &DuplicatesReport) {
    println!();
    println!(
        "{}",
        style("=== Fichiers en double (BLAKE3) ===").bold().cyan()
    );

    if report.groups.is_empty() {
        println!("{}", style("Aucun doublon trouvé.").green());
        return;
    }

    for (idx, group) in report.groups.iter().take(25).enumerate() {
        println!(
            "\n{} Groupe #{} — {} chacun ({} copies, {} gaspillés) [{}]",
            style("▸").cyan().bold(),
            idx + 1,
            style(format_bytes(group.size_bytes)).yellow().bold(),
            group.files.len(),
            style(format_bytes(group.wasted_bytes)).red(),
            style(&group.hash[..12]).dim()
        );
        for (i, f) in group.files.iter().enumerate() {
            let tag = if i == 0 {
                style(" (plus ancien)").dim().to_string()
            } else {
                String::new()
            };
            println!("  • {}{}", f.path.display(), tag);
        }
    }

    if report.groups.len() > 25 {
        println!(
            "\n{}",
            style(format!(
                "… et {} autres groupes de doublons.",
                report.groups.len() - 25
            ))
            .dim()
        );
    }

    println!();
    println!("{}", style("─".repeat(60)).dim());
    println!(
        "Groupes trouvés  : {} ({} copies en trop)",
        style(report.groups.len()).bold(),
        style(report.total_duplicate_files).bold()
    );
    println!(
        "Espace gaspillé  : {}",
        style(format_bytes(report.total_wasted_bytes)).yellow().bold()
    );
    if report.locked_skipped > 0 {
        println!(
            "Fichiers ignorés : {} (verrouillés ou inaccessibles)",
            style(report.locked_skipped).dim()
        );
    }
    println!(
        "\n{}",
        style("Lance `sweep dupes -i` pour choisir manuellement les copies à supprimer.").dim()
    );
}

pub fn print_large_files_report(report: &LargeFilesReport) {
    println!();
    println!(
        "{}",
        style(format!(
            "=== Gros fichiers (≥ {}) ===",
            format_bytes(report.min_size_bytes)
        ))
        .bold()
        .cyan()
    );

    if report.files.is_empty() {
        println!(
            "{}",
            style("Aucun fichier dépassant ce seuil n'a été trouvé.").green()
        );
        return;
    }

    for f in &report.files {
        let date_str = f
            .modified
            .map(|d| d.with_timezone(&Local).format("%Y-%m-%d").to_string())
            .unwrap_or_else(|| "----/--/--".to_string());
        println!(
            "  {:>10}  {}  {}",
            style(format_bytes(f.size_bytes)).yellow().bold(),
            style(date_str).dim(),
            f.path.display()
        );
    }

    println!();
    println!("{}", style("─".repeat(60)).dim());
    println!(
        "Total affiché : {} fichiers ({})",
        style(report.files.len()).bold(),
        style(format_bytes(report.total_bytes)).yellow().bold()
    );
    if report.locked_skipped > 0 {
        println!(
            "Fichiers ignorés : {} (verrouillés ou inaccessibles)",
            style(report.locked_skipped).dim()
        );
    }
    println!(
        "\n{}",
        style("Lance `sweep large -i` pour sélectionner des fichiers à envoyer vers la corbeille.")
            .dim()
    );
}

pub fn print_history(entries: &[HistoryEntry]) {
    println!();
    println!(
        "{}",
        style("=== Historique des nettoyages sweep ===").bold().cyan()
    );

    if entries.is_empty() {
        println!(
            "{}",
            style("Aucun nettoyage enregistré pour le moment.").dim()
        );
        return;
    }

    let mut total_freed = 0u64;
    for e in entries {
        total_freed = total_freed.saturating_add(e.bytes_freed);
        let ts = e.timestamp.with_timezone(&Local).format("%Y-%m-%d %H:%M");
        let uac = if e.used_uac { " [UAC]" } else { "" };
        println!(
            "  {}  {:>10}  ({:>5} fichiers)  {}{}",
            style(ts).dim(),
            style(format_bytes(e.bytes_freed)).green().bold(),
            e.files_removed,
            e.mode,
            style(uac).yellow()
        );
    }

    println!();
    println!("{}", style("─".repeat(60)).dim());
    println!(
        "Total libéré sur ces {} opérations : {}",
        entries.len(),
        style(format_bytes(total_freed)).green().bold()
    );
}

/// Interactive checkbox picker for `sweep clean -i`.
pub fn select_candidates_interactive(candidates: &[CleanCandidate]) -> Result<Vec<CleanCandidate>> {
    if candidates.is_empty() {
        return Ok(Vec::new());
    }

    let labels: Vec<String> = candidates
        .iter()
        .map(|c| {
            let admin = if c.requires_admin { " [UAC]" } else { "" };
            format!(
                "[{}] {} — {}{}",
                c.category.cli_slug(),
                c.label,
                format_bytes(c.size_bytes),
                admin
            )
        })
        .collect();

    let defaults = vec![false; labels.len()];
    let chosen = MultiSelect::with_theme(&ColorfulTheme::default())
        .with_prompt("Sélectionne les éléments à nettoyer (Espace = cocher, Entrée = valider)")
        .items(&labels)
        .defaults(&defaults)
        .interact()?;

    Ok(chosen.into_iter().map(|i| candidates[i].clone()).collect())
}

/// Interactive manual selection for duplicates — NEVER pre-selects any copy.
/// Warns explicitly if the user selects every single copy in a group.
pub fn select_duplicates_interactive(report: &DuplicatesReport) -> Result<Vec<PathBuf>> {
    let mut to_delete = Vec::new();
    if report.groups.is_empty() {
        return Ok(to_delete);
    }

    for (idx, group) in report.groups.iter().enumerate() {
        println!(
            "\n{} Groupe {}/{} — {} chacun ({} copies)",
            style("▸").cyan().bold(),
            idx + 1,
            report.groups.len(),
            style(format_bytes(group.size_bytes)).yellow().bold(),
            group.files.len()
        );

        let items: Vec<String> = group
            .files
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let note = if i == 0 { " (plus ancien)" } else { "" };
                format!("{}{note}", f.path.display())
            })
            .collect();

        // Always start completely unchecked (user chooses manually)
        let defaults = vec![false; items.len()];
        let chosen = MultiSelect::with_theme(&ColorfulTheme::default())
            .with_prompt("Coche UNIQUEMENT les copies à supprimer (Entrée sans cocher = passer)")
            .items(&items)
            .defaults(&defaults)
            .interact()?;

        if chosen.is_empty() {
            continue;
        }

        if chosen.len() == group.files.len() {
            let sure = Confirm::with_theme(&ColorfulTheme::default())
                .with_prompt(
                    "Attention : tu as coché TOUTES les copies de ce groupe (aucun original ne sera conservé). Continuer ?",
                )
                .default(false)
                .interact()?;
            if !sure {
                continue;
            }
        }

        for i in chosen {
            to_delete.push(group.files[i].path.clone());
        }
    }

    Ok(to_delete)
}

/// Interactive selection for `sweep large -i` — unchecked by default.
pub fn select_large_files_interactive(report: &LargeFilesReport) -> Result<Vec<PathBuf>> {
    if report.files.is_empty() {
        return Ok(Vec::new());
    }

    let items: Vec<String> = report
        .files
        .iter()
        .map(|f| format!("{:>10}  {}", format_bytes(f.size_bytes), f.path.display()))
        .collect();

    let defaults = vec![false; items.len()];
    let chosen = MultiSelect::with_theme(&ColorfulTheme::default())
        .with_prompt("Coche les gros fichiers à supprimer (Espace = cocher, Entrée = valider)")
        .items(&items)
        .defaults(&defaults)
        .interact()?;

    Ok(chosen.into_iter().map(|i| report.files[i].path.clone()).collect())
}

/// Confirm destructive execution in interactive workflows.
pub fn confirm_deletion(count: usize, total_bytes: u64, mode: DeletionMode) -> Result<bool> {
    let prompt = match mode {
        DeletionMode::DryRun => return Ok(true),
        DeletionMode::Trash => format!(
            "Envoyer {count} élément(s) ({}) vers la Corbeille Windows ?",
            format_bytes(total_bytes)
        ),
        DeletionMode::Permanent => format!(
            "SUPPRIMER DÉFINITIVEMENT {count} élément(s) ({}) ? (Irréversible !)",
            format_bytes(total_bytes)
        ),
    };

    Ok(Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt(prompt)
        .default(mode == DeletionMode::Trash)
        .interact()?)
}

/// Guided home menu when user runs `sweep` with no subcommand (or double-clicks `sweep.exe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuChoice {
    Scan,
    CleanInteractive,
    DupesInteractive,
    LargeInteractive,
    History,
    ConfigShow,
    Quit,
}

pub fn show_guided_menu() -> Result<MenuChoice> {
    println!();
    println!(
        "{}",
        style("╔══════════════════════════════════════════════════╗")
            .cyan()
            .bold()
    );
    println!(
        "{}",
        style("║        sweep — Nettoyeur Windows en Rust         ║")
            .cyan()
            .bold()
    );
    println!(
        "{}",
        style("╚══════════════════════════════════════════════════╝")
            .cyan()
            .bold()
    );

    let items = [
        "1. Analyser le PC (scan complet sans rien supprimer)",
        "2. Nettoyer de manière interactive (cases à cocher + corbeille)",
        "3. Chercher les fichiers en double (sélection manuelle)",
        "4. Trouver les plus gros fichiers oubliés",
        "5. Voir l'historique des nettoyages",
        "6. Afficher la configuration (config.toml)",
        "7. Quitter",
    ];

    let idx = Select::with_theme(&ColorfulTheme::default())
        .with_prompt("Que souhaites-tu faire ?")
        .items(&items)
        .default(0)
        .interact()?;

    Ok(match idx {
        0 => MenuChoice::Scan,
        1 => MenuChoice::CleanInteractive,
        2 => MenuChoice::DupesInteractive,
        3 => MenuChoice::LargeInteractive,
        4 => MenuChoice::History,
        5 => MenuChoice::ConfigShow,
        _ => MenuChoice::Quit,
    })
}

/// Wait for Enter before closing the window when double-clicked from Windows Explorer.
pub fn pause_before_exit() {
    print!("\nAppuie sur Entrée pour fermer… ");
    let _ = io::stdout().flush();
    let mut buf = String::new();
    let _ = io::stdin().read_line(&mut buf);
}

fn truncate_label(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}
