use crate::models::{Category, CleanReport, HistoryEntry};
use anyhow::{Context, Result};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

/// Append a cleaning summary entry to `%LOCALAPPDATA%\sweep\history.jsonl`.
pub fn append_report(history_path: &Path, report: &CleanReport) -> Result<()> {
    if let Some(parent) = history_path.parent() {
        fs::create_dir_all(parent).with_context(|| {
            format!(
                "Impossible de créer le dossier d'historique {}",
                parent.display()
            )
        })?;
    }

    let categories: Vec<Category> = report
        .outcomes
        .iter()
        .map(|o| o.category)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let entry = HistoryEntry {
        timestamp: report.timestamp,
        mode: report.mode,
        used_uac: report.used_uac,
        categories,
        items_cleaned: report
            .outcomes
            .iter()
            .filter(|o| o.error.is_none() && (o.files_removed > 0 || o.bytes_freed > 0))
            .count(),
        files_removed: report.total_files_removed,
        locked_skipped: report.total_locked_skipped,
        bytes_freed: report.total_bytes_freed,
    };

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(history_path)
        .with_context(|| format!("Impossible d'ouvrir {}", history_path.display()))?;

    let line = serde_json::to_string(&entry)?;
    writeln!(file, "{line}")?;
    Ok(())
}

/// Read the most recent `limit` entries from the local history log (newest first).
pub fn read_history(history_path: &Path, limit: usize) -> Result<Vec<HistoryEntry>> {
    if !history_path.exists() {
        return Ok(Vec::new());
    }

    let file = fs::File::open(history_path)
        .with_context(|| format!("Impossible de lire {}", history_path.display()))?;
    let reader = BufReader::new(file);

    let mut entries = Vec::new();
    for line in reader.lines() {
        let Ok(line) = line else {
            continue;
        };
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<HistoryEntry>(trimmed) {
            entries.push(entry);
        }
    }

    entries.reverse();
    if limit > 0 && entries.len() > limit {
        entries.truncate(limit);
    }
    Ok(entries)
}
