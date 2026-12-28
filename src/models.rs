use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::PathBuf;

/// Logical cleaning categories supported by `sweep`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    SystemUser,
    SystemAdmin,
    DevRust,
    DevRustGlobal,
    Hygiene,
    Downloads,
    Browsers,
    Apps,
}

impl Category {
    pub const ALL: &'static [Category] = &[
        Category::SystemUser,
        Category::SystemAdmin,
        Category::DevRust,
        Category::DevRustGlobal,
        Category::Hygiene,
        Category::Downloads,
        Category::Browsers,
        Category::Apps,
    ];

    pub fn display_name(self) -> &'static str {
        match self {
            Category::SystemUser => "Temporaires & caches utilisateur",
            Category::SystemAdmin => "Système Windows (Admin / UAC)",
            Category::DevRust => "Projets Rust inactifs (target/)",
            Category::DevRustGlobal => "Caches globaux Cargo",
            Category::Hygiene => "Résidus & dossiers vides",
            Category::Downloads => "Vieux téléchargements",
            Category::Browsers => "Caches navigateurs (caches purs)",
            Category::Apps => "Caches applications",
        }
    }

    pub fn cli_slug(self) -> &'static str {
        match self {
            Category::SystemUser => "system-user",
            Category::SystemAdmin => "system-admin",
            Category::DevRust => "dev",
            Category::DevRustGlobal => "cargo-cache",
            Category::Hygiene => "hygiene",
            Category::Downloads => "downloads",
            Category::Browsers => "browsers",
            Category::Apps => "apps",
        }
    }

    pub fn requires_admin(self) -> bool {
        matches!(self, Category::SystemAdmin)
    }
}

impl fmt::Display for Category {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.display_name())
    }
}

/// Whether `sweep` deletes the entry itself or only the entries inside a folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeletionStrategy {
    /// Remove only children inside this directory, keeping the directory itself intact.
    ContentsOnly,
    /// Remove the file or directory itself.
    WholeEntry,
}

/// Execution mode for cleaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeletionMode {
    DryRun,
    Trash,
    Permanent,
}

impl fmt::Display for DeletionMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DeletionMode::DryRun => write!(f, "Simulation (dry-run)"),
            DeletionMode::Trash => write!(f, "Corbeille Windows"),
            DeletionMode::Permanent => write!(f, "Suppression définitive"),
        }
    }
}

/// A single cleanable target discovered during a scan.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanCandidate {
    pub category: Category,
    pub label: String,
    pub description: String,
    pub path: PathBuf,
    pub strategy: DeletionStrategy,
    pub size_bytes: u64,
    pub file_count: u64,
    pub requires_admin: bool,
    pub locked_skipped: u64,
}

/// Aggregated result of a scan across selected categories.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub timestamp: DateTime<Utc>,
    pub candidates: Vec<CleanCandidate>,
    pub total_bytes: u64,
    pub total_files: u64,
    pub total_locked_skipped: u64,
    pub admin_candidates: usize,
}

impl ScanReport {
    pub fn from_candidates(mut candidates: Vec<CleanCandidate>) -> Self {
        candidates.sort_by(|a, b| {
            a.category
                .cmp(&b.category)
                .then_with(|| b.size_bytes.cmp(&a.size_bytes))
                .then_with(|| a.label.cmp(&b.label))
        });

        let total_bytes = candidates.iter().map(|c| c.size_bytes).sum();
        let total_files = candidates.iter().map(|c| c.file_count).sum();
        let total_locked_skipped = candidates.iter().map(|c| c.locked_skipped).sum();
        let admin_candidates = candidates.iter().filter(|c| c.requires_admin).count();

        Self {
            timestamp: Utc::now(),
            candidates,
            total_bytes,
            total_files,
            total_locked_skipped,
            admin_candidates,
        }
    }
}

/// Result of attempting to clean one candidate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanOutcome {
    pub category: Category,
    pub label: String,
    pub path: PathBuf,
    pub bytes_freed: u64,
    pub files_removed: u64,
    pub locked_skipped: u64,
    pub elevated: bool,
    pub error: Option<String>,
}

/// Summary of an entire clean operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanReport {
    pub timestamp: DateTime<Utc>,
    pub mode: DeletionMode,
    pub total_bytes_freed: u64,
    pub total_files_removed: u64,
    pub total_locked_skipped: u64,
    pub errors_count: usize,
    pub used_uac: bool,
    pub outcomes: Vec<CleanOutcome>,
}

impl CleanReport {
    pub fn from_outcomes(mode: DeletionMode, used_uac: bool, outcomes: Vec<CleanOutcome>) -> Self {
        let total_bytes_freed = outcomes.iter().map(|o| o.bytes_freed).sum();
        let total_files_removed = outcomes.iter().map(|o| o.files_removed).sum();
        let total_locked_skipped = outcomes.iter().map(|o| o.locked_skipped).sum();
        let errors_count = outcomes.iter().filter(|o| o.error.is_some()).count();

        Self {
            timestamp: Utc::now(),
            mode,
            total_bytes_freed,
            total_files_removed,
            total_locked_skipped,
            errors_count,
            used_uac,
            outcomes,
        }
    }
}

/// One file inside a duplicate group.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateFile {
    pub path: PathBuf,
    pub modified: Option<DateTime<Utc>>,
}

/// Group of byte-identical files sharing the same BLAKE3 hash.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub hash: String,
    pub size_bytes: u64,
    pub wasted_bytes: u64,
    pub files: Vec<DuplicateFile>,
}

/// Result of `sweep dupes`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicatesReport {
    pub timestamp: DateTime<Utc>,
    pub roots: Vec<PathBuf>,
    pub groups: Vec<DuplicateGroup>,
    pub total_duplicate_files: usize,
    pub total_wasted_bytes: u64,
    pub locked_skipped: u64,
}

/// A single large file discovered by `sweep large`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFile {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub modified: Option<DateTime<Utc>>,
}

/// Result of `sweep large`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFilesReport {
    pub timestamp: DateTime<Utc>,
    pub roots: Vec<PathBuf>,
    pub min_size_bytes: u64,
    pub files: Vec<LargeFile>,
    pub total_bytes: u64,
    pub locked_skipped: u64,
}

/// Persisted audit record in `%LOCALAPPDATA%\sweep\history.jsonl`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub timestamp: DateTime<Utc>,
    pub mode: DeletionMode,
    pub used_uac: bool,
    pub categories: Vec<Category>,
    pub items_cleaned: usize,
    pub files_removed: u64,
    pub locked_skipped: u64,
    pub bytes_freed: u64,
}

/// Plan sent to the UAC-elevated background worker via a temporary JSON file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevatedPlan {
    pub mode: DeletionMode,
    pub exclusions: Vec<String>,
    pub candidates: Vec<CleanCandidate>,
}

/// Result returned by the UAC-elevated background worker.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ElevatedResult {
    pub outcomes: Vec<CleanOutcome>,
    pub fatal_error: Option<String>,
}

/// Format byte sizes in human-readable French units (o, Ko, Mo, Go, To).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["o", "Ko", "Mo", "Go", "To"];
    if bytes < 1024 {
        return format!("{bytes} o");
    }
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if size >= 100.0 {
        format!("{size:.0} {}", UNITS[unit])
    } else if size >= 10.0 {
        format!("{size:.1} {}", UNITS[unit])
    } else {
        format!("{size:.2} {}", UNITS[unit])
    }
}

/// Parse a human size string like "100M", "100MB", "1.5G", "512K", "1048576".
pub fn parse_size(input: &str) -> anyhow::Result<u64> {
    let trimmed = input.trim().to_uppercase();
    if trimmed.is_empty() {
        anyhow::bail!("Taille vide");
    }

    let split_idx = trimmed
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(trimmed.len());
    let (num_str, unit_str) = trimmed.split_at(split_idx);
    let value: f64 = num_str
        .parse()
        .map_err(|_| anyhow::anyhow!("Nombre invalide dans la taille : '{input}'"))?;

    if value < 0.0 || !value.is_finite() {
        anyhow::bail!("La taille doit être positive : '{input}'");
    }

    let multiplier: f64 = match unit_str.trim() {
        "" | "B" | "O" => 1.0,
        "K" | "KB" | "KO" | "KIB" => 1024.0,
        "M" | "MB" | "MO" | "MIB" => 1024.0 * 1024.0,
        "G" | "GB" | "GO" | "GIB" => 1024.0 * 1024.0 * 1024.0,
        "T" | "TB" | "TO" | "TIB" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        other => anyhow::bail!("Unité de taille inconnue : '{other}' (utilise K, M, G ou T)"),
    };

    Ok((value * multiplier).round() as u64)
}
