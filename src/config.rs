use crate::models::Category;
use crate::platform::KnownDirs;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Persistent configuration stored in `%APPDATA%\sweep\config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct SweepConfig {
    /// Directories scanned for inactive Rust projects (`target/` alongside `Cargo.toml`).
    pub project_dirs: Vec<PathBuf>,
    /// Minimum days without modification before a Rust `target/` or Downloads file is flagged.
    pub inactivity_days: u64,
    /// Minimum file size in MiB for `sweep large`.
    pub large_file_min_mb: u64,
    /// Minimum file size in bytes for `sweep dupes` (default: 1024 bytes, skips empty/tiny files).
    pub dupes_min_bytes: u64,
    /// Glob patterns or path prefixes that `sweep` will NEVER touch.
    pub exclusions: Vec<String>,
    /// Categories enabled by default during `sweep scan` and `sweep clean`.
    pub default_categories: Vec<Category>,
    /// Automatically request UAC elevation when `system_admin` targets are selected.
    pub auto_elevate: bool,
}

impl Default for SweepConfig {
    fn default() -> Self {
        Self {
            project_dirs: default_project_dirs(),
            inactivity_days: 30,
            large_file_min_mb: 100,
            dupes_min_bytes: 1024,
            exclusions: vec![
                "**/important/**".to_string(),
                "**/.git/**".to_string(),
                "**/*.kdbx".to_string(),
            ],
            default_categories: vec![
                Category::SystemUser,
                Category::SystemAdmin,
                Category::DevRust,
                Category::Hygiene,
                Category::Downloads,
                Category::Browsers,
                Category::Apps,
            ],
            auto_elevate: true,
        }
    }
}

fn default_project_dirs() -> Vec<PathBuf> {
    let dirs = KnownDirs::detect();
    let candidates = [
        dirs.user_profile.join("Projects"),
        dirs.user_profile.join("dev"),
        dirs.user_profile.join("Code"),
        dirs.user_profile.join("source").join("repos"),
        dirs.documents.join("Projects"),
    ];

    let existing: Vec<PathBuf> = candidates.into_iter().filter(|p| p.exists()).collect();
    if existing.is_empty() {
        vec![dirs.user_profile.join("Projects")]
    } else {
        existing
    }
}

impl SweepConfig {
    /// Load config from `path`, creating a default file if it does not exist yet.
    pub fn load_or_create(path: &Path) -> Result<(Self, bool)> {
        if path.exists() {
            let content = fs::read_to_string(path)
                .with_context(|| format!("Impossible de lire la config {}", path.display()))?;
            let cfg: SweepConfig = toml::from_str(&content)
                .with_context(|| format!("Fichier TOML invalide : {}", path.display()))?;
            Ok((cfg, false))
        } else {
            let cfg = Self::default();
            cfg.save(path)?;
            Ok((cfg, true))
        }
    }

    /// Save config as a clean, commented TOML file.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).with_context(|| {
                format!("Impossible de créer le dossier {}", parent.display())
            })?;
        }
        let body = toml::to_string_pretty(self)
            .context("Impossible de sérialiser la configuration TOML")?;
        let header = "# Configuration de sweep (%APPDATA%\\sweep\\config.toml)\n\
# Tous ces paramètres peuvent être surchargés par les options en ligne de commande.\n\n";
        fs::write(path, format!("{header}{body}"))
            .with_context(|| format!("Impossible d'écrire {}", path.display()))?;
        Ok(())
    }

    pub fn large_file_min_bytes(&self) -> u64 {
        self.large_file_min_mb.saturating_mul(1024 * 1024)
    }

    /// Default scan roots for heavy scans (`dupes` & `large`):
    /// Documents, Downloads, Desktop + configured `project_dirs` (deduplicated).
    pub fn heavy_scan_roots(&self, dirs: &KnownDirs) -> Vec<PathBuf> {
        let mut roots = dirs.default_user_scan_roots();
        for proj in &self.project_dirs {
            if proj.exists() && !roots.iter().any(|r| r == proj) {
                roots.push(proj.clone());
            }
        }
        roots
    }
}
