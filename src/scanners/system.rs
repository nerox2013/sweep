use crate::models::{Category, CleanCandidate, DeletionStrategy};
use crate::platform::KnownDirs;
use crate::safety::{SafetyGuard, measure_path, normalize_path_str};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

/// Scan Windows user-level temporary folders and caches (no admin rights required).
pub fn scan_user_system(dirs: &KnownDirs, guard: &SafetyGuard) -> Vec<CleanCandidate> {
    let mut results = Vec::new();
    let mut seen_paths = HashSet::new();

    let mut folder_targets: Vec<(&str, &str, PathBuf)> = vec![
        (
            "Fichiers temporaires utilisateur (%TEMP%)",
            "Fichiers temporaires créés par Windows et les applications utilisateur",
            dirs.user_temp.clone(),
        ),
        (
            "Temp LocalAppData",
            "Dossier Temp dans AppData\\Local",
            dirs.local_app_data.join("Temp"),
        ),
        (
            "Rapports d'erreurs Windows (WER utilisateur)",
            "Archives de rapports de plantage Windows de l'utilisateur",
            dirs.local_app_data
                .join("Microsoft")
                .join("Windows")
                .join("WER"),
        ),
        (
            "Cache shaders DirectX",
            "Shaders compilés DirectX (régénérés automatiquement)",
            dirs.local_app_data.join("D3DSCache"),
        ),
        (
            "Cache shaders NVIDIA (DXCache)",
            "Cache de shaders DirectX NVIDIA",
            dirs.local_app_data.join("NVIDIA").join("DXCache"),
        ),
        (
            "Cache shaders NVIDIA (GLCache)",
            "Cache de shaders OpenGL NVIDIA",
            dirs.local_app_data.join("NVIDIA").join("GLCache"),
        ),
        (
            "Cache Compute NVIDIA",
            "Cache CUDA / Compute NVIDIA",
            dirs.app_data.join("NVIDIA").join("ComputeCache"),
        ),
        (
            "Cache shaders AMD (DxCache)",
            "Cache de shaders DirectX AMD",
            dirs.local_app_data.join("AMD").join("DxCache"),
        ),
        (
            "Cache Windows INetCache",
            "Cache temporaire WinINet / composants système",
            dirs.local_app_data
                .join("Microsoft")
                .join("Windows")
                .join("INetCache"),
        ),
    ];

    for (label, desc, path) in folder_targets.drain(..) {
        if !path.exists() || !path.is_dir() || guard.should_skip_entry(&path) {
            continue;
        }
        let key = normalize_path_str(&path);
        if !seen_paths.insert(key) {
            continue;
        }
        let (size_bytes, file_count, locked_skipped) = measure_path(&path, guard);
        if size_bytes > 0 || file_count > 0 {
            results.push(CleanCandidate {
                category: Category::SystemUser,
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

    // Explorer thumbnail & icon cache files (`thumbcache_*.db`, `iconcache_*.db`)
    let explorer_dir = dirs
        .local_app_data
        .join("Microsoft")
        .join("Windows")
        .join("Explorer");
    if explorer_dir.exists() && explorer_dir.is_dir() && !guard.should_skip_entry(&explorer_dir) {
        if let Ok(entries) = fs::read_dir(&explorer_dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if guard.should_skip_entry(&p) || !p.is_file() {
                    continue;
                }
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_lowercase();
                if (name.starts_with("thumbcache_") || name.starts_with("iconcache_"))
                    && name.ends_with(".db")
                {
                    let (size_bytes, file_count, locked_skipped) = measure_path(&p, guard);
                    if size_bytes > 0 {
                        results.push(CleanCandidate {
                            category: Category::SystemUser,
                            label: format!("Cache miniatures Explorer ({name})"),
                            description: "Cache de miniatures/icônes Windows (reconstruit automatiquement)".to_string(),
                            path: p,
                            strategy: DeletionStrategy::WholeEntry,
                            size_bytes,
                            file_count,
                            requires_admin: false,
                            locked_skipped,
                        });
                    }
                }
            }
        }
    }

    results
}

/// Scan Windows system-wide targets that require Administrator (UAC) privileges to clean.
pub fn scan_admin_system(dirs: &KnownDirs, guard: &SafetyGuard) -> Vec<CleanCandidate> {
    let mut results = Vec::new();

    let targets = [
        (
            "Fichiers temporaires Windows (C:\\Windows\\Temp)",
            "Fichiers temporaires globaux du système Windows",
            dirs.windows_dir.join("Temp"),
        ),
        (
            "Cache téléchargements Windows Update",
            "Anciens paquets de mise à jour téléchargés (SoftwareDistribution\\Download)",
            dirs.windows_dir
                .join("SoftwareDistribution")
                .join("Download"),
        ),
        (
            "Rapports d'erreurs système (ProgramData\\WER)",
            "Journaux et rapports de plantage Windows système",
            dirs.program_data
                .join("Microsoft")
                .join("Windows")
                .join("WER"),
        ),
    ];

    for (label, desc, path) in targets {
        if !path.exists() || !path.is_dir() || guard.should_skip_entry(&path) {
            continue;
        }
        let (size_bytes, file_count, locked_skipped) = measure_path(&path, guard);
        // Even if non-elevated scan couldn't read inside (locked_skipped > 0), surface it
        // so the user knows it exists and can elevate via UAC.
        if size_bytes > 0 || file_count > 0 || locked_skipped > 0 {
            results.push(CleanCandidate {
                category: Category::SystemAdmin,
                label: label.to_string(),
                description: desc.to_string(),
                path,
                strategy: DeletionStrategy::ContentsOnly,
                size_bytes,
                file_count,
                requires_admin: true,
                locked_skipped,
            });
        }
    }

    results
}
