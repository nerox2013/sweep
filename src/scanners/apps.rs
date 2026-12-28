use crate::models::{Category, CleanCandidate, DeletionStrategy};
use crate::platform::KnownDirs;
use crate::safety::{SafetyGuard, measure_path, normalize_path_str};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

/// STRICT CACHE-ONLY browser scanner.
/// Guarantees: NEVER targets cookies, sessions, passwords, history, bookmarks, or extensions.
/// Only pure regenerable cache folders (`Cache`, `Cache_Data`, `Code Cache`, `GPUCache`, `cache2`).
pub fn scan_browsers(dirs: &KnownDirs, guard: &SafetyGuard) -> Vec<CleanCandidate> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();

    // Chromium-based browsers: scan Default + Profile * under User Data
    let chromium_roots: [(&str, PathBuf); 4] = [
        (
            "Google Chrome",
            dirs.local_app_data
                .join("Google")
                .join("Chrome")
                .join("User Data"),
        ),
        (
            "Microsoft Edge",
            dirs.local_app_data
                .join("Microsoft")
                .join("Edge")
                .join("User Data"),
        ),
        (
            "Brave",
            dirs.local_app_data
                .join("BraveSoftware")
                .join("Brave-Browser")
                .join("User Data"),
        ),
        (
            "Opera",
            dirs.local_app_data.join("Opera Software").join("Opera Stable"),
        ),
    ];

    let chromium_cache_subpaths: &[&[&str]] = &[
        &["Cache", "Cache_Data"],
        &["Cache"],
        &["Code Cache"],
        &["GPUCache"],
        &["Service Worker", "CacheStorage"],
    ];

    for (browser_name, user_data) in chromium_roots {
        if !user_data.exists() || !user_data.is_dir() {
            continue;
        }

        // Opera stores Cache directly under Opera Stable; Chrome/Edge/Brave use Default + Profile *
        let mut profiles: Vec<(String, PathBuf)> = Vec::new();
        if browser_name == "Opera" {
            profiles.push(("Principal".to_string(), user_data.clone()));
        } else if let Ok(entries) = fs::read_dir(&user_data) {
            for entry in entries.flatten() {
                let p = entry.path();
                if !p.is_dir() || guard.should_skip_entry(&p) {
                    continue;
                }
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if name == "Default" || name.starts_with("Profile ") {
                    profiles.push((name.to_string(), p));
                }
            }
        }

        for (profile_name, profile_dir) in profiles {
            for sub in chromium_cache_subpaths {
                let mut cache_path = profile_dir.clone();
                for part in *sub {
                    cache_path.push(part);
                }
                // Avoid double-counting `Cache` when `Cache/Cache_Data` was already added
                if *sub == ["Cache"] && profile_dir.join("Cache").join("Cache_Data").is_dir() {
                    continue;
                }
                push_cache_candidate(
                    &mut results,
                    &mut seen,
                    Category::Browsers,
                    format!("{browser_name} ({profile_name}) — {}", sub.join("/")),
                    "Cache pur navigateur (cookies, sessions et mots de passe préservés)",
                    cache_path,
                    guard,
                );
            }
        }
    }

    // Firefox profiles under `%LOCALAPPDATA%\Mozilla\Firefox\Profiles\*\cache2`
    let ff_profiles = dirs
        .local_app_data
        .join("Mozilla")
        .join("Firefox")
        .join("Profiles");
    if ff_profiles.is_dir() {
        if let Ok(entries) = fs::read_dir(&ff_profiles) {
            for entry in entries.flatten() {
                let prof = entry.path();
                if !prof.is_dir() || guard.should_skip_entry(&prof) {
                    continue;
                }
                let prof_name = prof.file_name().and_then(|n| n.to_str()).unwrap_or("profil");
                push_cache_candidate(
                    &mut results,
                    &mut seen,
                    Category::Browsers,
                    format!("Firefox ({prof_name}) — cache2"),
                    "Cache pur Firefox (cookies, sessions et mots de passe préservés)",
                    prof.join("cache2"),
                    guard,
                );
            }
        }
    }

    results
}

/// STRICT CACHE-ONLY desktop app scanner (VS Code, Discord, Slack, Spotify, Teams, Steam).
pub fn scan_desktop_apps(dirs: &KnownDirs, guard: &SafetyGuard) -> Vec<CleanCandidate> {
    let mut results = Vec::new();
    let mut seen = HashSet::new();

    let app_caches: Vec<(&str, &str, PathBuf)> = vec![
        // VS Code
        (
            "VS Code — Cache",
            "Cache Electron de Visual Studio Code",
            dirs.app_data.join("Code").join("Cache"),
        ),
        (
            "VS Code — CachedData",
            "Cache bytecode V8 de Visual Studio Code",
            dirs.app_data.join("Code").join("CachedData"),
        ),
        (
            "VS Code — GPUCache",
            "Cache GPU de Visual Studio Code",
            dirs.app_data.join("Code").join("GPUCache"),
        ),
        // Discord
        (
            "Discord — Cache",
            "Cache médias et assets Discord",
            dirs.app_data.join("discord").join("Cache"),
        ),
        (
            "Discord — Code Cache",
            "Cache JS Discord",
            dirs.app_data.join("discord").join("Code Cache"),
        ),
        (
            "Discord — GPUCache",
            "Cache GPU Discord",
            dirs.app_data.join("discord").join("GPUCache"),
        ),
        // Slack
        (
            "Slack — Cache",
            "Cache médias et assets Slack",
            dirs.app_data.join("Slack").join("Cache"),
        ),
        (
            "Slack — Code Cache",
            "Cache JS Slack",
            dirs.app_data.join("Slack").join("Code Cache"),
        ),
        // Spotify
        (
            "Spotify — Data Cache",
            "Cache audio temporaire Spotify",
            dirs.local_app_data.join("Spotify").join("Data"),
        ),
        (
            "Spotify — Browser Cache",
            "Cache d'interface Spotify",
            dirs.local_app_data.join("Spotify").join("Browser").join("Cache"),
        ),
        // Microsoft Teams (Classic & New)
        (
            "Microsoft Teams — Cache",
            "Cache temporaire Microsoft Teams",
            dirs.app_data.join("Microsoft").join("Teams").join("Cache"),
        ),
        (
            "Microsoft Teams — Code Cache",
            "Cache JS Microsoft Teams",
            dirs.app_data
                .join("Microsoft")
                .join("Teams")
                .join("Code Cache"),
        ),
        // Steam (caches uniquement, jamais les jeux installés)
        (
            "Steam — Cache HTML",
            "Cache navigateur intégré Steam",
            dirs.local_app_data.join("Steam").join("htmlcache"),
        ),
        (
            "Steam — Cache téléchargements",
            "Fichiers temporaires de téléchargement Steam",
            PathBuf::from(r"C:\Program Files (x86)\Steam\appcache\httpcache"),
        ),
    ];

    for (label, desc, path) in app_caches {
        push_cache_candidate(
            &mut results,
            &mut seen,
            Category::Apps,
            label.to_string(),
            desc,
            path,
            guard,
        );
    }

    results
}

fn push_cache_candidate(
    results: &mut Vec<CleanCandidate>,
    seen: &mut HashSet<String>,
    category: Category,
    label: String,
    desc: &str,
    path: PathBuf,
    guard: &SafetyGuard,
) {
    if !path.exists() || !path.is_dir() || guard.should_skip_entry(&path) {
        return;
    }
    if is_sensitive_browser_path(&path) {
        return;
    }
    let key = normalize_path_str(&path);
    if !seen.insert(key) {
        return;
    }
    let (size_bytes, file_count, locked_skipped) = measure_path(&path, guard);
    if size_bytes > 0 || file_count > 0 {
        results.push(CleanCandidate {
            category,
            label,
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

/// Defense-in-depth check ensuring we never accidentally register a sensitive browser DB path.
fn is_sensitive_browser_path(path: &Path) -> bool {
    let lower = path.to_string_lossy().to_lowercase();
    const FORBIDDEN: [&str; 7] = [
        "cookies",
        "login data",
        "bookmarks",
        "history",
        "web data",
        "key4.db",
        "logins.json",
    ];
    FORBIDDEN.iter().any(|tok| lower.contains(tok))
}
