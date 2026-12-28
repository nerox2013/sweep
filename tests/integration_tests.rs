use std::fs;
use std::path::PathBuf;
use sweep::cleaner;
use sweep::config::SweepConfig;
use sweep::history;
use sweep::models::{
    Category, CleanCandidate, DeletionMode, DeletionStrategy, ElevatedPlan, ElevatedResult,
    format_bytes, parse_size,
};
use sweep::platform::KnownDirs;
use sweep::safety::SafetyGuard;
use sweep::scanners::{apps, dev_rust, dupes, hygiene, large};
use tempfile::TempDir;

fn mock_dirs(root: &TempDir) -> KnownDirs {
    let base = root.path().to_path_buf();
    let user_profile = base.join("Users").join("Alice");
    let app_data = user_profile.join("AppData").join("Roaming");
    let local_app_data = user_profile.join("AppData").join("Local");
    let user_temp = local_app_data.join("Temp");
    let windows_dir = base.join("Windows");
    let program_data = base.join("ProgramData");
    let documents = user_profile.join("Documents");
    let downloads = user_profile.join("Downloads");
    let desktop = user_profile.join("Desktop");

    for d in [
        &app_data,
        &local_app_data,
        &user_temp,
        &windows_dir,
        &program_data,
        &documents,
        &downloads,
        &desktop,
    ] {
        fs::create_dir_all(d).unwrap();
    }

    KnownDirs {
        user_profile,
        app_data,
        local_app_data,
        user_temp,
        windows_dir,
        program_data,
        documents,
        downloads,
        desktop,
    }
}

#[test]
fn test_format_and_parse_size() {
    assert_eq!(format_bytes(512), "512 o");
    assert_eq!(format_bytes(1024), "1.00 Ko");
    assert_eq!(format_bytes(1024 * 1024 * 100), "100 Mo");
    assert_eq!(parse_size("100M").unwrap(), 100 * 1024 * 1024);
    assert_eq!(parse_size("2.5G").unwrap(), (2.5 * 1024.0 * 1024.0 * 1024.0) as u64);
    assert_eq!(parse_size("512K").unwrap(), 512 * 1024);
    assert!(parse_size("invalid").is_err());
}

#[test]
fn test_config_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let cfg_path = tmp.path().join("sweep").join("config.toml");

    let (cfg1, created) = SweepConfig::load_or_create(&cfg_path).unwrap();
    assert!(created);
    assert_eq!(cfg1.inactivity_days, 30);
    assert_eq!(cfg1.large_file_min_mb, 100);
    assert!(cfg1.auto_elevate);

    let (cfg2, created2) = SweepConfig::load_or_create(&cfg_path).unwrap();
    assert!(!created2);
    assert_eq!(cfg2.inactivity_days, cfg1.inactivity_days);
}

#[test]
fn test_safety_guard_blocks_protected_and_exclusions() {
    let tmp = TempDir::new().unwrap();
    let dirs = mock_dirs(&tmp);
    let guard = SafetyGuard::new(
        &dirs,
        &[
            "**/keep_me/**".to_string(),
            "**/*.kdbx".to_string(),
        ],
    )
    .unwrap();

    assert!(guard.is_protected_root(PathBuf::from(r"C:\").as_path()));
    assert!(guard.is_protected_root(&dirs.windows_dir));
    assert!(guard.is_protected_root(&dirs.windows_dir.join("System32").join("cmd.exe")));
    assert!(guard.is_protected_root(&dirs.user_profile));

    let secret_db = dirs.documents.join("vault.kdbx");
    assert!(guard.is_excluded(&secret_db));
    assert!(guard.assert_safe_to_delete(&secret_db).is_err());

    let keep_file = dirs.documents.join("keep_me").join("notes.tmp");
    assert!(guard.is_excluded(&keep_file));

    let normal_tmp = dirs.user_temp.join("scratch.tmp");
    assert!(!guard.is_protected_root(&normal_tmp));
    assert!(!guard.is_excluded(&normal_tmp));
}

#[test]
fn test_rust_dev_scanner_validates_cargo_toml_and_inactivity() {
    let tmp = TempDir::new().unwrap();
    let dirs = mock_dirs(&tmp);
    let guard = SafetyGuard::new(&dirs, &[]).unwrap();
    let proj_root = tmp.path().join("Projects");

    // 1. Valid Rust project with Cargo.toml + target/
    let valid_proj = proj_root.join("my_crate");
    fs::create_dir_all(valid_proj.join("target").join("debug")).unwrap();
    fs::write(valid_proj.join("Cargo.toml"), "[package]\nname = \"my_crate\"\n").unwrap();
    fs::write(valid_proj.join("target").join("debug").join("bin.o"), vec![0u8; 4096]).unwrap();

    // 2. Non-Rust folder named `target/` WITHOUT Cargo.toml -> must be ignored!
    let fake_proj = proj_root.join("random_dir");
    fs::create_dir_all(fake_proj.join("target")).unwrap();
    fs::write(fake_proj.join("target").join("important.dat"), vec![1u8; 2048]).unwrap();

    let mut cfg = SweepConfig::default();
    cfg.project_dirs = vec![proj_root.clone()];

    // With inactivity_days = 30, recently created project should be skipped
    let recent_scan = dev_rust::scan_inactive_rust_targets(&cfg, &guard, &[], 30);
    assert!(recent_scan.is_empty());

    // With inactivity_days = 0, ONLY the genuine Rust project's target/ is returned
    let all_scan = dev_rust::scan_inactive_rust_targets(&cfg, &guard, &[], 0);
    assert_eq!(all_scan.len(), 1);
    assert_eq!(all_scan[0].path, valid_proj.join("target"));
    assert_eq!(all_scan[0].size_bytes, 4096);
}

#[test]
fn test_browser_scanner_only_touches_pure_caches() {
    let tmp = TempDir::new().unwrap();
    let dirs = mock_dirs(&tmp);
    let guard = SafetyGuard::new(&dirs, &[]).unwrap();

    let chrome_default = dirs
        .local_app_data
        .join("Google")
        .join("Chrome")
        .join("User Data")
        .join("Default");
    let cache_data = chrome_default.join("Cache").join("Cache_Data");
    fs::create_dir_all(&cache_data).unwrap();
    fs::write(cache_data.join("f_00001"), vec![42u8; 8192]).unwrap();

    // Sensitive files that MUST NEVER appear in candidates
    fs::write(chrome_default.join("Cookies"), b"secret-cookie").unwrap();
    fs::write(chrome_default.join("Login Data"), b"secret-password").unwrap();
    fs::write(chrome_default.join("Bookmarks"), b"my-bookmarks").unwrap();
    fs::write(chrome_default.join("History"), b"my-history").unwrap();

    let candidates = apps::scan_browsers(&dirs, &guard);
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].path, cache_data);
    assert_eq!(candidates[0].strategy, DeletionStrategy::ContentsOnly);
    assert_eq!(candidates[0].size_bytes, 8192);
}

#[test]
fn test_hygiene_residuals_and_empty_dirs() {
    let tmp = TempDir::new().unwrap();
    let dirs = mock_dirs(&tmp);
    let guard = SafetyGuard::new(&dirs, &[]).unwrap();
    let cfg = SweepConfig::default();

    fs::write(dirs.documents.join("Thumbs.db"), b"thumb").unwrap();
    fs::write(dirs.documents.join("draft.tmp"), b"temp").unwrap();
    fs::write(dirs.documents.join("report.pdf"), b"keep").unwrap();
    let empty_dir = dirs.documents.join("empty_folder");
    fs::create_dir_all(&empty_dir).unwrap();

    let found = hygiene::scan_hygiene(&dirs, &cfg, &guard, &[dirs.documents.clone()]);
    let paths: Vec<PathBuf> = found.iter().map(|c| c.path.clone()).collect();
    assert!(paths.contains(&dirs.documents.join("Thumbs.db")));
    assert!(paths.contains(&dirs.documents.join("draft.tmp")));
    assert!(paths.contains(&empty_dir));
    assert!(!paths.contains(&dirs.documents.join("report.pdf")));
}

#[test]
fn test_duplicates_blake3_and_large_files() {
    let tmp = TempDir::new().unwrap();
    let dirs = mock_dirs(&tmp);
    let guard = SafetyGuard::new(&dirs, &[]).unwrap();

    let payload_a = vec![b'A'; 12_000];
    let payload_b = vec![b'B'; 12_000]; // same size, different content!
    let big_payload = vec![b'Z'; 200_000];

    fs::write(dirs.documents.join("copy1.bin"), &payload_a).unwrap();
    fs::write(dirs.downloads.join("copy2.bin"), &payload_a).unwrap();
    fs::write(dirs.desktop.join("unique_same_size.bin"), &payload_b).unwrap();
    fs::write(dirs.downloads.join("big.iso"), &big_payload).unwrap();

    let roots = vec![
        dirs.documents.clone(),
        dirs.downloads.clone(),
        dirs.desktop.clone(),
    ];

    let dup_report = dupes::find_duplicates(&roots, 1024, &guard);
    assert_eq!(dup_report.groups.len(), 1);
    assert_eq!(dup_report.groups[0].files.len(), 2);
    assert_eq!(dup_report.total_wasted_bytes, 12_000);

    let large_report = large::find_large_files(&roots, 100_000, 10, &guard);
    assert_eq!(large_report.files.len(), 1);
    assert_eq!(large_report.files[0].path, dirs.downloads.join("big.iso"));
}

#[test]
fn test_clean_dry_run_permanent_history_and_uac_worker_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let dirs = mock_dirs(&tmp);
    let cfg = SweepConfig::default();
    let guard = SafetyGuard::new(&dirs, &[]).unwrap();
    let history_path = dirs.default_history_path();

    let cache_dir = dirs.user_temp.join("app_cache");
    fs::create_dir_all(&cache_dir).unwrap();
    let f1 = cache_dir.join("a.bin");
    fs::write(&f1, vec![7u8; 2048]).unwrap();

    let cand = CleanCandidate {
        category: Category::SystemUser,
        label: "Cache test".to_string(),
        description: "Test".to_string(),
        path: cache_dir.clone(),
        strategy: DeletionStrategy::ContentsOnly,
        size_bytes: 2048,
        file_count: 1,
        requires_admin: false,
        locked_skipped: 0,
    };

    // 1. Dry-run must NOT delete anything and must NOT write history
    let dry = cleaner::execute_clean(
        &[cand.clone()],
        DeletionMode::DryRun,
        &dirs,
        &cfg,
        &guard,
        &history_path,
    )
    .unwrap();
    assert_eq!(dry.total_bytes_freed, 2048);
    assert!(f1.exists());
    assert!(history::read_history(&history_path, 10).unwrap().is_empty());

    // 2. Permanent clean removes child while keeping parent directory (`ContentsOnly`) and logs history
    let real = cleaner::execute_clean(
        &[cand],
        DeletionMode::Permanent,
        &dirs,
        &cfg,
        &guard,
        &history_path,
    )
    .unwrap();
    assert_eq!(real.total_bytes_freed, 2048);
    assert!(!f1.exists());
    assert!(cache_dir.exists());

    let hist = history::read_history(&history_path, 10).unwrap();
    assert_eq!(hist.len(), 1);
    assert_eq!(hist[0].bytes_freed, 2048);

    // 3. Elevated UAC worker IPC plan -> result roundtrip
    let admin_temp = dirs.windows_dir.join("Temp");
    fs::create_dir_all(&admin_temp).unwrap();
    let sys_file = admin_temp.join("win.tmp");
    fs::write(&sys_file, vec![9u8; 1024]).unwrap();

    let plan_path = tmp.path().join("plan.json");
    let result_path = tmp.path().join("result.json");
    let plan = ElevatedPlan {
        mode: DeletionMode::Permanent,
        exclusions: vec![],
        candidates: vec![CleanCandidate {
            category: Category::SystemAdmin,
            label: "Windows Temp".to_string(),
            description: "Admin test".to_string(),
            path: admin_temp.clone(),
            strategy: DeletionStrategy::ContentsOnly,
            size_bytes: 1024,
            file_count: 1,
            requires_admin: true,
            locked_skipped: 0,
        }],
    };
    fs::write(&plan_path, serde_json::to_vec(&plan).unwrap()).unwrap();
    cleaner::run_elevated_worker(&plan_path, &result_path).unwrap();

    let res: ElevatedResult =
        serde_json::from_str(&fs::read_to_string(&result_path).unwrap()).unwrap();
    assert!(res.fatal_error.is_none());
    assert_eq!(res.outcomes.len(), 1);
    assert_eq!(res.outcomes[0].bytes_freed, 1024);
    assert!(res.outcomes[0].elevated);
    assert!(!sys_file.exists());
}
