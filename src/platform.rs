use crate::models::{ElevatedPlan, ElevatedResult};
#[cfg(windows)]
use anyhow::Context;
use anyhow::Result;
use std::env;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// Resolved standard Windows directories (with safe fallbacks for non-Windows test runs).
#[derive(Debug, Clone)]
pub struct KnownDirs {
    pub user_profile: PathBuf,
    pub app_data: PathBuf,
    pub local_app_data: PathBuf,
    pub user_temp: PathBuf,
    pub windows_dir: PathBuf,
    pub program_data: PathBuf,
    pub documents: PathBuf,
    pub downloads: PathBuf,
    pub desktop: PathBuf,
}

impl KnownDirs {
    pub fn detect() -> Self {
        let user_profile = env_path("USERPROFILE")
            .or_else(|| env_path("HOME"))
            .unwrap_or_else(|| PathBuf::from("."));

        let app_data = env_path("APPDATA").unwrap_or_else(|| user_profile.join("AppData").join("Roaming"));
        let local_app_data =
            env_path("LOCALAPPDATA").unwrap_or_else(|| user_profile.join("AppData").join("Local"));

        let user_temp = env_path("TEMP")
            .or_else(|| env_path("TMP"))
            .unwrap_or_else(|| env::temp_dir());

        let windows_dir = env_path("SystemRoot")
            .or_else(|| env_path("WINDIR"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));

        let program_data =
            env_path("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));

        let documents = user_profile.join("Documents");
        let downloads = user_profile.join("Downloads");
        let desktop = user_profile.join("Desktop");

        Self {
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

    pub fn default_config_path(&self) -> PathBuf {
        self.app_data.join("sweep").join("config.toml")
    }

    pub fn default_history_path(&self) -> PathBuf {
        self.local_app_data.join("sweep").join("history.jsonl")
    }

    pub fn default_user_scan_roots(&self) -> Vec<PathBuf> {
        let mut roots = Vec::new();
        for dir in [&self.documents, &self.downloads, &self.desktop] {
            if dir.exists() {
                roots.push(dir.clone());
            }
        }
        roots
    }
}

fn env_path(var: &str) -> Option<PathBuf> {
    env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Returns true if `path` is a symlink, NTFS junction, or any other reparse point.
pub fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };

    if meta.file_type().is_symlink() {
        return true;
    }

    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        return (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
    }

    #[cfg(not(windows))]
    {
        false
    }
}

/// Returns true if `path` is a cloud-only OneDrive / Files-On-Demand placeholder
/// that would trigger a network download if opened or hashed.
pub fn is_cloud_placeholder(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            FILE_ATTRIBUTE_RECALL_ON_OPEN,
        };

        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        let attrs = meta.file_attributes();
        let cloud_mask = FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS;
        return (attrs & cloud_mask) != 0;
    }

    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// Returns true when an I/O error represents a file locked by another process
/// or an access-denied condition we should skip gracefully and count.
pub fn is_locked_or_denied_io(err: &io::Error) -> bool {
    if err.kind() == io::ErrorKind::PermissionDenied {
        return true;
    }

    #[cfg(windows)]
    {
        // ERROR_ACCESS_DENIED (5), ERROR_SHARING_VIOLATION (32), ERROR_LOCK_VIOLATION (33)
        if let Some(code) = err.raw_os_error() {
            return matches!(code, 5 | 32 | 33);
        }
    }

    false
}

/// Returns true when a `trash::Error` looks like a locked/permission error.
pub fn is_locked_or_denied_trash(err: &trash::Error) -> bool {
    match err {
        trash::Error::Os { code, .. } => matches!(code, 5 | 32 | 33 | 13),
        trash::Error::Unknown { description } => {
            let d = description.to_lowercase();
            d.contains("denied")
                || d.contains("sharing")
                || d.contains("in use")
                || d.contains("locked")
                || d.contains("permission")
        }
        _ => false,
    }
}

/// Returns true if the current process is running with Administrator privileges on Windows.
pub fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        use std::mem::size_of;
        use std::ptr::null_mut;
        use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
        use windows_sys::Win32::Security::{
            GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return false;
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            CloseHandle(token);
            ok != 0 && elevation.TokenIsElevated != 0
        }
    }

    #[cfg(not(windows))]
    {
        false
    }
}

/// Detect whether `sweep.exe` was likely launched by double-clicking in Explorer
/// (its console belongs exclusively to this process).
pub fn launched_from_explorer() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Console::GetConsoleProcessList;
        let mut pids = [0u32; 4];
        let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
        count == 1
    }

    #[cfg(not(windows))]
    {
        false
    }
}

/// Transparent UAC bridge: launches a hidden elevated `sweep.exe --elevated-worker`
/// via `ShellExecuteExW("runas")`, waits for completion, and reads back the JSON report
/// so results appear seamlessly in the user's original terminal.
pub fn run_elevated_bridge(plan: &ElevatedPlan) -> Result<ElevatedResult> {
    #[cfg(windows)]
    {
        use std::mem::size_of;
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{INFINITE, WaitForSingleObject};
        use windows_sys::Win32::UI::Shell::{SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

        let exe = env::current_exe().context("Impossible de localiser sweep.exe")?;
        let pid = std::process::id();
        let stamp = chrono::Utc::now().timestamp_millis();
        let temp_dir = env::temp_dir();
        let plan_path = temp_dir.join(format!("sweep-uac-plan-{pid}-{stamp}.json"));
        let result_path = temp_dir.join(format!("sweep-uac-result-{pid}-{stamp}.json"));

        fs::write(&plan_path, serde_json::to_vec_pretty(plan)?)
            .context("Impossible d'écrire le plan UAC temporaire")?;

        let args = format!(
            "--elevated-worker --plan \"{}\" --result \"{}\"",
            plan_path.display(),
            result_path.display()
        );

        let verb_w = to_wide("runas");
        let exe_w = to_wide(exe.as_os_str());
        let args_w = to_wide(&args);

        let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
        sei.cbSize = size_of::<SHELLEXECUTEINFOW>() as u32;
        sei.fMask = SEE_MASK_NOCLOSEPROCESS;
        sei.lpVerb = verb_w.as_ptr();
        sei.lpFile = exe_w.as_ptr();
        sei.lpParameters = args_w.as_ptr();
        sei.nShow = SW_HIDE;

        let ok = unsafe { ShellExecuteExW(&mut sei) };
        if ok == 0 {
            let _ = fs::remove_file(&plan_path);
            let err = io::Error::last_os_error();
            anyhow::bail!(
                "Élévation UAC refusée ou annulée ({err}). Les cibles système ont été ignorées."
            );
        }

        if !sei.hProcess.is_null() {
            unsafe {
                WaitForSingleObject(sei.hProcess, INFINITE);
                CloseHandle(sei.hProcess);
            }
        }

        let _ = fs::remove_file(&plan_path);

        if !result_path.exists() {
            anyhow::bail!(
                "Le processus élevé n'a pas renvoyé de rapport (peut-être interrompu)."
            );
        }

        let raw = fs::read_to_string(&result_path)
            .context("Impossible de lire le rapport du processus élevé")?;
        let _ = fs::remove_file(&result_path);

        let result: ElevatedResult = serde_json::from_str(&raw)
            .context("Rapport JSON du processus élevé invalide")?;
        Ok(result)
    }

    #[cfg(not(windows))]
    {
        let _ = plan;
        anyhow::bail!("L'élévation UAC est uniquement disponible sous Windows.")
    }
}

#[cfg(windows)]
fn to_wide<S: AsRef<std::ffi::OsStr>>(s: S) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    s.as_ref().encode_wide().chain(std::iter::once(0)).collect()
}
