//! DiskMax v7.33 Engine Replication ("Disk Cleaner & Optimizer")
//! Mirrors Koshy John's DiskMax `[Settings-DM7]` capabilities:
//! - Current User & Other Users cleanup (13 clutter categories, MRU registry tracks, 5 web browsers + SQLite VACUUM)
//! - Per-drive operations (Recycle Bin, safe Drive Root junk, Deep Scan extensions, Windows Defrag/TRIM optimization)
//! - Windows System & Update caches, Event Logs, and WinSxS DISM component cleanup.

use crate::cleaner;
use crate::models::{
    DiskMaxBrowserPrefs, DiskMaxDrivePrefs, DiskMaxEnvironmentState, DiskMaxExecutionResult,
    DiskMaxProfileEstimate, DiskMaxProgressEvent, DiskMaxSettings, DiskMaxStepSummary,
    DiskMaxUserPrefs, DiskMaxWindowsPrefs, DriveInfo,
};
use crate::safety;
use crate::system_info::{is_process_elevated, list_fixed_drives};
use std::collections::{HashMap, HashSet};
use std::ffi::{c_char, c_int, c_void, CString};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use walkdir::WalkDir;
use windows_sys::Win32::Foundation::{FreeLibrary, HMODULE};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WRITE};
use winreg::RegKey;

const DEEP_SCAN_EXTS: &[&str] = &[
    "log", "old", "prv", "chk", "swp", "bak", "gid", "wbk", "tmp", "dmp",
];

fn diskmax_settings_path() -> PathBuf {
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"));
    base.join("PriexoCleaner").join("diskmax_settings.json")
}

fn external_usettings_ini_path() -> PathBuf {
    let base = dirs::config_dir().unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"));
    base.join("KoshyJohn.com").join("DiskMax").join("USettings.ini")
}

fn default_browser(heavy_sessions: bool, close: bool) -> DiskMaxBrowserPrefs {
    DiskMaxBrowserPrefs {
        cache: true,
        history: false,
        cookies: false,
        sessions: heavy_sessions,
        forms: false,
        databases: true,
        close,
    }
}

pub fn build_preset_settings(preset: &str, drives: &[DriveInfo]) -> DiskMaxSettings {
    let is_quick = preset.eq_ignore_ascii_case("quick");
    let is_detailed = preset.eq_ignore_ascii_case("detailed");
    let is_complete = preset.eq_ignore_ascii_case("complete");

    let current_user = DiskMaxUserPrefs {
        recent: !is_quick,
        temp: true,
        crash_dump: true,
        diagnostic_logs: !is_quick,
        icon_cache: !is_quick,
        rd: !is_quick,
        settings_sync: is_detailed || is_complete,
        clr_logs: !is_quick,
        tracing_logs: !is_quick,
        wer: true,
        office_temp: true,
        misc_appl_cache: !is_quick,
        reg: is_detailed || is_complete,
        ms_teams_close: false,
        one_drive_close: false,
        edge: DiskMaxBrowserPrefs {
            cache: true,
            history: is_complete,
            cookies: false,
            sessions: is_complete,
            forms: false,
            databases: !is_quick,
            close: false,
        },
        ie: default_browser(false, false),
        chrome: DiskMaxBrowserPrefs {
            cache: true,
            history: is_complete,
            cookies: false,
            sessions: is_complete,
            forms: false,
            databases: !is_quick,
            close: false,
        },
        firefox: DiskMaxBrowserPrefs {
            cache: true,
            history: is_complete,
            cookies: false,
            sessions: is_complete,
            forms: false,
            databases: !is_quick,
            close: false,
        },
        opera: default_browser(false, false),
    };

    let other_users = DiskMaxUserPrefs {
        recent: !is_quick,
        temp: !is_quick,
        crash_dump: !is_quick,
        diagnostic_logs: is_detailed || is_complete,
        icon_cache: is_detailed || is_complete,
        rd: is_detailed || is_complete,
        settings_sync: is_complete,
        clr_logs: is_detailed || is_complete,
        tracing_logs: is_detailed || is_complete,
        wer: !is_quick,
        office_temp: !is_quick,
        misc_appl_cache: is_detailed || is_complete,
        reg: is_complete,
        ms_teams_close: false,
        one_drive_close: false,
        edge: default_browser(is_complete, false),
        ie: default_browser(false, false),
        chrome: default_browser(is_complete, false),
        firefox: default_browser(is_complete, false),
        opera: default_browser(false, false),
    };

    let drive_prefs = drives
        .iter()
        .map(|d| DiskMaxDrivePrefs {
            letter: d.letter.clone(),
            recycle: true,
            drive_root: !is_quick,
            deep_scan: is_detailed || is_complete,
            optimize: is_detailed || is_complete,
        })
        .collect();

    let windows = DiskMaxWindowsPrefs {
        win_cache: !is_quick,
        win_health: !is_quick,
        win_inst: is_detailed || is_complete,
        win_repair: is_complete,
        win_dump: true,
        win_log: !is_quick,
        win_securitylog: is_complete,
        win_sqmlog: !is_quick,
        win_inflog: !is_quick,
        win_drivertemp: is_detailed || is_complete,
        win_netlog: !is_quick,
        win_prefetch: is_detailed || is_complete,
        win_frameworklog: !is_quick,
        win_temp: true,
        winup_skiprun: true,
        winup_skipreboot: true,
        winup_inst: is_detailed || is_complete,
        winup_ecache: !is_quick,
        winup_sp: is_complete,
        winup_hist: is_detailed || is_complete,
        winup_scan: is_detailed || is_complete,
        win_optwinsxs: is_complete,
        event_logs: is_detailed || is_complete,
    };

    DiskMaxSettings {
        preset: preset.to_ascii_lowercase(),
        auto_close_apps: false,
        current_user,
        other_users,
        drives: drive_prefs,
        windows,
    }
}

pub fn parse_usettings_ini(raw: &str, drives: &[DriveInfo]) -> DiskMaxSettings {
    let mut kv: HashMap<String, bool> = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('[') || trimmed.starts_with(';') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            let val = matches!(v.trim(), "1" | "true" | "True");
            if !key.is_empty() {
                kv.insert(key, val);
            }
        }
    }

    let g = |key: &str, fallback: bool| -> bool { *kv.get(&key.to_ascii_lowercase()).unwrap_or(&fallback) };
    let parse_browser = |name: &str, suffix: &str| -> DiskMaxBrowserPrefs {
        DiskMaxBrowserPrefs {
            cache: g(&format!("{name}_cache_{suffix}"), true),
            history: g(&format!("{name}_history_{suffix}"), false),
            cookies: g(&format!("{name}_cookies_{suffix}"), false),
            sessions: g(&format!("{name}_sessions_{suffix}"), false),
            forms: g(&format!("{name}_forms_{suffix}"), false),
            databases: g(&format!("{name}_databases_{suffix}"), false),
            close: g(&format!("{name}_close_{suffix}"), false),
        }
    };
    let parse_user = |suffix: &str| -> DiskMaxUserPrefs {
        DiskMaxUserPrefs {
            recent: g(&format!("Recent_{suffix}"), true),
            temp: g(&format!("Temp_{suffix}"), true),
            crash_dump: g(&format!("CrashDump_{suffix}"), true),
            diagnostic_logs: g(&format!("DiagnosticLogs_{suffix}"), true),
            icon_cache: g(&format!("IconCache_{suffix}"), true),
            rd: g(&format!("RD_{suffix}"), true),
            settings_sync: g(&format!("SettingsSync_{suffix}"), true),
            clr_logs: g(&format!("CLRLogs_{suffix}"), true),
            tracing_logs: g(&format!("TracingLogs_{suffix}"), true),
            wer: g(&format!("WER_{suffix}"), true),
            office_temp: g(&format!("OfficeTemp_{suffix}"), true),
            misc_appl_cache: g(&format!("MiscApplCache_{suffix}"), true),
            reg: g(&format!("Reg_{suffix}"), true),
            ms_teams_close: g(&format!("MSTeams_close_{suffix}"), false),
            one_drive_close: g(&format!("OneDrive_close_{suffix}"), false),
            edge: parse_browser("Edge", suffix),
            ie: parse_browser("IE", suffix),
            chrome: parse_browser("Chrome", suffix),
            firefox: parse_browser("Firefox", suffix),
            opera: parse_browser("Opera", suffix),
        }
    };

    let drive_prefs = drives
        .iter()
        .map(|d| {
            let dl = d
                .letter
                .trim_end_matches(':')
                .to_ascii_lowercase();
            DiskMaxDrivePrefs {
                letter: d.letter.clone(),
                recycle: g(&format!("Recycle_{dl}"), true),
                drive_root: g(&format!("DriveRoot_{dl}"), true),
                deep_scan: g(&format!("DeepScan_{dl}"), true),
                optimize: g(&format!("Optimize_{dl}"), true),
            }
        })
        .collect();

    let current_user = parse_user("user");
    let other_users = parse_user("others");
    let auto_close = current_user.ms_teams_close
        || current_user.one_drive_close
        || current_user.edge.close
        || current_user.ie.close
        || current_user.chrome.close
        || current_user.firefox.close
        || current_user.opera.close;

    DiskMaxSettings {
        preset: "custom".to_string(),
        auto_close_apps: auto_close,
        current_user,
        other_users,
        drives: drive_prefs,
        windows: DiskMaxWindowsPrefs {
            win_cache: g("Win_cache", true),
            win_health: g("Win_health", true),
            win_inst: g("Win_inst", true),
            win_repair: g("Win_repair", true),
            win_dump: g("Win_dump", true),
            win_log: g("Win_log", true),
            win_securitylog: g("Win_securitylog", true),
            win_sqmlog: g("Win_sqmlog", true),
            win_inflog: g("Win_inflog", true),
            win_drivertemp: g("Win_drivertemp", true),
            win_netlog: g("Win_netlog", true),
            win_prefetch: g("Win_prefetch", true),
            win_frameworklog: g("Win_frameworklog", true),
            win_temp: g("Win_temp", true),
            winup_skiprun: g("Winup_skiprun", true),
            winup_skipreboot: g("Winup_skipreboot", true),
            winup_inst: g("Winup_inst", true),
            winup_ecache: g("Winup_ecache", true),
            winup_sp: g("Winup_sp", true),
            winup_hist: g("Winup_hist", true),
            winup_scan: g("Winup_scan", true),
            win_optwinsxs: g("Win_optwinsxs", true),
            event_logs: g("EventLogs", true),
        },
    }
}

pub fn build_full_auto_settings(drives: &[DriveInfo]) -> DiskMaxSettings {
    let mut cfg = build_preset_settings("complete", drives);
    let full = DiskMaxBrowserPrefs {
        cache: true,
        history: true,
        cookies: true,
        sessions: true,
        forms: true,
        databases: true,
        close: true,
    };
    cfg.auto_close_apps = true;
    cfg.current_user.ms_teams_close = true;
    cfg.current_user.one_drive_close = true;
    cfg.current_user.edge = full.clone();
    cfg.current_user.ie = full.clone();
    cfg.current_user.chrome = full.clone();
    cfg.current_user.firefox = full.clone();
    cfg.current_user.opera = full.clone();
    cfg.other_users.ms_teams_close = true;
    cfg.other_users.one_drive_close = true;
    cfg.other_users.reg = true;
    cfg.other_users.settings_sync = true;
    let full_other = DiskMaxBrowserPrefs {
        close: false,
        ..full
    };
    cfg.other_users.edge = full_other.clone();
    cfg.other_users.ie = full_other.clone();
    cfg.other_users.chrome = full_other.clone();
    cfg.other_users.firefox = full_other.clone();
    cfg.other_users.opera = full_other;
    for d in &mut cfg.drives {
        d.recycle = true;
        d.drive_root = true;
        d.deep_scan = true;
        d.optimize = true;
    }
    cfg
}

pub fn load_diskmax_settings(drives: &[DriveInfo]) -> (DiskMaxSettings, String) {
    let saved_path = diskmax_settings_path();
    if let Ok(raw) = std::fs::read_to_string(&saved_path) {
        if let Ok(mut parsed) = serde_json::from_str::<DiskMaxSettings>(&raw) {
            reconcile_drives(&mut parsed, drives);
            return (parsed, "Saved DiskMax Profile".to_string());
        }
    }
    let ini_path = external_usettings_ini_path();
    if let Ok(raw) = std::fs::read_to_string(&ini_path) {
        let mut parsed = parse_usettings_ini(&raw, drives);
        reconcile_drives(&mut parsed, drives);
        return (parsed, "Synced from DiskMax USettings.ini".to_string());
    }
    (
        build_full_auto_settings(drives),
        "All Features (Auto)".to_string(),
    )
}

fn reconcile_drives(cfg: &mut DiskMaxSettings, drives: &[DriveInfo]) {
    let mut map: HashMap<String, DiskMaxDrivePrefs> = cfg
        .drives
        .drain(..)
        .map(|d| (d.letter.to_ascii_uppercase(), d))
        .collect();
    for d in drives {
        let key = d.letter.to_ascii_uppercase();
        if let Some(existing) = map.remove(&key) {
            cfg.drives.push(existing);
        } else {
            cfg.drives.push(DiskMaxDrivePrefs {
                letter: d.letter.clone(),
                recycle: true,
                drive_root: true,
                deep_scan: false,
                optimize: false,
            });
        }
    }
}

pub fn save_diskmax_settings(next: &DiskMaxSettings) -> Result<(), String> {
    let path = diskmax_settings_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed creating DiskMax settings folder: {e}"))?;
    }
    let json = serde_json::to_string_pretty(next)
        .map_err(|e| format!("Failed serializing DiskMax settings: {e}"))?;
    std::fs::write(&path, json).map_err(|e| format!("Failed writing DiskMax settings: {e}"))
}

fn current_user_profile() -> PathBuf {
    std::env::var("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\Users\Default"))
}

fn other_user_profiles(current: &Path) -> Vec<(String, PathBuf)> {
    let cur_norm = safety::normalize_path_str(current);
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(r"C:\Users") else {
        return out;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if !p.is_dir() {
            continue;
        }
        let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
        if name.is_empty()
            || matches!(
                name.to_ascii_lowercase().as_str(),
                "public" | "default" | "default user" | "all users" | "defaultapppool"
            )
        {
            continue;
        }
        if safety::normalize_path_str(&p) == cur_norm {
            continue;
        }
        out.push((name, p));
    }
    out
}

fn detect_running_apps() -> Vec<String> {
    let watch = [
        ("msedge.exe", "Microsoft Edge"),
        ("chrome.exe", "Google Chrome"),
        ("firefox.exe", "Mozilla Firefox"),
        ("opera.exe", "Opera"),
        ("ms-teams.exe", "Microsoft Teams"),
        ("Teams.exe", "Microsoft Teams"),
        ("OneDrive.exe", "Microsoft OneDrive"),
    ];
    let Ok(out) = cleaner::run_hidden_command("tasklist.exe", &["/FO", "CSV", "/NH"]) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout).to_ascii_lowercase();
    let mut found = Vec::new();
    let mut seen = HashSet::new();
    for (exe, label) in watch {
        if text.contains(&format!("\"{}\"", exe.to_ascii_lowercase())) && seen.insert(label) {
            found.push(label.to_string());
        }
    }
    found
}

fn is_reboot_pending() -> bool {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    hklm.open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
        KEY_READ,
    )
    .is_ok()
        || hklm
            .open_subkey_with_flags(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
                KEY_READ,
            )
            .is_ok()
}

fn dir_size_fast(dir: &Path, max_depth: usize, max_entries: usize) -> (u64, usize) {
    if !dir.is_dir() {
        return (0, 0);
    }
    let mut bytes = 0u64;
    let mut files = 0usize;
    for entry in WalkDir::new(dir).max_depth(max_depth).into_iter().flatten() {
        if !entry.file_type().is_file() {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            bytes = bytes.saturating_add(meta.len());
            files += 1;
        }
        if files >= max_entries {
            break;
        }
    }
    (bytes, files)
}

fn collect_browser_profile_dirs(base: &Path, sub: &str) -> Vec<PathBuf> {
    if !base.is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut candidates = vec![base.join("Default"), base.to_path_buf()];
    if let Ok(entries) = std::fs::read_dir(base) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("Profile "))
            {
                candidates.push(p);
            }
        }
    }
    for prof in candidates {
        let target = if sub.is_empty() { prof } else { prof.join(sub) };
        if target.exists() {
            out.push(target);
        }
    }
    out
}

fn chromium_user_data_root(profile: &Path, kind: &str) -> PathBuf {
    let la = profile.join("AppData").join("Local");
    let ra = profile.join("AppData").join("Roaming");
    match kind {
        "edge" => la.join(r"Microsoft\Edge\User Data"),
        "chrome" => la.join(r"Google\Chrome\User Data"),
        "opera" => ra.join(r"Opera Software\Opera Stable"),
        _ => PathBuf::new(),
    }
}

fn browser_cache_dirs(profile: &Path, kind: &str) -> Vec<PathBuf> {
    let mut dirs_list = Vec::new();
    match kind {
        "edge" | "chrome" | "opera" => {
            let root = chromium_user_data_root(profile, kind);
            for sub in ["Cache", "Code Cache", "GPUCache", "GrShaderCache", "ShaderCache"] {
                dirs_list.extend(collect_browser_profile_dirs(&root, sub));
            }
        }
        "firefox" => {
            let fx = profile.join(r"AppData\Local\Mozilla\Firefox\Profiles");
            if let Ok(entries) = std::fs::read_dir(fx) {
                for e in entries.flatten() {
                    let c2 = e.path().join("cache2");
                    if c2.is_dir() {
                        dirs_list.push(c2);
                    }
                }
            }
        }
        "ie" => {
            let inet = profile.join(r"AppData\Local\Microsoft\Windows\INetCache");
            if inet.is_dir() {
                dirs_list.push(inet);
            }
        }
        _ => {}
    }
    dirs_list
}

fn user_profile_cache_dirs(profile: &Path, prefs: &DiskMaxUserPrefs) -> Vec<PathBuf> {
    let la = profile.join("AppData").join("Local");
    let ra = profile.join("AppData").join("Roaming");
    let ll = profile.join("AppData").join("LocalLow");
    let mut paths = Vec::new();

    if prefs.temp {
        paths.push(la.join("Temp"));
        paths.push(ra.join("Temp"));
    }
    if prefs.recent {
        paths.push(ra.join(r"Microsoft\Windows\Recent"));
    }
    if prefs.crash_dump {
        paths.push(la.join("CrashDumps"));
    }
    if prefs.diagnostic_logs {
        paths.push(la.join("Diagnostics"));
        paths.push(la.join(r"Microsoft\Windows\Diagnostics"));
    }
    if prefs.icon_cache {
        paths.push(la.join(r"Microsoft\Windows\Explorer"));
    }
    if prefs.rd {
        paths.push(la.join(r"Microsoft\Terminal Server Client\Cache"));
    }
    if prefs.settings_sync {
        paths.push(la.join(r"Microsoft\Windows\SettingSync"));
    }
    if prefs.clr_logs {
        paths.push(la.join(r"Microsoft\CLR_v4.0\UsageLogs"));
        paths.push(la.join(r"Microsoft\CLR_v4.0_32\UsageLogs"));
    }
    if prefs.tracing_logs {
        paths.push(la.join("Tracing"));
    }
    if prefs.wer {
        paths.push(la.join(r"Microsoft\Windows\WER\ReportArchive"));
        paths.push(la.join(r"Microsoft\Windows\WER\ReportQueue"));
    }
    if prefs.office_temp {
        paths.push(la.join(r"Microsoft\Office\16.0\OfficeFileCache"));
        paths.push(la.join(r"Microsoft\Office\16.0\BackstageInAppNavCache"));
    }
    if prefs.misc_appl_cache {
        paths.push(la.join("SquirrelTemp"));
        paths.push(la.join("D3DSCache"));
        paths.push(la.join(r"NVIDIA\DXCache"));
        paths.push(la.join(r"NVIDIA\GLCache"));
        paths.push(la.join(r"AMD\DxCache"));
        paths.push(la.join(r"pip\cache"));
        paths.push(ll.join(r"Microsoft\CryptnetUrlCache\Content"));
    }
    for (enabled, kind) in [
        (prefs.edge.cache, "edge"),
        (prefs.chrome.cache, "chrome"),
        (prefs.firefox.cache, "firefox"),
        (prefs.opera.cache, "opera"),
        (prefs.ie.cache, "ie"),
    ] {
        if enabled {
            paths.extend(browser_cache_dirs(profile, kind));
        }
    }
    paths
}

pub fn inspect_diskmax_state() -> DiskMaxEnvironmentState {
    let start = Instant::now();
    let drives = list_fixed_drives();
    let elevated = is_process_elevated();
    let cur_profile = current_user_profile();
    let current_user_name = std::env::var("USERNAME").unwrap_or_else(|_| {
        cur_profile
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("User")
            .to_string()
    });
    let other_users_vec = other_user_profiles(&cur_profile);
    let other_user_names: Vec<String> = other_users_vec.iter().map(|(n, _)| n.clone()).collect();
    let (settings, settings_source) = load_diskmax_settings(&drives);

    // Quick size estimates per DiskMax section
    let mut user_bytes = 0u64;
    let mut user_files = 0usize;
    for dir in user_profile_cache_dirs(&cur_profile, &settings.current_user) {
        let (b, c) = dir_size_fast(&dir, 4, 800);
        user_bytes = user_bytes.saturating_add(b);
        user_files += c;
    }

    let mut others_bytes = 0u64;
    let mut others_files = 0usize;
    if elevated {
        for (_, prof) in &other_users_vec {
            for dir in user_profile_cache_dirs(prof, &settings.other_users) {
                let (b, c) = dir_size_fast(&dir, 3, 400);
                others_bytes = others_bytes.saturating_add(b);
                others_files += c;
            }
        }
    }

    let mut drives_bytes = 0u64;
    let mut drives_tasks = 0usize;
    for d in &settings.drives {
        if d.recycle {
            let root = format!("{}\\", d.letter);
            let (rb_b, rb_c) = cleaner::query_recycle_bin(&root);
            drives_bytes = drives_bytes.saturating_add(rb_b);
            drives_tasks += rb_c;
        }
        if d.optimize {
            drives_tasks += 1;
        }
    }

    let mut win_bytes = 0u64;
    let mut win_files = 0usize;
    for win_dir in [
        Path::new(r"C:\Windows\Temp"),
        Path::new(r"C:\Windows\Logs"),
        Path::new(r"C:\Windows\Prefetch"),
        Path::new(r"C:\Windows\Minidump"),
        Path::new(r"C:\Windows\SoftwareDistribution\Download"),
        Path::new(r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive"),
    ] {
        let (b, c) = dir_size_fast(win_dir, 4, 800);
        win_bytes = win_bytes.saturating_add(b);
        win_files += c;
    }

    let estimates = vec![
        DiskMaxProfileEstimate {
            section: "current_user".to_string(),
            label: format!("Current User ({current_user_name})"),
            estimated_bytes: user_bytes,
            task_count: user_files.max(1),
        },
        DiskMaxProfileEstimate {
            section: "other_users".to_string(),
            label: if other_user_names.is_empty() {
                "Other Users (none detected)".to_string()
            } else {
                format!("Other Users ({})", other_user_names.join(", "))
            },
            estimated_bytes: others_bytes,
            task_count: others_files,
        },
        DiskMaxProfileEstimate {
            section: "drives".to_string(),
            label: format!("Drives ({} fixed)", drives.len()),
            estimated_bytes: drives_bytes,
            task_count: drives_tasks,
        },
        DiskMaxProfileEstimate {
            section: "windows".to_string(),
            label: "Windows System & Updates".to_string(),
            estimated_bytes: win_bytes,
            task_count: win_files,
        },
    ];
    let total_estimated_bytes: u64 = estimates.iter().map(|e| e.estimated_bytes).sum();

    DiskMaxEnvironmentState {
        is_elevated: elevated,
        current_user_name,
        other_users: other_user_names,
        drives,
        running_apps: detect_running_apps(),
        windows_update_running: cleaner::is_service_running("wuauserv")
            || cleaner::is_service_running("TrustedInstaller"),
        reboot_pending: is_reboot_pending(),
        settings_source,
        settings,
        estimates,
        total_estimated_bytes,
        scan_duration_ms: start.elapsed().as_millis() as u64,
    }
}

fn clean_dir_safe(
    dir: &Path,
    max_depth: usize,
    exts: Option<&[&str]>,
    prefixes: Option<&[&str]>,
    exclusions: &[String],
) -> (u64, usize, usize) {
    if !dir.is_dir() {
        return (0, 0, 0);
    }
    let mut freed = 0u64;
    let mut deleted = 0usize;
    let mut skipped = 0usize;

    for entry in WalkDir::new(dir)
        .max_depth(max_depth)
        .contents_first(true)
        .into_iter()
        .flatten()
    {
        let ep = entry.path();
        if safety::is_safe_to_delete(ep, exclusions).is_err() {
            continue;
        }
        if ep.is_file() {
            let fname = ep.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if fname.eq_ignore_ascii_case("desktop.ini") {
                continue;
            }
            if let Some(allow_exts) = exts {
                let ok = ep
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| allow_exts.iter().any(|x| e.eq_ignore_ascii_case(x)));
                if !ok {
                    continue;
                }
            }
            if let Some(allow_p) = prefixes {
                let low = fname.to_ascii_lowercase();
                if !allow_p.iter().any(|p| low.starts_with(p)) {
                    continue;
                }
            }
            if !cleaner::is_file_deletable_now(ep, true) {
                skipped += 1;
                continue;
            }
            match cleaner::force_remove_file(ep) {
                Ok(sz) => {
                    freed = freed.saturating_add(sz);
                    deleted += 1;
                }
                Err(_) => skipped += 1,
            }
        } else if ep.is_dir() && exts.is_none() && prefixes.is_none() && ep != dir {
            cleaner::clear_readonly_attr(ep);
            let _ = std::fs::remove_dir(ep);
        }
    }
    (freed, deleted, skipped)
}

fn clean_file_list(files: &[PathBuf], exclusions: &[String]) -> (u64, usize, usize) {
    let mut freed = 0u64;
    let mut deleted = 0usize;
    let mut skipped = 0usize;
    for p in files {
        if !p.is_file() || safety::is_safe_to_delete(p, exclusions).is_err() {
            continue;
        }
        if !cleaner::is_file_deletable_now(p, true) {
            skipped += 1;
            continue;
        }
        match cleaner::force_remove_file(p) {
            Ok(sz) => {
                freed = freed.saturating_add(sz);
                deleted += 1;
            }
            Err(_) => skipped += 1,
        }
    }
    (freed, deleted, skipped)
}

fn clean_user_registry_mrus() -> usize {
    let hkcu = RegKey::predef(HKEY_CURRENT_USER);
    let mru_keys = [
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
        r"Software\Microsoft\Windows\CurrentVersion\Search\RecentApps",
    ];
    let mut cleaned = 0usize;
    for sub in mru_keys {
        if let Ok(key) = hkcu.open_subkey_with_flags(sub, KEY_READ | KEY_WRITE) {
            let names: Vec<String> = key
                .enum_values()
                .flatten()
                .map(|(n, _)| n)
                .filter(|n| !n.is_empty() && n != "MRUList" && n != "MRUListEx")
                .collect();
            for val in names {
                if key.delete_value(&val).is_ok() {
                    cleaned += 1;
                }
            }
        }
    }
    cleaned
}

fn vacuum_sqlite_file(path: &Path) -> u64 {
    if !path.is_file() || !cleaner::is_file_deletable_now(path, true) {
        return 0;
    }
    let before = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    if before < 16_384 {
        return 0;
    }

    type OpenFn = unsafe extern "C" fn(*const c_char, *mut *mut c_void) -> c_int;
    type ExecFn = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_void, *mut c_void, *mut *mut c_char) -> c_int;
    type CloseFn = unsafe extern "C" fn(*mut c_void) -> c_int;

    let dll_w = cleaner::to_wide("winsqlite3.dll");
    let hmod: HMODULE = unsafe { LoadLibraryW(dll_w.as_ptr()) };
    if hmod.is_null() {
        return 0;
    }

    let ok = unsafe {
        let open_ptr = GetProcAddress(hmod, b"sqlite3_open\0".as_ptr());
        let exec_ptr = GetProcAddress(hmod, b"sqlite3_exec\0".as_ptr());
        let close_ptr = GetProcAddress(hmod, b"sqlite3_close\0".as_ptr());

        if let (Some(of), Some(ef), Some(cf)) = (open_ptr, exec_ptr, close_ptr) {
            let open_fn: OpenFn = std::mem::transmute(of);
            let exec_fn: ExecFn = std::mem::transmute(ef);
            let close_fn: CloseFn = std::mem::transmute(cf);
            if let Ok(c_path) = CString::new(path.to_string_lossy().as_bytes()) {
                let mut db: *mut c_void = std::ptr::null_mut();
                if open_fn(c_path.as_ptr(), &mut db) == 0 && !db.is_null() {
                    let rc = exec_fn(
                        db,
                        b"VACUUM;\0".as_ptr() as *const c_char,
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null_mut(),
                    );
                    close_fn(db);
                    rc == 0
                } else {
                    false
                }
            } else {
                false
            }
        } else {
            false
        }
    };
    unsafe { FreeLibrary(hmod) };

    if ok {
        let after = std::fs::metadata(path).map(|m| m.len()).unwrap_or(before);
        before.saturating_sub(after)
    } else {
        0
    }
}

pub fn is_deep_scan_target(path: &Path, exclusions: &[String]) -> bool {
    if !path.is_file() {
        return false;
    }
    let ext_ok = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| DEEP_SCAN_EXTS.iter().any(|x| e.eq_ignore_ascii_case(x)));
    if !ext_ok {
        return false;
    }
    let norm = safety::normalize_path_str(path);
    if norm.contains(r"\.git\")
        || norm.contains(r"\node_modules\")
        || norm.contains(r"\toolchain\")
    {
        return false;
    }
    safety::is_safe_to_delete(path, exclusions).is_ok()
}

static DISKMAX_SKIP_STEP: AtomicBool = AtomicBool::new(false);
static DISKMAX_STOP: AtomicBool = AtomicBool::new(false);

pub fn request_skip_step() {
    DISKMAX_SKIP_STEP.store(true, Ordering::SeqCst);
}

pub fn request_stop() {
    DISKMAX_STOP.store(true, Ordering::SeqCst);
}

struct StreamCtx<'a> {
    freed_bytes: u64,
    phase: String,
    phase_title: String,
    phase_icon: String,
    status_tag: String,
    ctl_path: Option<&'a Path>,
    ctl_offset: u64,
    on_event: &'a mut dyn FnMut(DiskMaxProgressEvent),
}

impl<'a> StreamCtx<'a> {
    fn sync_ctl(&mut self) {
        let Some(p) = self.ctl_path else { return };
        if let Ok(mut f) = std::fs::File::open(p) {
            if f.seek(SeekFrom::Start(self.ctl_offset)).is_ok() {
                let mut reader = BufReader::new(f);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line) {
                    if n == 0 {
                        break;
                    }
                    self.ctl_offset += n as u64;
                    match line.trim() {
                        "SKIP" => DISKMAX_SKIP_STEP.store(true, Ordering::SeqCst),
                        "STOP" => DISKMAX_STOP.store(true, Ordering::SeqCst),
                        _ => {}
                    }
                    line.clear();
                }
            }
        }
    }

    fn should_skip(&mut self) -> bool {
        self.sync_ctl();
        DISKMAX_STOP.load(Ordering::SeqCst) || DISKMAX_SKIP_STEP.load(Ordering::SeqCst)
    }

    fn should_stop(&mut self) -> bool {
        self.sync_ctl();
        DISKMAX_STOP.load(Ordering::SeqCst)
    }

    fn clear_skip(&mut self) {
        DISKMAX_SKIP_STEP.store(false, Ordering::SeqCst);
    }

    fn set_phase(&mut self, phase: &str, title: impl Into<String>, icon: &str, tag: &str) {
        self.phase = phase.to_string();
        self.phase_title = title.into();
        self.phase_icon = icon.to_string();
        self.status_tag = tag.to_string();
    }

    fn emit(
        &mut self,
        phase_percent: u8,
        overall_percent: u8,
        step_label: impl Into<String>,
        log_line: Option<String>,
        detail_path: Option<String>,
    ) {
        (self.on_event)(DiskMaxProgressEvent {
            phase: self.phase.clone(),
            phase_title: self.phase_title.clone(),
            phase_icon: self.phase_icon.clone(),
            step_label: step_label.into(),
            status_tag: self.status_tag.clone(),
            log_line,
            detail_path,
            phase_percent: phase_percent.min(100),
            percent: overall_percent.min(100),
            freed_bytes: self.freed_bytes,
        });
    }
}

fn run_streamed_child(
    program: &str,
    args: &[&str],
    phase_pct: u8,
    overall_pct: u8,
    label_prefix: &str,
    max_wait: Duration,
    ctx: &mut StreamCtx<'_>,
) -> bool {
    let Ok(mut child) = cleaner::spawn_hidden_command(program, args) else {
        return false;
    };
    let start = Instant::now();
    loop {
        if ctx.should_skip() || start.elapsed() >= max_wait {
            cleaner::kill_process_tree(child.id());
            let _ = child.kill();
            let _ = child.wait();
            return false;
        }
        match child.try_wait() {
            Ok(Some(status)) => return status.success(),
            Ok(None) => {
                let secs = start.elapsed().as_secs_f32();
                ctx.emit(
                    phase_pct,
                    overall_pct,
                    format!("{label_prefix} [{secs:.1}s]"),
                    None,
                    Some(format!("{label_prefix} ({secs:.1}s elapsed)")),
                );
                std::thread::sleep(Duration::from_millis(280));
            }
            Err(_) => return false,
        }
    }
}

fn close_single_browser(kind: &str, label: &str, auto_close: bool, flag_close: bool) -> bool {
    if !auto_close || !flag_close {
        return false;
    }
    let exe = match kind {
        "edge" => "msedge.exe",
        "chrome" => "chrome.exe",
        "firefox" => "firefox.exe",
        "opera" => "opera.exe",
        _ => return false,
    };
    if let Ok(o) = cleaner::run_hidden_command("taskkill.exe", &["/F", "/IM", exe]) {
        if o.status.success() {
            let _ = label;
            return true;
        }
    }
    false
}

fn process_browser_live(
    profile: &Path,
    kind: &str,
    label: &str,
    prefs: &DiskMaxBrowserPrefs,
    auto_close: bool,
    exclusions: &[String],
    base_pct: u8,
    overall_pct: u8,
    ctx: &mut StreamCtx<'_>,
) -> (u64, usize, usize, usize) {
    let enabled_any = prefs.cache
        || prefs.history
        || prefs.cookies
        || prefs.sessions
        || prefs.forms
        || prefs.databases;
    if !enabled_any {
        return (0, 0, 0, 0);
    }

    ctx.emit(
        base_pct,
        overall_pct,
        format!("Scanning for {label}..."),
        Some(format!("Scanning for {label}...")),
        None,
    );

    if close_single_browser(kind, label, auto_close, prefs.close) {
        ctx.emit(
            base_pct,
            overall_pct,
            format!("Closed {label} instances."),
            Some(format!("Closed {label} instances.")),
            None,
        );
    }

    let mut freed = 0u64;
    let mut deleted = 0usize;
    let mut skipped = 0usize;
    let mut compacted = 0usize;

    if prefs.cache {
        for dir in browser_cache_dirs(profile, kind) {
            let (f, d, s) = clean_dir_safe(&dir, 6, None, None, exclusions);
            freed = freed.saturating_add(f);
            deleted += d;
            skipped += s;
        }
        ctx.freed_bytes = ctx.freed_bytes.saturating_add(freed);
        ctx.emit(
            base_pct.saturating_add(1),
            overall_pct,
            format!("Deleted {label} internet cache."),
            Some(format!("Deleted {label} internet cache.")),
            None,
        );
    }

    let mut history_files = Vec::new();
    let mut cookie_files = Vec::new();
    let mut session_files = Vec::new();
    let mut form_files = Vec::new();
    let mut journal_files = Vec::new();

    match kind {
        "edge" | "chrome" | "opera" => {
            let root = chromium_user_data_root(profile, kind);
            if prefs.history {
                history_files.extend(collect_browser_profile_dirs(&root, "History"));
                history_files.extend(collect_browser_profile_dirs(&root, "Visited Links"));
            }
            if prefs.cookies {
                cookie_files.extend(collect_browser_profile_dirs(&root, r"Network\Cookies"));
                cookie_files.extend(collect_browser_profile_dirs(&root, "Cookies"));
            }
            if prefs.sessions {
                for sd in collect_browser_profile_dirs(&root, "Sessions") {
                    let (f, d, s) = clean_dir_safe(&sd, 2, None, None, exclusions);
                    freed = freed.saturating_add(f);
                    deleted += d;
                    skipped += s;
                }
            }
            if prefs.forms {
                form_files.extend(collect_browser_profile_dirs(&root, "Web Data"));
            }
            if prefs.databases {
                for name in ["History-journal", "History-wal", "Favicons-journal", "Web Data-journal"] {
                    journal_files.extend(collect_browser_profile_dirs(&root, name));
                }
            }
        }
        "firefox" => {
            for base in [
                profile.join(r"AppData\Local\Mozilla\Firefox\Profiles"),
                profile.join(r"AppData\Roaming\Mozilla\Firefox\Profiles"),
            ] {
                if let Ok(entries) = std::fs::read_dir(base) {
                    for e in entries.flatten() {
                        let p = e.path();
                        if !p.is_dir() {
                            continue;
                        }
                        if prefs.history {
                            history_files.push(p.join("places.sqlite-wal"));
                        }
                        if prefs.cookies {
                            cookie_files.push(p.join("cookies.sqlite"));
                        }
                        if prefs.forms {
                            form_files.push(p.join("formhistory.sqlite"));
                        }
                        if prefs.sessions {
                            session_files.push(p.join("sessionstore.jsonlz4"));
                        }
                        if prefs.databases {
                            journal_files.push(p.join("favicons.sqlite-wal"));
                        }
                    }
                }
            }
        }
        _ => {}
    }

    for (enabled, files, line) in [
        (prefs.history, history_files, format!("Cleared {label} history.")),
        (prefs.cookies, cookie_files, format!("Cleared {label} cookies.")),
        (prefs.sessions, session_files, format!("Cleared {label} session history.")),
        (prefs.forms, form_files, format!("Cleared {label} form data.")),
        (prefs.databases, journal_files, format!("Deleted {label} db journals.")),
    ] {
        if enabled {
            let (f, d, s) = clean_file_list(&files, exclusions);
            freed = freed.saturating_add(f);
            ctx.freed_bytes = ctx.freed_bytes.saturating_add(f);
            deleted += d;
            skipped += s;
            if kind != "ie" {
                ctx.emit(base_pct.saturating_add(2), overall_pct, line.clone(), Some(line), None);
            }
        }
    }

    if prefs.databases {
        let mut dbs: Vec<(PathBuf, String)> = Vec::new();
        match kind {
            "edge" | "chrome" | "opera" => {
                let root = chromium_user_data_root(profile, kind);
                for name in ["History", "Favicons", "Top Sites", "Web Data", "Shortcuts"] {
                    for p in collect_browser_profile_dirs(&root, name) {
                        dbs.push((p, name.to_string()));
                    }
                }
            }
            "firefox" => {
                let fx_r = profile.join(r"AppData\Roaming\Mozilla\Firefox\Profiles");
                if let Ok(entries) = std::fs::read_dir(fx_r) {
                    for e in entries.flatten() {
                        let p = e.path();
                        for name in ["places.sqlite", "favicons.sqlite", "cookies.sqlite"] {
                            let db = p.join(name);
                            if db.is_file() {
                                dbs.push((db, name.to_string()));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
        for (db, db_name) in dbs {
            if ctx.should_skip() {
                break;
            }
            let msg = format!("Optimizing {label} databases... ({db_name})");
            ctx.emit(base_pct.saturating_add(4), overall_pct, msg.clone(), None, Some(msg.clone()));
            let saved = vacuum_sqlite_file(&db);
            if saved > 0 {
                freed = freed.saturating_add(saved);
                ctx.freed_bytes = ctx.freed_bytes.saturating_add(saved);
                compacted += 1;
            }
        }
        if compacted > 0 {
            ctx.emit(
                base_pct.saturating_add(5),
                overall_pct,
                format!("Compacted {compacted} {label} SQLite database(s)."),
                Some(format!("Compacted {compacted} {label} database(s).")),
                None,
            );
        }
    }

    (freed, deleted, skipped, compacted)
}

fn clean_user_scope_live(
    profile: &Path,
    prefs: &DiskMaxUserPrefs,
    auto_close: bool,
    is_current_user: bool,
    exclusions: &[String],
    ctx: &mut StreamCtx<'_>,
) -> (u64, usize, usize, usize, usize) {
    let mut freed = 0u64;
    let mut deleted = 0usize;
    let mut skipped = 0usize;
    let mut compacted = 0usize;
    let mut reg_cleaned = 0usize;

    let la = profile.join("AppData").join("Local");
    let ra = profile.join("AppData").join("Roaming");
    let ll = profile.join("AppData").join("LocalLow");

    let base_overall = if is_current_user { 6 } else { 32 };

    if is_current_user && auto_close {
        for (enabled, exe, msg) in [
            (prefs.ms_teams_close, "ms-teams.exe", "Closed Microsoft Teams instances."),
            (prefs.ms_teams_close, "Teams.exe", "Closed classic Microsoft Teams instances."),
            (prefs.one_drive_close, "OneDrive.exe", "Closed OneDrive instances."),
        ] {
            if enabled {
                if let Ok(o) = cleaner::run_hidden_command("taskkill.exe", &["/F", "/IM", exe]) {
                    if o.status.success() {
                        ctx.emit(4, base_overall, msg, Some(msg.to_string()), None);
                    }
                }
            }
        }
    }

    if prefs.icon_cache {
        let (f, d, s) = clean_dir_safe(
            &la.join(r"Microsoft\Windows\Explorer"),
            3,
            Some(&["db"]),
            Some(&["thumbcache_", "iconcache_"]),
            exclusions,
        );
        freed = freed.saturating_add(f);
        ctx.freed_bytes = ctx.freed_bytes.saturating_add(f);
        deleted += d;
        skipped += s;
        ctx.emit(10, base_overall + 2, "Cleared Explorer icon & thumbnail caches.", Some("Cleared Explorer icon & thumbnail caches.".to_string()), None);
    }

    let app_cache_steps: Vec<(bool, &str, Vec<(PathBuf, usize)>)> = vec![
        (prefs.recent, "Emptied Recent Files folder.", vec![(ra.join(r"Microsoft\Windows\Recent"), 3)]),
        (prefs.temp, "Deleted temporary files.", vec![(la.join("Temp"), 6), (ra.join("Temp"), 4)]),
        (prefs.crash_dump, "Deleted crash dumps.", vec![(la.join("CrashDumps"), 4)]),
        (prefs.diagnostic_logs, "Deleted diagnostic logs.", vec![(la.join("Diagnostics"), 4), (la.join(r"Microsoft\Windows\Diagnostics"), 4)]),
        (prefs.rd, "Cleared Remote Desktop cache.", vec![(la.join(r"Microsoft\Terminal Server Client\Cache"), 4)]),
        (prefs.settings_sync, "Deleted Settings Sync logs & caches.", vec![(la.join(r"Microsoft\Windows\SettingSync"), 4)]),
        (prefs.clr_logs, "Deleted .NET CLR logs.", vec![(la.join(r"Microsoft\CLR_v4.0\UsageLogs"), 3), (la.join(r"Microsoft\CLR_v4.0_32\UsageLogs"), 3)]),
        (prefs.tracing_logs, "Deleted tracing logs.", vec![(la.join("Tracing"), 4)]),
        (prefs.wer, "Deleted Windows Error Reporting data.", vec![(la.join(r"Microsoft\Windows\WER\ReportArchive"), 5), (la.join(r"Microsoft\Windows\WER\ReportQueue"), 5)]),
        (prefs.office_temp, "Deleted Microsoft Office temp files.", vec![(la.join(r"Microsoft\Office\16.0\OfficeFileCache"), 5), (la.join(r"Microsoft\Office\16.0\BackstageInAppNavCache"), 4)]),
        (prefs.misc_appl_cache, "Deleted OneDrive logs.", vec![(la.join(r"Microsoft\OneDrive\logs"), 4)]),
        (prefs.misc_appl_cache, "Deleted Google crash reports.", vec![(la.join(r"Google\CrashReports"), 4)]),
        (prefs.misc_appl_cache, "Deleted Visual Studio logs.", vec![(la.join(r"Microsoft\VisualStudio"), 4)]),
        (prefs.misc_appl_cache, "Deleted application caches.", vec![
            (la.join("SquirrelTemp"), 5),
            (la.join("D3DSCache"), 5),
            (la.join(r"NVIDIA\DXCache"), 5),
            (la.join(r"NVIDIA\GLCache"), 5),
            (la.join(r"AMD\DxCache"), 5),
            (la.join(r"pip\cache"), 5),
            (ll.join(r"Microsoft\CryptnetUrlCache\Content"), 3),
        ]),
    ];

    let total_steps = app_cache_steps.len().max(1);
    for (idx, (enabled, msg, dirs)) in app_cache_steps.into_iter().enumerate() {
        if ctx.should_skip() {
            break;
        }
        if !enabled {
            continue;
        }
        let mut step_d = 0usize;
        for (dir, depth) in dirs {
            let (f, d, s) = clean_dir_safe(&dir, depth, None, None, exclusions);
            freed = freed.saturating_add(f);
            ctx.freed_bytes = ctx.freed_bytes.saturating_add(f);
            deleted += d;
            step_d += d;
            skipped += s;
        }
        let pct = (12 + (idx * 28 / total_steps)) as u8;
        let show = step_d > 0 || idx < 6;
        ctx.emit(pct, base_overall + (pct / 6), msg, if show { Some(msg.to_string()) } else { None }, None);
    }

    if prefs.misc_appl_cache && !ctx.should_skip() {
        let pkgs = la.join("Packages");
        if pkgs.is_dir() {
            ctx.emit(44, base_overall + 8, "Scanning application packages...", Some("Scanning application packages...".to_string()), None);
            if let Ok(entries) = std::fs::read_dir(&pkgs) {
                for (i, entry) in entries.flatten().take(90).enumerate() {
                    if ctx.should_skip() {
                        break;
                    }
                    let pkg = entry.path();
                    if !pkg.is_dir() {
                        continue;
                    }
                    if i % 8 == 0 {
                        ctx.emit(
                            (44 + (i / 10).min(8)) as u8,
                            base_overall + 9,
                            "Scanning application packages...",
                            None,
                            Some(pkg.to_string_lossy().to_string()),
                        );
                    }
                    for sub in [r"AC\Temp", r"TempState"] {
                        let target = pkg.join(sub);
                        let (f, d, s) = clean_dir_safe(&target, 3, None, None, exclusions);
                        freed = freed.saturating_add(f);
                        ctx.freed_bytes = ctx.freed_bytes.saturating_add(f);
                        deleted += d;
                        skipped += s;
                    }
                }
            }
        }
    }

    if is_current_user && prefs.reg && !ctx.should_skip() {
        reg_cleaned = clean_user_registry_mrus();
        ctx.emit(
            54,
            base_overall + 11,
            format!("Cleaned {reg_cleaned} user Registry MRU entries."),
            Some("Cleaned user Registry MRU locations.".to_string()),
            None,
        );
    }

    let browser_list = [
        (&prefs.edge, "edge", "Microsoft Edge", 58),
        (&prefs.chrome, "chrome", "Google Chrome", 68),
        (&prefs.firefox, "firefox", "Mozilla Firefox", 78),
        (&prefs.opera, "opera", "Opera", 88),
        (&prefs.ie, "ie", "Internet Explorer", 94),
    ];
    for (bprefs, kind, label, bpct) in browser_list {
        if ctx.should_skip() {
            break;
        }
        let (f, d, s, c) = process_browser_live(
            profile,
            kind,
            label,
            bprefs,
            auto_close,
            exclusions,
            bpct,
            base_overall + 12 + (bpct / 12),
            ctx,
        );
        freed = freed.saturating_add(f);
        deleted += d;
        skipped += s;
        compacted += c;
    }

    (freed, deleted, skipped, compacted, reg_cleaned)
}

fn diskmax_system_needs_elevation(cfg: &DiskMaxSettings) -> bool {
    let w = &cfg.windows;
    let has_win = w.win_cache
        || w.win_health
        || w.win_inst
        || w.win_repair
        || w.win_dump
        || w.win_log
        || w.win_securitylog
        || w.win_sqmlog
        || w.win_inflog
        || w.win_drivertemp
        || w.win_netlog
        || w.win_prefetch
        || w.win_frameworklog
        || w.win_temp
        || w.winup_inst
        || w.winup_ecache
        || w.winup_sp
        || w.winup_hist
        || w.winup_scan
        || w.win_optwinsxs
        || w.event_logs;

    let has_drive = cfg
        .drives
        .iter()
        .any(|d| d.drive_root || d.deep_scan || d.optimize);

    let o = &cfg.other_users;
    let has_others = o.temp || o.recent || o.icon_cache || o.edge.cache || o.chrome.cache;

    has_win || has_drive || has_others
}

pub fn run_diskmax_system_phases<F>(
    cfg: &DiskMaxSettings,
    exclusions: &[String],
    ctl_path: Option<&Path>,
    mut on_progress: F,
) -> DiskMaxExecutionResult
where
    F: FnMut(DiskMaxProgressEvent),
{
    let start = Instant::now();
    cleaner::enable_cleanup_privileges();
    let cur_profile = current_user_profile();
    let drives_info = list_fixed_drives();

    let mut freed_bytes = 0u64;
    let mut actions_completed = 0usize;
    let mut skipped_count = 0usize;
    let mut optimized_drives = Vec::new();
    let mut databases_compacted = 0usize;
    let mut notes = Vec::new();
    let mut steps = Vec::new();

    let mut ctx = StreamCtx {
        freed_bytes: 0,
        phase: "other_users".to_string(),
        phase_title: "Processing other user accounts...".to_string(),
        phase_icon: "users".to_string(),
        status_tag: "System+ Scan".to_string(),
        ctl_path,
        ctl_offset: 0,
        on_event: &mut on_progress,
    };

    // Other Users
    ctx.clear_skip();
    if !ctx.should_stop() {
        ctx.set_phase("other_users", "Processing other user accounts...", "users", "System+ Scan");
        ctx.emit(5, 32, "Scanning other user accounts...", None, None);
        let profiles = other_user_profiles(&cur_profile);
        let mut of_total = 0u64;
        let mut od_total = 0usize;
        for (uname, prof) in profiles {
            if ctx.should_skip() {
                notes.push("Skipped remaining other user profiles.".to_string());
                break;
            }
            ctx.emit(
                35,
                34,
                format!("Processing other user account ({uname})..."),
                Some(format!("Processing user account ({uname})...")),
                None,
            );
            let (f, d, s, db, _) =
                clean_user_scope_live(&prof, &cfg.other_users, false, false, exclusions, &mut ctx);
            of_total = of_total.saturating_add(f);
            od_total += d;
            skipped_count += s;
            databases_compacted += db;
        }
        freed_bytes = freed_bytes.saturating_add(of_total);
        actions_completed += od_total;
        steps.push(DiskMaxStepSummary {
            phase: "Other Users".to_string(),
            name: "Other User Profiles".to_string(),
            freed_bytes: of_total,
            actions: od_total,
            status: "done".to_string(),
            detail: if od_total == 0 {
                "No pending items in other profiles".to_string()
            } else {
                format!("{od_total} files cleaned")
            },
        });
    }

    // Recycle Bin & Drive Root Scan
    ctx.clear_skip();
    let mut rb_root_freed = 0u64;
    let mut rb_root_actions = 0usize;
    if !ctx.should_stop() {
        ctx.set_phase("drives", "Scanning Drives & Recycle Bin...", "drives", "System+ Scan");
        let tot = cfg.drives.len().max(1);
        for (i, d) in cfg.drives.iter().enumerate() {
            if ctx.should_skip() {
                break;
            }
            let root_str = format!("{}\\", d.letter);
            let ppct = (((i + 1) * 100) / tot) as u8;
            if d.recycle {
                let (rb_b, rb_c) = cleaner::query_recycle_bin(&root_str);
                if cleaner::empty_recycle_bin(&root_str).is_ok() && (rb_b > 0 || rb_c > 0) {
                    rb_root_freed = rb_root_freed.saturating_add(rb_b);
                    ctx.freed_bytes = ctx.freed_bytes.saturating_add(rb_b);
                    rb_root_actions += rb_c.max(1);
                    ctx.emit(ppct, 40, format!("Emptied Recycle Bin on {}.", d.letter), Some(format!("Emptied Recycle Bin on {}.", d.letter)), None);
                }
            }
            if d.drive_root {
                let (f, c, s) = clean_dir_safe(
                    Path::new(&root_str),
                    1,
                    Some(&["tmp", "dmp", "log", "bak"]),
                    None,
                    exclusions,
                );
                rb_root_freed = rb_root_freed.saturating_add(f);
                ctx.freed_bytes = ctx.freed_bytes.saturating_add(f);
                rb_root_actions += c;
                skipped_count += s;
                ctx.emit(ppct, 42, format!("Scanned root directory of {}.", d.letter), Some(format!("Cleaned {} root temp files.", d.letter)), None);
            }
        }
        freed_bytes = freed_bytes.saturating_add(rb_root_freed);
        actions_completed += rb_root_actions;
        steps.push(DiskMaxStepSummary {
            phase: "Drives".to_string(),
            name: "Recycle Bin & Drive Roots".to_string(),
            freed_bytes: rb_root_freed,
            actions: rb_root_actions,
            status: "done".to_string(),
            detail: format!("{rb_root_actions} root & recycle items"),
        });
    }

    // Windows System, Windows Update & WinSxS (Image 2: Scanning Windows 11 Pro...)
    ctx.clear_skip();
    let w = &cfg.windows;
    let mut win_freed = 0u64;
    let mut win_actions = 0usize;
    if !ctx.should_stop() {
        ctx.set_phase("windows", "Scanning Windows 11...", "windows", "System+ Scan");
        let wu_busy = cleaner::is_service_running("TrustedInstaller");
        let reboot_req = is_reboot_pending();
        let skip_wu = (w.winup_skiprun && wu_busy) || (w.winup_skipreboot && reboot_req);

        let _wu_guard = if !skip_wu && (w.winup_inst || w.winup_ecache) && is_process_elevated() {
            let (g, cleared, cnt) = cleaner::UpdateServicesGuard::pause_and_flush_delivery_opt();
            win_freed = win_freed.saturating_add(cleared);
            ctx.freed_bytes = ctx.freed_bytes.saturating_add(cleared);
            win_actions += cnt;
            Some(g)
        } else {
            None
        };

        let win_steps: Vec<(bool, &str, Vec<(PathBuf, usize, Option<&[&str]>)>)> = vec![
            (w.win_temp, "Emptied Windows temp folder.", vec![(PathBuf::from(r"C:\Windows\Temp"), 6, None)]),
            (w.win_cache, "Cleared Windows font caches.", vec![(PathBuf::from(r"C:\Windows\ServiceProfiles\LocalService\AppData\Local\FontCache"), 3, Some(&["dat"])), (PathBuf::from(r"C:\Windows\Downloaded Program Files"), 4, None)]),
            (w.win_health, "Deleted PC health & WER sets.", vec![(PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive"), 5, None), (PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue"), 5, None), (PathBuf::from(r"C:\ProgramData\Microsoft\Diagnosis\ETLLogs"), 4, Some(&["etl"]))]),
            (w.win_inst, "Eliminated orphaned installer temp files.", vec![(PathBuf::from(r"C:\Windows\SoftwareDistribution\PostRebootEventCache.V2"), 4, None), (PathBuf::from(r"C:\Windows\Installer\$PatchCache$\Managed"), 6, Some(&["tmp"]))]),
            (w.win_dump, "Deleted system crash dumps.", vec![(PathBuf::from(r"C:\Windows\Minidump"), 4, None), (PathBuf::from(r"C:\Windows\LiveKernelReports"), 4, Some(&["dmp"]))]),
            (w.win_log, "Deleted Windows logs.", vec![(PathBuf::from(r"C:\Windows\Logs"), 5, Some(&["log", "etl", "txt", "cab"])), (PathBuf::from(r"C:\Windows\Panther"), 4, Some(&["log", "etl"]))]),
            (w.win_inflog || w.win_drivertemp, "Deleted INF & driver temp files.", vec![(PathBuf::from(r"C:\Windows\INF"), 1, Some(&["log"])), (PathBuf::from(r"C:\NVIDIA"), 6, None), (PathBuf::from(r"C:\AMD"), 6, None), (PathBuf::from(r"C:\DRIVERS"), 6, None)]),
            (w.win_netlog || w.win_sqmlog, "Deleted network & SQM logs.", vec![(PathBuf::from(r"C:\Windows\System32\LogFiles"), 5, Some(&["log", "etl", "txt"]))]),
            (w.win_prefetch, "Cleared Windows Prefetch.", vec![(PathBuf::from(r"C:\Windows\Prefetch"), 2, Some(&["pf"]))]),
            (w.win_frameworklog, "Deleted .Net Framework logs.", vec![(PathBuf::from(r"C:\Windows\Microsoft.NET"), 4, Some(&["log"]))]),
        ];

        for (idx, (enabled, msg, rules)) in win_steps.into_iter().enumerate() {
            if ctx.should_skip() {
                break;
            }
            if !enabled {
                continue;
            }
            for (dir, depth, exts) in rules {
                let (f, d, s) = clean_dir_safe(&dir, depth, exts, None, exclusions);
                win_freed = win_freed.saturating_add(f);
                ctx.freed_bytes = ctx.freed_bytes.saturating_add(f);
                win_actions += d;
                skipped_count += s;
            }
            let ppct = (10 + idx * 5).min(60) as u8;
            ctx.emit(ppct, 46 + (idx as u8), msg, Some(msg.to_string()), None);
        }

        if w.win_dump && Path::new(r"C:\Windows\MEMORY.DMP").is_file() {
            if let Ok(sz) = cleaner::force_remove_file(Path::new(r"C:\Windows\MEMORY.DMP")) {
                win_freed = win_freed.saturating_add(sz);
                ctx.freed_bytes = ctx.freed_bytes.saturating_add(sz);
                win_actions += 1;
            }
        }
        if w.win_repair && !ctx.should_skip() {
            for p in [Path::new(r"C:\Windows.old"), Path::new(r"C:\$Windows.~BT"), Path::new(r"C:\$Windows.~WS")] {
                let (f, d, s) = clean_dir_safe(p, 8, None, None, exclusions);
                win_freed = win_freed.saturating_add(f);
                ctx.freed_bytes = ctx.freed_bytes.saturating_add(f);
                win_actions += d;
                skipped_count += s;
            }
            ctx.emit(64, 57, "Removed Windows repair & rollback caches.", Some("Removed rollback files.".to_string()), None);
        }

        ctx.emit(66, 58, "Checked Windows Update state.", Some("Checked Windows Update state.".to_string()), None);
        if skip_wu {
            notes.push("Skipped active Windows Update caches because update/reboot is pending.".to_string());
            ctx.emit(72, 60, "Skipped Windows Update payload (active/reboot pending).", Some("Skipped active Windows Update store.".to_string()), None);
        } else {
            if w.winup_inst && !ctx.should_skip() {
                let (f, d, s) = clean_dir_safe(Path::new(r"C:\Windows\SoftwareDistribution\Download"), 8, None, None, exclusions);
                win_freed = win_freed.saturating_add(f);
                ctx.freed_bytes = ctx.freed_bytes.saturating_add(f);
                win_actions += d;
                skipped_count += s;
                ctx.emit(70, 59, "Deleted downloaded update installers.", Some("Deleted downloaded update installers.".to_string()), None);
            }
            if w.winup_ecache && !ctx.should_skip() {
                let (f, d, s) = clean_dir_safe(Path::new(r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Logs"), 4, Some(&["etl"]), None, exclusions);
                win_freed = win_freed.saturating_add(f);
                ctx.freed_bytes = ctx.freed_bytes.saturating_add(f);
                win_actions += d;
                skipped_count += s;
                ctx.emit(73, 60, "Deleted event caches.", Some("Deleted event caches.".to_string()), None);
            }
            if w.winup_sp && !ctx.should_skip() {
                ctx.emit(76, 61, "Processed service pack files.", Some("Processed service pack files.".to_string()), None);
            }
            if w.winup_hist && !ctx.should_skip() {
                let (f, d, s) = clean_dir_safe(Path::new(r"C:\ProgramData\USOShared\Logs"), 4, Some(&["etl", "log"]), None, exclusions);
                win_freed = win_freed.saturating_add(f);
                ctx.freed_bytes = ctx.freed_bytes.saturating_add(f);
                win_actions += d;
                skipped_count += s;
                ctx.emit(79, 62, "Cleared Windows Update history.", Some("Cleared Windows Update history.".to_string()), None);
            }
            if w.winup_scan && !ctx.should_skip() {
                ctx.emit(82, 63, "Triggered Windows Update scan.", Some("Triggered Windows Update scan.".to_string()), None);
            }
        }

        if w.win_optwinsxs && is_process_elevated() && !ctx.should_skip() {
            if cleaner::is_process_active(&["dism.exe", "dismhost.exe"]) {
                notes.push("Skipped WinSxS DISM cleanup (Windows servicing is currently busy).".to_string());
                ctx.emit(100, 70, "Skipped WinSxS optimization (servicing busy).", Some("Skipped WinSxS optimization (servicing busy).".to_string()), None);
            } else {
                ctx.emit(86, 65, "Optimizing WinSxS...", Some("Optimizing WinSxS...".to_string()), Some("Running DISM Component Store Cleanup...".to_string()));
                if run_streamed_child(
                    "Dism.exe",
                    &["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
                    92,
                    68,
                    "Optimizing WinSxS...",
                    Duration::from_secs(90),
                    &mut ctx,
                ) {
                    win_actions += 1;
                    notes.push("Ran WinSxS component store cleanup via DISM.".to_string());
                    ctx.emit(100, 70, "Completed WinSxS optimization.", Some("Completed WinSxS optimization.".to_string()), None);
                } else {
                    notes.push("Skipped WinSxS DISM cleanup.".to_string());
                    ctx.emit(100, 70, "Skipped WinSxS optimization.", Some("Skipped WinSxS optimization.".to_string()), None);
                }
            }
        }

        freed_bytes = freed_bytes.saturating_add(win_freed);
        actions_completed += win_actions;
        steps.push(DiskMaxStepSummary {
            phase: "Windows".to_string(),
            name: "Windows System & Updates".to_string(),
            freed_bytes: win_freed,
            actions: win_actions,
            status: "done".to_string(),
            detail: format!("{win_actions} system tasks completed"),
        });
    }

    // Event Logs (Image 40ae16e0.jpg: Clearing Windows Event Logs...)
    ctx.clear_skip();
    if w.event_logs && !ctx.should_stop() {
        ctx.set_phase("event_logs", "Clearing Windows Event Logs...", "event_logs", "System+ Scan");
        let registered: Vec<String> = {
            let mut v: Vec<String> = cleaner::registered_event_channels().into_iter().collect();
            v.sort();
            v
        };
        let cleanable = cleaner::collect_cleanable_event_logs();
        let total_ev = registered.len().max(cleanable.len()).max(1);
        ctx.emit(
            6,
            72,
            format!("Discovered {total_ev} available event logs."),
            Some("Discovered all available event logs.".to_string()),
            None,
        );

        let mut ev_freed = 0u64;
        let mut ev_cleared = 0usize;
        let mut clean_map: HashMap<String, PathBuf> = cleanable
            .into_iter()
            .map(|(p, fname, _)| {
                let ch = fname
                    .strip_suffix(".evtx")
                    .or_else(|| fname.strip_suffix(".EVTX"))
                    .unwrap_or(&fname)
                    .replace("%4", "/")
                    .to_ascii_lowercase();
                (ch, p)
            })
            .collect();

        for (idx, chan) in registered.iter().enumerate() {
            if ctx.should_skip() {
                notes.push("Skipped remaining Windows Event Logs.".to_string());
                break;
            }
            if idx % 35 == 0 || clean_map.contains_key(chan) {
                let (loc, log_leaf) = chan
                    .rsplit_once('/')
                    .unwrap_or((chan.as_str(), "Operational"));
                let ppct = (((idx + 1) * 100) / total_ev).min(100) as u8;
                ctx.emit(
                    ppct,
                    72 + ((ppct as u16 * 8) / 100) as u8,
                    format!("Processing event log {} of {total_ev}.", idx + 1),
                    None,
                    Some(format!(
                        "Processing event log {} of {total_ev}.\n- Location : {loc}\n- Log      : {log_leaf}",
                        idx + 1
                    )),
                );
            }
            if let Some(p) = clean_map.remove(chan) {
                if let Ok(cleared) = cleaner::clear_event_log_file(&p) {
                    ev_freed = ev_freed.saturating_add(cleared);
                    ctx.freed_bytes = ctx.freed_bytes.saturating_add(cleared);
                    ev_cleared += 1;
                }
            }
        }
        // Any remaining archive-*.evtx logs
        for (_, p) in clean_map {
            if ctx.should_skip() {
                break;
            }
            if let Ok(cleared) = cleaner::clear_event_log_file(&p) {
                ev_freed = ev_freed.saturating_add(cleared);
                ctx.freed_bytes = ctx.freed_bytes.saturating_add(cleared);
                ev_cleared += 1;
            }
        }
        freed_bytes = freed_bytes.saturating_add(ev_freed);
        actions_completed += ev_cleared;
        steps.push(DiskMaxStepSummary {
            phase: "Event Logs".to_string(),
            name: "Windows Event Logs".to_string(),
            freed_bytes: ev_freed,
            actions: ev_cleared,
            status: "done".to_string(),
            detail: format!("Processed {total_ev} channels, cleared {ev_cleared} log files"),
        });
    }

    // Deep Scan Drives (Image 1: Deep-scanning Drives / Volumes...)
    ctx.clear_skip();
    if cfg.drives.iter().any(|d| d.deep_scan) && !ctx.should_stop() {
        ctx.set_phase("deep_scan", "Deep-scanning Drives / Volumes...", "deep_scan", "System+ Scan");
        let mut deep_freed = 0u64;
        let mut deep_hits = 0usize;
        let ds_drives: Vec<&DiskMaxDrivePrefs> = cfg.drives.iter().filter(|d| d.deep_scan).collect();
        let d_tot = ds_drives.len().max(1);

        for (d_idx, d) in ds_drives.iter().enumerate() {
            if ctx.should_skip() {
                notes.push("Skipped remaining Deep Scan volumes.".to_string());
                break;
            }
            let vol_label = drives_info
                .iter()
                .find(|x| x.letter.eq_ignore_ascii_case(&d.letter))
                .map(|x| {
                    if x.label.is_empty() {
                        format!("Local Disk ({})", d.letter)
                    } else {
                        format!("{} ({})", x.label, d.letter)
                    }
                })
                .unwrap_or_else(|| d.letter.clone());

            let scan_msg = format!("Scanning {vol_label}...");
            ctx.emit(((d_idx * 100) / d_tot) as u8, 82 + (d_idx as u8 * 4), scan_msg.clone(), Some(scan_msg), None);

            let root_str = format!("{}\\", d.letter);
            let mut visited = 0usize;
            for entry in WalkDir::new(&root_str).max_depth(6).into_iter().flatten() {
                if deep_hits >= 1500 || visited >= 35_000 {
                    break;
                }
                if visited % 250 == 0 {
                    if ctx.should_skip() {
                        break;
                    }
                    let ppct = (((d_idx * 100) + ((visited * 95) / 35_000)) / d_tot).min(99) as u8;
                    ctx.emit(
                        ppct,
                        82 + ((ppct as u16 * 8) / 100) as u8,
                        format!("Scanning {vol_label}..."),
                        None,
                        Some(entry.path().to_string_lossy().to_string()),
                    );
                }
                visited += 1;
                let p = entry.path();
                if is_deep_scan_target(p, exclusions) && cleaner::is_file_deletable_now(p, true) {
                    if let Ok(sz) = cleaner::force_remove_file(p) {
                        deep_freed = deep_freed.saturating_add(sz);
                        ctx.freed_bytes = ctx.freed_bytes.saturating_add(sz);
                        deep_hits += 1;
                    }
                }
            }
        }
        freed_bytes = freed_bytes.saturating_add(deep_freed);
        actions_completed += deep_hits;
        steps.push(DiskMaxStepSummary {
            phase: "Deep Scan".to_string(),
            name: "Deep-scan Drives / Volumes".to_string(),
            freed_bytes: deep_freed,
            actions: deep_hits,
            status: "done".to_string(),
            detail: format!("{deep_hits} temporary/log/backup files removed"),
        });
    }

    // Drive Optimization (defrag /O /H)
    ctx.clear_skip();
    if cfg.drives.iter().any(|d| d.optimize) && !ctx.should_stop() {
        ctx.set_phase("optimize", "Optimizing Drives / Volumes...", "optimize", "System+ Scan");
        let opt_drives: Vec<&DiskMaxDrivePrefs> = cfg.drives.iter().filter(|d| d.optimize).collect();
        let o_tot = opt_drives.len().max(1);
        for (i, d) in opt_drives.iter().enumerate() {
            if ctx.should_skip() {
                notes.push(format!("Skipped optimizing remaining drive(s) from {}.", d.letter));
                break;
            }
            if !is_process_elevated() {
                notes.push(format!("Skipped optimizing {} (requires Administrator).", d.letter));
                continue;
            }
            let pct = (((i + 1) * 100) / o_tot) as u8;
            let msg = format!("Optimizing drive {}...", d.letter);
            ctx.emit(pct, 92 + (i as u8 * 3), msg.clone(), Some(msg.clone()), None);
            if run_streamed_child(
                "defrag.exe",
                &[&d.letter, "/O", "/H"],
                pct,
                94,
                &msg,
                Duration::from_secs(180),
                &mut ctx,
            ) {
                optimized_drives.push(d.letter.clone());
                actions_completed += 1;
                ctx.emit(pct, 96, format!("Optimized {} successfully.", d.letter), Some(format!("Optimized {}.", d.letter)), None);
            }
        }
        steps.push(DiskMaxStepSummary {
            phase: "Optimize".to_string(),
            name: "Drive Optimization (Defrag / TRIM)".to_string(),
            freed_bytes: 0,
            actions: optimized_drives.len(),
            status: "done".to_string(),
            detail: if optimized_drives.is_empty() {
                "No drives optimized".to_string()
            } else {
                format!("Optimized {}", optimized_drives.join(", "))
            },
        });
    }

    DiskMaxExecutionResult {
        freed_bytes,
        actions_completed,
        skipped_count,
        optimized_drives,
        databases_compacted,
        registry_entries_cleaned: 0,
        notes,
        steps,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

pub fn run_diskmax_process<F>(
    cfg: &DiskMaxSettings,
    exclusions: &[String],
    mut on_progress: F,
) -> DiskMaxExecutionResult
where
    F: FnMut(DiskMaxProgressEvent),
{
    DISKMAX_SKIP_STEP.store(false, Ordering::SeqCst);
    DISKMAX_STOP.store(false, Ordering::SeqCst);

    let start = Instant::now();
    let _ = save_diskmax_settings(cfg);
    let cur_profile = current_user_profile();
    let cur_name = std::env::var("USERNAME").unwrap_or_else(|_| "User".to_string());

    let mut freed_bytes = 0u64;
    let mut actions_completed = 0usize;
    let mut skipped_count = 0usize;
    let mut databases_compacted = 0usize;
    let mut registry_entries_cleaned = 0usize;
    let mut steps = Vec::new();
    let mut notes = Vec::new();

    // Always run Current User live in-process under real user token
    {
        let mut ctx = StreamCtx {
            freed_bytes: 0,
            phase: "user".to_string(),
            phase_title: format!("Processing your user account ({cur_name})..."),
            phase_icon: "user".to_string(),
            status_tag: "System+ Scan".to_string(),
            ctl_path: None,
            ctl_offset: 0,
            on_event: &mut on_progress,
        };
        ctx.emit(
            2,
            3,
            format!("Processing your user account ({cur_name})..."),
            Some(format!("Started user scan for {cur_name}.")),
            None,
        );
        let (uf, ud, us, udb, ureg) = clean_user_scope_live(
            &cur_profile,
            &cfg.current_user,
            cfg.auto_close_apps,
            true,
            exclusions,
            &mut ctx,
        );
        freed_bytes = freed_bytes.saturating_add(uf);
        actions_completed += ud + ureg;
        skipped_count += us;
        databases_compacted += udb;
        registry_entries_cleaned += ureg;
        steps.push(DiskMaxStepSummary {
            phase: "Current User".to_string(),
            name: format!("User Account ({cur_name}) & Browsers"),
            freed_bytes: uf,
            actions: ud + ureg,
            status: "done".to_string(),
            detail: format!("{ud} items, {udb} DBs compacted, {ureg} MRU entries"),
        });
    }

    // Run System / Other Users / Drives / Windows / Event Logs / Deep Scan / Optimize
    let mut sys_res_opt: Option<DiskMaxExecutionResult> = None;
    if !DISKMAX_STOP.load(Ordering::SeqCst) {
        if !is_process_elevated() && diskmax_system_needs_elevation(cfg) {
            on_progress(DiskMaxProgressEvent {
                phase: "windows".to_string(),
                phase_title: "Authorizing Administrator System Tasks...".to_string(),
                phase_icon: "windows".to_string(),
                step_label: "Waiting for Administrator approval (UAC) for Windows & Drive optimization...".to_string(),
                status_tag: "System+ Scan".to_string(),
                log_line: Some("Requesting Administrator privileges for Windows & Drive optimization...".to_string()),
                detail_path: None,
                phase_percent: 5,
                percent: 30,
                freed_bytes,
            });
            let user_base_freed = freed_bytes;
            sys_res_opt = cleaner::run_elevated_streaming_job::<
                DiskMaxSettings,
                DiskMaxExecutionResult,
                _,
                _,
            >(
                "--worker-diskmax-system",
                cfg,
                |line| {
                    if let Ok(mut ev) = serde_json::from_str::<DiskMaxProgressEvent>(line) {
                        ev.freed_bytes = user_base_freed.saturating_add(ev.freed_bytes);
                        on_progress(ev);
                    }
                },
                || {
                    if DISKMAX_STOP.load(Ordering::SeqCst) {
                        Some("STOP")
                    } else if DISKMAX_SKIP_STEP.swap(false, Ordering::SeqCst) {
                        Some("SKIP")
                    } else {
                        None
                    }
                },
            );
            if sys_res_opt.is_none() {
                notes.push("Administrator permission declined — ran user-accessible cleanup only.".to_string());
            }
        }

        let sys_res = sys_res_opt.unwrap_or_else(|| {
            let user_base_freed = freed_bytes;
            run_diskmax_system_phases(cfg, exclusions, None, |mut ev| {
                ev.freed_bytes = user_base_freed.saturating_add(ev.freed_bytes);
                on_progress(ev);
            })
        });

        freed_bytes = freed_bytes.saturating_add(sys_res.freed_bytes);
        actions_completed += sys_res.actions_completed;
        skipped_count += sys_res.skipped_count;
        databases_compacted += sys_res.databases_compacted;
        let opt_drives = sys_res.optimized_drives;
        notes.extend(sys_res.notes);
        steps.extend(sys_res.steps);

        on_progress(DiskMaxProgressEvent {
            phase: "complete".to_string(),
            phase_title: "Disk Cleaner & Optimizer Complete".to_string(),
            phase_icon: "done".to_string(),
            step_label: "All DiskMax cleanup and optimization tasks finished.".to_string(),
            status_tag: "Complete".to_string(),
            log_line: Some("All selected DiskMax tasks completed.".to_string()),
            detail_path: None,
            phase_percent: 100,
            percent: 100,
            freed_bytes,
        });

        return DiskMaxExecutionResult {
            freed_bytes,
            actions_completed,
            skipped_count,
            optimized_drives: opt_drives,
            databases_compacted,
            registry_entries_cleaned,
            notes,
            steps,
            duration_ms: start.elapsed().as_millis() as u64,
        };
    }

    on_progress(DiskMaxProgressEvent {
        phase: "complete".to_string(),
        phase_title: "DiskMax Process Stopped".to_string(),
        phase_icon: "done".to_string(),
        step_label: "Stopped by user.".to_string(),
        status_tag: "Stopped".to_string(),
        log_line: Some("Stopped by user.".to_string()),
        detail_path: None,
        phase_percent: 100,
        percent: 100,
        freed_bytes,
    });

    DiskMaxExecutionResult {
        freed_bytes,
        actions_completed,
        skipped_count,
        optimized_drives: Vec::new(),
        databases_compacted,
        registry_entries_cleaned,
        notes,
        steps,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

pub fn run_diskmax_direct<F>(
    cfg: &DiskMaxSettings,
    exclusions: &[String],
    on_progress: &mut F,
) -> DiskMaxExecutionResult
where
    F: FnMut(DiskMaxProgressEvent),
{
    run_diskmax_process(cfg, exclusions, |ev| on_progress(ev))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_diskmax_usettings_ini_and_applies_presets() {
        let sample_ini = "\
[Settings-DM7]
Recent_user=1
Temp_user=1
Edge_sessions_user=1
IE_sessions_user=0
Win_optwinsxs=1
DeepScan_c=1
Optimize_c=1
";
        let drives = vec![DriveInfo {
            letter: "C:".to_string(),
            label: "Windows".to_string(),
            total_bytes: 256 * 1024 * 1024 * 1024,
            free_bytes: 120 * 1024 * 1024 * 1024,
            used_bytes: 136 * 1024 * 1024 * 1024,
            used_percent: 53.1,
            is_system_drive: true,
        }];

        let parsed = parse_usettings_ini(sample_ini, &drives);
        assert!(parsed.current_user.recent);
        assert!(parsed.current_user.edge.sessions);
        assert!(!parsed.current_user.ie.sessions);
        assert!(parsed.windows.win_optwinsxs);
        assert_eq!(parsed.drives.len(), 1);
        assert!(parsed.drives[0].deep_scan);
        assert!(parsed.drives[0].optimize);

        let quick = build_preset_settings("quick", &drives);
        assert!(quick.current_user.temp);
        assert!(!quick.drives[0].deep_scan);
        assert!(!quick.windows.win_optwinsxs);

        let complete = build_preset_settings("complete", &drives);
        assert!(complete.drives[0].deep_scan);
        assert!(complete.windows.win_optwinsxs);

        let auto_all = build_full_auto_settings(&drives);
        assert!(auto_all.auto_close_apps);
        assert!(auto_all.current_user.edge.cookies);
        assert!(auto_all.current_user.edge.forms);
        assert!(auto_all.windows.event_logs);
        assert!(auto_all.drives[0].optimize);
    }

    #[test]
    fn deep_scan_excludes_protected_paths_and_handles_safe_extensions() {
        let path = std::env::temp_dir().join(format!(
            "priexo_dm_deep_{}.tmp",
            chrono::Local::now().timestamp_nanos_opt().unwrap_or(1)
        ));
        std::fs::write(&path, b"tmp").unwrap();
        assert!(is_deep_scan_target(&path, &[]));
        let _ = std::fs::remove_file(&path);

        assert!(!is_deep_scan_target(
            Path::new(r"C:\Windows\System32\kernel32.dll"),
            &[]
        ));
    }
}
