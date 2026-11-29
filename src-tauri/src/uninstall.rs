//! IObit Uninstaller-inspired Uninstall Engine for Priexo Cleaner:
//! Strictly implements the three requested features:
//! 1. Programs (Registry discovery, quiet/interactive uninstaller + Force Remove, process guard, Powerful Scan leftover cleanup)
//! 2. Software Health (Laptop check & cleanup: Uninstallation Leftovers, Redundant Files, Installation Files, Broken Uninstallers, Startup & Firewall Permissions)
//! 3. Windows Apps (Appx discovery with localized names, safe protection guards, Remove-AppxPackage + UWP Powerful Scan leftover cleanup)

use crate::cleaner;
use crate::models::{
    CleanLeftoversResult, InstalledProgram, LeftoverItem, ProgramScanResult,
    SoftwareHealthCategory, SoftwareHealthFixCategorySummary, SoftwareHealthFixResult,
    SoftwareHealthIssue, SoftwareHealthScanResult, UninstallBatchRequest,
    UninstallExecutionResult, UninstallItemOutcome, UninstallProgressEvent, WindowsAppEntry,
    WindowsAppScanResult,
};
use crate::safety;
use crate::system_info::is_process_elevated;
use chrono::{Local, NaiveDate};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};
use walkdir::WalkDir;
use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE, WAIT_TIMEOUT};
use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, TerminateProcess, WaitForSingleObject,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use winreg::enums::{
    HKEY_CLASSES_ROOT, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ,
    KEY_WOW64_32KEY, KEY_WOW64_64KEY, KEY_WRITE,
};
use winreg::{HKEY, RegKey};

const DRIVE_FIXED: u32 = 3;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const SHARED_VENDOR_FOLDERS: &[&str] = &[
    "microsoft",
    "windows",
    "common files",
    "windowsapps",
    "system32",
    "syswow64",
    "temp",
    "packages",
    "programs",
    "google",
    "mozilla",
    "nvidia corporation",
    "intel",
    "amd",
    "realtek",
    "priexocleaner",
    "iobit",
    "package cache",
    "internet explorer",
    "windows defender",
    "windows nt",
    "windows mail",
    "windows media player",
    "windows photo viewer",
    "windows powershell",
    "windows portable devices",
    "windows security",
    "uninstall information",
];

const PROTECTED_APPX_PREFIXES: &[&str] = &[
    "microsoft.windowsstore",
    "microsoft.desktopappinstaller",
    "microsoft.vclibs",
    "microsoft.ui.xaml",
    "microsoft.net.native",
    "microsoft.windowsappruntime",
    "microsoft.services.store.engagement",
    "microsoft.microsoftedgewebview",
    "microsoft.microsoftedge",
    "microsoft.windows.shellexperiencehost",
    "microsoft.windows.startmenuexperiencehost",
    "microsoft.windows.search",
    "microsoft.windows.sechealthui",
    "microsoft.windows.cloudexperiencehost",
    "microsoft.aad.brokerplugin",
    "microsoft.accountscontrol",
    "microsoft.lockapp",
    "windows.immersivecontrolpanel",
    "windows.cbspreview",
    "1527c705-839a-4832-9118-54d4bd6a0c89",
    "c5e2524a-ea46-4f67-841f-6a9465d9d515",
    "e2a4f912-2574-4a75-9bb0-0d023378592b",
    "f46d4000-fd22-4db4-ac8e-4e1ddde828fe",
];

fn current_self_exe_lower() -> Option<String> {
    std::env::current_exe()
        .ok()
        .map(|p| safety::normalize_path_str(&p))
}

fn expand_env_vars(raw: &str) -> String {
    let mut out = raw.to_string();
    for var in [
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
        "ProgramData",
        "LOCALAPPDATA",
        "APPDATA",
        "USERPROFILE",
        "WINDIR",
        "SystemRoot",
        "TEMP",
        "TMP",
    ] {
        if let Ok(val) = std::env::var(var) {
            let needle = format!("%{var}%");
            if let Some(pos) = out.to_ascii_lowercase().find(&needle.to_ascii_lowercase()) {
                let end = pos + needle.len();
                out.replace_range(pos..end, &val);
            }
        }
    }
    out
}

fn sanitize_token(s: &str) -> String {
    s.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect::<String>()
        .to_ascii_lowercase()
}

fn strip_version_and_arch(name: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for tok in name.split(|c: char| !c.is_alphanumeric()) {
        if tok.is_empty() {
            continue;
        }
        let tl = tok.to_ascii_lowercase();
        if tl == "x64"
            || tl == "x86"
            || tl == "64"
            || tl == "32"
            || tl == "bit"
            || tl == "en"
            || tl == "us"
            || tl == "version"
            || tl.starts_with('v') && tl[1..].chars().all(|c| c.is_ascii_digit() || c == '.')
            || tok.chars().all(|c| c.is_ascii_digit())
        {
            continue;
        }
        parts.push(tok);
    }
    parts.join(" ")
}

fn is_fixed_mounted_drive(path: &Path) -> bool {
    let norm = safety::normalize_path_str(path);
    let bytes = norm.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' || bytes[2] != b'\\'
    {
        return false;
    }
    let root_str = format!("{}:\\", (bytes[0] as char).to_ascii_uppercase());
    let root_path = Path::new(&root_str);
    if !root_path.exists() {
        return false;
    }
    let wide = cleaner::to_wide(&root_str);
    let dtype = unsafe { GetDriveTypeW(wide.as_ptr()) };
    dtype == DRIVE_FIXED
}

fn is_os_or_shared_dir_norm(norm: &str) -> bool {
    if norm.is_empty() || (norm.len() <= 3 && norm.ends_with(':')) {
        return true;
    }
    let os_exact = [
        r"c:\windows",
        r"c:\windows\system32",
        r"c:\windows\syswow64",
        r"c:\windows\winsxs",
        r"c:\windows\servicing",
        r"c:\windows\systemapps",
        r"c:\program files",
        r"c:\program files (x86)",
        r"c:\program files\common files",
        r"c:\program files (x86)\common files",
        r"c:\program files\windowsapps",
        r"c:\program files\reference assemblies",
        r"c:\program files\dotnet",
        r"c:\program files\microsoft",
        r"c:\program files (x86)\microsoft",
        r"c:\programdata",
        r"c:\programdata\microsoft",
        r"c:\programdata\package cache",
        r"c:\users",
        r"c:\users\public",
        r"c:\users\default",
    ];
    if os_exact.iter().any(|p| norm == *p) {
        return true;
    }
    if norm.starts_with(r"c:\windows\system32")
        || norm.starts_with(r"c:\windows\syswow64")
        || norm.starts_with(r"c:\windows\winsxs")
        || norm.starts_with(r"c:\windows\servicing")
        || norm.starts_with(r"c:\windows\systemapps")
    {
        return true;
    }
    if let Ok(up) = std::env::var("USERPROFILE") {
        let up_l = up.trim_end_matches('\\').to_ascii_lowercase();
        let personal = [
            up_l.clone(),
            format!(r"{up_l}\desktop"),
            format!(r"{up_l}\documents"),
            format!(r"{up_l}\downloads"),
            format!(r"{up_l}\pictures"),
            format!(r"{up_l}\videos"),
            format!(r"{up_l}\music"),
            format!(r"{up_l}\onedrive"),
            format!(r"{up_l}\appdata"),
            format!(r"{up_l}\appdata\roaming"),
            format!(r"{up_l}\appdata\local"),
            format!(r"{up_l}\appdata\locallow"),
            format!(r"{up_l}\appdata\local\programs"),
            format!(r"{up_l}\appdata\local\packages"),
            format!(r"{up_l}\appdata\local\temp"),
            format!(r"{up_l}\appdata\roaming\microsoft"),
            format!(r"{up_l}\appdata\local\microsoft"),
            format!(r"{up_l}\appdata\roaming\microsoft\windows"),
            format!(r"{up_l}\appdata\roaming\microsoft\windows\start menu"),
            format!(r"{up_l}\appdata\roaming\microsoft\windows\start menu\programs"),
        ];
        if personal.iter().any(|p| norm == *p) {
            return true;
        }
    }
    if norm == r"c:\programdata\microsoft\windows\start menu\programs"
        || norm == r"c:\users\public\desktop"
    {
        return true;
    }
    false
}

/// Validates that a file-system target is safe for Uninstall leftover or Software Health cleanup.
/// Never allows deleting drive roots, OS directories, desktop/downloads/appdata roots,
/// credentials/SSH keys, or Priexo Cleaner itself.
pub fn is_safe_uninstall_fs_target(path: &Path) -> bool {
    let norm = safety::normalize_path_str(path);
    if is_os_or_shared_dir_norm(&norm) {
        return false;
    }
    if let Some(self_exe) = current_self_exe_lower() {
        if norm == self_exe {
            return false;
        }
        if let Some(parent) = Path::new(&self_exe).parent() {
            let pl = safety::normalize_path_str(parent);
            if norm == pl && pl.len() > 15 {
                // Only block if Priexo is inside its own dedicated install folder, not Downloads
                if !pl.ends_with(r"\downloads") && !pl.ends_with(r"\desktop") {
                    return false;
                }
            }
        }
    }
    if norm.contains("priexocleaner") || norm.contains("priexo-cleaner") || norm.contains("priexo_cleaner") {
        return false;
    }
    if norm.contains(r"\.ssh")
        || norm.contains(r"\.gnupg")
        || norm.contains(r"\.aws")
        || norm.contains(r"\credentials")
        || norm.contains(r"\protect")
    {
        return false;
    }
    // Never delete the top-level WindowsApps store container itself, only AppData\Local\Packages\<PFN>
    if norm.starts_with(r"c:\program files\windowsapps") {
        return false;
    }
    // Personal user document roots are blocked, EXCEPT a specific `.lnk` shortcut or explicit installer file
    if let Ok(up) = std::env::var("USERPROFILE") {
        let up_l = up.trim_end_matches('\\').to_ascii_lowercase();
        for dir in ["documents", "pictures", "videos", "music", "onedrive"] {
            let full = format!(r"{up_l}\{dir}");
            if norm == full || norm.starts_with(&format!(r"{full}\")) {
                return false;
            }
        }
        let desktop_l = format!(r"{up_l}\desktop");
        if norm.starts_with(&format!(r"{desktop_l}\")) {
            return norm.ends_with(".lnk");
        }
        let downloads_l = format!(r"{up_l}\downloads");
        if norm.starts_with(&format!(r"{downloads_l}\")) {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();
            return matches!(ext.as_str(), "exe" | "msi" | "msix" | "msixbundle" | "appxbundle");
        }
    }
    if norm.starts_with(r"c:\users\public\desktop\") {
        return norm.ends_with(".lnk");
    }
    if let Some(fname) = path.file_name().and_then(|n| n.to_str()) {
        let fl = fname.to_ascii_lowercase();
        if SHARED_VENDOR_FOLDERS.contains(&fl.as_str()) {
            return false;
        }
        if matches!(
            fl.as_str(),
            "pagefile.sys" | "hiberfil.sys" | "swapfile.sys" | "ntuser.dat" | "usrclass.dat"
        ) {
            return false;
        }
    }
    // Never allow deleting a whole root under Program Files unless depth >= 3 (e.g. C:\Program Files\<AppFolder>)
    let depth = norm.split('\\').filter(|s| !s.is_empty()).count();
    depth >= 3
}

/// Validates that a registry key or value string (`HIVE\path` or `HIVE\path|value_name`)
/// refers to a specific leaf rather than a core hive container.
pub fn is_safe_uninstall_reg_target(target: &str) -> bool {
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return false;
    }
    let (key_part, val_part) = match trimmed.split_once('|') {
        Some((k, v)) => (k.trim(), Some(v.trim())),
        None => (trimmed, None),
    };
    let kl = key_part.replace('/', "\\").trim_end_matches('\\').to_ascii_lowercase();
    if kl.contains("priexo") {
        return false;
    }
    let parts: Vec<&str> = kl.split('\\').filter(|s| !s.is_empty()).collect();
    if val_part.is_some() {
        return parts.len() >= 3;
    }
    if parts.len() < 4 {
        return false;
    }
    const CONTAINER_TAILS: &[&str] = &[
        "uninstall",
        "software",
        "microsoft",
        "windows",
        "currentversion",
        "app paths",
        "run",
        "runonce",
        "services",
        "firewallrules",
        "muicache",
        "store",
        "persisted",
        "appswitched",
        "shc",
        "systemappdata",
        "policycache",
        "backgroundaccessapplications",
        "mrtcache",
    ];
    if let Some(last) = parts.last() {
        if CONTAINER_TAILS.contains(last) || SHARED_VENDOR_FOLDERS.contains(last) {
            return false;
        }
    }
    true
}

/// Parses an UninstallString / QuietUninstallString into `(executable, arguments)`.
/// Handles quoted paths and unquoted paths containing spaces by probing longest valid executable prefix.
pub fn parse_command_line(raw: &str) -> Option<(String, Vec<String>)> {
    let s = expand_env_vars(raw.trim());
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('"') {
        if let Some(end_q) = rest.find('"') {
            let exe = rest[..end_q].trim().to_string();
            let tail = rest[end_q + 1..].trim();
            return Some((exe, split_win_args(tail)));
        }
    }

    // Check unquoted path with spaces matching `.exe`, `.msi`, `.bat`, `.cmd` boundary
    let lower = s.to_ascii_lowercase();
    for ext in [".exe", ".msi", ".bat", ".cmd"] {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(ext) {
            let end = search_from + rel + ext.len();
            let after_ok = end == s.len() || s[end..].starts_with(char::is_whitespace);
            if after_ok {
                let candidate = s[..end].trim();
                let cand_path = Path::new(candidate);
                if candidate.find('\\').is_some() && cleaner::file_exists_backup(cand_path) {
                    let tail = s[end..].trim();
                    return Some((candidate.to_string(), split_win_args(tail)));
                }
            }
            search_from = end;
        }
    }

    // Fallback whitespace split (e.g. `MsiExec.exe /X{...}`)
    let mut iter = s.splitn(2, char::is_whitespace);
    let exe = iter.next()?.trim().to_string();
    let tail = iter.next().unwrap_or("").trim();
    if exe.is_empty() {
        None
    } else {
        Some((exe, split_win_args(tail)))
    }
}

fn split_win_args(input: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    args.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    args
}

pub fn extract_msi_guid(cmd: &str) -> Option<String> {
    let lower = cmd.to_ascii_lowercase();
    if !lower.contains("msiexec") {
        return None;
    }
    let start = cmd.find('{')?;
    let rel_end = cmd[start..].find('}')?;
    let guid = &cmd[start..=start + rel_end];
    if guid.len() == 38 && guid.chars().filter(|c| *c == '-').count() == 4 {
        Some(guid.to_string())
    } else {
        None
    }
}

fn extract_exe_from_display_icon(icon_raw: &str) -> Option<PathBuf> {
    let cleaned = expand_env_vars(icon_raw.trim());
    let without_idx = if let Some(comma) = cleaned.rfind(',') {
        let tail = cleaned[comma + 1..].trim();
        if tail.trim_start_matches('-').chars().all(|c| c.is_ascii_digit()) {
            cleaned[..comma].trim()
        } else {
            cleaned.as_str()
        }
    } else {
        cleaned.as_str()
    };
    let trimmed = without_idx.trim_matches('"').trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(PathBuf::from(trimmed))
    }
}

fn parse_install_date(raw: Option<&str>) -> (Option<String>, Option<u32>) {
    let Some(s) = raw.map(str::trim).filter(|v| !v.is_empty()) else {
        return (None, None);
    };
    let parsed = if s.len() == 8 && s.chars().all(|c| c.is_ascii_digit()) {
        NaiveDate::parse_from_str(s, "%Y%m%d").ok()
    } else {
        NaiveDate::parse_from_str(s, "%Y-%m-%d")
            .ok()
            .or_else(|| NaiveDate::parse_from_str(s, "%m/%d/%Y").ok())
            .or_else(|| NaiveDate::parse_from_str(s, "%d-%m-%Y").ok())
    };
    let Some(dt) = parsed else {
        return (Some(s.to_string()), None);
    };
    let today = Local::now().date_naive();
    let age = today.signed_duration_since(dt).num_days().max(0) as u32;
    (Some(dt.format("%Y-%m-%d").to_string()), Some(age))
}

fn read_reg_string(key: &RegKey, name: &str) -> Option<String> {
    key.get_value::<String, _>(name)
        .ok()
        .map(|s| s.trim_matches('\0').trim().to_string())
        .filter(|s| !s.is_empty())
}

fn read_reg_u32(key: &RegKey, name: &str) -> Option<u32> {
    key.get_value::<u32, _>(name).ok()
}

fn bounded_dir_size(path: &Path, max_files: usize) -> u64 {
    if !cleaner::dir_exists_backup(path) {
        return 0;
    }
    let norm = safety::normalize_path_str(path);
    if is_os_or_shared_dir_norm(&norm) {
        return 0;
    }
    let mut total = 0u64;
    let mut count = 0usize;
    for entry in WalkDir::new(path)
        .max_depth(6)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file() {
            total = total.saturating_add(entry.metadata().map(|m| m.len()).unwrap_or(0));
            count += 1;
            if count >= max_files {
                break;
            }
        }
    }
    total
}

const ACTIVE_SHELL_APPX_PREFIXES: &[&str] = &[
    "microsoft.windows.startmenuexperiencehost_",
    "microsoft.windows.shellexperiencehost_",
    "microsoft.windows.search_",
    "microsoft.lockapp_",
    "windows.immersivecontrolpanel_",
    "windows.cbspreview_",
    "microsoftwindows.client.",
];

/// Returns total bytes of files inside `dir` that are currently unlocked and deletable.
fn scan_deletable_dir_bytes(dir: &Path, max_files: usize) -> u64 {
    if !cleaner::dir_exists_backup(dir) {
        return 0;
    }
    let norm = safety::normalize_path_str(dir);
    if is_os_or_shared_dir_norm(&norm) {
        return 0;
    }
    let mut total = 0u64;
    let mut count = 0usize;
    for entry in WalkDir::new(dir)
        .max_depth(5)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if entry.file_type().is_file() {
            let fp = entry.path();
            if cleaner::is_file_deletable_now(fp, true) {
                total = total.saturating_add(cleaner::file_size_backup(fp));
            }
            count += 1;
            if count >= max_files {
                break;
            }
        }
    }
    total
}

/// Deletes only currently unlocked/deletable files inside a Software Redundant Files folder
/// and prunes empty subdirectories, avoiding reboot-loop scheduling on active OS caches.
fn clean_deletable_redundant_dir(dir: &Path) -> (usize, u64) {
    if !is_safe_uninstall_fs_target(dir) || !cleaner::dir_exists_backup(dir) {
        return (0, 0);
    }
    cleaner::enable_cleanup_privileges();
    let mut files = Vec::new();
    let mut subdirs = Vec::new();
    for entry in WalkDir::new(dir).follow_links(false).into_iter().filter_map(Result::ok) {
        let ep = entry.path().to_path_buf();
        if entry.file_type().is_dir() {
            if ep != dir {
                subdirs.push(ep);
            }
        } else if entry.file_type().is_file() && cleaner::is_file_deletable_now(&ep, true) {
            files.push(ep);
        }
    }
    let mut deleted = 0usize;
    let mut freed = 0u64;
    for f in files {
        if let Ok(sz) = cleaner::force_remove_file(&f) {
            deleted += 1;
            freed = freed.saturating_add(sz);
        }
    }
    subdirs.sort_by(|a, b| b.components().count().cmp(&a.components().count()));
    for d in subdirs {
        let _ = cleaner::remove_empty_dir_backup(&d);
    }
    (deleted, freed)
}

fn read_running_processes_map() -> Vec<(u32, String, String)> {
    let mut list = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return list;
    }
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let pid = entry.th32ProcessID;
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
            let mut img_path = String::new();
            if pid > 4 {
                let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
                if !h.is_null() {
                    let mut buf = [0u16; 1024];
                    let mut len = buf.len() as u32;
                    if unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } != 0
                    {
                        img_path = String::from_utf16_lossy(&buf[..len as usize])
                            .replace('/', "\\")
                            .to_ascii_lowercase();
                    }
                    unsafe { CloseHandle(h) };
                }
            }
            if !name.is_empty() {
                list.push((pid, name.to_ascii_lowercase(), img_path));
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    list
}

fn collect_usage_timestamps() -> Vec<(String, u32)> {
    let mut out = Vec::new();
    let now = SystemTime::now();
    // 1. Windows Prefetch `.pf` mtime gives reliable last-run age for desktop `.exe` files
    let prefetch = Path::new(r"C:\Windows\Prefetch");
    if cleaner::dir_exists_backup(prefetch) {
        if let Ok(rd) = std::fs::read_dir(prefetch) {
            for ent in rd.flatten() {
                let fname = ent.file_name().to_string_lossy().to_ascii_lowercase();
                if let Some(idx) = fname.rfind('-') {
                    if fname.ends_with(".pf") && idx > 0 {
                        let exe_base = &fname[..idx];
                        if let Ok(md) = ent.metadata() {
                            if let Ok(mtime) = md.modified() {
                                let days = now
                                    .duration_since(mtime)
                                    .unwrap_or_default()
                                    .as_secs()
                                    / 86_400;
                                out.push((exe_base.to_string(), days as u32));
                            }
                        }
                    }
                }
            }
        }
    }
    out
}

fn is_specific_app_location(loc: &Path) -> bool {
    let norm = safety::normalize_path_str(loc);
    if is_os_or_shared_dir_norm(&norm) {
        return false;
    }
    if norm.len() < 10 {
        return false;
    }
    let parts: Vec<&str> = norm.split('\\').filter(|s| !s.is_empty()).collect();
    if parts.len() < 3 {
        return false;
    }
    if let Some(last) = parts.last() {
        if SHARED_VENDOR_FOLDERS.contains(last) {
            return false;
        }
    }
    true
}

fn detect_system_component(
    name: &str,
    sys_flag: Option<u32>,
    parent_key: Option<&str>,
    release_type: Option<&str>,
) -> bool {
    if sys_flag == Some(1) {
        return true;
    }
    if parent_key.is_some() {
        return true;
    }
    if let Some(rt) = release_type {
        let rtl = rt.to_ascii_lowercase();
        if rtl.contains("update") || rtl.contains("hotfix") {
            return true;
        }
    }
    let nl = name.to_ascii_lowercase();
    nl.contains("visual c++")
        || nl.contains("redistributable")
        || nl.contains(".net desktop runtime")
        || nl.contains("windows desktop runtime")
        || nl.contains(".net runtime")
        || nl.contains("asp.net core")
        || nl.contains("webview2 runtime")
        || nl.starts_with("kb") && nl.len() <= 12
        || nl.contains("vulkan runtime")
        || nl.contains("openal")
        || nl.contains("physx system software")
}

fn check_program_protection(
    name: &str,
    install_loc: Option<&str>,
    registry_key: &str,
) -> (bool, Option<String>) {
    let nl = name.to_ascii_lowercase();
    let rkl = registry_key.to_ascii_lowercase();
    let loc_l = install_loc.unwrap_or("").to_ascii_lowercase();
    if nl.contains("priexo cleaner") || rkl.contains("priexo") || loc_l.contains("priexo") {
        return (
            true,
            Some("Protected: Currently running Priexo Cleaner application.".to_string()),
        );
    }
    if nl.contains("webview2 runtime") || nl == "microsoft edgewebview" {
        return (
            true,
            Some("Protected: Required by Priexo Cleaner UI and Windows WebView2 apps.".to_string()),
        );
    }
    (false, None)
}

fn check_broken_uninstaller(uninstall_str: Option<&str>, quiet_str: Option<&str>) -> bool {
    let candidate = quiet_str.or(uninstall_str);
    let Some(cmd) = candidate else {
        return true;
    };
    if extract_msi_guid(cmd).is_some() {
        return false;
    }
    let Some((exe, _)) = parse_command_line(cmd) else {
        return true;
    };
    let exel = exe.to_ascii_lowercase();
    if exel == "msiexec"
        || exel == "msiexec.exe"
        || exel == "rundll32"
        || exel == "rundll32.exe"
        || exel == "cmd"
        || exel == "cmd.exe"
        || exel.ends_with(r"\system32\msiexec.exe")
        || exel.ends_with(r"\syswow64\msiexec.exe")
    {
        return false;
    }
    let p = Path::new(&exe);
    if p.is_absolute() && is_fixed_mounted_drive(p) {
        return !cleaner::file_exists_backup(p);
    }
    false
}

/// Feature 1 Scan: enumerates installed desktop programs from HKLM (64/32) & HKCU (64/32) Uninstall keys.
pub fn scan_programs() -> ProgramScanResult {
    let t0 = Instant::now();
    cleaner::enable_cleanup_privileges();
    let procs = read_running_processes_map();
    let usage = collect_usage_timestamps();
    let self_pid = std::process::id();

    let roots: [(&str, &str, HKEY, u32); 4] = [
        ("HKLM64", "64-bit", HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
        ("HKLM32", "32-bit", HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY),
        ("HKCU64", "64-bit", HKEY_CURRENT_USER, KEY_WOW64_64KEY),
        ("HKCU32", "32-bit", HKEY_CURRENT_USER, KEY_WOW64_32KEY),
    ];

    let mut programs = Vec::new();
    let mut seen_dedup = HashSet::new();

    for (hive_label, arch_label, hkey, wow_flag) in roots {
        let Ok(uninstall_root) = RegKey::predef(hkey).open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
            KEY_READ | wow_flag,
        ) else {
            continue;
        };

        for subkey_name in uninstall_root.enum_keys().filter_map(Result::ok) {
            let Ok(sub) = uninstall_root.open_subkey_with_flags(&subkey_name, KEY_READ | wow_flag)
            else {
                continue;
            };
            let Some(name) = read_reg_string(&sub, "DisplayName") else {
                continue;
            };
            if name.starts_with("KB") && name.len() <= 12 && read_reg_string(&sub, "ParentKeyName").is_some() {
                continue;
            }
            let dedup_key = format!("{}|{}", hive_label.trim_end_matches(|c: char| c.is_ascii_digit()), subkey_name.to_ascii_lowercase());
            if hive_label.starts_with("HKCU") && !seen_dedup.insert(dedup_key.clone()) {
                continue;
            }

            let version = read_reg_string(&sub, "DisplayVersion").unwrap_or_default();
            let publisher = read_reg_string(&sub, "Publisher").unwrap_or_default();
            let (install_date, install_age_days) =
                parse_install_date(read_reg_string(&sub, "InstallDate").as_deref());
            let uninstall_string = read_reg_string(&sub, "UninstallString");
            let quiet_uninstall_string = read_reg_string(&sub, "QuietUninstallString");
            let display_icon = read_reg_string(&sub, "DisplayIcon");
            let mut install_location = read_reg_string(&sub, "InstallLocation")
                .map(|s| expand_env_vars(&s).trim_matches('"').trim().to_string())
                .filter(|s| !s.is_empty());

            if install_location.is_none() {
                if let Some(icon_exe) = display_icon
                    .as_deref()
                    .and_then(extract_exe_from_display_icon)
                {
                    if let Some(parent) = icon_exe.parent() {
                        if is_specific_app_location(parent) && cleaner::dir_exists_backup(parent) {
                            install_location = Some(parent.to_string_lossy().to_string());
                        }
                    }
                }
            }
            if install_location.is_none() {
                if let Some((u_exe, _)) = uninstall_string.as_deref().and_then(parse_command_line) {
                    let up = Path::new(&u_exe);
                    if let Some(parent) = up.parent() {
                        if is_specific_app_location(parent) && cleaner::dir_exists_backup(parent) {
                            install_location = Some(parent.to_string_lossy().to_string());
                        }
                    }
                }
            }

            let reg_size_kb = read_reg_u32(&sub, "EstimatedSize").unwrap_or(0) as u64;
            let mut size_bytes = reg_size_kb.saturating_mul(1024);
            if size_bytes == 0 {
                if let Some(loc) = install_location.as_deref() {
                    let p = Path::new(loc);
                    if is_specific_app_location(p) {
                        size_bytes = bounded_dir_size(p, 2500);
                    }
                }
            }

            let sys_flag = read_reg_u32(&sub, "SystemComponent");
            let parent_key = read_reg_string(&sub, "ParentKeyName");
            let release_type = read_reg_string(&sub, "ReleaseType");
            let is_windows_installer = read_reg_u32(&sub, "WindowsInstaller") == Some(1);
            let is_system_component = detect_system_component(
                &name,
                sys_flag,
                parent_key.as_deref(),
                release_type.as_deref(),
            );

            let hive_reg_prefix = if hive_label.starts_with("HKLM") {
                r"HKEY_LOCAL_MACHINE"
            } else {
                r"HKEY_CURRENT_USER"
            };
            let reg_full_key = format!(
                "{hive_label}\\{hive_reg_prefix}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{subkey_name}"
            );
            let registry_key = format!(
                "{hive_label}\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{subkey_name}"
            );

            let (is_protected, protected_reason) =
                check_program_protection(&name, install_location.as_deref(), &reg_full_key);
            let has_broken_uninstaller = check_broken_uninstaller(
                uninstall_string.as_deref(),
                quiet_uninstall_string.as_deref(),
            );

            // Detect running PIDs matching InstallLocation or icon executable
            let loc_norm = install_location
                .as_deref()
                .map(|l| safety::normalize_path_str(Path::new(l)))
                .filter(|l| is_specific_app_location(Path::new(l)));
            let icon_exe_norm = display_icon
                .as_deref()
                .and_then(extract_exe_from_display_icon)
                .map(|p| safety::normalize_path_str(&p));
            let running_pids: Vec<u32> = procs
                .iter()
                .filter(|(pid, pname, img)| {
                    if *pid == self_pid || img.is_empty() {
                        return false;
                    }
                    if matches!(
                        pname.as_str(),
                        "explorer.exe"
                            | "svchost.exe"
                            | "msedgewebview2.exe"
                            | "priexo-cleaner.exe"
                            | "cmd.exe"
                            | "powershell.exe"
                            | "msiexec.exe"
                    ) {
                        return false;
                    }
                    if let Some(ln) = &loc_norm {
                        if img.starts_with(&format!("{ln}\\")) {
                            return true;
                        }
                    }
                    if let Some(inorm) = &icon_exe_norm {
                        if img == inorm {
                            return true;
                        }
                    }
                    false
                })
                .map(|(pid, _, _)| *pid)
                .collect();

            // Estimate last used age from Prefetch matching icon exe or folder exe token
            let exe_token = display_icon
                .as_deref()
                .and_then(extract_exe_from_display_icon)
                .and_then(|p| p.file_name().map(|f| f.to_string_lossy().to_ascii_lowercase()));
            let last_used_days = exe_token.as_ref().and_then(|et| {
                usage
                    .iter()
                    .filter(|(pf_exe, _)| pf_exe == et)
                    .map(|(_, d)| *d)
                    .min()
            });

            programs.push(InstalledProgram {
                id: registry_key.clone(),
                name,
                version,
                publisher,
                install_date,
                install_age_days,
                last_used_days,
                size_bytes,
                install_location,
                uninstall_string,
                quiet_uninstall_string,
                display_icon,
                registry_key,
                hive: hive_label.to_string(),
                arch: arch_label.to_string(),
                is_windows_installer,
                is_system_component,
                is_protected,
                protected_reason,
                has_broken_uninstaller,
                running_pids,
            });
        }
    }

    programs.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    let total_size_bytes = programs
        .iter()
        .filter(|p| !p.is_system_component)
        .map(|p| p.size_bytes)
        .sum();
    let system_component_count = programs.iter().filter(|p| p.is_system_component).count();
    let total_count = programs.len();

    ProgramScanResult {
        programs,
        total_size_bytes,
        total_count,
        system_component_count,
        is_elevated: is_process_elevated(),
        scan_duration_ms: t0.elapsed().as_millis() as u64,
    }
}

/// Resolves Windows `@{Pkg?ms-resource://...}` localized strings via `shlwapi!SHLoadIndirectString`.
fn resolve_indirect_string(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.starts_with("@{") && !trimmed.starts_with('@') {
        return trimmed.to_string();
    }
    type FnShLoad = unsafe extern "system" fn(*const u16, *mut u16, u32, *mut c_void) -> i32;
    let lib_w = cleaner::to_wide("shlwapi.dll");
    let hmod = unsafe { LoadLibraryW(lib_w.as_ptr()) };
    if hmod.is_null() {
        return trimmed.to_string();
    }
    let resolved = unsafe {
        let proc = GetProcAddress(hmod, b"SHLoadIndirectString\0".as_ptr());
        if let Some(addr) = proc {
            let f: FnShLoad = std::mem::transmute(addr);
            let src = cleaner::to_wide(trimmed);
            let mut out = [0u16; 512];
            if f(src.as_ptr(), out.as_mut_ptr(), out.len() as u32, std::ptr::null_mut()) == 0 {
                let end = out.iter().position(|&c| c == 0).unwrap_or(out.len());
                let s = String::from_utf16_lossy(&out[..end]).trim().to_string();
                if !s.is_empty() && !s.starts_with("ms-resource:") {
                    Some(s)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    };
    if let Some(s) = resolved {
        return s;
    }
    trimmed.to_string()
}

fn friendly_appx_name_fallback(pkg_name: &str) -> String {
    let cleaned = pkg_name
        .trim_start_matches("Microsoft.")
        .trim_start_matches("Windows.")
        .trim_start_matches("AppUp.");
    if cleaned.is_empty() {
        pkg_name.to_string()
    } else {
        cleaned.replace('.', " ")
    }
}

fn clean_publisher_dn(raw_pub: &str) -> String {
    for part in raw_pub.split(',') {
        let t = part.trim();
        if let Some(val) = t.strip_prefix("CN=") {
            let v = val.trim_matches('"').trim();
            if v.eq_ignore_ascii_case("Microsoft Corporation")
                || v.eq_ignore_ascii_case("Microsoft Windows")
            {
                return v.to_string();
            }
            if !v.is_empty() && !v.chars().all(|c| c.is_ascii_hexdigit() || c == '-') {
                return v.to_string();
            }
        }
    }
    raw_pub.to_string()
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let s = xml.find(&open)? + open.len();
    let e = xml[s..].find(&close)?;
    let val = xml[s..s + e].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct RawAppxRecord {
    name: Option<String>,
    package_full_name: Option<String>,
    package_family_name: Option<String>,
    version: Option<String>,
    publisher: Option<String>,
    architecture: Option<String>,
    install_location: Option<String>,
    non_removable: Option<bool>,
    is_framework: Option<bool>,
    is_resource_package: Option<bool>,
    signature_kind: Option<serde_json::Value>,
}

fn read_reg_appx_display_names() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(root) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
        r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages",
        KEY_READ,
    ) else {
        return map;
    };
    for key_name in root.enum_keys().filter_map(Result::ok) {
        if let Ok(sub) = root.open_subkey_with_flags(&key_name, KEY_READ) {
            if let Some(dn) = read_reg_string(&sub, "DisplayName") {
                let resolved = resolve_indirect_string(&dn);
                if !resolved.starts_with("@{") && !resolved.starts_with("ms-resource:") {
                    map.insert(key_name.to_ascii_lowercase(), resolved);
                }
            }
        }
    }
    map
}

fn is_protected_appx(rec: &RawAppxRecord) -> (bool, Option<String>) {
    if rec.non_removable.unwrap_or(false) {
        return (
            true,
            Some("Protected Windows system component (NonRemovable).".to_string()),
        );
    }
    if rec.is_framework.unwrap_or(false) {
        return (
            true,
            Some("Shared Windows runtime framework used by multiple apps.".to_string()),
        );
    }
    if rec.is_resource_package.unwrap_or(false) {
        return (
            true,
            Some("Windows language/resource dependency package.".to_string()),
        );
    }
    let sig = rec
        .signature_kind
        .as_ref()
        .map(|v| match v {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Number(n) => {
                if n.as_u64() == Some(4) {
                    "System".to_string()
                } else {
                    n.to_string()
                }
            }
            _ => String::new(),
        })
        .unwrap_or_default();
    if sig.eq_ignore_ascii_case("System") {
        return (
            true,
            Some("Core Windows system package.".to_string()),
        );
    }
    let nl = rec.name.as_deref().unwrap_or("").to_ascii_lowercase();
    if PROTECTED_APPX_PREFIXES.iter().any(|p| nl.starts_with(p)) {
        return (
            true,
            Some("Protected Windows Store / Shell / WebView2 dependency.".to_string()),
        );
    }
    (false, None)
}

/// Feature 3 Scan: discovers installed Microsoft Store / UWP Windows Apps via `Get-AppxPackage`
/// enriched with registry localized DisplayName / `SHLoadIndirectString` / `AppxManifest.xml`.
pub fn scan_windows_apps() -> WindowsAppScanResult {
    let t0 = Instant::now();
    let reg_names = read_reg_appx_display_names();

    let ps_cmd = "$ProgressPreference='SilentlyContinue'; $pkgs = @(Get-AppxPackage | Select-Object Name,PackageFullName,PackageFamilyName,@{N='Version';E={$_.Version.ToString()}},Publisher,@{N='Architecture';E={$_.Architecture.ToString()}},InstallLocation,NonRemovable,IsFramework,IsResourcePackage,@{N='SignatureKind';E={$_.SignatureKind.ToString()}}); $pkgs | ConvertTo-Json -Compress";
    let output = cleaner::run_hidden_command(
        "powershell.exe",
        &["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
    );

    let mut raw_records: Vec<RawAppxRecord> = Vec::new();
    if let Ok(out) = output {
        let stdout = String::from_utf8_lossy(&out.stdout);
        let trimmed = stdout.trim();
        if trimmed.starts_with('[') {
            if let Ok(v) = serde_json::from_str::<Vec<RawAppxRecord>>(trimmed) {
                raw_records = v;
            }
        } else if trimmed.starts_with('{') {
            if let Ok(single) = serde_json::from_str::<RawAppxRecord>(trimmed) {
                raw_records.push(single);
            }
        }
    }

    let local_packages = dirs::data_local_dir().map(|d| d.join("Packages"));
    let mut apps = Vec::new();

    for rec in raw_records {
        let Some(full_name) = rec.package_full_name.clone().filter(|s| !s.is_empty()) else {
            continue;
        };
        let pkg_name = rec.name.clone().unwrap_or_else(|| full_name.clone());
        let family_name = rec.package_family_name.clone().unwrap_or_default();
        let (is_protected, protected_reason) = is_protected_appx(&rec);

        let mut display_name = reg_names.get(&full_name.to_ascii_lowercase()).cloned();
        let mut pub_display: Option<String> = None;

        if display_name.is_none() {
            if let Some(loc) = rec.install_location.as_deref() {
                let manifest = Path::new(loc).join("AppxManifest.xml");
                if let Ok(xml) = std::fs::read_to_string(&manifest) {
                    if let Some(dn) = extract_xml_tag(&xml, "DisplayName") {
                        let res = if dn.starts_with("ms-resource:") {
                            resolve_indirect_string(&format!("@{{{full_name}?{dn}}}"))
                        } else {
                            dn
                        };
                        if !res.starts_with("ms-resource:") && !res.starts_with("@{") {
                            display_name = Some(res);
                        }
                    }
                    pub_display = extract_xml_tag(&xml, "PublisherDisplayName");
                }
            }
        }

        let name = display_name.unwrap_or_else(|| friendly_appx_name_fallback(&pkg_name));
        let publisher = pub_display
            .filter(|s| !s.starts_with("ms-resource:"))
            .unwrap_or_else(|| clean_publisher_dn(rec.publisher.as_deref().unwrap_or("")));

        let is_ms = publisher.to_ascii_lowercase().contains("microsoft")
            || family_name.to_ascii_lowercase().ends_with("_8wekyb3d8bbwe")
            || family_name.to_ascii_lowercase().ends_with("_cw5n1h2txyewy")
            || pkg_name.starts_with("Microsoft.")
            || pkg_name.starts_with("Windows.");
        let category = if is_ms { "microsoft" } else { "third_party" }.to_string();

        let app_data_path = local_packages
            .as_ref()
            .map(|p| p.join(&family_name))
            .filter(|p| cleaner::dir_exists_backup(p))
            .map(|p| p.to_string_lossy().to_string());

        let mut size_bytes = 0u64;
        if let Some(ad) = app_data_path.as_deref() {
            size_bytes = size_bytes.saturating_add(bounded_dir_size(Path::new(ad), 1200));
        }
        if !rec.is_framework.unwrap_or(false) && !rec.is_resource_package.unwrap_or(false) {
            if let Some(loc) = rec.install_location.as_deref() {
                size_bytes = size_bytes.saturating_add(bounded_dir_size(Path::new(loc), 800));
            }
        }

        let sig_str = rec
            .signature_kind
            .as_ref()
            .and_then(|v| v.as_str())
            .unwrap_or("Store")
            .to_string();

        apps.push(WindowsAppEntry {
            id: full_name.clone(),
            name,
            package_name: pkg_name,
            package_full_name: full_name,
            package_family_name: family_name,
            publisher,
            version: rec.version.unwrap_or_default(),
            architecture: rec.architecture.unwrap_or_else(|| "neutral".to_string()),
            category,
            install_location: rec.install_location,
            app_data_path,
            size_bytes,
            non_removable: rec.non_removable.unwrap_or(false),
            is_framework: rec.is_framework.unwrap_or(false),
            is_resource_package: rec.is_resource_package.unwrap_or(false),
            signature_kind: sig_str,
            is_protected,
            protected_reason,
        });
    }

    apps.sort_by(|a, b| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()));
    let framework_count = apps
        .iter()
        .filter(|a| a.is_framework || a.is_resource_package)
        .count();
    let microsoft_count = apps
        .iter()
        .filter(|a| !a.is_framework && !a.is_resource_package && a.category == "microsoft")
        .count();
    let third_party_count = apps
        .iter()
        .filter(|a| !a.is_framework && !a.is_resource_package && a.category == "third_party")
        .count();
    let total_size_bytes = apps
        .iter()
        .filter(|a| !a.is_framework && !a.is_resource_package)
        .map(|a| a.size_bytes)
        .sum();

    WindowsAppScanResult {
        apps,
        total_size_bytes,
        third_party_count,
        microsoft_count,
        framework_count,
        is_elevated: is_process_elevated(),
        scan_duration_ms: t0.elapsed().as_millis() as u64,
    }
}

fn terminate_pids(pids: &[u32]) -> Vec<u32> {
    let mut closed = Vec::new();
    let self_pid = std::process::id();
    for &pid in pids {
        if pid <= 4 || pid == self_pid {
            continue;
        }
        let h = unsafe { OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid) };
        if h.is_null() {
            continue;
        }
        if unsafe { TerminateProcess(h, 1) } != 0 {
            let _ = unsafe { WaitForSingleObject(h, 2000) };
            closed.push(pid);
        }
        unsafe { CloseHandle(h) };
    }
    closed
}

fn run_process_with_elevation_fallback(exe: &str, args: &[&str], hidden: bool) -> Result<i32, String> {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new(exe);
    cmd.args(args);
    if hidden {
        cmd.creation_flags(CREATE_NO_WINDOW);
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::null());
    }
    match cmd.spawn() {
        Ok(mut child) => {
            let deadline = Instant::now() + Duration::from_secs(300);
            loop {
                match child.try_wait() {
                    Ok(Some(st)) => return Ok(st.code().unwrap_or(0)),
                    Ok(None) => {
                        if Instant::now() >= deadline {
                            return Err(format!("Uninstaller `{exe}` timed out after 5 minutes."));
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                    Err(e) => return Err(format!("Failed waiting on `{exe}`: {e}")),
                }
            }
        }
        Err(e) if e.raw_os_error() == Some(740) => {
            // ERROR_ELEVATION_REQUIRED: elevate installer via ShellExecuteExW("runas")
            let verb = cleaner::to_wide("runas");
            let file = cleaner::to_wide(exe);
            let joined = args
                .iter()
                .map(|a| {
                    if a.contains(' ') && !a.starts_with('"') {
                        format!("\"{a}\"")
                    } else {
                        (*a).to_string()
                    }
                })
                .collect::<Vec<_>>()
                .join(" ");
            let params = cleaner::to_wide(&joined);
            let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
            sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.lpVerb = verb.as_ptr();
            sei.lpFile = file.as_ptr();
            sei.lpParameters = if joined.is_empty() {
                std::ptr::null()
            } else {
                params.as_ptr()
            };
            sei.nShow = if hidden { 0 } else { 1 };
            let ok = unsafe { ShellExecuteExW(&mut sei) };
            if ok == 0 || sei.hProcess.is_null() {
                return Err("Administrator approval for the uninstaller was cancelled.".to_string());
            }
            let wait = unsafe { WaitForSingleObject(sei.hProcess, 300_000) };
            unsafe { CloseHandle(sei.hProcess) };
            if wait == WAIT_TIMEOUT {
                Err("Elevated uninstaller timed out.".to_string())
            } else {
                Ok(0)
            }
        }
        Err(e) => Err(format!("Could not launch uninstaller `{exe}`: {e}")),
    }
}

fn is_msi_success_code(code: i32) -> (bool, bool) {
    match code {
        0 => (true, false),
        3010 | 1641 => (true, true),
        _ => (false, false),
    }
}

fn execute_program_uninstaller(
    prog: &InstalledProgram,
    prefer_silent: bool,
) -> (bool, bool, String) {
    // Prefer QuietUninstallString when silent mode requested
    if prefer_silent {
        if let Some(q) = prog.quiet_uninstall_string.as_deref() {
            if let Some((exe, args)) = parse_command_line(q) {
                let refs: Vec<&str> = args.iter().map(String::as_str).collect();
                if let Ok(code) = run_process_with_elevation_fallback(&exe, &refs, true) {
                    let (ok, reboot) = is_msi_success_code(code);
                    if ok {
                        return (true, reboot, format!("Silent uninstaller succeeded (exit {code})."));
                    }
                }
            }
        }
    }

    let raw = prog
        .uninstall_string
        .as_deref()
        .or(prog.quiet_uninstall_string.as_deref());
    let Some(cmd_raw) = raw else {
        return (false, false, "No uninstaller command registered.".to_string());
    };

    if let Some(guid) = extract_msi_guid(cmd_raw) {
        if prefer_silent {
            if let Ok(code) = run_process_with_elevation_fallback(
                "msiexec.exe",
                &["/X", &guid, "/qn", "/norestart"],
                true,
            ) {
                let (ok, reboot) = is_msi_success_code(code);
                if ok {
                    return (true, reboot, format!("Windows Installer /X {guid} completed (exit {code})."));
                }
            }
        }
        // Interactive fallback for MSI requiring UI
        match run_process_with_elevation_fallback("msiexec.exe", &["/X", &guid], false) {
            Ok(code) => {
                let (ok, reboot) = is_msi_success_code(code);
                return (
                    ok,
                    reboot,
                    if ok {
                        format!("Windows Installer /X {guid} completed (exit {code}).")
                    } else {
                        format!("Windows Installer exited with code {code}.")
                    },
                );
            }
            Err(e) => return (false, false, e),
        }
    }

    let Some((exe, args)) = parse_command_line(cmd_raw) else {
        return (false, false, "Could not parse uninstaller command.".to_string());
    };

    // Detect Inno Setup (`unins000.exe` / `{...}_is1`) silent invocation when silent requested
    let exe_lower = exe.to_ascii_lowercase();
    let is_inno = exe_lower.contains("unins00") || prog.registry_key.to_ascii_lowercase().ends_with("_is1");
    if prefer_silent && is_inno {
        let mut sargs = args.clone();
        if !sargs.iter().any(|a| a.eq_ignore_ascii_case("/SILENT") || a.eq_ignore_ascii_case("/VERYSILENT")) {
            sargs.push("/SILENT".to_string());
            sargs.push("/NORESTART".to_string());
        }
        let refs: Vec<&str> = sargs.iter().map(String::as_str).collect();
        if let Ok(code) = run_process_with_elevation_fallback(&exe, &refs, true) {
            let (ok, reboot) = is_msi_success_code(code);
            if ok {
                return (true, reboot, format!("Uninstaller completed cleanly (exit {code})."));
            }
        }
    }

    // Standard uninstaller launch (visible so interactive wizards never hang)
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    match run_process_with_elevation_fallback(&exe, &refs, false) {
        Ok(code) => {
            let (ok, reboot) = is_msi_success_code(code);
            (
                ok,
                reboot,
                if ok {
                    format!("Uninstaller finished cleanly (exit {code}).")
                } else {
                    format!("Uninstaller exited with status {code}.")
                },
            )
        }
        Err(e) => (false, false, e),
    }
}

/// Parses binary MS-SHLLINK `.lnk` target local path in pure safe Rust.
pub fn parse_lnk_target_path(path: &Path) -> Option<String> {
    let data = std::fs::read(path).ok()?;
    if data.len() < 76 {
        return None;
    }
    let hdr_size = u32::from_le_bytes(data[0..4].try_into().ok()?);
    if hdr_size != 76 {
        return None;
    }
    let flags = u32::from_le_bytes(data[20..24].try_into().ok()?);
    let has_idlist = (flags & 0x01) != 0;
    let has_link_info = (flags & 0x02) != 0;
    let is_unicode = (flags & 0x80) != 0;

    let mut off = 76usize;
    if has_idlist {
        if off + 2 > data.len() {
            return None;
        }
        let id_sz = u16::from_le_bytes(data[off..off + 2].try_into().ok()?) as usize;
        off = off.saturating_add(2 + id_sz);
    }

    if has_link_info && off + 28 <= data.len() {
        let li_size = u32::from_le_bytes(data[off..off + 4].try_into().ok()?) as usize;
        let li_hdr_size = u32::from_le_bytes(data[off + 4..off + 8].try_into().ok()?) as usize;
        let li_flags = u32::from_le_bytes(data[off + 8..off + 12].try_into().ok()?);
        if (li_flags & 0x01) != 0 && off + li_size <= data.len() {
            if li_hdr_size >= 0x24 && off + 36 <= data.len() {
                let unicode_off = u32::from_le_bytes(data[off + 28..off + 32].try_into().ok()?) as usize;
                if unicode_off > 0 && off + unicode_off < off + li_size {
                    let s = read_utf16_nul(&data[off + unicode_off..off + li_size]);
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
            let local_off = u32::from_le_bytes(data[off + 16..off + 20].try_into().ok()?) as usize;
            if local_off > 0 && off + local_off < off + li_size {
                let s = read_ansi_nul(&data[off + local_off..off + li_size]);
                if !s.is_empty() {
                    return Some(s);
                }
            }
        }
        off = off.saturating_add(li_size);
    }

    // Fallback: inspect StringData (`HasWorkingDir` / `HasRelativePath`) if no LinkInfo
    let _ = is_unicode;
    let _ = off;
    None
}

fn read_ansi_nul(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).trim().to_string()
}

fn read_utf16_nul(slice: &[u8]) -> String {
    let mut u16s = Vec::new();
    for chunk in slice.chunks_exact(2) {
        let v = u16::from_le_bytes([chunk[0], chunk[1]]);
        if v == 0 {
            break;
        }
        u16s.push(v);
    }
    String::from_utf16_lossy(&u16s).trim().to_string()
}

fn registry_hive_view(prefix_or_root: &str) -> Option<(HKEY, u32, &str)> {
    let s = prefix_or_root.trim();
    if let Some(rest) = s.strip_prefix(r"HKLM64\") {
        return Some((HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, rest));
    }
    if let Some(rest) = s.strip_prefix(r"HKLM32\") {
        return Some((HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, rest));
    }
    if let Some(rest) = s.strip_prefix(r"HKCU64\") {
        return Some((HKEY_CURRENT_USER, KEY_WOW64_64KEY, rest));
    }
    if let Some(rest) = s.strip_prefix(r"HKCU32\") {
        return Some((HKEY_CURRENT_USER, KEY_WOW64_32KEY, rest));
    }
    if let Some(rest) = s.strip_prefix(r"HKEY_LOCAL_MACHINE\").or_else(|| s.strip_prefix(r"HKLM\")) {
        return Some((HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, rest));
    }
    if let Some(rest) = s.strip_prefix(r"HKEY_CURRENT_USER\").or_else(|| s.strip_prefix(r"HKCU\")) {
        return Some((HKEY_CURRENT_USER, KEY_WOW64_64KEY, rest));
    }
    if let Some(rest) = s.strip_prefix(r"HKEY_CLASSES_ROOT\").or_else(|| s.strip_prefix(r"HKCR\")) {
        return Some((HKEY_CLASSES_ROOT, 0, rest));
    }
    if let Some(rest) = s.strip_prefix(r"HKEY_USERS\").or_else(|| s.strip_prefix(r"HKU\")) {
        return Some((HKEY_USERS, 0, rest));
    }
    None
}

fn registry_subkey_exists(target: &str) -> bool {
    let key_part = target.split('|').next().unwrap_or(target);
    let Some((hive, wow, sub)) = registry_hive_view(key_part) else {
        return false;
    };
    RegKey::predef(hive)
        .open_subkey_with_flags(sub, KEY_READ | wow)
        .is_ok()
}

fn delete_registry_target(target: &str) -> Result<(), String> {
    if !is_safe_uninstall_reg_target(target) {
        return Err(format!("Blocked unsafe registry target: {target}"));
    }
    if let Some((key_part, val_name)) = target.split_once('|') {
        let Some((hive, wow, sub)) = registry_hive_view(key_part.trim()) else {
            return Err(format!("Unsupported registry root: {key_part}"));
        };
        let key = RegKey::predef(hive)
            .open_subkey_with_flags(sub, KEY_WRITE | wow)
            .map_err(|e| format!("Cannot open `{target}`: {e}"))?;
        match key.delete_value(val_name.trim()) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Failed removing value `{val_name}`: {e}")),
        }
    } else {
        let Some((hive, wow, sub)) = registry_hive_view(target.trim()) else {
            return Err(format!("Unsupported registry root: {target}"));
        };
        let Some((parent, leaf)) = sub.rsplit_once('\\') else {
            return Err(format!("Refusing top-level key deletion: {target}"));
        };
        let parent_key = RegKey::predef(hive)
            .open_subkey_with_flags(parent, KEY_WRITE | wow)
            .map_err(|e| format!("Cannot open parent `{parent}`: {e}"))?;
        match parent_key.delete_subkey_all(leaf) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("Failed deleting key `{target}`: {e}")),
        }
    }
}

fn schedule_delete_on_reboot(path: &Path) -> bool {
    let wide = cleaner::to_wide(&path.to_string_lossy());
    unsafe { MoveFileExW(wide.as_ptr(), std::ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) != 0 }
}

fn delete_fs_target_with_reboot_fallback(path: &Path) -> (bool, u64, bool, Option<String>) {
    if !is_safe_uninstall_fs_target(path) {
        return (
            false,
            0,
            false,
            Some(format!("Protected safety boundary prevented deleting {}", path.display())),
        );
    }
    cleaner::enable_cleanup_privileges();
    if cleaner::file_exists_backup(path) {
        match cleaner::force_remove_file(path) {
            Ok(sz) => return (true, sz, false, None),
            Err(e) => {
                if schedule_delete_on_reboot(path) {
                    return (true, 0, true, None);
                }
                return (false, 0, false, Some(format!("{}: {e}", path.display())));
            }
        }
    }
    if !cleaner::dir_exists_backup(path) {
        return (true, 0, false, None);
    }

    let mut files = Vec::new();
    let mut dirs = Vec::new();
    for entry in WalkDir::new(path).follow_links(false).into_iter().filter_map(Result::ok) {
        let ep = entry.path().to_path_buf();
        if entry.file_type().is_dir() {
            dirs.push(ep);
        } else {
            files.push(ep);
        }
    }

    let mut freed = 0u64;
    let mut reboot = false;
    let mut first_err: Option<String> = None;

    for f in files {
        match cleaner::force_remove_file(&f) {
            Ok(sz) => freed = freed.saturating_add(sz),
            Err(e) => {
                if schedule_delete_on_reboot(&f) {
                    reboot = true;
                } else if first_err.is_none() {
                    first_err = Some(format!("{}: {e}", f.display()));
                }
            }
        }
    }

    dirs.sort_by(|a, b| b.components().count().cmp(&a.components().count()));
    for d in dirs {
        if cleaner::remove_empty_dir_backup(&d).is_err() && cleaner::dir_exists_backup(&d) {
            if schedule_delete_on_reboot(&d) {
                reboot = true;
            }
        }
    }

    let gone = !cleaner::dir_exists_backup(path);
    (gone || reboot, freed, reboot, first_err)
}

fn collect_shortcut_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(appdata) = std::env::var("APPDATA") {
        dirs.push(Path::new(&appdata).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Ok(pd) = std::env::var("ProgramData") {
        dirs.push(Path::new(&pd).join(r"Microsoft\Windows\Start Menu\Programs"));
    }
    if let Ok(up) = std::env::var("USERPROFILE") {
        dirs.push(Path::new(&up).join("Desktop"));
    }
    dirs.push(PathBuf::from(r"C:\Users\Public\Desktop"));
    dirs
}

fn tokens_match_program(folder_name: &str, prog_name: &str, other_names: &HashSet<String>) -> bool {
    let ft = sanitize_token(folder_name);
    let base = sanitize_token(&strip_version_and_arch(prog_name));
    let full = sanitize_token(prog_name);
    if ft.len() < 4 || SHARED_VENDOR_FOLDERS.contains(&folder_name.to_ascii_lowercase().as_str()) {
        return false;
    }
    let matched = (base.len() >= 4 && ft == base) || (full.len() >= 4 && ft == full);
    if !matched {
        return false;
    }
    !other_names.contains(&ft)
}

/// Powerful Scan: discovers remaining files, folders, shortcuts, registry keys/values,
/// firewall rules, prefetch files, and orphaned services after a program uninstall.
fn powerful_scan_for_program(
    prog: &InstalledProgram,
    other_installed_names: &HashSet<String>,
    other_locations: &HashSet<String>,
) -> Vec<LeftoverItem> {
    let mut items = Vec::new();
    let mut seen_paths = HashSet::new();
    let mut next_id = 0usize;

    let mut push_item = |kind: &str, path: String, detail: String, size_bytes: u64| {
        let key = format!("{kind}|{}", path.to_ascii_lowercase());
        if seen_paths.insert(key) {
            next_id += 1;
            items.push(LeftoverItem {
                id: format!("lo_{next_id}"),
                kind: kind.to_string(),
                path,
                detail,
                size_bytes,
                program_name: prog.name.clone(),
                selected: true,
            });
        }
    };

    // 1. Uninstall registry key itself if still remaining
    if registry_subkey_exists(&prog.registry_key) && is_safe_uninstall_reg_target(&prog.registry_key) {
        push_item(
            "registry_key",
            prog.registry_key.clone(),
            "Remaining Uninstall registry entry".to_string(),
            0,
        );
    }

    // 2. Original InstallLocation directory if specific and not claimed by another installed program
    let loc_norm = prog
        .install_location
        .as_deref()
        .map(|l| safety::normalize_path_str(Path::new(l)))
        .filter(|l| is_specific_app_location(Path::new(l)));
    if let Some(loc_l) = &loc_norm {
        if !other_locations.contains(loc_l) {
            let p = Path::new(prog.install_location.as_deref().unwrap());
            if cleaner::dir_exists_backup(p) && is_safe_uninstall_fs_target(p) {
                let sz = bounded_dir_size(p, 4000);
                push_item(
                    "directory",
                    p.to_string_lossy().to_string(),
                    "Remaining installation folder".to_string(),
                    sz,
                );
            }
        }
    }

    // 3. Matching AppData / LocalAppData / ProgramData folders
    let app_bases = [
        dirs::config_dir(),
        dirs::data_local_dir(),
        Some(PathBuf::from(r"C:\ProgramData")),
    ];
    for base in app_bases.into_iter().flatten() {
        if let Ok(rd) = std::fs::read_dir(&base) {
            for ent in rd.flatten() {
                if !ent.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                    continue;
                }
                let fname = ent.file_name().to_string_lossy().to_string();
                let ep = ent.path();
                if tokens_match_program(&fname, &prog.name, other_installed_names)
                    && is_safe_uninstall_fs_target(&ep)
                {
                    let sz = bounded_dir_size(&ep, 2000);
                    push_item(
                        "directory",
                        ep.to_string_lossy().to_string(),
                        format!("Application data folder in {}", base.display()),
                        sz,
                    );
                }
            }
        }
    }

    // 4. Start Menu & Desktop `.lnk` shortcuts pointing into removed/target InstallLocation
    if let Some(loc_l) = &loc_norm {
        for sc_dir in collect_shortcut_dirs() {
            if !cleaner::dir_exists_backup(&sc_dir) {
                continue;
            }
            for ent in WalkDir::new(&sc_dir).max_depth(3).into_iter().filter_map(Result::ok) {
                let ep = ent.path();
                if !ep.is_file() {
                    continue;
                }
                let ext = ep
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|e| e.to_ascii_lowercase())
                    .unwrap_or_default();
                if ext != "lnk" {
                    continue;
                }
                if let Some(target) = parse_lnk_target_path(ep) {
                    let tl = target.replace('/', "\\").to_ascii_lowercase();
                    if tl.starts_with(&format!("{loc_l}\\")) || tl == *loc_l {
                        if is_safe_uninstall_fs_target(ep) {
                            let sz = cleaner::file_size_backup(ep);
                            push_item(
                                "shortcut",
                                ep.to_string_lossy().to_string(),
                                format!("Orphaned shortcut -> {target}"),
                                sz,
                            );
                        }
                    }
                }
            }
        }
    }

    // 5. Prefetch traces matching icon exe
    let icon_exe_path = prog
        .display_icon
        .as_deref()
        .and_then(extract_exe_from_display_icon);
    if let Some(exe_name) = icon_exe_path
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().to_ascii_uppercase())
    {
        let pf_dir = Path::new(r"C:\Windows\Prefetch");
        if cleaner::dir_exists_backup(pf_dir) {
            let prefix = format!("{exe_name}-");
            if let Ok(rd) = std::fs::read_dir(pf_dir) {
                for ent in rd.flatten() {
                    let fn_up = ent.file_name().to_string_lossy().to_ascii_uppercase();
                    if fn_up.starts_with(&prefix) && fn_up.ends_with(".PF") {
                        let ep = ent.path();
                        let sz = cleaner::file_size_backup(&ep);
                        push_item(
                            "file",
                            ep.to_string_lossy().to_string(),
                            "Windows Prefetch cache entry".to_string(),
                            sz,
                        );
                    }
                }
            }
        }
    }

    // 6. Registry Software leaf keys (HKCU\Software\<App> & HKLM\SOFTWARE\<App>)
    let base_prog = strip_version_and_arch(&prog.name);
    let clean_base = sanitize_token(&base_prog);
    if clean_base.len() >= 4 && !other_installed_names.contains(&clean_base) {
        for (prefix, hive, wow) in [
            ("HKCU64", HKEY_CURRENT_USER, KEY_WOW64_64KEY),
            ("HKLM64", HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY),
            ("HKLM32", HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY),
        ] {
            if let Ok(sw) = RegKey::predef(hive).open_subkey_with_flags("Software", KEY_READ | wow)
            {
                for kname in sw.enum_keys().filter_map(Result::ok) {
                    if tokens_match_program(&kname, &prog.name, other_installed_names) {
                        let reg_t = format!("{prefix}\\Software\\{kname}");
                        if is_safe_uninstall_reg_target(&reg_t) {
                            push_item(
                                "registry_key",
                                reg_t,
                                "Leftover application Software registry key".to_string(),
                                0,
                            );
                        }
                    }
                }
            }
        }
    }

    // 7. Value-level leftover references (`AppCompatFlags\Store`, `MuiCache`, `FeatureUsage\AppSwitched`, `Run`, `FirewallRules`)
    if let Some(loc_l) = &loc_norm {
        scan_reg_values_matching_prefix(
            "HKCU",
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
            loc_l,
            true,
            |full_val| push_item("registry_value", full_val, "AppCompat store entry".to_string(), 0),
        );
        scan_reg_values_matching_prefix(
            "HKCU",
            HKEY_CURRENT_USER,
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
            loc_l,
            true,
            |full_val| push_item("registry_value", full_val, "MuiCache entry".to_string(), 0),
        );
        scan_reg_values_matching_prefix(
            "HKCU",
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched",
            loc_l,
            true,
            |full_val| push_item("registry_value", full_val, "Explorer FeatureUsage entry".to_string(), 0),
        );
        scan_reg_values_matching_prefix(
            "HKCU",
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            loc_l,
            false,
            |full_val| push_item("registry_value", full_val, "Startup Run value".to_string(), 0),
        );
        scan_reg_values_matching_prefix(
            "HKLM64",
            HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            loc_l,
            false,
            |full_val| push_item("registry_value", full_val, "Machine Startup Run value".to_string(), 0),
        );
        scan_reg_values_matching_prefix(
            "HKLM64",
            HKEY_LOCAL_MACHINE,
            r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
            loc_l,
            false,
            |full_val| push_item("firewall", full_val, "Orphaned Windows Firewall rule".to_string(), 0),
        );
    }

    // 8. Third-party Windows Services pointing inside removed InstallLocation
    if let Some(loc_l) = &loc_norm {
        if let Ok(svcs) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Services",
            KEY_READ | KEY_WOW64_64KEY,
        ) {
            for svc_name in svcs.enum_keys().filter_map(Result::ok) {
                if let Ok(sk) = svcs.open_subkey_with_flags(&svc_name, KEY_READ | KEY_WOW64_64KEY) {
                    if let Some(img) = read_reg_string(&sk, "ImagePath") {
                        let imgl = expand_env_vars(&img).replace('/', "\\").to_ascii_lowercase();
                        if imgl.contains(loc_l) {
                            let target = format!(
                                "HKLM64\\SYSTEM\\CurrentControlSet\\Services\\{svc_name}"
                            );
                            if is_safe_uninstall_reg_target(&target) {
                                push_item(
                                    "service",
                                    target,
                                    format!("Orphaned service ({svc_name})"),
                                    0,
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    items
}

fn scan_reg_values_matching_prefix<F: FnMut(String)>(
    hive_label: &str,
    hkey: HKEY,
    subkey: &str,
    loc_lower: &str,
    match_name: bool,
    mut on_match: F,
) {
    let Ok(key) = RegKey::predef(hkey).open_subkey_with_flags(subkey, KEY_READ) else {
        return;
    };
    for (vname, vval) in key.enum_values().filter_map(Result::ok) {
        let matched = if match_name {
            vname.replace('/', "\\").to_ascii_lowercase().starts_with(&format!("{loc_lower}\\"))
                || vname.replace('/', "\\").to_ascii_lowercase().starts_with(loc_lower)
        } else {
            vval.to_string()
                .replace('/', "\\")
                .to_ascii_lowercase()
                .contains(loc_lower)
        };
        if matched {
            on_match(format!("{hive_label}\\{subkey}|{vname}"));
        }
    }
}

/// Powerful Scan for Windows Apps (matching `Log\Microsoft.BingNews.history`).
fn powerful_scan_for_appx(app: &WindowsAppEntry) -> Vec<LeftoverItem> {
    let mut items = Vec::new();
    let mut idx = 0usize;

    let mut push_item = |kind: &str, path: String, detail: String, size_bytes: u64| {
        idx += 1;
        items.push(LeftoverItem {
            id: format!("uwp_lo_{idx}"),
            kind: kind.to_string(),
            path,
            detail,
            size_bytes,
            program_name: app.name.clone(),
            selected: true,
        });
    };

    if let Some(ad) = app.app_data_path.as_deref() {
        let p = Path::new(ad);
        if cleaner::dir_exists_backup(p) && is_safe_uninstall_fs_target(p) {
            let sz = bounded_dir_size(p, 2000);
            push_item(
                "directory",
                p.to_string_lossy().to_string(),
                "Remaining UWP Package AppData folder".to_string(),
                sz,
            );
        }
    }

    if !app.package_family_name.is_empty() {
        let pfn = &app.package_family_name;
        for reg_sub in [
            format!(r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData\{pfn}"),
            format!(r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\PolicyCache\{pfn}"),
            format!(r"Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications\{pfn}"),
        ] {
            let full = format!("HKCU\\{reg_sub}");
            if registry_subkey_exists(&full) && is_safe_uninstall_reg_target(&full) {
                push_item(
                    "registry_key",
                    full,
                    "Leftover AppModel UWP registry state".to_string(),
                    0,
                );
            }
        }
    }

    if !app.package_full_name.is_empty() {
        if let Ok(mrt) = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(
            r"Software\Classes\Local Settings\MrtCache",
            KEY_READ,
        ) {
            let pfn_lower = app.package_full_name.to_ascii_lowercase();
            for kname in mrt.enum_keys().filter_map(Result::ok) {
                if kname.to_ascii_lowercase().contains(&pfn_lower) {
                    let full = format!(r"HKCU\Software\Classes\Local Settings\MrtCache\{kname}");
                    if is_safe_uninstall_reg_target(&full) {
                        push_item(
                            "registry_key",
                            full,
                            "Leftover MrtCache localization entry".to_string(),
                            0,
                        );
                    }
                }
            }
        }
    }

    items
}

fn delete_leftover_item(item: &LeftoverItem) -> (bool, u64, bool, Option<String>) {
    match item.kind.as_str() {
        "registry_key" | "registry_value" | "service" | "firewall" => {
            match delete_registry_target(&item.path) {
                Ok(()) => (true, 0, false, None),
                Err(e) => (false, 0, false, Some(e)),
            }
        }
        "task" => {
            let p = Path::new(&item.path);
            let name = p
                .to_string_lossy()
                .replace(r"C:\Windows\System32\Tasks", "");
            let _ = cleaner::run_hidden_command("schtasks.exe", &["/Delete", "/TN", &name, "/F"]);
            if cleaner::file_exists_backup(p) {
                delete_fs_target_with_reboot_fallback(p)
            } else {
                (true, 0, false, None)
            }
        }
        _ => delete_fs_target_with_reboot_fallback(Path::new(&item.path)),
    }
}

/// Cleans user-reviewed Powerful Scan leftover items (with auto-elevation worker when needed).
pub fn clean_leftovers(items: Vec<LeftoverItem>) -> CleanLeftoversResult {
    let needs_admin = !is_process_elevated()
        && items.iter().any(|i| {
            let pl = i.path.to_ascii_lowercase();
            pl.starts_with("hklm")
                || pl.starts_with("hkey_local_machine")
                || pl.starts_with(r"c:\program files")
                || pl.starts_with(r"c:\programdata")
                || pl.starts_with(r"c:\windows")
        });
    if needs_admin {
        if let Some(res) = cleaner::run_elevated_worker_job::<Vec<LeftoverItem>, CleanLeftoversResult>(
            "--worker-uninstall-leftovers",
            &items,
        ) {
            return res;
        }
    }
    clean_leftovers_direct(&items)
}

pub fn clean_leftovers_direct(items: &[LeftoverItem]) -> CleanLeftoversResult {
    let t0 = Instant::now();
    cleaner::enable_cleanup_privileges();
    let mut deleted_count = 0usize;
    let mut failed_count = 0usize;
    let mut freed_bytes = 0u64;
    let mut reboot_scheduled_count = 0usize;
    let mut requires_reboot = false;
    let mut errors = Vec::new();

    for item in items {
        let (ok, freed, reb, err) = delete_leftover_item(item);
        if ok {
            deleted_count += 1;
            freed_bytes = freed_bytes.saturating_add(freed);
            if reb {
                reboot_scheduled_count += 1;
                requires_reboot = true;
            }
        } else {
            failed_count += 1;
            if let Some(e) = err {
                errors.push(e);
            }
        }
    }

    CleanLeftoversResult {
        deleted_count,
        failed_count,
        freed_bytes,
        reboot_scheduled_count,
        requires_reboot,
        errors,
        duration_ms: t0.elapsed().as_millis() as u64,
    }
}

/// Feature 1 Execution: Uninstalls selected Desktop Programs cleanly, closes locks, runs Powerful Scan,
/// and either auto-cleans leftovers or returns them for review.
pub fn uninstall_programs_with_progress<F>(
    req: UninstallBatchRequest,
    mut on_progress: F,
) -> UninstallExecutionResult
where
    F: FnMut(UninstallProgressEvent),
{
    let t0 = Instant::now();
    cleaner::enable_cleanup_privileges();
    let scan = scan_programs();
    let total = req.ids.len().max(1);
    let mut outcomes = Vec::new();
    let mut pending_leftovers = Vec::new();
    let mut uninstalled_count = 0usize;
    let mut failed_count = 0usize;
    let mut leftovers_deleted = 0usize;
    let mut freed_bytes = 0u64;
    let mut reboot_scheduled_count = 0usize;
    let mut requires_reboot = false;
    let mut all_errors = Vec::new();

    for (idx, req_id) in req.ids.iter().enumerate() {
        let pct_base = ((idx * 100) / total) as u8;
        let Some(prog) = scan.programs.iter().find(|p| p.id == *req_id) else {
            failed_count += 1;
            outcomes.push(UninstallItemOutcome {
                id: req_id.clone(),
                name: req_id.clone(),
                uninstalled: false,
                used_force_remove: false,
                closed_pids: Vec::new(),
                leftovers: Vec::new(),
                leftovers_deleted: 0,
                leftover_bytes_freed: 0,
                reboot_scheduled_count: 0,
                requires_reboot: false,
                message: "Program entry no longer exists.".to_string(),
                errors: vec![format!("Program entry missing: {req_id}")],
            });
            continue;
        };

        if prog.is_protected {
            failed_count += 1;
            let msg = prog
                .protected_reason
                .clone()
                .unwrap_or_else(|| "Protected system/self entry.".to_string());
            all_errors.push(format!("{}: {msg}", prog.name));
            outcomes.push(UninstallItemOutcome {
                id: prog.id.clone(),
                name: prog.name.clone(),
                uninstalled: false,
                used_force_remove: false,
                closed_pids: Vec::new(),
                leftovers: Vec::new(),
                leftovers_deleted: 0,
                leftover_bytes_freed: 0,
                reboot_scheduled_count: 0,
                requires_reboot: false,
                message: msg.clone(),
                errors: vec![msg],
            });
            continue;
        }

        // Phase 1: close running processes
        let mut closed_pids = Vec::new();
        if req.close_running_processes && !prog.running_pids.is_empty() {
            on_progress(UninstallProgressEvent {
                phase: "closing_processes".to_string(),
                title: format!("Closing running processes for {}...", prog.name),
                detail: format!("Terminating {} active process(es) cleanly...", prog.running_pids.len()),
                current_item: Some(prog.name.clone()),
                completed_items: idx,
                total_items: req.ids.len(),
                percent: pct_base.saturating_add(5).min(95),
                freed_bytes,
                leftovers_found: pending_leftovers.len(),
            });
            closed_pids = terminate_pids(&prog.running_pids);
        }

        // Phase 2: Run standard/silent uninstaller OR Force Remove broken uninstaller
        on_progress(UninstallProgressEvent {
            phase: "uninstalling".to_string(),
            title: format!("Uninstalling {} ({}/{})...", prog.name, idx + 1, req.ids.len()),
            detail: if prog.has_broken_uninstaller && req.force_remove_broken {
                "Uninstaller executable missing — performing Force Remove...".to_string()
            } else {
                "Running program uninstaller routine...".to_string()
            },
            current_item: Some(prog.name.clone()),
            completed_items: idx,
            total_items: req.ids.len(),
            percent: pct_base.saturating_add(15).min(95),
            freed_bytes,
            leftovers_found: pending_leftovers.len(),
        });

        let mut used_force = false;
        let (uninstalled_ok, mut item_reboot, mut message) = if prog.has_broken_uninstaller && req.force_remove_broken {
            used_force = true;
            let _ = delete_registry_target(&prog.registry_key);
            (
                true,
                false,
                "Removed broken registry entry via Force Uninstall.".to_string(),
            )
        } else {
            let (ok, reb, msg) = execute_program_uninstaller(prog, req.prefer_silent);
            if !ok && req.force_remove_broken {
                used_force = true;
                let _ = delete_registry_target(&prog.registry_key);
                (
                    true,
                    reb,
                    format!("{msg} Forced cleanup of leftover files & registry keys."),
                )
            } else {
                (ok, reb, msg)
            }
        };

        if !uninstalled_ok {
            failed_count += 1;
            all_errors.push(format!("{}: {message}", prog.name));
            outcomes.push(UninstallItemOutcome {
                id: prog.id.clone(),
                name: prog.name.clone(),
                uninstalled: false,
                used_force_remove: used_force,
                closed_pids,
                leftovers: Vec::new(),
                leftovers_deleted: 0,
                leftover_bytes_freed: 0,
                reboot_scheduled_count: 0,
                requires_reboot: false,
                message,
                errors: Vec::new(),
            });
            continue;
        }

        uninstalled_count += 1;
        if item_reboot {
            requires_reboot = true;
        }

        // Phase 3: Powerful Scan for residual files, registry entries, shortcuts, tasks & services
        on_progress(UninstallProgressEvent {
            phase: "powerful_scan".to_string(),
            title: format!("Powerful Scan for {}...", prog.name),
            detail: "Scanning leftover files, folders, shortcuts, services, and registry keys...".to_string(),
            current_item: Some(prog.name.clone()),
            completed_items: idx,
            total_items: req.ids.len(),
            percent: pct_base.saturating_add(45).min(96),
            freed_bytes,
            leftovers_found: pending_leftovers.len(),
        });

        std::thread::sleep(Duration::from_millis(250));
        let other_names: HashSet<String> = scan
            .programs
            .iter()
            .filter(|p| p.id != prog.id && !req.ids.contains(&p.id))
            .map(|p| sanitize_token(&strip_version_and_arch(&p.name)))
            .filter(|s| s.len() >= 4)
            .collect();
        let other_locs: HashSet<String> = scan
            .programs
            .iter()
            .filter(|p| p.id != prog.id && !req.ids.contains(&p.id))
            .filter_map(|p| p.install_location.as_deref())
            .map(|l| safety::normalize_path_str(Path::new(l)))
            .collect();

        let leftovers = powerful_scan_for_program(prog, &other_names, &other_locs);
        let mut item_deleted = 0usize;
        let mut item_freed = 0u64;
        let mut item_reb_cnt = 0usize;
        let mut item_errs = Vec::new();

        if req.auto_clean_leftovers && !leftovers.is_empty() {
            on_progress(UninstallProgressEvent {
                phase: "cleaning_leftovers".to_string(),
                title: format!("Cleaning leftovers for {}...", prog.name),
                detail: format!("Removing {} residual file & registry item(s)...", leftovers.len()),
                current_item: Some(prog.name.clone()),
                completed_items: idx,
                total_items: req.ids.len(),
                percent: pct_base.saturating_add(70).min(98),
                freed_bytes,
                leftovers_found: leftovers.len(),
            });
            let clean_res = clean_leftovers(leftovers.clone());
            item_deleted = clean_res.deleted_count;
            item_freed = clean_res.freed_bytes;
            item_reb_cnt = clean_res.reboot_scheduled_count;
            if clean_res.requires_reboot {
                item_reboot = true;
                requires_reboot = true;
            }
            item_errs = clean_res.errors;
            leftovers_deleted += item_deleted;
            freed_bytes = freed_bytes.saturating_add(item_freed);
            reboot_scheduled_count += item_reb_cnt;
            message = format!(
                "{message} Cleaned {item_deleted} leftover item(s)."
            );
        } else {
            pending_leftovers.extend(leftovers.clone());
        }

        outcomes.push(UninstallItemOutcome {
            id: prog.id.clone(),
            name: prog.name.clone(),
            uninstalled: true,
            used_force_remove: used_force,
            closed_pids,
            leftovers,
            leftovers_deleted: item_deleted,
            leftover_bytes_freed: item_freed,
            reboot_scheduled_count: item_reb_cnt,
            requires_reboot: item_reboot,
            message,
            errors: item_errs,
        });
    }

    on_progress(UninstallProgressEvent {
        phase: "complete".to_string(),
        title: "Uninstallation Complete".to_string(),
        detail: format!(
            "Uninstalled {uninstalled_count} program(s), removed {leftovers_deleted} leftover(s)."
        ),
        current_item: None,
        completed_items: req.ids.len(),
        total_items: req.ids.len(),
        percent: 100,
        freed_bytes,
        leftovers_found: pending_leftovers.len(),
    });

    UninstallExecutionResult {
        items: outcomes,
        pending_leftovers,
        uninstalled_count,
        failed_count,
        leftovers_deleted,
        freed_bytes,
        reboot_scheduled_count,
        requires_reboot,
        duration_ms: t0.elapsed().as_millis() as u64,
        errors: all_errors,
    }
}

/// Feature 3 Execution: Uninstalls selected Windows Store / UWP Apps via `Remove-AppxPackage`
/// and runs UWP Powerful Scan to clean AppData Packages & AppModel registry leftovers.
pub fn uninstall_windows_apps_with_progress<F>(
    req: UninstallBatchRequest,
    mut on_progress: F,
) -> UninstallExecutionResult
where
    F: FnMut(UninstallProgressEvent),
{
    let t0 = Instant::now();
    cleaner::enable_cleanup_privileges();
    let scan = scan_windows_apps();
    let total = req.ids.len().max(1);
    let mut outcomes = Vec::new();
    let mut pending_leftovers = Vec::new();
    let mut uninstalled_count = 0usize;
    let mut failed_count = 0usize;
    let mut leftovers_deleted = 0usize;
    let mut freed_bytes = 0u64;
    let mut reboot_scheduled_count = 0usize;
    let mut requires_reboot = false;
    let mut all_errors = Vec::new();

    for (idx, req_id) in req.ids.iter().enumerate() {
        let pct_base = ((idx * 100) / total) as u8;
        let Some(app) = scan.apps.iter().find(|a| a.id == *req_id) else {
            failed_count += 1;
            outcomes.push(UninstallItemOutcome {
                id: req_id.clone(),
                name: req_id.clone(),
                uninstalled: false,
                used_force_remove: false,
                closed_pids: Vec::new(),
                leftovers: Vec::new(),
                leftovers_deleted: 0,
                leftover_bytes_freed: 0,
                reboot_scheduled_count: 0,
                requires_reboot: false,
                message: "Windows App is no longer installed.".to_string(),
                errors: vec![format!("Package not found: {req_id}")],
            });
            continue;
        };

        if app.is_protected {
            failed_count += 1;
            let msg = app
                .protected_reason
                .clone()
                .unwrap_or_else(|| "Protected Windows system app.".to_string());
            all_errors.push(format!("{}: {msg}", app.name));
            outcomes.push(UninstallItemOutcome {
                id: app.id.clone(),
                name: app.name.clone(),
                uninstalled: false,
                used_force_remove: false,
                closed_pids: Vec::new(),
                leftovers: Vec::new(),
                leftovers_deleted: 0,
                leftover_bytes_freed: 0,
                reboot_scheduled_count: 0,
                requires_reboot: false,
                message: msg.clone(),
                errors: vec![msg],
            });
            continue;
        }

        on_progress(UninstallProgressEvent {
            phase: "uninstalling".to_string(),
            title: format!("Uninstalling Windows App {} ({}/{})...", app.name, idx + 1, req.ids.len()),
            detail: format!("Removing Appx package {}...", app.package_full_name),
            current_item: Some(app.name.clone()),
            completed_items: idx,
            total_items: req.ids.len(),
            percent: pct_base.saturating_add(20).min(95),
            freed_bytes,
            leftovers_found: pending_leftovers.len(),
        });

        let escaped = app.package_full_name.replace('\'', "''");
        let ps_remove = format!(
            "$ProgressPreference='SilentlyContinue'; Remove-AppxPackage -Package '{escaped}' -ErrorAction Stop"
        );
        let remove_res = cleaner::run_hidden_command(
            "powershell.exe",
            &["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &ps_remove],
        );

        let (ok, mut message) = match remove_res {
            Ok(o) if o.status.success() => (true, "Windows App removed cleanly.".to_string()),
            Ok(o) => {
                let err_txt = String::from_utf8_lossy(&o.stderr).trim().to_string();
                (
                    false,
                    if err_txt.is_empty() {
                        format!("Remove-AppxPackage exited with status {}", o.status)
                    } else {
                        err_txt
                    },
                )
            }
            Err(e) => (false, format!("PowerShell Remove-AppxPackage failed: {e}")),
        };

        if ok && req.remove_provisioned_appx && is_process_elevated() {
            let pname = app.package_name.replace('\'', "''");
            let prov_cmd = format!(
                "$ProgressPreference='SilentlyContinue'; Get-AppxProvisionedPackage -Online | Where-Object DisplayName -eq '{pname}' | Remove-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue | Out-Null"
            );
            let _ = cleaner::run_hidden_command(
                "powershell.exe",
                &["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &prov_cmd],
            );
        }

        if !ok {
            failed_count += 1;
            all_errors.push(format!("{}: {message}", app.name));
            outcomes.push(UninstallItemOutcome {
                id: app.id.clone(),
                name: app.name.clone(),
                uninstalled: false,
                used_force_remove: false,
                closed_pids: Vec::new(),
                leftovers: Vec::new(),
                leftovers_deleted: 0,
                leftover_bytes_freed: 0,
                reboot_scheduled_count: 0,
                requires_reboot: false,
                message,
                errors: Vec::new(),
            });
            continue;
        }

        uninstalled_count += 1;
        on_progress(UninstallProgressEvent {
            phase: "powerful_scan".to_string(),
            title: format!("Scanning AppX leftovers for {}...", app.name),
            detail: "Checking AppData Packages, SystemAppData, PolicyCache & MrtCache...".to_string(),
            current_item: Some(app.name.clone()),
            completed_items: idx,
            total_items: req.ids.len(),
            percent: pct_base.saturating_add(55).min(97),
            freed_bytes,
            leftovers_found: pending_leftovers.len(),
        });

        let leftovers = powerful_scan_for_appx(app);
        let mut item_deleted = 0usize;
        let mut item_freed = 0u64;
        let mut item_reb_cnt = 0usize;
        let mut item_reboot = false;
        let mut item_errs = Vec::new();

        if req.auto_clean_leftovers && !leftovers.is_empty() {
            let cres = clean_leftovers(leftovers.clone());
            item_deleted = cres.deleted_count;
            item_freed = cres.freed_bytes;
            item_reb_cnt = cres.reboot_scheduled_count;
            item_reboot = cres.requires_reboot;
            if item_reboot {
                requires_reboot = true;
            }
            item_errs = cres.errors;
            leftovers_deleted += item_deleted;
            freed_bytes = freed_bytes.saturating_add(item_freed);
            reboot_scheduled_count += item_reb_cnt;
            message = format!("{message} Cleaned {item_deleted} leftover item(s).");
        } else {
            pending_leftovers.extend(leftovers.clone());
        }

        outcomes.push(UninstallItemOutcome {
            id: app.id.clone(),
            name: app.name.clone(),
            uninstalled: true,
            used_force_remove: false,
            closed_pids: Vec::new(),
            leftovers,
            leftovers_deleted: item_deleted,
            leftover_bytes_freed: item_freed,
            reboot_scheduled_count: item_reb_cnt,
            requires_reboot: item_reboot,
            message,
            errors: item_errs,
        });
    }

    on_progress(UninstallProgressEvent {
        phase: "complete".to_string(),
        title: "Windows Apps Uninstall Complete".to_string(),
        detail: format!("Removed {uninstalled_count} app(s) and {leftovers_deleted} leftover(s)."),
        current_item: None,
        completed_items: req.ids.len(),
        total_items: req.ids.len(),
        percent: 100,
        freed_bytes,
        leftovers_found: pending_leftovers.len(),
    });

    UninstallExecutionResult {
        items: outcomes,
        pending_leftovers,
        uninstalled_count,
        failed_count,
        leftovers_deleted,
        freed_bytes,
        reboot_scheduled_count,
        requires_reboot,
        duration_ms: t0.elapsed().as_millis() as u64,
        errors: all_errors,
    }
}

/// Feature 2 Scan: Software Health check across the entire laptop:
/// 1. Uninstallation Leftovers (broken shortcuts, orphaned AppCompat/MuiCache/FeatureUsage/AppPaths, orphaned Appx AppData)
/// 2. Software Redundant Files (CrashDumps, WER reports, updater pending caches, Package TempState, old software Temp)
/// 3. Unneeded Installation Files (stale `.msi`/`.msix`/`*setup*`/`VC_redist` packages)
/// 4. Programs with Uninstall Issues (broken UninstallString targets)
/// 5. Background Startup & Firewall Permissions (stale Firewall/Run rules targeting removed apps)
pub fn scan_software_health() -> SoftwareHealthScanResult {
    let t0 = Instant::now();
    cleaner::enable_cleanup_privileges();
    let prog_scan = scan_programs();

    let mut seq = 0usize;
    let mut mk_id = |prefix: &str| {
        seq += 1;
        format!("{prefix}_{seq}")
    };

    // --- Category 1: Uninstallation Leftovers ---
    let mut leftover_issues = Vec::new();
    let mut seen_leftover = HashSet::new();

    // 1a. Broken `.lnk` shortcuts on mounted fixed drives
    for sc_dir in collect_shortcut_dirs() {
        if !cleaner::dir_exists_backup(&sc_dir) {
            continue;
        }
        for ent in WalkDir::new(&sc_dir).max_depth(3).into_iter().filter_map(Result::ok) {
            let ep = ent.path();
            if !ep.is_file() {
                continue;
            }
            let ext = ep
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();
            if ext != "lnk" {
                continue;
            }
            if let Some(target) = parse_lnk_target_path(ep) {
                let tp = Path::new(&target);
                let tl = target.to_ascii_lowercase();
                if is_fixed_mounted_drive(tp)
                    && !tl.contains(r"\windows\system32\")
                    && !tl.contains(r"\windows\syswow64\")
                    && !tl.contains("priexo")
                    && !cleaner::file_exists_backup(tp)
                    && !cleaner::dir_exists_backup(tp)
                    && is_safe_uninstall_fs_target(ep)
                {
                    let pstr = ep.to_string_lossy().to_string();
                    if seen_leftover.insert(pstr.to_ascii_lowercase()) {
                        let sz = cleaner::file_size_backup(ep);
                        leftover_issues.push(SoftwareHealthIssue {
                            id: mk_id("sh_lnk"),
                            category_id: "leftovers".to_string(),
                            kind: "shortcut".to_string(),
                            title: ep
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| "Broken Shortcut".to_string()),
                            path: pstr,
                            detail: format!("Shortcut points to missing target: {target}"),
                            size_bytes: sz,
                            recommended: true,
                            selected: true,
                            target_name: None,
                        });
                    }
                }
            }
        }
    }

    // 1b. Stale AppCompat / MuiCache / FeatureUsage registry values pointing to deleted exes on fixed drives
    for (hive_label, hkey, subkey, label, strip_mui) in [
        (
            "HKCU",
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store",
            "AppCompat Store leftover",
            false,
        ),
        (
            "HKCU",
            HKEY_CURRENT_USER,
            r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache",
            "MuiCache leftover",
            true,
        ),
        (
            "HKCU",
            HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Explorer\FeatureUsage\AppSwitched",
            "FeatureUsage leftover",
            false,
        ),
    ] {
        if let Ok(key) = RegKey::predef(hkey).open_subkey_with_flags(subkey, KEY_READ) {
            for (vname, _) in key.enum_values().filter_map(Result::ok) {
                let raw_path = if strip_mui {
                    vname
                        .strip_suffix(".FriendlyAppName")
                        .or_else(|| vname.strip_suffix(".ApplicationCompany"))
                        .unwrap_or(&vname)
                } else {
                    vname.as_str()
                };
                let rp = Path::new(raw_path);
                let rl = raw_path.to_ascii_lowercase();
                if is_fixed_mounted_drive(rp)
                    && !rl.contains(r"\windows\system32\")
                    && !rl.contains(r"\windows\syswow64\")
                    && !rl.contains(r"\windows\winsxs\")
                    && !rl.contains(r"\windowsapps\")
                    && !rl.contains("priexo")
                    && !cleaner::file_exists_backup(rp)
                {
                    let reg_target = format!("{hive_label}\\{subkey}|{vname}");
                    if is_safe_uninstall_reg_target(&reg_target)
                        && seen_leftover.insert(reg_target.to_ascii_lowercase())
                    {
                        leftover_issues.push(SoftwareHealthIssue {
                            id: mk_id("sh_regval"),
                            category_id: "leftovers".to_string(),
                            kind: "registry_value".to_string(),
                            title: Path::new(raw_path)
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| label.to_string()),
                            path: reg_target,
                            detail: format!("{label} for removed executable: {raw_path}"),
                            size_bytes: 0,
                            recommended: true,
                            selected: true,
                            target_name: None,
                        });
                    }
                }
            }
        }
    }

    // 1c. Dead App Paths keys (`HKLM\...\App Paths\<app>.exe`)
    if let Ok(ap) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths",
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        for subname in ap.enum_keys().filter_map(Result::ok) {
            if let Ok(sk) = ap.open_subkey_with_flags(&subname, KEY_READ | KEY_WOW64_64KEY) {
                if let Some(def) = read_reg_string(&sk, "") {
                    let cleaned = expand_env_vars(&def).trim_matches('"').trim().to_string();
                    let cp = Path::new(&cleaned);
                    if is_fixed_mounted_drive(cp)
                        && !cleaned.to_ascii_lowercase().contains(r"\windows\system32\")
                        && !cleaned.to_ascii_lowercase().contains("priexo")
                        && !cleaner::file_exists_backup(cp)
                    {
                        let reg_t = format!(
                            "HKLM64\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\{subname}"
                        );
                        if is_safe_uninstall_reg_target(&reg_t) {
                            leftover_issues.push(SoftwareHealthIssue {
                                id: mk_id("sh_apppath"),
                                category_id: "leftovers".to_string(),
                                kind: "registry_key".to_string(),
                                title: subname.clone(),
                                path: reg_t,
                                detail: format!("Dead App Paths entry pointing to missing {cleaned}"),
                                size_bytes: 0,
                                recommended: true,
                                selected: true,
                                target_name: None,
                            });
                        }
                    }
                }
            }
        }
    }

    // --- Category 2: Software Redundant Files ---
    let mut redundant_issues = Vec::new();
    let mut redundant_roots: Vec<(&str, PathBuf, &str)> = Vec::new();
    if let Some(local) = dirs::data_local_dir() {
        redundant_roots.push(("Application Crash Dumps", local.join("CrashDumps"), "User software crash dumps"));
        redundant_roots.push(("Error Reporting Archive", local.join(r"Microsoft\Windows\WER\ReportArchive"), "Software error reports"));
        redundant_roots.push(("Error Reporting Queue", local.join(r"Microsoft\Windows\WER\ReportQueue"), "Queued software crash reports"));
        redundant_roots.push(("Squirrel Installer Temp", local.join("SquirrelTemp"), "App updater staging temporary files"));
        // UWP Package TempState folders (skip active Windows Shell packages & locked files)
        let pkgs_dir = local.join("Packages");
        if cleaner::dir_exists_backup(&pkgs_dir) {
            if let Ok(rd) = std::fs::read_dir(&pkgs_dir) {
                for ent in rd.flatten() {
                    let pkg_n = ent.file_name().to_string_lossy().to_string();
                    let pkg_l = pkg_n.to_ascii_lowercase();
                    if ACTIVE_SHELL_APPX_PREFIXES.iter().any(|p| pkg_l.starts_with(p)) {
                        continue;
                    }
                    let ts = ent.path().join("TempState");
                    if cleaner::dir_exists_backup(&ts) && is_safe_uninstall_fs_target(&ts) {
                        let sz = scan_deletable_dir_bytes(&ts, 500);
                        if sz > 0 {
                            redundant_issues.push(SoftwareHealthIssue {
                                id: mk_id("sh_uwp_tmp"),
                                category_id: "redundant".to_string(),
                                kind: "directory".to_string(),
                                title: format!("{pkg_n} (TempState)"),
                                path: ts.to_string_lossy().to_string(),
                                detail: "Windows App temporary cache files".to_string(),
                                size_bytes: sz,
                                recommended: true,
                                selected: true,
                                target_name: None,
                            });
                        }
                    }
                }
            }
        }
        // `*-updater\pending` Electron/App updater caches
        if let Ok(rd) = std::fs::read_dir(&local) {
            for ent in rd.flatten() {
                let fn_l = ent.file_name().to_string_lossy().to_ascii_lowercase();
                if fn_l.ends_with("-updater") {
                    let pend = ent.path().join("pending");
                    if cleaner::dir_exists_backup(&pend) && is_safe_uninstall_fs_target(&pend) {
                        let sz = scan_deletable_dir_bytes(&pend, 500);
                        if sz > 0 {
                            redundant_issues.push(SoftwareHealthIssue {
                                id: mk_id("sh_upd_tmp"),
                                category_id: "redundant".to_string(),
                                kind: "directory".to_string(),
                                title: format!("{} updater cache", ent.file_name().to_string_lossy()),
                                path: pend.to_string_lossy().to_string(),
                                detail: "Downloaded pending update installers".to_string(),
                                size_bytes: sz,
                                recommended: true,
                                selected: true,
                                target_name: None,
                            });
                        }
                    }
                }
            }
        }
    }

    for (title, path, desc) in redundant_roots {
        if cleaner::dir_exists_backup(&path) && is_safe_uninstall_fs_target(&path) {
            let sz = scan_deletable_dir_bytes(&path, 1500);
            if sz > 0 {
                redundant_issues.push(SoftwareHealthIssue {
                    id: mk_id("sh_red"),
                    category_id: "redundant".to_string(),
                    kind: "directory".to_string(),
                    title: title.to_string(),
                    path: path.to_string_lossy().to_string(),
                    detail: desc.to_string(),
                    size_bytes: sz,
                    recommended: true,
                    selected: true,
                    target_name: None,
                });
            }
        }
    }

    // --- Category 3: Unneeded Installation Files ---
    let mut pkg_issues = Vec::new();
    let self_exe_l = current_self_exe_lower().unwrap_or_default();
    let mut pkg_dirs: Vec<(PathBuf, bool, &str)> = Vec::new();
    if let Ok(t) = std::env::var("TEMP") {
        pkg_dirs.push((PathBuf::from(t), true, "Temporary setup installer"));
    }
    pkg_dirs.push((PathBuf::from(r"C:\Windows\Temp"), true, "System temp setup package"));
    if let Some(dl) = dirs::download_dir() {
        pkg_dirs.push((dl, false, "Downloaded setup package"));
    }

    for (dir_p, preselected, origin_label) in pkg_dirs {
        if !cleaner::dir_exists_backup(&dir_p) {
            continue;
        }
        for ent in WalkDir::new(&dir_p).max_depth(2).into_iter().filter_map(Result::ok) {
            let ep = ent.path();
            if !ep.is_file() {
                continue;
            }
            let norm = safety::normalize_path_str(ep);
            if norm == self_exe_l || norm.contains("priexo") {
                continue;
            }
            let fname = ep
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let fl = fname.to_ascii_lowercase();
            let ext = ep
                .extension()
                .and_then(|e| e.to_str())
                .map(|e| e.to_ascii_lowercase())
                .unwrap_or_default();
            let is_pkg = matches!(ext.as_str(), "msi" | "msix" | "msixbundle" | "appxbundle")
                || (ext == "exe"
                    && (fl.contains("setup")
                        || fl.contains("install")
                        || fl.starts_with("vc_redist")
                        || fl.starts_with("dotnet")));
            if is_pkg && is_safe_uninstall_fs_target(ep) && cleaner::is_file_deletable_now(ep, true) {
                let sz = cleaner::file_size_backup(ep);
                if sz > 0 {
                    pkg_issues.push(SoftwareHealthIssue {
                        id: mk_id("sh_pkg"),
                        category_id: "packages".to_string(),
                        kind: "file".to_string(),
                        title: fname,
                        path: ep.to_string_lossy().to_string(),
                        detail: origin_label.to_string(),
                        size_bytes: sz,
                        recommended: preselected,
                        selected: preselected,
                        target_name: None,
                    });
                }
            }
        }
    }

    // --- Category 4: Programs with Uninstall Issues ---
    let mut stubborn_issues = Vec::new();
    for p in &prog_scan.programs {
        if p.has_broken_uninstaller && !p.is_protected && is_safe_uninstall_reg_target(&p.registry_key) {
            stubborn_issues.push(SoftwareHealthIssue {
                id: mk_id("sh_stub"),
                category_id: "stubborn".to_string(),
                kind: "broken_uninstall".to_string(),
                title: p.name.clone(),
                path: p.registry_key.clone(),
                detail: "Uninstaller executable is missing or corrupted — clean entry & leftovers.".to_string(),
                size_bytes: p.size_bytes,
                recommended: true,
                selected: true,
                target_name: Some(p.id.clone()),
            });
        }
    }

    // --- Category 5: Startup & Firewall Permissions ---
    let mut perm_issues = Vec::new();
    // 5a. Invalid Firewall rules referencing missing files on mounted fixed drives
    if let Ok(fw) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules",
        KEY_READ | KEY_WOW64_64KEY,
    ) {
        for (vname, vval) in fw.enum_values().filter_map(Result::ok) {
            let val_s = vval.to_string();
            for tok in val_s.split('|') {
                if let Some(app_path_raw) = tok.strip_prefix("App=").or_else(|| tok.strip_prefix("app=")) {
                    let expanded = expand_env_vars(app_path_raw.trim());
                    let ap = Path::new(&expanded);
                    let apl = expanded.to_ascii_lowercase();
                    if is_fixed_mounted_drive(ap)
                        && !apl.contains(r"\windows\")
                        && !apl.contains("priexo")
                        && !cleaner::file_exists_backup(ap)
                    {
                        let reg_t = format!(
                            "HKLM64\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules|{vname}"
                        );
                        if is_safe_uninstall_reg_target(&reg_t) {
                            let label = ap
                                .file_name()
                                .map(|n| n.to_string_lossy().to_string())
                                .unwrap_or_else(|| "Stale Firewall Rule".to_string());
                            perm_issues.push(SoftwareHealthIssue {
                                id: mk_id("sh_fw"),
                                category_id: "permissions".to_string(),
                                kind: "firewall".to_string(),
                                title: format!("Firewall Rule: {label}"),
                                path: reg_t,
                                detail: format!("Orphaned rule for missing executable: {expanded}"),
                                size_bytes: 0,
                                recommended: true,
                                selected: true,
                                target_name: None,
                            });
                        }
                    }
                    break;
                }
            }
        }
    }

    // 5b. Invalid Startup `Run` entries referencing missing files on mounted fixed drives
    for (hive_label, hkey, sub) in [
        ("HKCU", HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM64", HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run"),
        ("HKLM32", HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
    ] {
        if let Ok(run_k) = RegKey::predef(hkey).open_subkey_with_flags(sub, KEY_READ) {
            for (vname, vval) in run_k.enum_values().filter_map(Result::ok) {
                let raw = vval.to_string();
                if let Some((exe, _)) = parse_command_line(&raw) {
                    let ep = Path::new(&exe);
                    let el = exe.to_ascii_lowercase();
                    if is_fixed_mounted_drive(ep)
                        && !el.contains(r"\windows\system32\")
                        && !el.contains(r"\windows\syswow64\")
                        && !el.contains("priexo")
                        && !cleaner::file_exists_backup(ep)
                    {
                        let reg_t = format!("{hive_label}\\{sub}|{vname}");
                        if is_safe_uninstall_reg_target(&reg_t) {
                            perm_issues.push(SoftwareHealthIssue {
                                id: mk_id("sh_run"),
                                category_id: "permissions".to_string(),
                                kind: "registry_value".to_string(),
                                title: format!("Broken Startup: {vname}"),
                                path: reg_t,
                                detail: format!("Startup command points to missing file: {exe}"),
                                size_bytes: 0,
                                recommended: true,
                                selected: true,
                                target_name: None,
                            });
                        }
                    }
                }
            }
        }
    }

    let categories = vec![
        SoftwareHealthCategory {
            id: "leftovers".to_string(),
            title: "Uninstallation Leftovers".to_string(),
            description: "Invalid shortcuts and orphaned AppCompat/MuiCache/AppPaths registry entries left by removed software.".to_string(),
            issue_count: leftover_issues.len(),
            reclaimable_bytes: leftover_issues.iter().map(|i| i.size_bytes).sum(),
            items: leftover_issues,
        },
        SoftwareHealthCategory {
            id: "redundant".to_string(),
            title: "Software Redundant Files".to_string(),
            description: "Application crash dumps, WER error reports, updater staging caches, and UWP TempState caches.".to_string(),
            issue_count: redundant_issues.len(),
            reclaimable_bytes: redundant_issues.iter().map(|i| i.size_bytes).sum(),
            items: redundant_issues,
        },
        SoftwareHealthCategory {
            id: "packages".to_string(),
            title: "Unneeded Installation Files".to_string(),
            description: "Stale installer packages (.msi, .msix, setup executables) lingering in Temp and Downloads.".to_string(),
            issue_count: pkg_issues.len(),
            reclaimable_bytes: pkg_issues.iter().map(|i| i.size_bytes).sum(),
            items: pkg_issues,
        },
        SoftwareHealthCategory {
            id: "stubborn".to_string(),
            title: "Programs with Uninstall Issues".to_string(),
            description: "Installed program entries whose uninstaller executable is missing or broken.".to_string(),
            issue_count: stubborn_issues.len(),
            reclaimable_bytes: stubborn_issues.iter().map(|i| i.size_bytes).sum(),
            items: stubborn_issues,
        },
        SoftwareHealthCategory {
            id: "permissions".to_string(),
            title: "Startup & Firewall Permissions".to_string(),
            description: "Invalid startup items and orphaned Windows Firewall rules referencing removed applications.".to_string(),
            issue_count: perm_issues.len(),
            reclaimable_bytes: perm_issues.iter().map(|i| i.size_bytes).sum(),
            items: perm_issues,
        },
    ];

    let total_issues: usize = categories.iter().map(|c| c.issue_count).sum();
    let total_reclaimable_bytes: u64 = categories.iter().map(|c| c.reclaimable_bytes).sum();
    let penalty = ((categories[0].issue_count.min(25))
        + (categories[1].issue_count.min(15))
        + (categories[2].issue_count.min(10))
        + (categories[3].issue_count * 5).min(20)
        + (categories[4].issue_count.min(15))) as u8;
    let score = 100u8.saturating_sub(penalty).max(30);
    let status_label = if total_issues == 0 || score >= 95 {
        "Good".to_string()
    } else {
        "Needs Attention".to_string()
    };

    SoftwareHealthScanResult {
        status_label,
        score,
        total_issues,
        total_reclaimable_bytes,
        categories,
        scan_duration_ms: t0.elapsed().as_millis() as u64,
        is_elevated: is_process_elevated(),
    }
}

pub fn fix_software_health_with_progress<F>(
    issues: Vec<SoftwareHealthIssue>,
    mut on_progress: F,
) -> SoftwareHealthFixResult
where
    F: FnMut(UninstallProgressEvent),
{
    let needs_admin = !is_process_elevated()
        && issues.iter().any(|i| {
            let pl = i.path.to_ascii_lowercase();
            pl.starts_with("hklm")
                || pl.starts_with("hkey_local_machine")
                || pl.starts_with(r"c:\windows")
                || pl.starts_with(r"c:\programdata")
        });
    if needs_admin {
        if let Some(res) =
            cleaner::run_elevated_worker_job::<Vec<SoftwareHealthIssue>, SoftwareHealthFixResult>(
                "--worker-software-health-fix",
                &issues,
            )
        {
            return res;
        }
    }
    fix_software_health_direct(&issues, &mut on_progress)
}

pub fn fix_software_health_direct<F>(
    issues: &[SoftwareHealthIssue],
    on_progress: &mut F,
) -> SoftwareHealthFixResult
where
    F: FnMut(UninstallProgressEvent),
{
    let t0 = Instant::now();
    cleaner::enable_cleanup_privileges();
    let total = issues.len().max(1);
    let mut fixed_count = 0usize;
    let mut failed_count = 0usize;
    let mut freed_bytes = 0u64;
    let mut reboot_scheduled_count = 0usize;
    let mut requires_reboot = false;
    let mut errors = Vec::new();
    let mut cat_counts: HashMap<String, (usize, u64)> = HashMap::new();

    for (idx, issue) in issues.iter().enumerate() {
        let pct = (((idx + 1) * 100) / total).min(99) as u8;
        on_progress(UninstallProgressEvent {
            phase: "health_fix".to_string(),
            title: format!("Cleaning Laptop Software Health ({}/{})...", idx + 1, issues.len()),
            detail: issue.path.clone(),
            current_item: Some(issue.title.clone()),
            completed_items: idx,
            total_items: issues.len(),
            percent: pct,
            freed_bytes,
            leftovers_found: issues.len(),
        });

        if issue.category_id == "redundant" && issue.kind == "directory" {
            let (deleted_files, freed) = clean_deletable_redundant_dir(Path::new(&issue.path));
            if deleted_files > 0 {
                fixed_count += 1;
                freed_bytes = freed_bytes.saturating_add(freed);
                let entry = cat_counts.entry(issue.category_id.clone()).or_insert((0, 0));
                entry.0 += 1;
                entry.1 = entry.1.saturating_add(freed);
            } else {
                failed_count += 1;
                errors.push(format!(
                    "{}: files are currently locked by a running application.",
                    issue.title
                ));
            }
            continue;
        }

        let item = LeftoverItem {
            id: issue.id.clone(),
            kind: if issue.kind == "broken_uninstall" {
                "registry_key".to_string()
            } else {
                issue.kind.clone()
            },
            path: issue.path.clone(),
            detail: issue.detail.clone(),
            size_bytes: issue.size_bytes,
            program_name: issue.title.clone(),
            selected: true,
        };
        let (ok, freed, reb, err) = delete_leftover_item(&item);
        if ok {
            fixed_count += 1;
            freed_bytes = freed_bytes.saturating_add(freed);
            if reb {
                reboot_scheduled_count += 1;
                requires_reboot = true;
            }
            let entry = cat_counts.entry(issue.category_id.clone()).or_insert((0, 0));
            entry.0 += 1;
            entry.1 = entry.1.saturating_add(freed);
        } else {
            failed_count += 1;
            if let Some(e) = err {
                errors.push(e);
            }
        }
    }

    let titles = [
        ("leftovers", "Uninstallation Leftovers"),
        ("redundant", "Software Redundant Files"),
        ("packages", "Unneeded Installation Files"),
        ("stubborn", "Programs with Uninstall Issues"),
        ("permissions", "Startup & Firewall Permissions"),
    ];
    let categories = titles
        .iter()
        .filter_map(|(cid, title)| {
            cat_counts.get(*cid).map(|(cnt, bytes)| SoftwareHealthFixCategorySummary {
                category_id: (*cid).to_string(),
                title: (*title).to_string(),
                fixed_count: *cnt,
                freed_bytes: *bytes,
            })
        })
        .collect();

    on_progress(UninstallProgressEvent {
        phase: "complete".to_string(),
        title: "Software Health Cleanup Complete".to_string(),
        detail: format!("Fixed {fixed_count} issue(s) cleanly."),
        current_item: None,
        completed_items: issues.len(),
        total_items: issues.len(),
        percent: 100,
        freed_bytes,
        leftovers_found: 0,
    });

    SoftwareHealthFixResult {
        fixed_count,
        failed_count,
        freed_bytes,
        reboot_scheduled_count,
        requires_reboot,
        errors,
        categories,
        duration_ms: t0.elapsed().as_millis() as u64,
    }
}

/// Opens an existing program installation or AppData folder safely in Windows Explorer.
pub fn open_location_in_explorer(raw_path: &str) -> Result<(), String> {
    let expanded = expand_env_vars(raw_path.trim().trim_matches('"'));
    let p = Path::new(&expanded);
    let dir = if cleaner::file_exists_backup(p) {
        p.parent().unwrap_or(p)
    } else if cleaner::dir_exists_backup(p) {
        p
    } else {
        return Err(format!("Folder does not exist: {}", p.display()));
    };
    Command::new("explorer.exe")
        .arg(dir)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("Failed opening Explorer: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_quoted_and_msi_uninstall_commands() {
        let (exe, args) =
            parse_command_line(r#""C:\Program Files\My App\unins000.exe" /SILENT /NORESTART"#)
                .unwrap();
        assert_eq!(exe, r"C:\Program Files\My App\unins000.exe");
        assert_eq!(args, vec!["/SILENT", "/NORESTART"]);

        assert_eq!(
            extract_msi_guid("MsiExec.exe /I{0E4CCF1B-D073-4CFE-8A24-E86185719B56}"),
            Some("{0E4CCF1B-D073-4CFE-8A24-E86185719B56}".to_string())
        );
        assert_eq!(extract_msi_guid(r"C:\Foo\unins000.exe /SILENT"), None);
    }

    #[test]
    fn safety_guards_block_critical_roots_and_allow_app_leafs() {
        assert!(!is_safe_uninstall_fs_target(Path::new(r"C:\Program Files")));
        assert!(!is_safe_uninstall_fs_target(Path::new(r"C:\Windows\System32\cmd.exe")));
        assert!(!is_safe_uninstall_fs_target(Path::new(r"C:\Program Files\WindowsApps\Foo")));
        assert!(is_safe_uninstall_fs_target(Path::new(
            r"C:\Program Files\SampleRemovedApp"
        )));
        assert!(!is_safe_uninstall_fs_target(Path::new(
            r"C:\Users\Sathya\AppData\Roaming\PriexoCleaner"
        )));

        assert!(!is_safe_uninstall_reg_target(
            r"HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
        ));
        assert!(!is_safe_uninstall_reg_target(r"HKCU\Software\Microsoft"));
        assert!(is_safe_uninstall_reg_target(
            r"HKLM64\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\SampleApp_is1"
        ));
        assert!(is_safe_uninstall_reg_target(
            r"HKCU\Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Compatibility Assistant\Store|C:\App\foo.exe"
        ));
    }

    #[test]
    fn software_health_fix_cleans_leftover_files_safely() {
        let base = std::env::temp_dir().join(format!(
            "priexo_uninst_test_{}_{}",
            std::process::id(),
            chrono::Local::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let junk_dir = base.join("DemoLeftover");
        std::fs::create_dir_all(&junk_dir).unwrap();
        let f1 = junk_dir.join("cache.tmp");
        std::fs::write(&f1, vec![7u8; 512]).unwrap();

        let issue = SoftwareHealthIssue {
            id: "test_1".to_string(),
            category_id: "redundant".to_string(),
            kind: "directory".to_string(),
            title: "DemoLeftover".to_string(),
            path: junk_dir.to_string_lossy().to_string(),
            detail: "Test redundant folder".to_string(),
            size_bytes: 512,
            recommended: true,
            selected: true,
            target_name: None,
        };
        let mut events = 0usize;
        let res = fix_software_health_direct(&[issue], &mut |_| events += 1);
        assert_eq!(res.fixed_count, 1);
        assert_eq!(res.failed_count, 0);
        assert_eq!(res.freed_bytes, 512);
        assert!(events >= 2);
        assert!(!f1.exists());

        // Verify locked files inside redundant directories are skipped cleanly instead of reboot-looping
        let locked_file = junk_dir.join("in_use.dat");
        std::fs::write(&locked_file, vec![9u8; 256]).unwrap();
        use std::os::windows::fs::OpenOptionsExt;
        let _guard = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&locked_file)
            .unwrap();
        assert_eq!(scan_deletable_dir_bytes(&junk_dir, 100), 0);
        let (del_cnt, del_bytes) = clean_deletable_redundant_dir(&junk_dir);
        assert_eq!(del_cnt, 0);
        assert_eq!(del_bytes, 0);
        assert!(locked_file.exists());
        drop(_guard);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn protects_priexo_and_matches_leftover_tokens_conservatively() {
        let (prot_self, _) = check_program_protection(
            "Priexo Cleaner",
            Some(r"C:\Users\Sathya\Downloads"),
            r"HKCU64\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\PriexoCleaner",
        );
        assert!(prot_self);

        let (prot_wv2, _) = check_program_protection(
            "Microsoft Edge WebView2 Runtime",
            Some(r"C:\Program Files (x86)\Microsoft\EdgeWebView\Application"),
            r"HKLM32\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Microsoft EdgeWebView",
        );
        assert!(prot_wv2);

        let mut other = HashSet::new();
        other.insert("googlechrome".to_string());
        assert!(!tokens_match_program("Google", "SampleApp", &other));
        assert!(!tokens_match_program("Google Chrome", "Google Chrome", &other));
        assert!(tokens_match_program("HonorSuite", "HonorSuite 11.0", &other));
    }

    #[test]
    fn lnk_parser_extracts_local_base_path_from_linkinfo() {
        let base = std::env::temp_dir().join(format!(
            "priexo_lnk_test_{}_{}",
            std::process::id(),
            chrono::Local::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        std::fs::create_dir_all(&base).unwrap();
        let lnk_path = base.join("test.lnk");

        // Minimal synthetic ShellLinkHeader (76 bytes, LinkFlags=0x02 HasLinkInfo) + LinkInfo with ANSI local path
        let target_bytes = b"C:\\FakeMissingApp\\app.exe\0";
        let mut buf = vec![0u8; 76];
        buf[0..4].copy_from_slice(&76u32.to_le_bytes()); // HeaderSize
        buf[20..24].copy_from_slice(&0x02u32.to_le_bytes()); // LinkFlags = HasLinkInfo
        let li_hdr_size = 28u32;
        let local_off = li_hdr_size;
        let li_size = li_hdr_size + target_bytes.len() as u32;
        buf.extend_from_slice(&li_size.to_le_bytes());
        buf.extend_from_slice(&li_hdr_size.to_le_bytes());
        buf.extend_from_slice(&0x01u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        buf.extend_from_slice(&0u32.to_le_bytes()); // VolumeIDOffset
        buf.extend_from_slice(&local_off.to_le_bytes()); // LocalBasePathOffset
        buf.extend_from_slice(&0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
        buf.extend_from_slice(&0u32.to_le_bytes()); // CommonPathSuffixOffset
        buf.extend_from_slice(target_bytes);

        std::fs::write(&lnk_path, &buf).unwrap();
        assert_eq!(
            parse_lnk_target_path(&lnk_path).as_deref(),
            Some(r"C:\FakeMissingApp\app.exe")
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn live_readonly_scans_enumerate_programs_health_and_winapps() {
        let progs = scan_programs();
        assert!(progs.total_count > 0);
        assert!(progs.programs.iter().all(|p| !p.name.is_empty()));

        let apps = scan_windows_apps();
        assert!(!apps.apps.is_empty());
        assert!(apps
            .apps
            .iter()
            .all(|a| !a.package_full_name.is_empty() && !a.name.starts_with("ms-resource:")));

        let health = scan_software_health();
        assert_eq!(health.categories.len(), 5);
        assert!(health.score >= 30 && health.score <= 100);
        let bad: Vec<String> = health
            .categories
            .iter()
            .flat_map(|c| c.items.iter())
            .filter(|i| i.path.to_ascii_lowercase().contains("priexo"))
            .map(|i| format!("{} -> {}", i.category_id, i.path))
            .collect();
        assert!(bad.is_empty(), "Unexpected priexo paths in health scan: {bad:?}");
    }
}
