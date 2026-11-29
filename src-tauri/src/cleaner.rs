//! KingShiper-derived C Disk Cleanup engine:
//! - Specified Programs (5): Temp Files, MS Apps, Log Files, System Cache, Recycle Bin
//! - Rarely Used Files (15): Office Cache, Windows.old, Leftover Installation Files,
//!   Virtual Memory Relocation, Help Files, System Dump Files, Hibernation Files,
//!   System Backups, System Update Cache, Windows Defender Data, Diagnostic Data,
//!   Thumbnail Cache, Driver Backups, Windows.~BT, WinSxS.

use crate::models::{
    CDriveScanResult, CleanCategory, CleanExecutionResult, CleanItem, CleanRequestItem,
    VirtualMemoryStatus,
};
use crate::safety;
use crate::system_info::{inspect_virtual_memory, is_process_elevated, list_fixed_drives};
use crate::volumecache;
use std::collections::{HashSet, VecDeque};
use std::ffi::c_void;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ACCESS_DENIED, ERROR_NO_MORE_FILES, ERROR_SHARING_VIOLATION,
    HANDLE, INVALID_HANDLE_VALUE, LUID, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FileBasicInfo, FileDispositionInfo, FileFullDirectoryInfo, FileStandardInfo,
    GetFileAttributesW, GetFileInformationByHandleEx, SetFileAttributesW,
    SetFileInformationByHandle, DELETE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_ATTRIBUTE_SYSTEM, FILE_BASIC_INFO, FILE_DISPOSITION_INFO, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_FULL_DIR_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO,
    FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, INVALID_FILE_ATTRIBUTES, OPEN_EXISTING,
};
use windows_sys::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, TerminateProcess, WaitForSingleObject,
    INFINITE, PROCESS_TERMINATE,
};
use windows_sys::Win32::UI::Shell::{
    SHEmptyRecycleBinW, SHQueryRecycleBinW, ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS,
    SHELLEXECUTEINFOW, SHERB_NOCONFIRMATION, SHERB_NOPROGRESSUI, SHERB_NOSOUND, SHQUERYRBINFO,
};
use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_WRITE};
use winreg::RegKey;

const MAX_ITEMS_PER_CATEGORY: usize = 300;
const MAX_SORT_CANDIDATES: usize = 2000;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub(crate) fn enable_cleanup_privileges() {
    if !is_process_elevated() {
        return;
    }
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) == 0 {
            return;
        }
        for name in ["SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege"] {
            let wide = to_wide(name);
            let mut luid = LUID { LowPart: 0, HighPart: 0 };
            if LookupPrivilegeValueW(std::ptr::null(), wide.as_ptr(), &mut luid) != 0 {
                let tp = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    Privileges: [LUID_AND_ATTRIBUTES {
                        Luid: luid,
                        Attributes: SE_PRIVILEGE_ENABLED,
                    }],
                };
                AdjustTokenPrivileges(token, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut());
            }
        }
        CloseHandle(token);
    }
}

const RESTRICTED_ATTR_MASK: u32 =
    FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM;

#[derive(Clone, Copy)]
struct PathStat {
    is_dir: bool,
    is_reparse: bool,
    size_bytes: u64,
}

/// Queries file or directory type and byte length, falling back to `FILE_FLAG_BACKUP_SEMANTICS`
/// when elevated (`SeBackupPrivilege`) so ACL-restricted Windows folders remain inspectable.
fn stat_path_backup(path: &Path) -> Option<PathStat> {
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        let attrs = meta.file_attributes();
        let is_reparse = meta.file_type().is_symlink() || (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        let is_dir = !is_reparse && meta.is_dir();
        let size_bytes = if is_dir || is_reparse { 0 } else { meta.len() };
        return Some(PathStat {
            is_dir,
            is_reparse,
            size_bytes,
        });
    }
    if !is_process_elevated() {
        return None;
    }

    let wide = to_wide(&path.to_string_lossy());
    unsafe {
        let handle = CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut basic = FILE_BASIC_INFO::default();
        let basic_ok = GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            &mut basic as *mut FILE_BASIC_INFO as *mut c_void,
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        );
        let mut std_info = FILE_STANDARD_INFO::default();
        let std_ok = GetFileInformationByHandleEx(
            handle,
            FileStandardInfo,
            &mut std_info as *mut FILE_STANDARD_INFO as *mut c_void,
            std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
        );
        CloseHandle(handle);

        if basic_ok == 0 || std_ok == 0 {
            return None;
        }
        let is_reparse = (basic.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
        let is_dir = !is_reparse
            && ((basic.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 || std_info.Directory);
        let size_bytes = if is_dir || is_reparse {
            0
        } else {
            std_info.EndOfFile.max(0) as u64
        };
        Some(PathStat {
            is_dir,
            is_reparse,
            size_bytes,
        })
    }
}

pub(crate) fn dir_exists_backup(path: &Path) -> bool {
    stat_path_backup(path).is_some_and(|s| s.is_dir && !s.is_reparse)
}

pub(crate) fn file_exists_backup(path: &Path) -> bool {
    stat_path_backup(path).is_some_and(|s| !s.is_dir && !s.is_reparse)
}

pub(crate) fn file_size_backup(path: &Path) -> u64 {
    stat_path_backup(path)
        .filter(|s| !s.is_dir && !s.is_reparse)
        .map_or(0, |s| s.size_bytes)
}

unsafe fn clear_restricted_attrs_on_handle(handle: HANDLE) {
    unsafe {
        let mut basic = FILE_BASIC_INFO::default();
        let ok = GetFileInformationByHandleEx(
            handle,
            FileBasicInfo,
            &mut basic as *mut FILE_BASIC_INFO as *mut c_void,
            std::mem::size_of::<FILE_BASIC_INFO>() as u32,
        );
        if ok != 0 && (basic.FileAttributes & RESTRICTED_ATTR_MASK) != 0 {
            let next = basic.FileAttributes & !RESTRICTED_ATTR_MASK;
            let update = FILE_BASIC_INFO {
                CreationTime: 0,
                LastAccessTime: 0,
                LastWriteTime: 0,
                ChangeTime: 0,
                FileAttributes: if next == 0 { FILE_ATTRIBUTE_NORMAL } else { next },
            };
            SetFileInformationByHandle(
                handle,
                FileBasicInfo,
                &update as *const FILE_BASIC_INFO as *const c_void,
                std::mem::size_of::<FILE_BASIC_INFO>() as u32,
            );
        }
    }
}

pub(crate) fn clear_readonly_attr(path: &Path) {
    let wide = to_wide(&path.to_string_lossy());
    unsafe {
        let attrs = GetFileAttributesW(wide.as_ptr());
        if attrs != INVALID_FILE_ATTRIBUTES {
            if (attrs & RESTRICTED_ATTR_MASK) != 0 {
                let next = attrs & !RESTRICTED_ATTR_MASK;
                SetFileAttributesW(
                    wide.as_ptr(),
                    if next == 0 { FILE_ATTRIBUTE_NORMAL } else { next },
                );
            }
            return;
        }
        if !is_process_elevated() {
            return;
        }
        let handle = CreateFileW(
            wide.as_ptr(),
            FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        );
        if handle != INVALID_HANDLE_VALUE {
            clear_restricted_attrs_on_handle(handle);
            CloseHandle(handle);
        }
    }
}

fn delete_path_with_backup_semantics(path: &Path) -> Result<(), std::io::Error> {
    let wide = to_wide(&path.to_string_lossy());
    unsafe {
        let flags = FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT;
        let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
        let mut handle = CreateFileW(
            wide.as_ptr(),
            DELETE | FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES,
            share,
            std::ptr::null(),
            OPEN_EXISTING,
            flags,
            std::ptr::null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            handle = CreateFileW(
                wide.as_ptr(),
                DELETE,
                share,
                std::ptr::null(),
                OPEN_EXISTING,
                flags,
                std::ptr::null_mut(),
            );
        } else {
            clear_restricted_attrs_on_handle(handle);
        }
        if handle == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::from_raw_os_error(GetLastError() as i32));
        }
        let info = FILE_DISPOSITION_INFO { DeleteFile: true };
        let ok = SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            &info as *const FILE_DISPOSITION_INFO as *const c_void,
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        );
        let err = GetLastError();
        CloseHandle(handle);
        if ok != 0 {
            Ok(())
        } else {
            Err(std::io::Error::from_raw_os_error(err as i32))
        }
    }
}

pub(crate) fn force_remove_file(path: &Path) -> Result<u64, std::io::Error> {
    let sz = file_size_backup(path);
    match std::fs::remove_file(path) {
        Ok(()) => Ok(sz),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            clear_readonly_attr(path);
            match std::fs::remove_file(path) {
                Ok(()) => Ok(sz),
                Err(_) if is_process_elevated() => {
                    delete_path_with_backup_semantics(path).map(|_| sz)
                }
                Err(err2) => Err(err2),
            }
        }
        Err(e) => Err(e),
    }
}

pub(crate) fn remove_empty_dir_backup(path: &Path) -> Result<(), std::io::Error> {
    clear_readonly_attr(path);
    match std::fs::remove_dir(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && is_process_elevated() => {
            delete_path_with_backup_semantics(path)
        }
        Err(e) => Err(e),
    }
}

/// Probes whether a file is currently free of exclusive/image locks (and deletable under
/// the current process privileges when `enforce_acl` is true). Does not modify or delete it.
pub(crate) fn is_file_deletable_now(path: &Path, enforce_acl: bool) -> bool {
    let wide = to_wide(&path.to_string_lossy());
    let attrs = unsafe { GetFileAttributesW(wide.as_ptr()) };
    let is_readonly = attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_READONLY) != 0;
    // Mapped native modules (.node/.dll/.exe) allow DELETE opens while rejecting SetFileInformationByHandle;
    // requiring FILE_WRITE_DATA for non-readonly files catches mapped SEC_IMAGE locks up front.
    let access = if is_readonly {
        DELETE
    } else {
        DELETE | FILE_WRITE_DATA
    };
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            0,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle != INVALID_HANDLE_VALUE {
        unsafe { CloseHandle(handle) };
        return true;
    }
    let err = unsafe { GetLastError() };
    if err == ERROR_SHARING_VIOLATION {
        return false;
    }
    if err == ERROR_ACCESS_DENIED {
        if !enforce_acl {
            return false;
        }
        let backup_handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                access,
                0,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                std::ptr::null_mut(),
            )
        };
        if backup_handle != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(backup_handle) };
            return true;
        }
        return false;
    }
    true
}

struct ComGuard(bool);

impl ComGuard {
    fn init() -> Self {
        let hr = unsafe { CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as u32) };
        ComGuard(hr == 0 || hr == 1)
    }
}

impl Drop for ComGuard {
    fn drop(&mut self) {
        if self.0 {
            unsafe { CoUninitialize() };
        }
    }
}

pub(crate) fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn query_recycle_bin(root_drive: &str) -> (u64, usize) {
    let _com = ComGuard::init();
    let mut info = SHQUERYRBINFO {
        cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
        i64Size: 0,
        i64NumItems: 0,
    };
    let wide = to_wide(root_drive);
    let hr = unsafe { SHQueryRecycleBinW(wide.as_ptr(), &mut info) };
    if hr == 0 {
        (info.i64Size.max(0) as u64, info.i64NumItems.max(0) as usize)
    } else {
        (0, 0)
    }
}

pub fn empty_recycle_bin(root_drive: &str) -> Result<(), String> {
    let _com = ComGuard::init();
    let flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND;
    let wide = to_wide(root_drive);
    let hr = unsafe { SHEmptyRecycleBinW(std::ptr::null_mut(), wide.as_ptr(), flags) };
    if hr == 0 || hr as u32 == 0x8000FFFF {
        return Ok(());
    }
    let hr_all = unsafe { SHEmptyRecycleBinW(std::ptr::null_mut(), std::ptr::null(), flags) };
    if hr_all == 0 || hr_all as u32 == 0x8000FFFF {
        Ok(())
    } else {
        Err(format!("Recycle Bin cleanup failed (HRESULT 0x{:08X})", hr_all as u32))
    }
}

#[derive(Clone)]
struct DirRule {
    path: PathBuf,
    max_depth: usize,
    exts: Option<&'static [&'static str]>,
    prefixes: Option<&'static [&'static str]>,
    exclude_subpaths: Option<&'static [&'static str]>,
}

impl DirRule {
    fn new(path: PathBuf, max_depth: usize) -> Self {
        Self {
            path,
            max_depth,
            exts: None,
            prefixes: None,
            exclude_subpaths: None,
        }
    }
    fn with_exts(mut self, exts: &'static [&'static str]) -> Self {
        self.exts = Some(exts);
        self
    }
    fn with_prefixes(mut self, prefixes: &'static [&'static str]) -> Self {
        self.prefixes = Some(prefixes);
        self
    }
    fn with_exclude_subpaths(mut self, subs: &'static [&'static str]) -> Self {
        self.exclude_subpaths = Some(subs);
        self
    }
}

fn path_matches_excluded_subpath(path: &Path, subs: Option<&[&str]>) -> bool {
    let Some(subs) = subs else {
        return false;
    };
    let norm = format!("{}\\", safety::normalize_path_str(path));
    subs.iter().any(|s| norm.contains(s))
}

struct ScannedEntry {
    path: PathBuf,
    is_dir: bool,
    size_bytes: u64,
    modified: Option<SystemTime>,
    accessed: Option<SystemTime>,
}

fn filetime_to_system_time(ft: i64) -> Option<SystemTime> {
    const WINDOWS_TO_UNIX_100NS: i64 = 116_444_736_000_000_000;
    if ft > WINDOWS_TO_UNIX_100NS {
        let nanos = ((ft - WINDOWS_TO_UNIX_100NS) as u64).saturating_mul(100);
        UNIX_EPOCH.checked_add(Duration::from_nanos(nanos))
    } else {
        None
    }
}

fn read_dir_backup(dir: &Path) -> Result<Vec<ScannedEntry>, u32> {
    let wide = to_wide(&dir.to_string_lossy());
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(unsafe { GetLastError() });
    }

    let mut out = Vec::new();
    let mut aligned_buf = vec![0u64; 8192]; // 64 KiB, 8-byte aligned
    let buf_ptr = aligned_buf.as_mut_ptr() as *mut u8;
    let buf_bytes = (aligned_buf.len() * std::mem::size_of::<u64>()) as u32;

    loop {
        let ok = unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileFullDirectoryInfo,
                buf_ptr as *mut c_void,
                buf_bytes,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err != ERROR_NO_MORE_FILES && out.is_empty() {
                unsafe { CloseHandle(handle) };
                return Err(err);
            }
            break;
        }

        let mut offset = 0usize;
        loop {
            let entry_ptr = unsafe { buf_ptr.add(offset) as *const FILE_FULL_DIR_INFO };
            let info = unsafe { std::ptr::read_unaligned(entry_ptr) };
            let u16_count = (info.FileNameLength as usize) / 2;
            let name_ptr = unsafe {
                buf_ptr.add(offset + std::mem::offset_of!(FILE_FULL_DIR_INFO, FileName))
                    as *const u16
            };
            let mut u16_buf = vec![0u16; u16_count];
            unsafe {
                std::ptr::copy_nonoverlapping(name_ptr, u16_buf.as_mut_ptr(), u16_count);
            }
            let name = String::from_utf16_lossy(&u16_buf);
            if name != "." && name != ".." {
                let is_reparse = (info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0;
                if !is_reparse {
                    let is_dir = (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                    out.push(ScannedEntry {
                        path: dir.join(&name),
                        is_dir,
                        size_bytes: if is_dir { 0 } else { info.EndOfFile.max(0) as u64 },
                        modified: filetime_to_system_time(info.LastWriteTime),
                        accessed: filetime_to_system_time(info.LastAccessTime),
                    });
                }
            }
            if info.NextEntryOffset == 0 {
                break;
            }
            offset = offset.saturating_add(info.NextEntryOffset as usize);
            if offset >= buf_bytes as usize {
                break;
            }
        }
    }

    unsafe { CloseHandle(handle) };
    Ok(out)
}

fn read_dir_entries_with_fallback(dir: &Path, use_backup: bool) -> Vec<ScannedEntry> {
    match std::fs::read_dir(dir) {
        Ok(rd) => {
            let mut entries = Vec::new();
            for entry in rd.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                if ft.is_dir() {
                    entries.push(ScannedEntry {
                        path: entry.path(),
                        is_dir: true,
                        size_bytes: 0,
                        modified: None,
                        accessed: None,
                    });
                } else if ft.is_file() {
                    if let Ok(meta) = entry.metadata() {
                        entries.push(ScannedEntry {
                            path: entry.path(),
                            is_dir: false,
                            size_bytes: meta.len(),
                            modified: meta.modified().ok(),
                            accessed: meta.accessed().ok(),
                        });
                    }
                }
            }
            entries
        }
        Err(_) if use_backup => read_dir_backup(dir).unwrap_or_default(),
        Err(_) => Vec::new(),
    }
}

fn walk_tree_bfs(
    root: &Path,
    max_depth: usize,
    exclude_subpaths: Option<&[&str]>,
    use_backup: bool,
) -> (Vec<ScannedEntry>, Vec<(PathBuf, usize)>) {
    let mut files = Vec::new();
    let mut dirs = Vec::new();
    let mut queue = VecDeque::new();
    if dir_exists_backup(root) {
        dirs.push((root.to_path_buf(), 0usize));
        queue.push_back((root.to_path_buf(), 0usize));
    }

    while let Some((dir, depth)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        for entry in read_dir_entries_with_fallback(&dir, use_backup) {
            if entry.is_dir {
                if !path_matches_excluded_subpath(&entry.path, exclude_subpaths) {
                    dirs.push((entry.path.clone(), depth + 1));
                    if depth + 1 < max_depth {
                        queue.push_back((entry.path, depth + 1));
                    }
                }
            } else {
                files.push(entry);
            }
        }
    }
    (files, dirs)
}

fn walk_rule_entries(rule: &DirRule, use_backup: bool) -> Vec<ScannedEntry> {
    walk_tree_bfs(&rule.path, rule.max_depth, rule.exclude_subpaths.as_deref(), use_backup).0
}

fn walk_dirs_bottom_up(root: &Path, min_depth: usize, max_depth: usize, use_backup: bool) -> Vec<PathBuf> {
    let (_, dirs) = walk_tree_bfs(root, max_depth, None, use_backup);
    dirs.into_iter()
        .rev()
        .filter(|(_, depth)| *depth >= min_depth)
        .map(|(p, _)| p)
        .collect()
}

fn matches_rule_file(path: &Path, rule: &DirRule) -> bool {
    if let Some(exts) = rule.exts {
        let ok = path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| exts.iter().any(|x| e.eq_ignore_ascii_case(x)));
        if !ok {
            return false;
        }
    }
    if let Some(prefixes) = rule.prefixes {
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let ok = prefixes
            .iter()
            .any(|p| fname.to_ascii_lowercase().starts_with(p));
        if !ok {
            return false;
        }
    }
    true
}

fn walk_matching_rule_entries(
    rules: &[DirRule],
    min_age: Option<Duration>,
    exclusions: &[String],
    skip_locked: bool,
) -> Vec<ScannedEntry> {
    let mut out = Vec::new();
    let mut seen_dirs = HashSet::new();
    let mut seen_files = HashSet::new();
    let now = SystemTime::now();
    let elevated = is_process_elevated();

    for rule in rules {
        let norm_dir = safety::normalize_path_str(&rule.path);
        if !seen_dirs.insert(norm_dir) || !dir_exists_backup(&rule.path) {
            continue;
        }
        for entry in walk_rule_entries(rule, elevated) {
            let path = &entry.path;
            if !matches_rule_file(path, rule)
                || path_matches_excluded_subpath(path, rule.exclude_subpaths.as_deref())
                || safety::is_safe_to_delete(path, exclusions).is_err()
            {
                continue;
            }
            if !seen_files.insert(safety::normalize_path_str(path)) {
                continue;
            }
            if let (Some(min_d), Some(ts)) = (min_age, entry.modified) {
                if let Ok(age) = now.duration_since(ts) {
                    if age < min_d {
                        continue;
                    }
                }
            }
            if skip_locked && !is_file_deletable_now(path, elevated) {
                continue;
            }
            out.push(entry);
        }
    }
    out
}

fn scan_dir_rules(
    rules: &[DirRule],
    cat_id: &str,
    min_age: Option<Duration>,
    source_label: Option<&str>,
    selected_default: bool,
    exclusions: &[String],
    probe_deletable: bool,
) -> (Vec<CleanItem>, u64, usize) {
    let mut all_items = Vec::new();
    let mut total_bytes = 0u64;
    let mut total_count = 0usize;
    let now = SystemTime::now();

    for entry in walk_matching_rule_entries(rules, min_age, exclusions, probe_deletable) {
        let size = entry.size_bytes;
        total_bytes = total_bytes.saturating_add(size);
        total_count += 1;

        if all_items.len() < MAX_SORT_CANDIDATES {
            let days = entry
                .accessed
                .or(entry.modified)
                .and_then(|t| now.duration_since(t).ok())
                .map(|d| d.as_secs() / 86400);
            let name = entry
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_string();
            all_items.push(CleanItem {
                id: format!("{cat_id}::{total_count}"),
                path: entry.path.to_string_lossy().to_string(),
                name,
                size_bytes: size,
                selected: selected_default,
                category_id: cat_id.to_string(),
                source_label: source_label.map(|s| s.to_string()),
                last_accessed_days: days,
                detail: None,
                protected_note: None,
                is_directory: false,
            });
        }
    }

    all_items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    all_items.truncate(MAX_ITEMS_PER_CATEGORY);
    (all_items, total_bytes, total_count)
}

fn collect_paths_from_rules(
    rules: &[DirRule],
    min_age: Option<Duration>,
    exclusions: &[String],
    skip_locked: bool,
) -> Vec<PathBuf> {
    walk_matching_rule_entries(rules, min_age, exclusions, skip_locked)
        .into_iter()
        .map(|entry| entry.path)
        .collect()
}

fn single_file_stat(
    path: &Path,
    category_id: &str,
    label: &str,
    selected: bool,
    detail: Option<&str>,
    note: Option<&str>,
) -> (Vec<CleanItem>, u64, usize) {
    if !file_exists_backup(path) {
        return (Vec::new(), 0, 0);
    }
    let size = file_size_backup(path);
    let item = CleanItem {
        id: format!("{category_id}::1"),
        path: path.to_string_lossy().to_string(),
        name: label.to_string(),
        size_bytes: size,
        selected,
        category_id: category_id.to_string(),
        source_label: None,
        last_accessed_days: None,
        detail: detail.map(|s| s.to_string()),
        protected_note: note.map(|s| s.to_string()),
        is_directory: false,
    };
    (vec![item], size, 1)
}

fn dir_aggregate_stat(
    dir: &Path,
    category_id: &str,
    label: &str,
    selected: bool,
    max_files: usize,
) -> (Vec<CleanItem>, u64, usize) {
    if !dir_exists_backup(dir) {
        return (Vec::new(), 0, 0);
    }
    let mut total = 0u64;
    let mut files = 0usize;
    let rule = DirRule::new(dir.to_path_buf(), 8);
    for entry in walk_rule_entries(&rule, is_process_elevated()) {
        if !entry.is_dir {
            total = total.saturating_add(entry.size_bytes);
            files += 1;
            if files >= max_files {
                break;
            }
        }
    }
    if total == 0 && files == 0 {
        return (Vec::new(), 0, 0);
    }
    let item = CleanItem {
        id: format!("{category_id}::dir"),
        path: dir.to_string_lossy().to_string(),
        name: label.to_string(),
        size_bytes: total,
        selected,
        category_id: category_id.to_string(),
        source_label: None,
        last_accessed_days: None,
        detail: Some(format!("{files} files inspected")),
        protected_note: None,
        is_directory: true,
    };
    (vec![item], total, 1)
}

struct CategorySpec<'a> {
    id: &'a str,
    name: &'a str,
    description: &'a str,
    section: &'a str,
    recommended: bool,
    risk_level: &'a str,
    requires_admin: bool,
    requires_reboot: bool,
    action_kind: &'a str,
    can_clean: bool,
    action_note: Option<String>,
    locations: Vec<String>,
    items: Vec<CleanItem>,
    total_bytes: u64,
    item_count: usize,
}

fn make_category(spec: CategorySpec<'_>) -> CleanCategory {
    let truncated = spec.item_count > spec.items.len();
    CleanCategory {
        id: spec.id.to_string(),
        name: spec.name.to_string(),
        description: spec.description.to_string(),
        section: spec.section.to_string(),
        recommended: spec.recommended,
        risk_level: spec.risk_level.to_string(),
        requires_admin: spec.requires_admin,
        requires_reboot: spec.requires_reboot,
        action_kind: spec.action_kind.to_string(),
        can_clean: spec.can_clean,
        action_note: spec.action_note,
        locations: spec.locations,
        total_bytes: spec.total_bytes,
        item_count: spec.item_count,
        items: spec.items,
        truncated,
    }
}

fn env_dirs() -> (PathBuf, PathBuf, PathBuf) {
    let local_app = dirs::data_local_dir().unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"));
    let roaming_app = dirs::config_dir().unwrap_or_else(|| PathBuf::from(r"C:\Users\Public"));
    let user_profile = std::env::var("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(r"C:\Users\Public"));
    (local_app, roaming_app, user_profile)
}

fn temp_file_rules() -> Vec<DirRule> {
    let (local_app, roaming_app, _) = env_dirs();
    vec![
        DirRule::new(std::env::temp_dir(), 8),
        DirRule::new(local_app.join("Temp"), 8),
        DirRule::new(roaming_app.join("Temp"), 8),
        DirRule::new(PathBuf::from(r"C:\Windows\Temp"), 8),
        DirRule::new(PathBuf::from(r"C:\Windows\SystemTemp"), 8),
        DirRule::new(PathBuf::from(r"C:\Windows\ServiceProfiles\LocalService\AppData\Local\Temp"), 6),
        DirRule::new(PathBuf::from(r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp"), 6),
        DirRule::new(local_app.join(r"pip\cache"), 6),
        DirRule::new(roaming_app.join(r"360Safe\multitip\Cache\Default\Cache\Cache_Data"), 6),
        DirRule::new(roaming_app.join(r"clash_win\Cache\Cache_Data"), 6),
    ]
}

fn ms_apps_rules() -> Vec<DirRule> {
    let (local_app, _, _) = env_dirs();
    let mut rules = vec![
        DirRule::new(PathBuf::from(r"C:\Windows\assembly\NativeImages_v2.0.50727_32"), 4)
            .with_exts(&["dll", "exe", "aux"]),
        DirRule::new(PathBuf::from(r"C:\Windows\assembly\NativeImages_v2.0.50727_64"), 4)
            .with_exts(&["dll", "exe", "aux"]),
        DirRule::new(PathBuf::from(r"C:\Windows\assembly\NativeImages_v4.0.30319_32"), 4)
            .with_exts(&["dll", "exe", "aux"]),
        DirRule::new(PathBuf::from(r"C:\Windows\assembly\NativeImages_v4.0.30319_64"), 4)
            .with_exts(&["dll", "exe", "aux"]),
        DirRule::new(PathBuf::from(r"C:\Windows\assembly\temp"), 4),
        DirRule::new(PathBuf::from(r"C:\Windows\Microsoft.NET\Framework"), 4).with_exts(&["log"]),
        DirRule::new(PathBuf::from(r"C:\Windows\Microsoft.NET\Framework64"), 4).with_exts(&["log"]),
    ];
    let packages_dir = local_app.join("Packages");
    if let Ok(entries) = std::fs::read_dir(&packages_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !dir_exists_backup(&p) {
                continue;
            }
            for sub in [
                "TempState",
                r"AC\Temp",
                r"AC\INetCache",
                r"LocalCache\Local\Microsoft\Windows\Caches",
            ] {
                let candidate = p.join(sub);
                if dir_exists_backup(&candidate) {
                    rules.push(DirRule::new(candidate, 6));
                }
            }
        }
    }
    rules
}

fn search_index_rules() -> Vec<DirRule> {
    vec![DirRule::new(
        PathBuf::from(r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows"),
        8,
    )]
}

fn log_file_rules() -> Vec<DirRule> {
    let (local_app, roaming_app, _) = env_dirs();
    const SKIP_TEMP_CACHE: &[&str] = &[r"\temp\", r"\webcache\", r"\pip\cache\"];
    let logs_rule = if is_process_active(&["tiworker.exe", "trustedinstaller.exe", "dism.exe", "dismhost.exe"]) {
        DirRule::new(PathBuf::from(r"C:\Windows\Logs"), 6)
            .with_exts(&["log", "etl", "txt", "cab"])
            .with_exclude_subpaths(&[r"\cbs\", r"\dism\"])
    } else {
        DirRule::new(PathBuf::from(r"C:\Windows\Logs"), 6).with_exts(&["log", "etl", "txt", "cab"])
    };
    vec![
        DirRule::new(PathBuf::from(r"C:\Windows"), 1).with_exts(&["log", "cab", "txt"]),
        logs_rule,
        DirRule::new(PathBuf::from(r"C:\Windows\Debug"), 4).with_exts(&["log", "txt"]),
        DirRule::new(PathBuf::from(r"C:\Windows\security\logs"), 4).with_exts(&["log", "txt"]),
        DirRule::new(PathBuf::from(r"C:\Windows\Panther"), 4).with_exts(&["log", "etl"]),
        DirRule::new(PathBuf::from(r"C:\Windows\System32\LogFiles"), 5).with_exts(&["log", "etl", "txt", "evtx"]),
        DirRule::new(PathBuf::from(r"C:\Windows\System32\wbem\Logs"), 3).with_exts(&["log"]),
        DirRule::new(PathBuf::from(r"C:\Windows\appcompat\AIDD\Buffer"), 2),
        DirRule::new(PathBuf::from(r"C:\Windows\appcompat"), 4).with_exts(&["log", "cab", "txt", "tmp"]),
        DirRule::new(PathBuf::from(r"C:\Windows\INF"), 2).with_exts(&["log"]),
        DirRule::new(PathBuf::from(r"C:\Windows\System32\spool\drivers\W32X86\PCC"), 3).with_exts(&["cab", "log"]),
        DirRule::new(PathBuf::from(r"C:\Windows\System32\spool\drivers\x64\PCC"), 3).with_exts(&["cab", "log"]),
        DirRule::new(
            PathBuf::from(r"C:\Windows\System32\config\systemprofile\AppData\Local\DataSharing\Storage"),
            3,
        )
        .with_exts(&["log"]),
        DirRule::new(PathBuf::from(r"C:\ProgramData\USOShared\Logs"), 4).with_exts(&["etl", "log"]),
        DirRule::new(PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive"), 6),
        DirRule::new(
            local_app.join(r"Packages\Microsoft.Windows.Search_cw5n1h2txyewy\LocalState\DeviceSearchCache"),
            4,
        ),
        DirRule::new(local_app.join(r"npm-cache\_logs"), 2).with_exts(&["log"]),
        DirRule::new(local_app, 8)
            .with_exts(&["log"])
            .with_exclude_subpaths(SKIP_TEMP_CACHE),
        DirRule::new(roaming_app, 8)
            .with_exts(&["log"])
            .with_exclude_subpaths(&[r"\temp\"]),
    ]
}

fn font_cache_rules() -> Vec<DirRule> {
    vec![
        DirRule::new(PathBuf::from(r"C:\Windows\ServiceProfiles\LocalService\AppData\Local\FontCache"), 3)
            .with_exts(&["dat"]),
    ]
}

fn system_cache_rules() -> Vec<DirRule> {
    let (local_app, _, user_profile) = env_dirs();
    vec![
        DirRule::new(PathBuf::from(r"C:\Windows\Prefetch"), 3),
        DirRule::new(local_app.join(r"Microsoft\Windows\Caches"), 4),
        DirRule::new(PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Caches"), 4),
        DirRule::new(local_app.join("D3DSCache"), 6),
        DirRule::new(local_app.join(r"Microsoft\DirectX Shader Cache"), 6),
        DirRule::new(local_app.join(r"NVIDIA\DXCache"), 6),
        DirRule::new(local_app.join(r"NVIDIA\GLCache"), 6),
        DirRule::new(local_app.join(r"NVIDIA\OptixCache"), 6),
        DirRule::new(local_app.join(r"AMD\DxCache"), 6),
        DirRule::new(local_app.join(r"AMD\GLCache"), 6),
        DirRule::new(local_app.join(r"Intel\ShaderCache"), 6),
        DirRule::new(local_app.join(r"Microsoft\Windows\INetCache"), 6),
        DirRule::new(local_app.join(r"Microsoft\Windows\WebCache"), 4).with_exts(&["log", "jrs"]),
        DirRule::new(user_profile.join(r"AppData\LocalLow\Microsoft\CryptnetUrlCache\Content"), 4),
        DirRule::new(user_profile.join(r"AppData\LocalLow\Microsoft\CryptnetUrlCache\MetaData"), 4),
        DirRule::new(
            PathBuf::from(r"C:\Windows\System32\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache\Content"),
            3,
        ),
        DirRule::new(
            PathBuf::from(r"C:\Windows\SysWOW64\config\systemprofile\AppData\LocalLow\Microsoft\CryptnetUrlCache\Content"),
            3,
        ),
        DirRule::new(
            PathBuf::from(r"C:\Windows\ServiceProfiles\NetworkService\AppData\LocalLow\Microsoft\CryptnetUrlCache\Content"),
            3,
        ),
        DirRule::new(
            PathBuf::from(r"C:\Windows\NetworkService\NetworkService\AppData\LocalLow\Microsoft\CryptnetUrlCache\Content"),
            3,
        ),
    ]
}

fn office_cache_rules() -> Vec<DirRule> {
    let (local_app, _, _) = env_dirs();
    vec![
        DirRule::new(PathBuf::from(r"C:\MSOCache"), 6),
        DirRule::new(local_app.join(r"Microsoft\Office\16.0\OfficeFileCache"), 6),
        DirRule::new(local_app.join(r"Microsoft\Office\16.0\Wef"), 6),
        DirRule::new(local_app.join(r"Microsoft\Office\16.0\BackstageInAppNavCache"), 6),
        DirRule::new(local_app.join(r"Microsoft\Office\15.0\OfficeFileCache"), 6),
        DirRule::new(local_app.join(r"Microsoft\Office\OTele"), 4).with_exts(&["etl", "db", "log"]),
        DirRule::new(local_app.join(r"Microsoft\OneDrive\logs"), 4).with_exts(&["log", "odl", "aodl"]),
        DirRule::new(local_app.join(r"Microsoft\Olk\cache"), 4),
    ]
}

fn leftover_install_rules() -> Vec<DirRule> {
    let (local_app, _, _) = env_dirs();
    let mut rules = vec![
        DirRule::new(PathBuf::from(r"C:\Windows\CbsTemp"), 6),
        DirRule::new(local_app.join("SquirrelTemp"), 6),
        DirRule::new(PathBuf::from(r"C:\Windows\Downloaded Program Files"), 4),
        DirRule::new(PathBuf::from(r"C:\Windows\SoftwareDistribution\PostRebootEventCache.V2"), 4),
        DirRule::new(PathBuf::from(r"C:\Windows\Installer"), 1).with_exts(&["tmp"]),
        DirRule::new(PathBuf::from(r"C:\Windows\Installer\$PatchCache$\Managed"), 6).with_exts(&["tmp"]),
    ];
    if let Ok(entries) = std::fs::read_dir(&local_app) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir()
                && entry
                    .file_name()
                    .to_string_lossy()
                    .to_ascii_lowercase()
                    .ends_with("-updater")
            {
                rules.push(DirRule::new(p, 4).with_exts(&["exe", "msi", "nupkg", "tmp"]));
            }
        }
    }
    rules
}

fn help_file_rules() -> Vec<DirRule> {
    let (local_app, _, _) = env_dirs();
    vec![
        DirRule::new(PathBuf::from(r"C:\Windows\Help\Windows"), 6),
        DirRule::new(PathBuf::from(r"C:\Windows\Help"), 6).with_exts(&["gid", "fts", "tmp"]),
        DirRule::new(local_app.join("Help"), 6).with_exts(&["gid", "fts", "tmp"]),
    ]
}

fn dump_file_rules() -> Vec<DirRule> {
    let (local_app, _, _) = env_dirs();
    vec![
        DirRule::new(PathBuf::from(r"C:\Windows\Minidump"), 4),
        DirRule::new(PathBuf::from(r"C:\Windows\LiveKernelReports"), 4).with_exts(&["dmp"]),
        DirRule::new(local_app.join("CrashDumps"), 4),
    ]
}

fn system_backup_rules() -> Vec<DirRule> {
    vec![
        DirRule::new(PathBuf::from(r"C:\Windows\Logs\WindowsBackup"), 4),
        DirRule::new(PathBuf::from(r"C:\Windows\System32\config\RegBack"), 3),
        DirRule::new(PathBuf::from(r"C:\Windows\ServicePackFiles"), 6),
        DirRule::new(PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER\Temp"), 4),
    ]
}

pub(crate) fn parse_vss_used_bytes(output: &str) -> Option<u64> {
    for line in output.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if !lower.starts_with("used shadow copy storage space:") {
            continue;
        }
        let Some((_, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let value_part = rhs.split('(').next().unwrap_or(rhs).trim();
        let mut parts = value_part.split_whitespace();
        let Some(num_str) = parts.next() else {
            continue;
        };
        let Ok(val) = num_str.replace(',', "").parse::<f64>() else {
            continue;
        };
        let unit = parts.next().unwrap_or("bytes").to_ascii_lowercase();
        let mult: f64 = match unit.as_str() {
            "b" | "byte" | "bytes" => 1.0,
            "kb" => 1024.0,
            "mb" => 1024.0 * 1024.0,
            "gb" => 1024.0 * 1024.0 * 1024.0,
            "tb" => 1024.0 * 1024.0 * 1024.0 * 1024.0,
            _ => 1.0,
        };
        if val >= 0.0 {
            return Some((val * mult).round() as u64);
        }
    }
    None
}

pub(crate) fn extract_shadow_ids(output: &str) -> Vec<String> {
    let mut ids = Vec::new();
    for line in output.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if lower.starts_with("shadow copy id:") {
            if let Some((_, rhs)) = trimmed.split_once(':') {
                let id = rhs.trim();
                if id.starts_with('{') && id.ends_with('}') {
                    ids.push(id.to_string());
                }
            }
        }
    }
    ids
}

fn query_vss_shadow_storage() -> Option<(u64, usize)> {
    if !is_process_elevated() {
        return None;
    }
    let storage_out = run_hidden_command_timeout(
        "vssadmin.exe",
        &["list", "shadowstorage", "/for=C:"],
        Duration::from_secs(6),
    )
    .ok()?;
    let storage_text = String::from_utf8_lossy(&storage_out.stdout);
    let bytes = parse_vss_used_bytes(&storage_text)?;
    if bytes == 0 {
        return None;
    }
    let count = run_hidden_command_timeout(
        "vssadmin.exe",
        &["list", "shadows", "/for=C:"],
        Duration::from_secs(6),
    )
    .ok()
    .map(|o| extract_shadow_ids(&String::from_utf8_lossy(&o.stdout)).len())
    .unwrap_or(0);
    Some((bytes, count.max(1)))
}

fn delete_c_shadow_copies() -> Result<u64, String> {
    let Some((before, _)) = query_vss_shadow_storage() else {
        return Ok(0);
    };
    let shadows_out = run_hidden_command_timeout(
        "vssadmin.exe",
        &["list", "shadows", "/for=C:"],
        Duration::from_secs(8),
    )
    .map_err(|e| format!("Failed to list VSS shadow copies: {e}"))?;
    let ids = extract_shadow_ids(&String::from_utf8_lossy(&shadows_out.stdout));

    let res = run_hidden_command_timeout(
        "vssadmin.exe",
        &["Delete", "Shadows", "/For=C:", "/Quiet"],
        Duration::from_secs(30),
    );
    let remaining = query_vss_shadow_storage().map(|(b, _)| b).unwrap_or(0);
    if remaining == 0 {
        return Ok(before);
    }
    for id in &ids {
        let arg = format!("/Shadow={id}");
        let _ = run_hidden_command_timeout(
            "vssadmin.exe",
            &["Delete", "Shadows", &arg, "/Quiet"],
            Duration::from_secs(15),
        );
    }
    let after = query_vss_shadow_storage().map(|(b, _)| b).unwrap_or(0);
    let freed = before.saturating_sub(after);
    if freed == 0 {
        if let Ok(out) = res {
            let msg = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !out.status.success() && !msg.is_empty() {
                return Err(msg);
            }
        }
    }
    Ok(freed)
}

fn update_cache_rules() -> Vec<DirRule> {
    vec![
        DirRule::new(PathBuf::from(r"C:\Windows\SoftwareDistribution\Download"), 8),
        DirRule::new(PathBuf::from(r"C:\Windows\SoftwareDistribution\DataStore"), 4),
        DirRule::new(PathBuf::from(r"C:\Windows\SoftwareDistribution\SLS"), 4).with_exts(&["cab", "log"]),
        DirRule::new(PathBuf::from(r"C:\Windows\Logs\WindowsUpdate"), 4).with_exts(&["etl", "log"]),
        DirRule::new(
            PathBuf::from(r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"),
            6,
        ),
        DirRule::new(
            PathBuf::from(r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Logs"),
            4,
        )
        .with_exts(&["etl"]),
    ]
}

fn defender_rules() -> Vec<DirRule> {
    let mut rules = vec![
        DirRule::new(PathBuf::from(r"C:\ProgramData\Microsoft\Windows Defender\Support"), 4),
        DirRule::new(PathBuf::from(r"C:\ProgramData\Microsoft\Windows Defender\LocalCopy"), 4),
    ];
    // When Microsoft Defender (MsMpEng.exe / WdFilter.sys) is active, Scans\History and Definition Updates\Backup
    // are tamper-protected kernel stores that reject deletion even for Administrators.
    if !is_process_active(&["msmpeng.exe"]) {
        rules.push(DirRule::new(
            PathBuf::from(r"C:\ProgramData\Microsoft\Windows Defender\Scans\History"),
            4,
        ));
        rules.push(DirRule::new(
            PathBuf::from(r"C:\ProgramData\Microsoft\Windows Defender\Definition Updates\Backup"),
            4,
        ));
    }
    rules
}

fn diagnostic_rules() -> Vec<DirRule> {
    vec![
        DirRule::new(PathBuf::from(r"C:\ProgramData\Microsoft\Windows\WER\ReportQueue"), 6),
        DirRule::new(PathBuf::from(r"C:\Windows\diagnostics\system"), 4).with_exts(&["log", "dmp", "tmp"]),
        DirRule::new(PathBuf::from(r"C:\PerfLogs\System\Diagnostics"), 6),
        DirRule::new(PathBuf::from(r"C:\ProgramData\Microsoft\Diagnosis\ETLLogs"), 4).with_exts(&["etl"]),
    ]
}

fn thumbnail_rules() -> Vec<DirRule> {
    let (local_app, _, _) = env_dirs();
    vec![DirRule::new(local_app.join(r"Microsoft\Windows\Explorer"), 3)
        .with_exts(&["db"])
        .with_prefixes(&["thumbcache_", "iconcache_"])]
}

fn driver_backup_rules() -> Vec<DirRule> {
    vec![
        DirRule::new(PathBuf::from(r"C:\NVIDIA"), 8),
        DirRule::new(PathBuf::from(r"C:\AMD"), 8),
        DirRule::new(PathBuf::from(r"C:\Intel\ExtremeGraphics"), 6),
        DirRule::new(PathBuf::from(r"C:\DRIVERS"), 8),
    ]
}

pub(crate) fn registered_event_channels() -> HashSet<String> {
    let mut set = HashSet::new();
    if let Ok(out) = run_hidden_command_timeout("wevtutil.exe", &["el"], Duration::from_secs(6)) {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let t = line.trim().to_ascii_lowercase();
                if !t.is_empty() {
                    set.insert(t);
                }
            }
        }
    }
    set
}

pub(crate) fn collect_cleanable_event_logs() -> Vec<(PathBuf, String, u64)> {
    let dir = Path::new(r"C:\Windows\System32\winevt\Logs");
    if !dir.is_dir() {
        return Vec::new();
    }
    let channels = registered_event_channels();
    let elevated = is_process_elevated();
    let mut out = Vec::new();

    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if !p.is_file() {
                continue;
            }
            let is_evtx = p
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("evtx"));
            if !is_evtx {
                continue;
            }
            let fname = p.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            if fname.to_ascii_lowercase().starts_with("archive-") {
                if sz > 0 && is_file_deletable_now(&p, elevated) {
                    out.push((p, fname, sz));
                }
                continue;
            }
            if fname.eq_ignore_ascii_case("Security.evtx") || sz <= 2_097_152 {
                continue;
            }
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
            let channel = stem.replace("%4", "/").to_ascii_lowercase();
            if channels.is_empty() || channels.contains(&channel) {
                out.push((p, fname, sz));
            }
        }
    }
    out.sort_by(|a, b| b.2.cmp(&a.2));
    out
}

fn scan_event_log_files() -> (Vec<CleanItem>, u64, usize) {
    let found = collect_cleanable_event_logs();
    let mut items = Vec::new();
    let mut total_bytes = 0u64;
    let count = found.len();

    for (idx, (p, name, sz)) in found.into_iter().enumerate() {
        total_bytes = total_bytes.saturating_add(sz);
        if idx < 120 {
            items.push(CleanItem {
                id: format!("sp_log_files::evt::{}", idx + 1),
                path: p.to_string_lossy().to_string(),
                name,
                size_bytes: sz,
                selected: true,
                category_id: "sp_log_files".to_string(),
                source_label: Some("Windows Event Logs".to_string()),
                last_accessed_days: None,
                detail: Some("Cleared safely via Windows wevtutil".to_string()),
                protected_note: None,
                is_directory: false,
            });
        }
    }
    (items, total_bytes, count)
}

fn rules_locations(rules: &[DirRule]) -> Vec<String> {
    rules.iter().map(|r| r.path.to_string_lossy().to_string()).collect()
}

/// Scans C: across ONLY the requested KingShiper C Disk Cleanup categories:
/// - Specified Programs (5): Temp Files, MS Apps, Log Files, System Cache, Recycle Bin
/// - Rarely Used Files (15): Office Cache, Windows.old, Leftover Installation Files,
///   Virtual Memory Relocation, Help Files, System Dump Files, Hibernation Files,
///   System Backups, System Update Cache, Windows Defender Data, Diagnostic Data,
///   Thumbnail Cache, Driver Backups, Windows.~BT, WinSxS
pub fn scan_c_drive_cleanup(exclusions: &[String], skip_recent_temp: bool) -> CDriveScanResult {
    let start = Instant::now();
    enable_cleanup_privileges();
    let drives = list_fixed_drives();
    let c_drive = drives.iter().find(|d| d.is_system_drive).cloned();
    let vm_status: VirtualMemoryStatus = inspect_virtual_memory(&drives);
    let min_temp_age = if skip_recent_temp { Some(Duration::from_secs(5)) } else { None };

    let mut categories = Vec::with_capacity(20);

    // =========================================================================
    // 1. SPECIFIED PROGRAMS (5 features)
    // =========================================================================
    let elevated = is_process_elevated();
    let t_rules = temp_file_rules();
    let (temp_items, temp_bytes, temp_count) = scan_dir_rules(
        &t_rules,
        "sp_temp_files",
        min_temp_age,
        Some("User & System Temp"),
        true,
        exclusions,
        true,
    );
    categories.push(make_category(CategorySpec {
        id: "sp_temp_files",
        name: "Temp Files",
        description: "Temporary files generated by Windows, users, and installed programs.",
        section: "specified_programs",
        recommended: true,
        risk_level: "Safe",
        requires_admin: false,
        requires_reboot: false,
        action_kind: "files",
        can_clean: temp_bytes > 0,
        action_note: None,
        locations: rules_locations(&t_rules),
        items: temp_items,
        total_bytes: temp_bytes,
        item_count: temp_count,
    }));

    let ms_rules = ms_apps_rules();
    let (ms_items, ms_bytes, ms_count) = scan_dir_rules(
        &ms_rules,
        "sp_ms_apps",
        None,
        Some(".NET Native Images & UWP Caches"),
        true,
        exclusions,
        true,
    );
    categories.push(make_category(CategorySpec {
        id: "sp_ms_apps",
        name: "MS Apps",
        description: ".NET Native Image caches, assembly temp files, Framework logs, and UWP app temp caches.",
        section: "specified_programs",
        recommended: true,
        risk_level: "Safe",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "files",
        can_clean: ms_bytes > 0,
        action_note: None,
        locations: rules_locations(&ms_rules),
        items: ms_items,
        total_bytes: ms_bytes,
        item_count: ms_count,
    }));

    let l_rules = log_file_rules();
    let (mut log_items, mut log_bytes, mut log_count) = scan_dir_rules(
        &l_rules,
        "sp_log_files",
        None,
        Some("Windows & App Logs"),
        true,
        exclusions,
        true,
    );
    let mut log_seen_paths: HashSet<String> = log_items
        .iter()
        .map(|it| safety::normalize_path_str(Path::new(&it.path)))
        .collect();
    let idx_rules = search_index_rules();
    let (idx_items, idx_bytes, idx_count) = scan_dir_rules(
        &idx_rules,
        "sp_log_files",
        None,
        Some("Windows Search Index"),
        true,
        exclusions,
        true,
    );
    for it in idx_items {
        log_seen_paths.insert(safety::normalize_path_str(Path::new(&it.path)));
        log_items.push(it);
    }
    log_bytes = log_bytes.saturating_add(idx_bytes);
    log_count += idx_count;
    for root_log in [
        r"C:\Windows\setupact.log",
        r"C:\Windows\setuperr.log",
        r"C:\Windows\WindowsUpdate.log",
        r"C:\Windows\PFRO.log",
        r"C:\Windows\DPINST.log",
        r"C:\Windows\TSSysprep.log",
        r"C:\Windows\DtcInstall.log",
    ] {
        let p = Path::new(root_log);
        let norm = safety::normalize_path_str(p);
        if log_seen_paths.contains(&norm) {
            continue;
        }
        if file_exists_backup(p) {
            let sz = file_size_backup(p);
            if sz > 0
                && safety::is_safe_to_delete(p, exclusions).is_ok()
                && is_file_deletable_now(p, elevated)
            {
                log_seen_paths.insert(norm);
                log_bytes = log_bytes.saturating_add(sz);
                log_count += 1;
                if log_items.len() < MAX_ITEMS_PER_CATEGORY {
                    log_items.push(CleanItem {
                        id: format!("sp_log_files::root::{log_count}"),
                        path: root_log.to_string(),
                        name: p.file_name().and_then(|n| n.to_str()).unwrap_or("log").to_string(),
                        size_bytes: sz,
                        selected: true,
                        category_id: "sp_log_files".to_string(),
                        source_label: Some("Windows Setup Logs".to_string()),
                        last_accessed_days: None,
                        detail: None,
                        protected_note: None,
                        is_directory: false,
                    });
                }
            }
        }
    }
    let (evt_items, evt_bytes, evt_count) = scan_event_log_files();
    log_bytes = log_bytes.saturating_add(evt_bytes);
    log_count += evt_count;
    log_items.extend(evt_items);
    log_items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    log_items.truncate(MAX_ITEMS_PER_CATEGORY);
    let mut log_locs = rules_locations(&l_rules);
    log_locs.push(r"C:\ProgramData\Microsoft\Search\Data\Applications\Windows (WSearch paused during clean)".to_string());
    log_locs.push(r"C:\Windows\System32\winevt\Logs (*.evtx via wevtutil)".to_string());
    categories.push(make_category(CategorySpec {
        id: "sp_log_files",
        name: "Log Files",
        description: "Windows system logs, update logs, Search Index, Event Logs (.evtx via wevtutil), and app logs.",
        section: "specified_programs",
        recommended: true,
        risk_level: "Safe",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "files",
        can_clean: log_bytes > 0,
        action_note: if !elevated {
            Some("Elevate to Administrator to include Windows Search Index and protected system logs.".to_string())
        } else {
            None
        },
        locations: log_locs,
        items: log_items,
        total_bytes: log_bytes,
        item_count: log_count,
    }));

    let mut c_rules = system_cache_rules();
    let f_rules = font_cache_rules();
    let (mut sc_items, mut sc_bytes, mut sc_count) = scan_dir_rules(
        &c_rules,
        "sp_system_cache",
        None,
        Some("System Cache"),
        true,
        exclusions,
        true,
    );
    let (fc_items, fc_bytes, fc_count) = scan_dir_rules(
        &f_rules,
        "sp_system_cache",
        None,
        Some("Windows Font Cache"),
        true,
        exclusions,
        false,
    );
    sc_items.extend(fc_items);
    sc_bytes = sc_bytes.saturating_add(fc_bytes);
    sc_count += fc_count;
    sc_items.sort_by(|a, b| b.size_bytes.cmp(&a.size_bytes));
    sc_items.truncate(MAX_ITEMS_PER_CATEGORY);
    c_rules.extend(f_rules);
    categories.push(make_category(CategorySpec {
        id: "sp_system_cache",
        name: "System Cache",
        description: "Prefetch, FontCache, D3D/GPU shader caches, Windows Caches, WebCache, and CryptnetUrlCache.",
        section: "specified_programs",
        recommended: true,
        risk_level: "Safe",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "files",
        can_clean: sc_bytes > 0,
        action_note: None,
        locations: rules_locations(&c_rules),
        items: sc_items,
        total_bytes: sc_bytes,
        item_count: sc_count,
    }));

    let (rb_bytes, rb_count) = query_recycle_bin(r"C:\");
    let rb_items = if rb_bytes > 0 || rb_count > 0 {
        vec![CleanItem {
            id: "sp_recycle_bin::root".to_string(),
            path: r"C:\$Recycle.Bin".to_string(),
            name: format!("Recycle Bin ({rb_count} items)"),
            size_bytes: rb_bytes,
            selected: true,
            category_id: "sp_recycle_bin".to_string(),
            source_label: Some("Windows Shell".to_string()),
            last_accessed_days: None,
            detail: Some("Emptied safely via Win32 SHEmptyRecycleBinW".to_string()),
            protected_note: None,
            is_directory: true,
        }]
    } else {
        Vec::new()
    };
    categories.push(make_category(CategorySpec {
        id: "sp_recycle_bin",
        name: "Recycle Bin",
        description: "Deleted files currently stored in the C:\\ Recycle Bin.",
        section: "specified_programs",
        recommended: true,
        risk_level: "Safe",
        requires_admin: false,
        requires_reboot: false,
        action_kind: "recycle_bin",
        can_clean: rb_bytes > 0 || rb_count > 0,
        action_note: None,
        locations: vec![r"C:\$Recycle.Bin".to_string()],
        items: rb_items,
        total_bytes: rb_bytes,
        item_count: rb_count,
    }));

    // =========================================================================
    // 2. RARELY USED FILES (15 features)
    // =========================================================================
    let off_rules = office_cache_rules();
    let (off_items, off_bytes, off_count) = scan_dir_rules(
        &off_rules,
        "ru_office_cache",
        None,
        Some("Microsoft Office"),
        true,
        exclusions,
        true,
    );
    categories.push(make_category(CategorySpec {
        id: "ru_office_cache",
        name: "Office Cache",
        description: "Installation and document backup caches of Microsoft Office (MSOCache & OfficeFileCache).",
        section: "rarely_used_files",
        recommended: true,
        risk_level: "Safe",
        requires_admin: false,
        requires_reboot: false,
        action_kind: "files",
        can_clean: off_bytes > 0,
        action_note: None,
        locations: rules_locations(&off_rules),
        items: off_items,
        total_bytes: off_bytes,
        item_count: off_count,
    }));

    let (mut winold_items, mut winold_bytes, mut winold_count) =
        dir_aggregate_stat(Path::new(r"C:\Windows.old"), "ru_windows_old", r"C:\Windows.old", false, 8000);
    if winold_count == 0 {
        let (alt_items, alt_bytes, alt_count) =
            dir_aggregate_stat(Path::new(r"C:\Win.old"), "ru_windows_old", r"C:\Win.old", false, 8000);
        winold_items = alt_items;
        winold_bytes = alt_bytes;
        winold_count = alt_count;
    }
    categories.push(make_category(CategorySpec {
        id: "ru_windows_old",
        name: "Windows.old",
        description: "Old system files retained after major Windows upgrades.",
        section: "rarely_used_files",
        recommended: false,
        risk_level: "Review",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "files",
        can_clean: winold_bytes > 0,
        action_note: Some("Review before cleaning: removes rollback to previous Windows version.".to_string()),
        locations: vec![r"C:\Windows.old".to_string(), r"C:\Win.old".to_string()],
        items: winold_items,
        total_bytes: winold_bytes,
        item_count: winold_count,
    }));

    let left_rules = leftover_install_rules();
    let (left_items, left_bytes, left_count) = scan_dir_rules(
        &left_rules,
        "ru_installed_leftovers",
        None,
        Some("Installer Remnants"),
        true,
        exclusions,
        true,
    );
    categories.push(make_category(CategorySpec {
        id: "ru_installed_leftovers",
        name: "Leftover Installation Files",
        description: "Redundant setup extraction and Windows installer temporary remnants.",
        section: "rarely_used_files",
        recommended: true,
        risk_level: "Safe",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "files",
        can_clean: left_bytes > 0,
        action_note: None,
        locations: rules_locations(&left_rules),
        items: left_items,
        total_bytes: left_bytes,
        item_count: left_count,
    }));

    let (vm_items, vm_bytes, vm_count) = single_file_stat(
        Path::new(r"C:\pagefile.sys"),
        "ru_virtual_memory",
        "Virtual Memory (C:\\pagefile.sys)",
        false,
        Some(&vm_status.status_note),
        if vm_status.can_relocate {
            None
        } else {
            Some("Protected: requires a secondary fixed drive to relocate safely.")
        },
    );
    categories.push(make_category(CategorySpec {
        id: "ru_virtual_memory",
        name: "Virtual Memory Relocation",
        description: "Relocates Windows paging file from C:\\ to a secondary local drive via system registry (requires restart).",
        section: "rarely_used_files",
        recommended: false,
        risk_level: "Review",
        requires_admin: true,
        requires_reboot: true,
        action_kind: "virtual_memory",
        can_clean: vm_status.can_relocate,
        action_note: Some(vm_status.status_note.clone()),
        locations: vec![
            r"C:\pagefile.sys".to_string(),
            r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PagingFiles".to_string(),
        ],
        items: vm_items,
        total_bytes: vm_bytes,
        item_count: vm_count,
    }));

    let h_rules = help_file_rules();
    let (help_items, help_bytes, help_count) = scan_dir_rules(
        &h_rules,
        "ru_help_files",
        None,
        Some("Windows Help Cache"),
        false,
        exclusions,
        true,
    );
    categories.push(make_category(CategorySpec {
        id: "ru_help_files",
        name: "Help Files",
        description: "Stale Windows Help index and temporary help cache files (.gid, .fts, .tmp).",
        section: "rarely_used_files",
        recommended: false,
        risk_level: "Review",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "files",
        can_clean: help_bytes > 0,
        action_note: None,
        locations: rules_locations(&h_rules),
        items: help_items,
        total_bytes: help_bytes,
        item_count: help_count,
    }));

    let dump_rules = dump_file_rules();
    let (mut dump_items, mut dump_bytes, mut dump_count) = scan_dir_rules(
        &dump_rules,
        "ru_system_dumps",
        None,
        Some("Crash Dumps"),
        true,
        exclusions,
        true,
    );
    let (mem_dmp_items, mem_dmp_bytes, mem_dmp_count) = single_file_stat(
        Path::new(r"C:\Windows\MEMORY.DMP"),
        "ru_system_dumps",
        "MEMORY.DMP",
        true,
        Some("Windows kernel crash dump"),
        None,
    );
    dump_items.extend(mem_dmp_items);
    dump_bytes = dump_bytes.saturating_add(mem_dmp_bytes);
    dump_count += mem_dmp_count;
    let mut dump_locs = rules_locations(&dump_rules);
    dump_locs.push(r"C:\Windows\MEMORY.DMP".to_string());
    categories.push(make_category(CategorySpec {
        id: "ru_system_dumps",
        name: "System Dump Files",
        description: "Windows memory crash dump files created after BSODs or application crashes.",
        section: "rarely_used_files",
        recommended: true,
        risk_level: "Safe",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "files",
        can_clean: dump_bytes > 0,
        action_note: None,
        locations: dump_locs,
        items: dump_items,
        total_bytes: dump_bytes,
        item_count: dump_count,
    }));

    let (hiber_items, hiber_bytes, hiber_count) = single_file_stat(
        Path::new(r"C:\hiberfil.sys"),
        "ru_hibernation",
        "Hibernation File (C:\\hiberfil.sys)",
        false,
        Some("Disables hibernation cleanly via powercfg /hibernate off"),
        Some("Note: Disables Windows Hibernation & Fast Startup until re-enabled."),
    );
    categories.push(make_category(CategorySpec {
        id: "ru_hibernation",
        name: "Hibernation Files",
        description: "Windows hibernation image file; cleaned safely via powercfg /hibernate off.",
        section: "rarely_used_files",
        recommended: false,
        risk_level: "Review",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "hibernation",
        can_clean: hiber_bytes > 0,
        action_note: Some("Runs `powercfg /hibernate off` as Administrator.".to_string()),
        locations: vec![r"C:\hiberfil.sys".to_string()],
        items: hiber_items,
        total_bytes: hiber_bytes,
        item_count: hiber_count,
    }));

    let sbak_rules = system_backup_rules();
    let (mut sbak_items, mut sbak_bytes, mut sbak_count) = scan_dir_rules(
        &sbak_rules,
        "ru_system_backup",
        None,
        Some("System Backups"),
        true,
        exclusions,
        true,
    );
    if let Some((vss_bytes, shadow_count)) = query_vss_shadow_storage() {
        sbak_bytes = sbak_bytes.saturating_add(vss_bytes);
        sbak_count += shadow_count.max(1);
        sbak_items.insert(
            0,
            CleanItem {
                id: "ru_system_backup::vss".to_string(),
                path: r"C:\System Volume Information".to_string(),
                name: format!("Volume Shadow Copies ({shadow_count} restore points)"),
                size_bytes: vss_bytes,
                selected: true,
                category_id: "ru_system_backup".to_string(),
                source_label: Some("Windows Volume Shadow Copy".to_string()),
                last_accessed_days: None,
                detail: Some("Cleaned safely via Windows vssadmin".to_string()),
                protected_note: None,
                is_directory: true,
            },
        );
        sbak_items.truncate(MAX_ITEMS_PER_CATEGORY);
    }
    let mut sbak_locs = rules_locations(&sbak_rules);
    sbak_locs.push(r"C:\System Volume Information (VSS Shadow Copies via vssadmin)".to_string());
    categories.push(make_category(CategorySpec {
        id: "ru_system_backup",
        name: "System Backups",
        description: "Volume Shadow Copies / System Restore snapshots, Windows Backup logs, RegBack snapshots, ServicePackFiles, and WER temporary backups.",
        section: "rarely_used_files",
        recommended: true,
        risk_level: "Safe",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "files",
        can_clean: sbak_bytes > 0,
        action_note: if !elevated && sbak_bytes == 0 {
            Some("Requires Administrator privileges to inspect C:\\System Volume Information & VSS restore points.".to_string())
        } else {
            None
        },
        locations: sbak_locs,
        items: sbak_items,
        total_bytes: sbak_bytes,
        item_count: sbak_count,
    }));

    let upd_rules = update_cache_rules();
    let (upd_items, upd_bytes, upd_count) = scan_dir_rules(
        &upd_rules,
        "ru_update_cache",
        None,
        Some("Windows Update Cache"),
        true,
        exclusions,
        true,
    );
    categories.push(make_category(CategorySpec {
        id: "ru_update_cache",
        name: "System Update Cache",
        description: "Downloaded Windows Update packages, SoftwareDistribution DataStore/logs, and Delivery Optimization caches.",
        section: "rarely_used_files",
        recommended: true,
        risk_level: "Safe",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "files",
        can_clean: upd_bytes > 0,
        action_note: None,
        locations: rules_locations(&upd_rules),
        items: upd_items,
        total_bytes: upd_bytes,
        item_count: upd_count,
    }));

    let def_rules = defender_rules();
    let (def_items, def_bytes, def_count) = scan_dir_rules(
        &def_rules,
        "ru_defender_cache",
        None,
        Some("Windows Defender"),
        true,
        exclusions,
        true,
    );
    categories.push(make_category(CategorySpec {
        id: "ru_defender_cache",
        name: "Windows Defender Data",
        description: "Non-critical Windows Defender Support diagnostic logs, LocalCopy, and trace archives.",
        section: "rarely_used_files",
        recommended: true,
        risk_level: "Safe",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "files",
        can_clean: def_bytes > 0,
        action_note: None,
        locations: rules_locations(&def_rules),
        items: def_items,
        total_bytes: def_bytes,
        item_count: def_count,
    }));

    let diag_rules = diagnostic_rules();
    let (diag_items, diag_bytes, diag_count) = scan_dir_rules(
        &diag_rules,
        "ru_diagnostic_data",
        None,
        Some("Windows Diagnostics"),
        true,
        exclusions,
        true,
    );
    categories.push(make_category(CategorySpec {
        id: "ru_diagnostic_data",
        name: "Diagnostic Data",
        description: "Windows Error Reporting archives/queues, diagnostic logs, and PerfLogs diagnostics.",
        section: "rarely_used_files",
        recommended: true,
        risk_level: "Safe",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "files",
        can_clean: diag_bytes > 0,
        action_note: None,
        locations: rules_locations(&diag_rules),
        items: diag_items,
        total_bytes: diag_bytes,
        item_count: diag_count,
    }));

    let thm_rules = thumbnail_rules();
    let (thumb_items, thumb_bytes, thumb_count) = scan_dir_rules(
        &thm_rules,
        "ru_thumbnail_cache",
        None,
        Some("Explorer Thumbnails"),
        true,
        exclusions,
        true,
    );
    categories.push(make_category(CategorySpec {
        id: "ru_thumbnail_cache",
        name: "Thumbnail Cache",
        description: "Windows Explorer media thumbnail and icon cache databases (active handles skipped safely).",
        section: "rarely_used_files",
        recommended: true,
        risk_level: "Safe",
        requires_admin: false,
        requires_reboot: false,
        action_kind: "files",
        can_clean: thumb_bytes > 0,
        action_note: None,
        locations: rules_locations(&thm_rules),
        items: thumb_items,
        total_bytes: thumb_bytes,
        item_count: thumb_count,
    }));

    let drv_rules = driver_backup_rules();
    let (mut drv_items, mut drv_bytes, mut drv_count) = scan_dir_rules(
        &drv_rules,
        "ru_driver_backup",
        None,
        Some("Driver Installers"),
        false,
        exclusions,
        true,
    );
    let vc_drv_bytes = if elevated {
        volumecache::query_volume_cache_space_timeout(
            "Device Driver Packages",
            r"C:\",
            Duration::from_secs(5),
        )
    } else {
        None
    };
    let superseded_oems = volumecache::collect_superseded_oem_drivers();
    let superseded_oem_bytes: u64 = superseded_oems.iter().map(|d| d.size_bytes).sum();
    if let Some(vc_bytes) = vc_drv_bytes {
        drv_items.insert(
            0,
            CleanItem {
                id: "ru_driver_backup::volumecache".to_string(),
                path: r"VolumeCaches\Device Driver Packages".to_string(),
                name: "Device Driver Packages (Windows Cleanup Provider)".to_string(),
                size_bytes: vc_bytes,
                selected: false,
                category_id: "ru_driver_backup".to_string(),
                source_label: Some("Windows DriverStore".to_string()),
                last_accessed_days: None,
                detail: Some("Superseded driver packages reported via IEmptyVolumeCache".to_string()),
                protected_note: None,
                is_directory: true,
            },
        );
        drv_bytes = drv_bytes.saturating_add(vc_bytes.max(superseded_oem_bytes));
        drv_count += superseded_oems.len().max(1);
    } else if !superseded_oems.is_empty() {
        for drv in &superseded_oems {
            if drv_items.len() < MAX_ITEMS_PER_CATEGORY {
                drv_items.push(CleanItem {
                    id: format!("ru_driver_backup::pnp::{}", drv.published_name),
                    path: format!("pnputil:{}", drv.published_name),
                    name: format!("{} ({} v{})", drv.original_name, drv.published_name, drv.version),
                    size_bytes: drv.size_bytes,
                    selected: false,
                    category_id: "ru_driver_backup".to_string(),
                    source_label: Some(drv.provider_name.clone()),
                    last_accessed_days: None,
                    detail: Some(format!("Superseded package in {}", drv.repo_path.display())),
                    protected_note: None,
                    is_directory: true,
                });
            }
        }
        drv_bytes = drv_bytes.saturating_add(superseded_oem_bytes);
        drv_count += superseded_oems.len();
    }
    drv_items.truncate(MAX_ITEMS_PER_CATEGORY);
    let mut drv_locs = rules_locations(&drv_rules);
    drv_locs.push(r"VolumeCaches\Device Driver Packages".to_string());
    drv_locs.push(r"C:\Windows\System32\DriverStore\FileRepository (superseded OEM INFs via pnputil)".to_string());
    categories.push(make_category(CategorySpec {
        id: "ru_driver_backup",
        name: "Driver Backups",
        description: "Superseded Windows DriverStore OEM packages (via VolumeCaches & pnputil) and extracted driver installer folders.",
        section: "rarely_used_files",
        recommended: false,
        risk_level: "Review",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "files",
        can_clean: drv_bytes > 0,
        action_note: if !elevated && vc_drv_bytes.is_none() {
            Some("Uses Windows VolumeCaches\\Device Driver Packages + pnputil when run as Administrator.".to_string())
        } else {
            None
        },
        locations: drv_locs,
        items: drv_items,
        total_bytes: drv_bytes,
        item_count: drv_count,
    }));

    let bt_dirs = [PathBuf::from(r"C:\$Windows.~BT"), PathBuf::from(r"C:\$Windows.~WS")];
    let mut bt_items = Vec::new();
    let mut bt_bytes = 0u64;
    let mut bt_count = 0usize;
    for d in &bt_dirs {
        let (items, bytes, cnt) = dir_aggregate_stat(d, "ru_windows_bt", &d.to_string_lossy(), false, 4000);
        bt_items.extend(items);
        bt_bytes = bt_bytes.saturating_add(bytes);
        bt_count += cnt;
    }
    categories.push(make_category(CategorySpec {
        id: "ru_windows_bt",
        name: "Windows.~BT",
        description: "Temporary Windows feature upgrade installation staging folders ($Windows.~BT / $Windows.~WS).",
        section: "rarely_used_files",
        recommended: false,
        risk_level: "Review",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "files",
        can_clean: bt_bytes > 0,
        action_note: None,
        locations: vec![r"C:\$Windows.~BT".to_string(), r"C:\$Windows.~WS".to_string()],
        items: bt_items,
        total_bytes: bt_bytes,
        item_count: bt_count,
    }));

    let (mut winsxs_items, mut winsxs_bytes, mut winsxs_count) = dir_aggregate_stat(
        Path::new(r"C:\Windows\WinSxS\Backup"),
        "ru_winsxs",
        "WinSxS Superseded Component Cache (cleaned via DISM)",
        false,
        2500,
    );
    let dism_outcome = if elevated {
        volumecache::analyze_component_store_with_timeout(Duration::from_secs(7))
    } else {
        volumecache::DismScanOutcome {
            analysis: None,
            timed_out: false,
        }
    };
    let vc_update_cleanup = if elevated && !dism_outcome.timed_out && dism_outcome.analysis.is_none() {
        volumecache::query_volume_cache_space_timeout(
            "Update Cleanup",
            r"C:\",
            Duration::from_secs(5),
        )
    } else {
        None
    };
    let dism_analysis = dism_outcome.analysis;
    let dism_reclaim = dism_analysis.as_ref().map_or(0, |d| d.reclaimable_bytes);
    let vc_reclaim = vc_update_cleanup.unwrap_or(0);
    let combined_winsxs = winsxs_bytes.max(dism_reclaim).max(vc_reclaim);
    if combined_winsxs > winsxs_bytes {
        winsxs_bytes = combined_winsxs;
        let detail = if let Some(ref d) = dism_analysis {
            format!(
                "DISM Component Store: {} reclaimable packages (Recommended: {})",
                d.reclaimable_packages,
                if d.cleanup_recommended { "Yes" } else { "No" }
            )
        } else {
            "Windows Update Cleanup COM provider".to_string()
        };
        winsxs_items = vec![CleanItem {
            id: "ru_winsxs::dism".to_string(),
            path: r"C:\Windows\WinSxS".to_string(),
            name: "WinSxS Component Store Reclaimable Updates & Backups".to_string(),
            size_bytes: combined_winsxs,
            selected: false,
            category_id: "ru_winsxs".to_string(),
            source_label: Some("DISM AnalyzeComponentStore".to_string()),
            last_accessed_days: None,
            detail: Some(detail),
            protected_note: None,
            is_directory: true,
        }];
        winsxs_count = 1;
    }
    categories.push(make_category(CategorySpec {
        id: "ru_winsxs",
        name: "WinSxS",
        description: "Optimizes superseded Windows Component Store files safely via DISM StartComponentCleanup and Update Cleanup.",
        section: "rarely_used_files",
        recommended: false,
        risk_level: "Review",
        requires_admin: true,
        requires_reboot: false,
        action_kind: "winsxs",
        can_clean: winsxs_bytes > 0 || Path::new(r"C:\Windows\WinSxS").is_dir(),
        action_note: Some(if dism_outcome.timed_out {
            "Windows Servicing / DISM was busy or timed out during scan; live WinSxS size query skipped to keep scanning fast.".to_string()
        } else if !elevated && dism_analysis.is_none() {
            "Runs `dism.exe /online /Cleanup-Image /AnalyzeComponentStore` & `StartComponentCleanup` as Administrator.".to_string()
        } else {
            "Runs `dism.exe /online /Cleanup-Image /StartComponentCleanup` & Windows Update Cleanup safely.".to_string()
        }),
        locations: vec![
            r"C:\Windows\WinSxS (DISM Component Store)".to_string(),
            r"C:\Windows\WinSxS\Backup".to_string(),
            r"VolumeCaches\Update Cleanup".to_string(),
        ],
        items: winsxs_items,
        total_bytes: winsxs_bytes,
        item_count: winsxs_count,
    }));

    let total_recoverable_bytes: u64 = categories.iter().map(|c| c.total_bytes).sum();
    let recommended_bytes: u64 = categories
        .iter()
        .filter(|c| c.recommended)
        .map(|c| c.total_bytes)
        .sum();
    let review_bytes: u64 = categories
        .iter()
        .filter(|c| !c.recommended)
        .map(|c| c.total_bytes)
        .sum();
    let total_items: usize = categories.iter().map(|c| c.item_count).sum();

    CDriveScanResult {
        total_recoverable_bytes,
        recommended_bytes,
        review_bytes,
        total_items,
        categories,
        scan_duration_ms: start.elapsed().as_millis() as u64,
        c_drive,
        drives,
        is_elevated: is_process_elevated(),
        virtual_memory: vm_status,
    }
}

static WORKER_SCAN_DECLINED: AtomicBool = AtomicBool::new(false);

/// Runs `scan_c_drive_cleanup` via an elevated `--worker-scan` helper once per session
/// when running as Standard User so Admin-protected items (VSS System Backups, Search Index,
/// FontCache, Defender Support, DISM WinSxS, Device Driver Packages) are visible on scan.
pub fn scan_c_drive_with_elevation(
    exclusions: &[String],
    skip_recent_temp: bool,
) -> CDriveScanResult {
    if !is_process_elevated() && !WORKER_SCAN_DECLINED.load(Ordering::Relaxed) {
        if let Some(mut elevated_res) = run_elevated_worker_job::<(Vec<String>, bool), CDriveScanResult>(
            "--worker-scan",
            &(exclusions.to_vec(), skip_recent_temp),
        ) {
            elevated_res.is_elevated = is_process_elevated();
            return elevated_res;
        }
        WORKER_SCAN_DECLINED.store(true, Ordering::Relaxed);
    }
    scan_c_drive_cleanup(exclusions, skip_recent_temp)
}

fn expand_whole_category_paths(
    category_id: &str,
    exclusions: &[String],
    skip_recent_temp: bool,
) -> Vec<PathBuf> {
    let min_temp_age = if skip_recent_temp { Some(Duration::from_secs(5)) } else { None };
    match category_id {
        "sp_temp_files" => collect_paths_from_rules(&temp_file_rules(), min_temp_age, exclusions, true),
        "sp_ms_apps" => collect_paths_from_rules(&ms_apps_rules(), None, exclusions, true),
        "sp_log_files" => {
            let mut list = collect_paths_from_rules(&log_file_rules(), None, exclusions, true);
            list.extend(collect_paths_from_rules(&search_index_rules(), None, exclusions, true));
            for root_log in [
                r"C:\Windows\setupact.log",
                r"C:\Windows\setuperr.log",
                r"C:\Windows\WindowsUpdate.log",
                r"C:\Windows\PFRO.log",
                r"C:\Windows\DPINST.log",
                r"C:\Windows\TSSysprep.log",
                r"C:\Windows\DtcInstall.log",
            ] {
                let p = PathBuf::from(root_log);
                if file_exists_backup(&p) {
                    list.push(p);
                }
            }
            for (p, _, _) in collect_cleanable_event_logs() {
                list.push(p);
            }
            list
        }
        "sp_system_cache" => {
            let mut list = collect_paths_from_rules(&system_cache_rules(), None, exclusions, true);
            list.extend(collect_paths_from_rules(&font_cache_rules(), None, exclusions, false));
            list
        }
        "ru_office_cache" => collect_paths_from_rules(&office_cache_rules(), None, exclusions, true),
        "ru_windows_old" => vec![PathBuf::from(r"C:\Windows.old"), PathBuf::from(r"C:\Win.old")],
        "ru_installed_leftovers" => collect_paths_from_rules(&leftover_install_rules(), None, exclusions, true),
        "ru_help_files" => collect_paths_from_rules(&help_file_rules(), None, exclusions, true),
        "ru_system_dumps" => {
            let mut list = collect_paths_from_rules(&dump_file_rules(), None, exclusions, true);
            let mem = PathBuf::from(r"C:\Windows\MEMORY.DMP");
            if file_exists_backup(&mem) {
                list.push(mem);
            }
            list
        }
        "ru_system_backup" => collect_paths_from_rules(&system_backup_rules(), None, exclusions, true),
        "ru_update_cache" => collect_paths_from_rules(&update_cache_rules(), None, exclusions, true),
        "ru_defender_cache" => collect_paths_from_rules(&defender_rules(), None, exclusions, true),
        "ru_diagnostic_data" => collect_paths_from_rules(&diagnostic_rules(), None, exclusions, true),
        "ru_thumbnail_cache" => collect_paths_from_rules(&thumbnail_rules(), None, exclusions, true),
        "ru_driver_backup" => collect_paths_from_rules(&driver_backup_rules(), None, exclusions, true),
        "ru_windows_bt" => vec![PathBuf::from(r"C:\$Windows.~BT"), PathBuf::from(r"C:\$Windows.~WS")],
        _ => Vec::new(),
    }
}

fn needs_elevation_for_request(items: &[CleanRequestItem]) -> bool {
    const ADMIN_CATS: &[&str] = &[
        "sp_ms_apps",
        "sp_log_files",
        "sp_system_cache",
        "ru_installed_leftovers",
        "ru_virtual_memory",
        "ru_help_files",
        "ru_system_dumps",
        "ru_hibernation",
        "ru_system_backup",
        "ru_update_cache",
        "ru_defender_cache",
        "ru_diagnostic_data",
        "ru_driver_backup",
        "ru_windows_old",
        "ru_windows_bt",
        "ru_winsxs",
    ];
    items.iter().any(|i| {
        let p = Path::new(&i.path);
        if !i.path.is_empty() && !i.clean_whole_category && safety::is_protected_path(p) {
            return i.category_id == "ru_virtual_memory"
                || i.category_id == "ru_hibernation"
                || (i.category_id == "ru_system_backup"
                    && safety::normalize_path_str(p) == r"c:\system volume information");
        }
        let norm = safety::normalize_path_str(p);
        ADMIN_CATS.contains(&i.category_id.as_str())
            || norm.starts_with(r"c:\windows\")
            || norm.starts_with(r"c:\programdata\")
    })
}

pub(crate) fn run_elevated_worker_job<T: serde::Serialize + ?Sized, R: serde::de::DeserializeOwned>(
    flag: &str,
    payload: &T,
) -> Option<R> {
    let exe = std::env::current_exe().ok()?;
    let stamp = chrono::Local::now().timestamp_nanos_opt().unwrap_or(0);
    let safe_flag = flag.trim_start_matches('-').replace('-', "_");
    let job_path = std::env::temp_dir().join(format!("priexo_{safe_flag}_job_{stamp}.json"));
    let out_path = std::env::temp_dir().join(format!("priexo_{safe_flag}_res_{stamp}.json"));

    let job_json = serde_json::to_string(payload).ok()?;
    if std::fs::write(&job_path, job_json).is_err() {
        return None;
    }

    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let params = format!(
        "{flag} \"{}\" \"{}\"",
        job_path.to_string_lossy(),
        out_path.to_string_lossy()
    );
    let params_w = to_wide(&params);

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params_w.as_ptr();
    sei.nShow = 0;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 || sei.hProcess.is_null() {
        let _ = std::fs::remove_file(&job_path);
        return None;
    }

    let wait = unsafe { WaitForSingleObject(sei.hProcess, INFINITE) };
    unsafe { CloseHandle(sei.hProcess) };
    let _ = std::fs::remove_file(&job_path);

    if wait != WAIT_OBJECT_0 {
        let _ = std::fs::remove_file(&out_path);
        return None;
    }

    let res = std::fs::read_to_string(&out_path)
        .ok()
        .and_then(|s| serde_json::from_str::<R>(&s).ok());
    let _ = std::fs::remove_file(&out_path);
    res
}

pub(crate) fn run_elevated_streaming_job<
    T: serde::Serialize + ?Sized,
    R: serde::de::DeserializeOwned,
    F: FnMut(&str),
    C: FnMut() -> Option<&'static str>,
>(
    flag: &str,
    payload: &T,
    mut on_line: F,
    mut poll_ctl: C,
) -> Option<R> {
    use std::io::{BufRead, BufReader, Seek, SeekFrom, Write};

    let exe = std::env::current_exe().ok()?;
    let stamp = chrono::Local::now().timestamp_nanos_opt().unwrap_or(0);
    let safe_flag = flag.trim_start_matches('-').replace('-', "_");
    let job_path = std::env::temp_dir().join(format!("priexo_{safe_flag}_job_{stamp}.json"));
    let out_path = std::env::temp_dir().join(format!("priexo_{safe_flag}_res_{stamp}.json"));
    let prog_path = std::env::temp_dir().join(format!("priexo_{safe_flag}_prog_{stamp}.jsonl"));
    let ctl_path = std::env::temp_dir().join(format!("priexo_{safe_flag}_ctl_{stamp}.flag"));

    let job_json = serde_json::to_string(payload).ok()?;
    if std::fs::write(&job_path, job_json).is_err() {
        return None;
    }
    let _ = std::fs::write(&prog_path, "");
    let _ = std::fs::write(&ctl_path, "");

    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());
    let params = format!(
        "{flag} \"{}\" \"{}\" \"{}\" \"{}\"",
        job_path.to_string_lossy(),
        out_path.to_string_lossy(),
        prog_path.to_string_lossy(),
        ctl_path.to_string_lossy()
    );
    let params_w = to_wide(&params);

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.fMask = SEE_MASK_NOCLOSEPROCESS;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.lpParameters = params_w.as_ptr();
    sei.nShow = 0;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 || sei.hProcess.is_null() {
        let _ = std::fs::remove_file(&job_path);
        let _ = std::fs::remove_file(&prog_path);
        let _ = std::fs::remove_file(&ctl_path);
        return None;
    }

    let mut offset = 0u64;
    let drain_lines = |off: &mut u64, cb: &mut F| {
        if let Ok(mut f) = std::fs::File::open(&prog_path) {
            if f.seek(SeekFrom::Start(*off)).is_ok() {
                let mut reader = BufReader::new(f);
                let mut line = String::new();
                while let Ok(n) = reader.read_line(&mut line) {
                    if n == 0 {
                        break;
                    }
                    *off += n as u64;
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        cb(trimmed);
                    }
                    line.clear();
                }
            }
        }
    };

    let wait_ok = loop {
        if let Some(cmd) = poll_ctl() {
            if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(&ctl_path) {
                let _ = writeln!(f, "{cmd}");
                let _ = f.flush();
            }
        }
        drain_lines(&mut offset, &mut on_line);
        let rc = unsafe { WaitForSingleObject(sei.hProcess, 85) };
        if rc != WAIT_TIMEOUT {
            break rc == WAIT_OBJECT_0;
        }
    };

    unsafe { CloseHandle(sei.hProcess) };
    drain_lines(&mut offset, &mut on_line);
    let _ = std::fs::remove_file(&job_path);
    let _ = std::fs::remove_file(&prog_path);
    let _ = std::fs::remove_file(&ctl_path);

    if !wait_ok {
        let _ = std::fs::remove_file(&out_path);
        return None;
    }

    let res = std::fs::read_to_string(&out_path)
        .ok()
        .and_then(|s| serde_json::from_str::<R>(&s).ok());
    let _ = std::fs::remove_file(&out_path);
    res
}

pub fn relaunch_as_administrator() -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| format!("Cannot resolve executable path: {e}"))?;
    let verb = to_wide("runas");
    let file = to_wide(&exe.to_string_lossy());

    let mut sei: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    sei.lpVerb = verb.as_ptr();
    sei.lpFile = file.as_ptr();
    sei.nShow = 1;

    let ok = unsafe { ShellExecuteExW(&mut sei) };
    if ok == 0 {
        Err("Administrator prompt was cancelled or denied.".to_string())
    } else {
        Ok(())
    }
}

fn snapshot_processes() -> Vec<(u32, u32, String)> {
    let mut list = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE || snap.is_null() {
        return list;
    }
    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let end = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            let name = String::from_utf16_lossy(&entry.szExeFile[..end]).to_ascii_lowercase();
            list.push((entry.th32ProcessID, entry.th32ParentProcessID, name));
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    list
}

pub(crate) fn is_process_active(exe_names: &[&str]) -> bool {
    let self_pid = std::process::id();
    snapshot_processes().into_iter().any(|(pid, _, name)| {
        pid != self_pid && exe_names.iter().any(|target| name.eq_ignore_ascii_case(target))
    })
}

pub(crate) fn kill_process_tree(root_pid: u32) {
    if root_pid == 0 {
        return;
    }
    let procs = snapshot_processes();
    let mut to_kill = vec![root_pid];
    let mut idx = 0usize;
    while idx < to_kill.len() {
        let parent = to_kill[idx];
        idx += 1;
        for (pid, ppid, _) in &procs {
            if *ppid == parent && !to_kill.contains(pid) {
                to_kill.push(*pid);
            }
        }
    }
    for pid in to_kill.into_iter().rev() {
        unsafe {
            let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
            if !h.is_null() {
                TerminateProcess(h, 1);
                CloseHandle(h);
            }
        }
    }
}

pub(crate) fn spawn_hidden_command(
    program: &str,
    args: &[&str],
) -> std::io::Result<std::process::Child> {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.stdout(std::process::Stdio::null());
    cmd.stderr(std::process::Stdio::null());
    cmd.spawn()
}

pub(crate) fn run_hidden_command_timeout(
    program: &str,
    args: &[&str],
    timeout: Duration,
) -> std::io::Result<std::process::Output> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;

    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.stdout(std::process::Stdio::piped());
    cmd.stderr(std::process::Stdio::piped());

    let mut child = cmd.spawn()?;
    let pid = child.id();

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let stdout_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = stdout_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut p) = stderr_pipe {
            let _ = p.read_to_end(&mut buf);
        }
        buf
    });

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Ok(st),
            Ok(None) => {
                if Instant::now() >= deadline {
                    kill_process_tree(pid);
                    let _ = child.kill();
                    let _ = child.wait();
                    break Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!("{program} timed out after {}s", timeout.as_secs()),
                    ));
                }
                std::thread::sleep(Duration::from_millis(35));
            }
            Err(e) => {
                kill_process_tree(pid);
                let _ = child.kill();
                let _ = child.wait();
                break Err(e);
            }
        }
    };

    let stdout = stdout_handle.join().unwrap_or_default();
    let stderr = stderr_handle.join().unwrap_or_default();
    status.map(|status| std::process::Output {
        status,
        stdout,
        stderr,
    })
}

pub(crate) fn run_hidden_command(
    program: &str,
    args: &[&str],
) -> std::io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    let mut cmd = Command::new(program);
    cmd.args(args);
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.output()
}

pub(crate) fn clear_event_log_file(path: &Path) -> Result<u64, String> {
    let sz = file_size_backup(path);
    let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if fname.to_ascii_lowercase().starts_with("archive-") {
        return force_remove_file(path).map_err(|e| format!("{e}"));
    }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if stem.is_empty() {
        return Err("Empty event log name".to_string());
    }
    let channel = stem.replace("%4", "/");
    match run_hidden_command_timeout("wevtutil.exe", &["cl", &channel], Duration::from_secs(12)) {
        Ok(o) if o.status.success() => {
            let after = file_size_backup(path);
            Ok(sz.saturating_sub(after))
        }
        Ok(o) => Err(String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Err(e) => Err(format!("wevtutil error: {e}")),
    }
}

fn relocate_virtual_memory(requested_drive: Option<&str>) -> Result<(u64, String), String> {
    let drives = list_fixed_drives();
    let vm = inspect_virtual_memory(&drives);
    if !vm.pagefile_exists {
        return Err("No C:\\pagefile.sys found on C:\\.".to_string());
    }
    let min_needed = vm
        .pagefile_bytes
        .saturating_add(1024 * 1024 * 1024)
        .max(2 * 1024 * 1024 * 1024);

    let chosen_drive = match requested_drive.or(vm.target_drive.as_deref()) {
        Some(d) => safety::validate_relocation_drive(d, &drives, min_needed)?,
        None => {
            return Err("No secondary fixed drive with sufficient free space found; C:\\pagefile.sys was kept intact.".to_string());
        }
    };

    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let key = hklm
        .open_subkey_with_flags(
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
            KEY_WRITE,
        )
        .map_err(|e| format!("Administrator permission required to modify PagingFiles: {e}"))?;

    let new_entry = format!("{chosen_drive}\\pagefile.sys 0 0");
    key.set_value("PagingFiles", &vec![new_entry.clone()])
        .map_err(|e| format!("Failed updating PagingFiles registry value: {e}"))?;

    Ok((
        vm.pagefile_bytes,
        format!("Virtual memory configured on {new_entry}. Restart Windows to complete relocation off C:\\."),
    ))
}

pub fn execute_cleanup(
    items: &[CleanRequestItem],
    exclusions: &[String],
    skip_recent_temp: bool,
) -> CleanExecutionResult {
    if !is_process_elevated() && needs_elevation_for_request(items) {
        if let Some(elevated_res) =
            run_elevated_worker_job::<[CleanRequestItem], CleanExecutionResult>(
                "--worker-clean",
                items,
            )
        {
            return elevated_res;
        }
    }
    execute_cleanup_direct(items, exclusions, skip_recent_temp)
}

fn query_service_state(name: &str) -> Option<String> {
    run_hidden_command_timeout("sc.exe", &["query", name], Duration::from_secs(3))
        .ok()
        .map(|out| String::from_utf8_lossy(&out.stdout).to_ascii_uppercase())
}

pub(crate) fn is_service_running(name: &str) -> bool {
    query_service_state(name).is_some_and(|s| s.contains("RUNNING"))
}

fn is_service_stopped(name: &str) -> bool {
    query_service_state(name).is_some_and(|s| s.contains("STOPPED") || s.contains("1060"))
}

fn wait_for_service_stopped(name: &str, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if is_service_stopped(name) {
            return;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
}

pub(crate) struct UpdateServicesGuard {
    dosvc_was_running: bool,
    wuauserv_was_running: bool,
}

impl UpdateServicesGuard {
    pub(crate) fn pause_and_flush_delivery_opt() -> (Self, u64, usize) {
        let do_dir = Path::new(
            r"C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache",
        );
        let before = dir_aggregate_stat(do_dir, "ru_update_cache", "", false, 10000).1;

        let _ = run_hidden_command_timeout(
            "powershell.exe",
            &[
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Delete-DeliveryOptimizationCache -Force -ErrorAction SilentlyContinue",
            ],
            Duration::from_secs(8),
        );

        let dosvc_was_running = is_service_running("dosvc");
        let wuauserv_was_running = is_service_running("wuauserv");
        if dosvc_was_running {
            let _ = run_hidden_command_timeout(
                "net.exe",
                &["stop", "dosvc", "/y"],
                Duration::from_secs(6),
            );
            wait_for_service_stopped("dosvc", Duration::from_secs(4));
        }
        if wuauserv_was_running {
            let _ = run_hidden_command_timeout(
                "net.exe",
                &["stop", "wuauserv", "/y"],
                Duration::from_secs(6),
            );
            wait_for_service_stopped("wuauserv", Duration::from_secs(4));
        }

        let after = dir_aggregate_stat(do_dir, "ru_update_cache", "", false, 10000).1;
        let cleared = before.saturating_sub(after);
        let cnt = if cleared > 0 { 1 } else { 0 };
        (
            Self {
                dosvc_was_running,
                wuauserv_was_running,
            },
            cleared,
            cnt,
        )
    }
}

impl Drop for UpdateServicesGuard {
    fn drop(&mut self) {
        if self.wuauserv_was_running {
            let _ = run_hidden_command_timeout(
                "net.exe",
                &["start", "wuauserv"],
                Duration::from_secs(6),
            );
        }
        if self.dosvc_was_running {
            let _ = run_hidden_command_timeout(
                "net.exe",
                &["start", "dosvc"],
                Duration::from_secs(6),
            );
        }
    }
}

pub(crate) struct SearchServiceGuard {
    wsearch_was_running: bool,
}

impl SearchServiceGuard {
    pub(crate) fn pause_if_running() -> Self {
        let wsearch_was_running = is_service_running("WSearch");
        if wsearch_was_running {
            let _ = run_hidden_command_timeout(
                "net.exe",
                &["stop", "WSearch", "/y"],
                Duration::from_secs(8),
            );
            wait_for_service_stopped("WSearch", Duration::from_secs(6));
        }
        Self { wsearch_was_running }
    }
}

impl Drop for SearchServiceGuard {
    fn drop(&mut self) {
        if self.wsearch_was_running {
            let _ = run_hidden_command_timeout(
                "net.exe",
                &["start", "WSearch"],
                Duration::from_secs(6),
            );
        }
    }
}

struct FontCacheServiceGuard {
    stopped: Vec<&'static str>,
}

impl FontCacheServiceGuard {
    fn pause_if_running() -> Self {
        let mut stopped = Vec::new();
        for svc in ["FontCache3.0.0.0", "FontCache"] {
            if is_service_running(svc) {
                let _ = run_hidden_command_timeout(
                    "net.exe",
                    &["stop", svc, "/y"],
                    Duration::from_secs(6),
                );
                wait_for_service_stopped(svc, Duration::from_secs(4));
                stopped.push(svc);
            }
        }
        Self { stopped }
    }
}

impl Drop for FontCacheServiceGuard {
    fn drop(&mut self) {
        for svc in self.stopped.iter().rev() {
            let _ = run_hidden_command_timeout(
                "net.exe",
                &["start", svc],
                Duration::from_secs(6),
            );
        }
    }
}

pub fn execute_cleanup_direct(
    items: &[CleanRequestItem],
    exclusions: &[String],
    skip_recent_temp: bool,
) -> CleanExecutionResult {
    let start = Instant::now();
    enable_cleanup_privileges();
    let mut freed_bytes = 0u64;
    let mut deleted_count = 0usize;
    let mut skipped_count = 0usize;
    let mut blocked_count = 0usize;
    let mut errors = Vec::new();
    let mut notes = Vec::new();
    let mut requires_reboot = false;

    let mut did_recycle_bin = false;
    let mut did_hibernation = false;
    let mut did_winsxs = false;
    let mut did_vm = false;
    let mut did_vss = false;
    let mut did_driver_vc = false;
    let mut handled_cats = HashSet::new();
    let mut expanded_paths: Vec<(String, PathBuf)> = Vec::new();
    let has_update_cache = items.iter().any(|i| i.category_id == "ru_update_cache");
    let has_font_cache = items.iter().any(|i| {
        i.category_id == "sp_system_cache"
            && (i.clean_whole_category
                || safety::normalize_path_str(Path::new(&i.path)).contains(r"\fontcache\"))
    });
    let has_search_index = items.iter().any(|i| {
        i.category_id == "sp_log_files"
            && (i.clean_whole_category
                || safety::normalize_path_str(Path::new(&i.path))
                    .starts_with(r"c:\programdata\microsoft\search\data\applications\windows"))
    });
    let _update_guard = if has_update_cache && is_process_elevated() {
        let (g, do_cleared, do_cnt) = UpdateServicesGuard::pause_and_flush_delivery_opt();
        freed_bytes = freed_bytes.saturating_add(do_cleared);
        deleted_count += do_cnt;
        Some(g)
    } else {
        None
    };
    let _font_guard = if has_font_cache && is_process_elevated() {
        Some(FontCacheServiceGuard::pause_if_running())
    } else {
        None
    };
    let _search_guard = if has_search_index && is_process_elevated() {
        Some(SearchServiceGuard::pause_if_running())
    } else {
        None
    };

    for req in items {
        match req.category_id.as_str() {
            "sp_recycle_bin" => {
                if !did_recycle_bin {
                    did_recycle_bin = true;
                    let (rb_bytes, rb_cnt) = query_recycle_bin(r"C:\");
                    match empty_recycle_bin(r"C:\") {
                        Ok(_) => {
                            freed_bytes = freed_bytes.saturating_add(rb_bytes);
                            deleted_count += rb_cnt.max(1);
                        }
                        Err(e) => {
                            skipped_count += 1;
                            errors.push(e);
                        }
                    }
                }
            }
            "ru_virtual_memory" => {
                if !did_vm {
                    did_vm = true;
                    match relocate_virtual_memory(req.target_drive.as_deref()) {
                        Ok((_, note)) => {
                            requires_reboot = true;
                            deleted_count += 1;
                            notes.push(note);
                        }
                        Err(e) => {
                            blocked_count += 1;
                            errors.push(e);
                        }
                    }
                }
            }
            "ru_hibernation" => {
                if !did_hibernation {
                    did_hibernation = true;
                    let size = std::fs::metadata(r"C:\hiberfil.sys").map(|m| m.len()).unwrap_or(0);
                    match run_hidden_command_timeout(
                        "powercfg.exe",
                        &["/hibernate", "off"],
                        Duration::from_secs(15),
                    ) {
                        Ok(o) if o.status.success() => {
                            freed_bytes = freed_bytes.saturating_add(size);
                            deleted_count += 1;
                            notes.push("Hibernation disabled and C:\\hiberfil.sys removed.".to_string());
                        }
                        Ok(o) => {
                            skipped_count += 1;
                            let msg = String::from_utf8_lossy(&o.stderr).trim().to_string();
                            errors.push(if msg.is_empty() {
                                "Disabling Hibernation requires Administrator privileges.".to_string()
                            } else {
                                msg
                            });
                        }
                        Err(e) => {
                            skipped_count += 1;
                            errors.push(format!("Could not run powercfg: {e}"));
                        }
                    }
                }
            }
            "ru_winsxs" => {
                if !did_winsxs {
                    did_winsxs = true;
                    if is_process_active(&["dism.exe", "dismhost.exe"]) {
                        skipped_count += 1;
                        errors.push("WinSxS DISM cleanup skipped: Windows servicing (Dism.exe) is already busy.".to_string());
                    } else {
                        let pre_dism = volumecache::analyze_component_store_with_timeout(Duration::from_secs(6));
                        let before = dir_aggregate_stat(
                            Path::new(r"C:\Windows\WinSxS\Backup"),
                            "ru_winsxs",
                            "",
                            false,
                            2500,
                        )
                        .1
                        .max(pre_dism.analysis.as_ref().map_or(0, |d| d.reclaimable_bytes));
                        let vc_purged = if !pre_dism.timed_out {
                            volumecache::purge_volume_cache_timeout(
                                "Update Cleanup",
                                r"C:\",
                                Duration::from_secs(25),
                            )
                            .unwrap_or(0)
                        } else {
                            0
                        };
                        if is_process_active(&["dism.exe", "dismhost.exe"]) {
                            if vc_purged > 0 {
                                freed_bytes = freed_bytes.saturating_add(vc_purged);
                                deleted_count += 1;
                                notes.push("WinSxS Update Cleanup completed via Windows Cleanup Provider.".to_string());
                            } else {
                                skipped_count += 1;
                                errors.push("WinSxS DISM cleanup skipped: Windows servicing is currently busy.".to_string());
                            }
                        } else {
                            match run_hidden_command_timeout(
                                "Dism.exe",
                                &["/Online", "/Cleanup-Image", "/StartComponentCleanup"],
                                Duration::from_secs(90),
                            ) {
                                Ok(o) if o.status.success() => {
                                    let post_dism = volumecache::analyze_component_store_with_timeout(Duration::from_secs(6));
                                    let after = dir_aggregate_stat(
                                        Path::new(r"C:\Windows\WinSxS\Backup"),
                                        "ru_winsxs",
                                        "",
                                        false,
                                        2500,
                                    )
                                    .1
                                    .max(post_dism.analysis.as_ref().map_or(0, |d| d.reclaimable_bytes));
                                    freed_bytes = freed_bytes.saturating_add(
                                        before.saturating_sub(after).max(vc_purged),
                                    );
                                    deleted_count += 1;
                                    notes.push("WinSxS component store cleanup completed via DISM & Update Cleanup.".to_string());
                                }
                                Ok(_) if vc_purged > 0 => {
                                    freed_bytes = freed_bytes.saturating_add(vc_purged);
                                    deleted_count += 1;
                                    notes.push("WinSxS Update Cleanup completed via Windows Cleanup Provider.".to_string());
                                }
                                Ok(_) => {
                                    skipped_count += 1;
                                    errors.push("WinSxS cleanup via DISM requires Administrator privileges.".to_string());
                                }
                                Err(e) => {
                                    if vc_purged > 0 {
                                        freed_bytes = freed_bytes.saturating_add(vc_purged);
                                        deleted_count += 1;
                                        notes.push(format!("WinSxS Update Cleanup freed {} (DISM stopped: {e}).", vc_purged));
                                    } else {
                                        skipped_count += 1;
                                        errors.push(format!("Could not finish DISM: {e}"));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            "ru_driver_backup" => {
                let norm = req.path.trim();
                if req.clean_whole_category || norm.eq_ignore_ascii_case(r"VolumeCaches\Device Driver Packages") {
                    if !did_driver_vc {
                        did_driver_vc = true;
                        match volumecache::purge_volume_cache_timeout(
                            "Device Driver Packages",
                            r"C:\",
                            Duration::from_secs(20),
                        ) {
                            Ok(bytes) if bytes > 0 => {
                                freed_bytes = freed_bytes.saturating_add(bytes);
                                deleted_count += 1;
                                notes.push("Purged superseded Device Driver Packages via Windows Cleanup Provider.".to_string());
                            }
                            Ok(_) => {}
                            Err(e) => {
                                skipped_count += 1;
                                errors.push(format!("Driver package cleanup skipped: {e}"));
                            }
                        }
                        if req.clean_whole_category {
                            for drv in volumecache::collect_superseded_oem_drivers() {
                                if volumecache::delete_oem_driver(&drv.published_name).is_ok() {
                                    freed_bytes = freed_bytes.saturating_add(drv.size_bytes);
                                    deleted_count += 1;
                                }
                            }
                        }
                    }
                    if req.clean_whole_category && handled_cats.insert(req.category_id.clone()) {
                        for p in expand_whole_category_paths(&req.category_id, exclusions, skip_recent_temp) {
                            expanded_paths.push((req.category_id.clone(), p));
                        }
                    }
                } else if let Some(oem) = norm.strip_prefix("pnputil:") {
                    let oem_sz = volumecache::collect_superseded_oem_drivers()
                        .into_iter()
                        .find(|d| d.published_name.eq_ignore_ascii_case(oem))
                        .map_or(0, |d| d.size_bytes);
                    match volumecache::delete_oem_driver(oem) {
                        Ok(()) => {
                            freed_bytes = freed_bytes.saturating_add(oem_sz);
                            deleted_count += 1;
                            notes.push(format!("Removed superseded driver package {oem} via pnputil."));
                        }
                        Err(e) => {
                            skipped_count += 1;
                            errors.push(format!("Driver {oem} skipped: {e}"));
                        }
                    }
                } else {
                    handled_cats.insert(req.category_id.clone());
                    expanded_paths.push((req.category_id.clone(), PathBuf::from(&req.path)));
                }
            }
            "ru_system_backup" => {
                if !did_vss
                    && is_process_elevated()
                    && (req.clean_whole_category
                        || safety::normalize_path_str(Path::new(&req.path))
                            == r"c:\system volume information")
                {
                    did_vss = true;
                    match delete_c_shadow_copies() {
                        Ok(vss_freed) if vss_freed > 0 => {
                            freed_bytes = freed_bytes.saturating_add(vss_freed);
                            deleted_count += 1;
                            notes.push("Deleted C: Volume Shadow Copies via vssadmin.".to_string());
                        }
                        Ok(_) => {}
                        Err(e) => {
                            skipped_count += 1;
                            errors.push(format!("VSS shadow cleanup skipped: {e}"));
                        }
                    }
                }
                if req.clean_whole_category {
                    if handled_cats.insert(req.category_id.clone()) {
                        for p in expand_whole_category_paths(&req.category_id, exclusions, skip_recent_temp) {
                            expanded_paths.push((req.category_id.clone(), p));
                        }
                    }
                } else if safety::normalize_path_str(Path::new(&req.path))
                    != r"c:\system volume information"
                {
                    handled_cats.insert(req.category_id.clone());
                    expanded_paths.push((req.category_id.clone(), PathBuf::from(&req.path)));
                }
            }
            _ => {
                if req.clean_whole_category {
                    if handled_cats.insert(req.category_id.clone()) {
                        for p in expand_whole_category_paths(&req.category_id, exclusions, skip_recent_temp) {
                            expanded_paths.push((req.category_id.clone(), p));
                        }
                    }
                } else {
                    handled_cats.insert(req.category_id.clone());
                    expanded_paths.push((req.category_id.clone(), PathBuf::from(&req.path)));
                }
            }
        }
    }

    let mut seen_paths = HashSet::new();
    for (cat_id, path) in expanded_paths {
        let norm = safety::normalize_path_str(&path);
        if !seen_paths.insert(norm.clone()) {
            continue;
        }

        if cat_id == "sp_log_files"
            && norm.starts_with(r"c:\windows\system32\winevt\logs\")
            && norm.ends_with(".evtx")
        {
            match clear_event_log_file(&path) {
                Ok(cleared) => {
                    freed_bytes = freed_bytes.saturating_add(cleared);
                    deleted_count += 1;
                }
                Err(reason) => {
                    skipped_count += 1;
                    if errors.len() < 4 && !reason.is_empty() {
                        errors.push(format!("Event log skipped ({}): {reason}", path.display()));
                    }
                }
            }
            continue;
        }

        if let Err(reason) = safety::is_safe_to_delete(&path, exclusions) {
            blocked_count += 1;
            if errors.len() < 6 {
                errors.push(reason);
            }
            continue;
        }

        if dir_exists_backup(&path) {
            let mut sub_freed = 0u64;
            let elevated = is_process_elevated();
            let rule = DirRule::new(path.clone(), usize::MAX);
            for entry in walk_rule_entries(&rule, elevated) {
                let ep = &entry.path;
                if safety::is_safe_to_delete(ep, exclusions).is_err() {
                    blocked_count += 1;
                    continue;
                }
                match force_remove_file(ep) {
                    Ok(sz) => {
                        sub_freed = sub_freed.saturating_add(sz);
                        deleted_count += 1;
                    }
                    Err(e) => {
                        skipped_count += 1;
                        if errors.len() < 4 {
                            errors.push(format!("{}: {e}", ep.display()));
                        }
                    }
                }
            }
            for dir in walk_dirs_bottom_up(&path, 0, usize::MAX, elevated) {
                if safety::is_safe_to_delete(&dir, exclusions).is_ok() {
                    let _ = remove_empty_dir_backup(&dir);
                }
            }
            freed_bytes = freed_bytes.saturating_add(sub_freed);
        } else if file_exists_backup(&path) {
            match force_remove_file(&path) {
                Ok(sz) => {
                    freed_bytes = freed_bytes.saturating_add(sz);
                    deleted_count += 1;
                }
                Err(e) => {
                    skipped_count += 1;
                    if errors.len() < 4 {
                        errors.push(format!("{}: {e}", path.display()));
                    }
                }
            }
        }
    }

    let elevated = is_process_elevated();
    for (flag, rules) in [
        (handled_cats.contains("sp_temp_files"), temp_file_rules()),
        (handled_cats.contains("sp_ms_apps"), ms_apps_rules()),
        (handled_cats.contains("sp_log_files"), log_file_rules()),
        (handled_cats.contains("sp_log_files"), search_index_rules()),
        (handled_cats.contains("sp_system_cache"), system_cache_rules()),
        (handled_cats.contains("sp_system_cache"), font_cache_rules()),
        (handled_cats.contains("ru_defender_cache"), defender_rules()),
        (handled_cats.contains("ru_update_cache"), update_cache_rules()),
        (handled_cats.contains("ru_diagnostic_data"), diagnostic_rules()),
    ] {
        if flag {
            for rule in rules {
                if rule.exts.is_none() && rule.prefixes.is_none() && dir_exists_backup(&rule.path) {
                    for dir in walk_dirs_bottom_up(&rule.path, 1, rule.max_depth, elevated) {
                        if safety::is_safe_to_delete(&dir, exclusions).is_ok() {
                            let _ = remove_empty_dir_backup(&dir);
                        }
                    }
                }
            }
        }
    }

    drop(_font_guard);
    drop(_search_guard);
    drop(_update_guard);

    CleanExecutionResult {
        freed_bytes,
        deleted_count,
        skipped_count,
        blocked_count,
        errors,
        notes,
        requires_reboot,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scan_exposes_exact_20_requested_categories() {
        let res = scan_c_drive_cleanup(&[], true);
        let sp: Vec<&str> = res
            .categories
            .iter()
            .filter(|c| c.section == "specified_programs")
            .map(|c| c.id.as_str())
            .collect();
        let ru: Vec<&str> = res
            .categories
            .iter()
            .filter(|c| c.section == "rarely_used_files")
            .map(|c| c.id.as_str())
            .collect();

        assert_eq!(
            sp,
            vec![
                "sp_temp_files",
                "sp_ms_apps",
                "sp_log_files",
                "sp_system_cache",
                "sp_recycle_bin",
            ]
        );
        assert_eq!(
            ru,
            vec![
                "ru_office_cache",
                "ru_windows_old",
                "ru_installed_leftovers",
                "ru_virtual_memory",
                "ru_help_files",
                "ru_system_dumps",
                "ru_hibernation",
                "ru_system_backup",
                "ru_update_cache",
                "ru_defender_cache",
                "ru_diagnostic_data",
                "ru_thumbnail_cache",
                "ru_driver_backup",
                "ru_windows_bt",
                "ru_winsxs",
            ]
        );
        assert_eq!(res.categories.len(), 20);
    }

    #[test]
    fn vss_parsers_extract_used_space_and_shadow_ids() {
        let storage = "\
Shadow Copy Storage association
   For volume: (C:)\\\\?\\Volume{abc}\\
   Used Shadow Copy Storage space: 2.00 GB (0%)
   Allocated Shadow Copy Storage space: 2.34 GB (0%)
";
        assert_eq!(parse_vss_used_bytes(storage), Some(2 * 1024 * 1024 * 1024));
        assert_eq!(
            parse_vss_used_bytes("   Used Shadow Copy Storage space: 512 MB (0%)"),
            Some(512 * 1024 * 1024)
        );
        assert_eq!(
            parse_vss_used_bytes("   Used Shadow Copy Storage space: 0 bytes (0%)"),
            Some(0)
        );

        let shadows = "\
Contents of shadow copy set ID: {11111111-1111-1111-1111-111111111111}
   Contained 1 shadow copies at creation time: 27-11-2026
      Shadow Copy ID: {22222222-2222-2222-2222-222222222222}
      Shadow Copy ID: {33333333-3333-3333-3333-333333333333}
";
        assert_eq!(
            extract_shadow_ids(shadows),
            vec![
                "{22222222-2222-2222-2222-222222222222}".to_string(),
                "{33333333-3333-3333-3333-333333333333}".to_string(),
            ]
        );
    }

    #[test]
    fn dir_rule_excludes_subpaths_and_deduplicates_files() {
        let root = std::env::temp_dir().join(format!("priexo_rule_test_{}", std::process::id()));
        let sub_keep = root.join("AppLogs");
        let sub_skip = root.join("Temp");
        std::fs::create_dir_all(&sub_keep).unwrap();
        std::fs::create_dir_all(&sub_skip).unwrap();
        let keep_file = sub_keep.join("app.log");
        let skip_file = sub_skip.join("ignored.log");
        std::fs::write(&keep_file, b"hello-log").unwrap();
        std::fs::write(&skip_file, b"should-skip").unwrap();

        let rules = vec![
            DirRule::new(root.clone(), 4)
                .with_exts(&["log"])
                .with_exclude_subpaths(&[r"\temp\"]),
            DirRule::new(sub_keep.clone(), 2).with_exts(&["log"]),
        ];
        let (items, total, count) =
            scan_dir_rules(&rules, "sp_log_files", None, Some("Test"), true, &[], false);

        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(count, 1);
        assert_eq!(total, 9);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].name, "app.log");
    }

    #[test]
    fn force_remove_file_clears_readonly_attribute_and_deletes() {
        let path = std::env::temp_dir().join(format!(
            "priexo_ro_unit_{}.tmp",
            chrono::Local::now().timestamp_nanos_opt().unwrap_or(1)
        ));
        std::fs::write(&path, b"readonly test payload").unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&path, perms).unwrap();

        let freed = force_remove_file(&path).expect("should clear readonly and remove");
        assert_eq!(freed, 21);
        assert!(!path.exists());
    }

    #[test]
    fn lock_probe_detects_active_handle_without_deleting() {
        let path = std::env::temp_dir().join(format!(
            "priexo_lock_unit_{}.tmp",
            chrono::Local::now().timestamp_nanos_opt().unwrap_or(2)
        ));
        std::fs::write(&path, b"lock test payload").unwrap();

        let file = std::fs::File::open(&path).unwrap();
        assert!(!is_file_deletable_now(&path, false));
        drop(file);

        assert!(path.exists());
        assert!(is_file_deletable_now(&path, false));
        let _ = std::fs::remove_file(&path);
    }

    fn unique_test_dir(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "priexo_{tag}_{}_{}",
            std::process::id(),
            chrono::Local::now().timestamp_nanos_opt().unwrap_or(9)
        ))
    }

    #[test]
    fn dir_and_file_backup_helpers_distinguish_files_from_directories() {
        let root = unique_test_dir("stat_kind");
        let sub = root.join("nested");
        std::fs::create_dir_all(&sub).unwrap();
        let file = sub.join("sample.dat");
        std::fs::write(&file, b"0123456789abcdef").unwrap();

        assert!(dir_exists_backup(&sub));
        assert!(!file_exists_backup(&sub));
        assert!(!dir_exists_backup(&file));
        assert!(file_exists_backup(&file));
        assert_eq!(file_size_backup(&file), 16);
        assert_eq!(file_size_backup(&sub), 0);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn execute_cleanup_direct_deletes_category_files_readonly_and_nested_dirs() {
        let root = unique_test_dir("exec_direct");
        let tree = root.join("tree");
        let leaf_dir = tree.join("a").join("b");
        std::fs::create_dir_all(&leaf_dir).unwrap();

        let files = [
            ("sp_temp_files", root.join("u.tmp"), 1024usize, false),
            ("sp_ms_apps", root.join("u.bin"), 2048usize, true),
            ("sp_log_files", root.join("u.log"), 512usize, false),
            ("sp_system_cache", root.join("u.nvph"), 4096usize, true),
        ];

        let mut reqs = Vec::new();
        for (cat, path, len, readonly) in &files {
            std::fs::write(path, vec![7u8; *len]).unwrap();
            if *readonly {
                let mut perms = std::fs::metadata(path).unwrap().permissions();
                perms.set_readonly(true);
                std::fs::set_permissions(path, perms).unwrap();
            }
            reqs.push(CleanRequestItem {
                path: path.to_string_lossy().to_string(),
                category_id: (*cat).to_string(),
                clean_whole_category: false,
                target_drive: None,
            });
        }

        let tree_file = leaf_dir.join("cached.dat");
        std::fs::write(&tree_file, vec![3u8; 500]).unwrap();
        reqs.push(CleanRequestItem {
            path: tree.to_string_lossy().to_string(),
            category_id: "sp_system_cache".to_string(),
            clean_whole_category: false,
            target_drive: None,
        });

        let ro_backup_file = root.join("ro_disp.tmp");
        std::fs::write(&ro_backup_file, vec![9u8; 64]).unwrap();
        let mut perms = std::fs::metadata(&ro_backup_file).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&ro_backup_file, perms).unwrap();
        delete_path_with_backup_semantics(&ro_backup_file).expect("handle disposition delete");
        assert!(!ro_backup_file.exists());

        let res = execute_cleanup_direct(&reqs, &[], false);
        assert_eq!(res.errors, Vec::<String>::new());
        assert_eq!(res.skipped_count, 0);
        assert_eq!(res.deleted_count, 5);
        assert_eq!(res.freed_bytes, 1024 + 2048 + 512 + 4096 + 500);
        for (_, p, _, _) in &files {
            assert!(!p.exists());
        }
        assert!(!tree.exists());

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn collect_paths_respects_skip_locked_and_execute_reports_locked_file() {
        let root = unique_test_dir("locked_probe");
        std::fs::create_dir_all(&root).unwrap();
        let unlocked = root.join("free.tmp");
        let locked = root.join("busy.tmp");
        std::fs::write(&unlocked, vec![1u8; 300]).unwrap();
        std::fs::write(&locked, vec![2u8; 700]).unwrap();

        use std::os::windows::fs::OpenOptionsExt;
        let handle = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&locked)
            .unwrap();
        let rules = vec![DirRule::new(root.clone(), 2)];

        let unlocked_only = collect_paths_from_rules(&rules, None, &[], true);
        assert_eq!(unlocked_only.len(), 1);
        assert_eq!(unlocked_only[0], unlocked);

        let all_found = collect_paths_from_rules(&rules, None, &[], false);
        assert_eq!(all_found.len(), 2);

        let reqs = vec![
            CleanRequestItem {
                path: unlocked.to_string_lossy().to_string(),
                category_id: "sp_temp_files".to_string(),
                clean_whole_category: false,
                target_drive: None,
            },
            CleanRequestItem {
                path: locked.to_string_lossy().to_string(),
                category_id: "sp_temp_files".to_string(),
                clean_whole_category: false,
                target_drive: None,
            },
        ];
        let res = execute_cleanup_direct(&reqs, &[], false);
        assert_eq!(res.deleted_count, 1);
        assert_eq!(res.freed_bytes, 300);
        assert_eq!(res.skipped_count, 1);
        assert_eq!(res.errors.len(), 1);
        assert!(!unlocked.exists());
        assert!(locked.exists());

        drop(handle);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn kingshiper_expanded_rules_and_admin_requirements_present() {
        let upd_locs = rules_locations(&update_cache_rules());
        assert!(upd_locs.iter().any(|p| p.eq_ignore_ascii_case(r"C:\Windows\SoftwareDistribution\DataStore")));
        assert!(upd_locs.iter().any(|p| p.eq_ignore_ascii_case(r"C:\Windows\Logs\WindowsUpdate")));

        let left_locs = rules_locations(&leftover_install_rules());
        assert!(left_locs.iter().any(|p| p.eq_ignore_ascii_case(r"C:\Windows\CbsTemp")));

        let tmp_locs = rules_locations(&temp_file_rules());
        assert!(tmp_locs.iter().any(|p| p.eq_ignore_ascii_case(r"C:\Windows\SystemTemp")));

        let fc_locs = rules_locations(&font_cache_rules());
        assert!(fc_locs.iter().any(|p| p.to_ascii_lowercase().contains("fontcache")));

        let drv_req = [CleanRequestItem {
            path: r"VolumeCaches\Device Driver Packages".to_string(),
            category_id: "ru_driver_backup".to_string(),
            clean_whole_category: false,
            target_drive: None,
        }];
        assert!(needs_elevation_for_request(&drv_req));
    }

    #[test]
    fn run_hidden_command_timeout_terminates_stalled_process_tree() {
        let t0 = Instant::now();
        let res = run_hidden_command_timeout(
            "cmd.exe",
            &["/C", "ping -n 15 127.0.0.1 >nul"],
            Duration::from_millis(300),
        );
        let elapsed = t0.elapsed();
        assert!(res.is_err());
        assert_eq!(res.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
        assert!(
            elapsed < Duration::from_secs(3),
            "timed-out process tree took too long: {:?}",
            elapsed
        );
    }

    #[test]
    fn lock_probe_skips_delete_shared_mapped_handle_and_allows_readonly() {
        let root = unique_test_dir("probe_modes");
        std::fs::create_dir_all(&root).unwrap();
        let node_like = root.join("module.tmp.node");
        let ro_file = root.join("stale.tmp");
        std::fs::write(&node_like, b"mapped-payload").unwrap();
        std::fs::write(&ro_file, b"readonly-payload").unwrap();

        let mut perms = std::fs::metadata(&ro_file).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&ro_file, perms).unwrap();
        assert!(is_file_deletable_now(&ro_file, false));

        use std::os::windows::fs::OpenOptionsExt;
        const SHARE_READ_DELETE: u32 = FILE_SHARE_READ | FILE_SHARE_DELETE;
        let mapped_handle = std::fs::OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ_DELETE)
            .open(&node_like)
            .unwrap();
        assert!(!is_file_deletable_now(&node_like, false));
        assert!(!is_file_deletable_now(&node_like, true));

        drop(mapped_handle);
        assert!(is_file_deletable_now(&node_like, false));
        let _ = force_remove_file(&ro_file);
        let _ = std::fs::remove_dir_all(&root);
    }
}
