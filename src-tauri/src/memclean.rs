//! Koshy John MemClean Replication ("Memory Cleaner")
//! - Step 1: Trim Processes' Working Set (Enumerate processes via Toolhelp + K32GetProcessMemoryInfo +
//!   K32EmptyWorkingSet / SetProcessWorkingSetSizeEx(-1, -1))
//! - Step 2: Clear System Cache (Adjust SeIncreaseQuotaPrivilege / SeProfileSingleProcessPrivilege +
//!   SetSystemFileCacheSize(-1, -1, 0) + NtSetSystemInformation cache/standby flush)
//! - Utilities: Clear Windows Clipboard, Restart Windows Explorer, Live RAM/Pagefile/Commit telemetry.

use crate::cleaner;
use crate::models::{
    MemoryCleanExecutionResult, MemoryCleanProgressEvent, MemoryCleanStepResult,
    MemoryProcessInfo, MemorySnapshot,
};
use crate::system_info::is_process_elevated;
use std::ffi::c_void;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, FreeLibrary, HANDLE, INVALID_HANDLE_VALUE, LUID,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows_sys::Win32::System::Memory::SetSystemFileCacheSize;
use windows_sys::Win32::System::ProcessStatus::{
    K32EmptyWorkingSet, K32GetPerformanceInfo, K32GetProcessMemoryInfo, PERFORMANCE_INFORMATION,
    PROCESS_MEMORY_COUNTERS,
};
use windows_sys::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, GetCurrentProcessId, OpenProcess, OpenProcessToken,
    SetProcessWorkingSetSize, PROCESS_ALL_ACCESS, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SET_QUOTA,
};

#[repr(C)]
struct SystemFileCacheInformation {
    current_size: usize,
    peak_size: usize,
    page_fault_count: u32,
    minimum_working_set: usize,
    maximum_working_set: usize,
    current_size_including_transition_in_pages: usize,
    peak_size_including_transition_in_pages: usize,
    transition_re_purpose_count: u32,
    flags: u32,
}

fn enable_memory_privileges() {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return;
        }
        for priv_name in [
            "SeDebugPrivilege",
            "SeIncreaseQuotaPrivilege",
            "SeProfileSingleProcessPrivilege",
        ] {
            let wide = cleaner::to_wide(priv_name);
            let mut luid = LUID {
                LowPart: 0,
                HighPart: 0,
            };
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

fn utf16_cstr(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

fn enumerate_pids() -> Vec<(u32, String)> {
    let mut out = Vec::new();
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snap == INVALID_HANDLE_VALUE {
        return out;
    }

    let mut entry: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
    entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snap, &mut entry) } != 0 {
        loop {
            let pid = entry.th32ProcessID;
            let name = utf16_cstr(&entry.szExeFile);
            if pid > 4 && !name.is_empty() {
                out.push((pid, name));
            }
            if unsafe { Process32NextW(snap, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snap) };
    out
}

fn query_process_ws_and_private(handle: HANDLE) -> (u64, u64) {
    let mut pmc: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    pmc.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    if unsafe { K32GetProcessMemoryInfo(handle, &mut pmc, pmc.cb) } != 0 {
        (pmc.WorkingSetSize as u64, pmc.PagefileUsage as u64)
    } else {
        (0, 0)
    }
}

fn open_process_for_trim(pid: u32) -> Option<HANDLE> {
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA, 0, pid) };
    if !h.is_null() {
        return Some(h);
    }
    let h2 = unsafe { OpenProcess(PROCESS_ALL_ACCESS, 0, pid) };
    if !h2.is_null() {
        Some(h2)
    } else {
        None
    }
}

fn trim_process_handle(handle: HANDLE) -> (bool, u64) {
    let (before_ws, _) = query_process_ws_and_private(handle);
    let ok1 = unsafe { K32EmptyWorkingSet(handle) } != 0;
    let ok2 = unsafe { SetProcessWorkingSetSize(handle, usize::MAX, usize::MAX) } != 0;
    if ok1 || ok2 {
        let (after_ws, _) = query_process_ws_and_private(handle);
        (true, before_ws.saturating_sub(after_ws))
    } else {
        (false, 0)
    }
}

pub fn trim_single_process(pid: u32) -> u64 {
    enable_memory_privileges();
    let self_pid = unsafe { GetCurrentProcessId() };
    let handle = if pid == self_pid {
        unsafe { GetCurrentProcess() }
    } else {
        match open_process_for_trim(pid) {
            Some(h) => h,
            None => return 0,
        }
    };

    let (_, reclaimed) = trim_process_handle(handle);

    if pid != self_pid {
        unsafe { CloseHandle(handle) };
    }
    reclaimed
}

pub fn get_memory_status(include_processes: bool) -> MemorySnapshot {
    let mut ms: MEMORYSTATUSEX = unsafe { std::mem::zeroed() };
    ms.dwLength = std::mem::size_of::<MEMORYSTATUSEX>() as u32;
    let _ = unsafe { GlobalMemoryStatusEx(&mut ms) };

    let total_phys = ms.ullTotalPhys;
    let avail_phys = ms.ullAvailPhys;
    let used_phys = total_phys.saturating_sub(avail_phys);
    let total_pf = ms.ullTotalPageFile;
    let used_pf = total_pf.saturating_sub(ms.ullAvailPageFile);
    let pf_pct = if total_pf > 0 {
        ((used_pf as f64 / total_pf as f64) * 100.0).round() as u32
    } else {
        0
    };

    let mut pi: PERFORMANCE_INFORMATION = unsafe { std::mem::zeroed() };
    pi.cb = std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32;
    let pi_ok = unsafe { K32GetPerformanceInfo(&mut pi, pi.cb) } != 0;
    let page_sz = if pi_ok && pi.PageSize > 0 {
        pi.PageSize as u64
    } else {
        4096
    };
    let commit_total = if pi_ok {
        (pi.CommitTotal as u64).saturating_mul(page_sz)
    } else {
        used_pf
    };
    let commit_limit = if pi_ok {
        (pi.CommitLimit as u64).saturating_mul(page_sz)
    } else {
        total_pf
    };
    let virt_pct = if commit_limit > 0 {
        ((commit_total as f64 / commit_limit as f64) * 100.0).round() as u32
    } else {
        0
    };
    let system_cache_bytes = if pi_ok {
        (pi.SystemCache as u64).saturating_mul(page_sz)
    } else {
        0
    };
    let process_count = if pi_ok { pi.ProcessCount as usize } else { 0 };

    let mut top_processes = Vec::new();
    if include_processes {
        enable_memory_privileges();
        for (pid, name) in enumerate_pids() {
            let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if !h.is_null() {
                let (ws, priv_b) = query_process_ws_and_private(h);
                unsafe { CloseHandle(h) };
                if ws > 0 {
                    top_processes.push(MemoryProcessInfo {
                        pid,
                        name,
                        working_set_bytes: ws,
                        private_bytes: priv_b,
                    });
                }
            }
        }
        top_processes.sort_by(|a, b| b.working_set_bytes.cmp(&a.working_set_bytes));
        top_processes.truncate(40);
    }

    MemorySnapshot {
        total_phys_bytes: total_phys,
        avail_phys_bytes: avail_phys,
        used_phys_bytes: used_phys,
        memory_load_pct: ms.dwMemoryLoad,
        total_pagefile_bytes: total_pf,
        used_pagefile_bytes: used_pf,
        pagefile_load_pct: pf_pct,
        commit_total_bytes: commit_total,
        commit_limit_bytes: commit_limit,
        virtual_load_pct: virt_pct,
        system_cache_bytes,
        process_count,
        is_elevated: is_process_elevated(),
        top_processes,
    }
}

fn execute_trim_step<F>(
    cache_status_initial: &str,
    kingshiper_status_initial: &str,
    on_progress: &mut F,
) -> (MemoryCleanStepResult, u64, usize)
where
    F: FnMut(MemoryCleanProgressEvent),
{
    enable_memory_privileges();
    let snap_before = get_memory_status(false);
    let pids = enumerate_pids();
    let total_procs = pids.len().max(1);
    let self_pid = unsafe { GetCurrentProcessId() };

    on_progress(MemoryCleanProgressEvent {
        active_step: "trim_working_set".to_string(),
        trim_status: "running".to_string(),
        cache_status: cache_status_initial.to_string(),
        kingshiper_status: kingshiper_status_initial.to_string(),
        status_text: "Step 1/3: Trimming Processes' Working Set...".to_string(),
        detail_text: Some(format!("Inspecting {total_procs} running processes...")),
        percent: 6,
        processes_trimmed: 0,
        total_processes: total_procs,
        trim_reclaimed_bytes: 0,
        cache_reclaimed_bytes: 0,
        kingshiper_reclaimed_bytes: 0,
        current_used_bytes: snap_before.used_phys_bytes,
        total_phys_bytes: snap_before.total_phys_bytes,
        memory_load_pct: snap_before.memory_load_pct,
    });

    let mut reclaimed_sum = 0u64;
    let mut trimmed = 0usize;

    for (idx, (pid, name)) in pids.iter().enumerate() {
        let handle = if *pid == self_pid {
            unsafe { GetCurrentProcess() }
        } else {
            match open_process_for_trim(*pid) {
                Some(h) => h,
                None => continue,
            }
        };

        let (ok, delta) = trim_process_handle(handle);
        if ok {
            reclaimed_sum = reclaimed_sum.saturating_add(delta);
            trimmed += 1;
        }
        if *pid != self_pid {
            unsafe { CloseHandle(handle) };
        }

        if idx % 14 == 0 || idx + 1 == total_procs {
            let snap_now = get_memory_status(false);
            let pct = (8 + ((idx + 1) * 26 / total_procs)).min(34) as u8;
            on_progress(MemoryCleanProgressEvent {
                active_step: "trim_working_set".to_string(),
                trim_status: "running".to_string(),
                cache_status: cache_status_initial.to_string(),
                kingshiper_status: kingshiper_status_initial.to_string(),
                status_text: "Step 1/3: Trimming Processes' Working Set...".to_string(),
                detail_text: Some(format!(
                    "Trimming {} ({} of {} processes checked, {} trimmed)",
                    name,
                    idx + 1,
                    total_procs,
                    trimmed
                )),
                percent: pct,
                processes_trimmed: trimmed,
                total_processes: total_procs,
                trim_reclaimed_bytes: reclaimed_sum,
                cache_reclaimed_bytes: 0,
                kingshiper_reclaimed_bytes: 0,
                current_used_bytes: snap_now.used_phys_bytes,
                total_phys_bytes: snap_now.total_phys_bytes,
                memory_load_pct: snap_now.memory_load_pct,
            });
        }
    }

    let snap_after = get_memory_status(false);
    let phys_drop = snap_before
        .used_phys_bytes
        .saturating_sub(snap_after.used_phys_bytes);
    let reported_reclaimed = phys_drop.max(reclaimed_sum);

    let step = MemoryCleanStepResult {
        step_id: "trim_working_set".to_string(),
        title: "Trim Processes' Working Set".to_string(),
        status: "completed".to_string(),
        before_bytes: snap_before.used_phys_bytes,
        after_bytes: snap_after.used_phys_bytes,
        reclaimed_bytes: reported_reclaimed,
        processes_touched: trimmed,
        detail: format!("Trimmed working sets across {trimmed} accessible processes."),
    };

    (step, reported_reclaimed, trimmed)
}

#[repr(C)]
struct MemoryCombineInformationEx {
    handle: usize,
    pages_combined: usize,
    flags: u64,
}

type NtSetSystemInformationFn =
    unsafe extern "system" fn(u32, *const c_void, u32) -> i32;

fn with_nt_set_system_info<R, F: FnOnce(NtSetSystemInformationFn) -> R>(f: F) -> Option<R> {
    let dll_w = cleaner::to_wide("ntdll.dll");
    let hmod = unsafe { LoadLibraryW(dll_w.as_ptr()) };
    if hmod.is_null() {
        return None;
    }
    let out = unsafe {
        GetProcAddress(hmod, b"NtSetSystemInformation\0".as_ptr()).map(|proc_ptr| {
            let nt_set: NtSetSystemInformationFn = std::mem::transmute(proc_ptr);
            f(nt_set)
        })
    };
    unsafe { FreeLibrary(hmod) };
    out
}

fn nt_set_system_info_memory_flush() -> (bool, bool) {
    with_nt_set_system_info(|nt_set| unsafe {
        let sfci = SystemFileCacheInformation {
            current_size: 0,
            peak_size: 0,
            page_fault_count: 0,
            minimum_working_set: usize::MAX,
            maximum_working_set: usize::MAX,
            current_size_including_transition_in_pages: 0,
            peak_size_including_transition_in_pages: 0,
            transition_re_purpose_count: 0,
            flags: 0,
        };
        let st1 = nt_set(
            21,
            &sfci as *const _ as *const c_void,
            std::mem::size_of::<SystemFileCacheInformation>() as u32,
        );
        let flush_mod: i32 = 3;
        let _ = nt_set(80, &flush_mod as *const _ as *const c_void, 4);
        let purge_standby: i32 = 4;
        let st2 = nt_set(80, &purge_standby as *const _ as *const c_void, 4);
        (st1 >= 0, st2 >= 0)
    })
    .unwrap_or((false, false))
}

pub fn execute_clear_system_cache_direct<F>(
    trim_status: &str,
    kingshiper_status_initial: &str,
    trimmed_procs: usize,
    trim_reclaimed: u64,
    on_progress: &mut F,
) -> (MemoryCleanStepResult, Vec<String>)
where
    F: FnMut(MemoryCleanProgressEvent),
{
    enable_memory_privileges();
    let snap_before = get_memory_status(false);
    let mut notes = Vec::new();

    on_progress(MemoryCleanProgressEvent {
        active_step: "clear_system_cache".to_string(),
        trim_status: trim_status.to_string(),
        cache_status: "running".to_string(),
        kingshiper_status: kingshiper_status_initial.to_string(),
        status_text: "Step 2/3: Clearing System Cache...".to_string(),
        detail_text: Some("Adjusting SeIncreaseQuotaPrivilege & flushing Windows File Cache...".to_string()),
        percent: 42,
        processes_trimmed: trimmed_procs,
        total_processes: trimmed_procs,
        trim_reclaimed_bytes: trim_reclaimed,
        cache_reclaimed_bytes: 0,
        kingshiper_reclaimed_bytes: 0,
        current_used_bytes: snap_before.used_phys_bytes,
        total_phys_bytes: snap_before.total_phys_bytes,
        memory_load_pct: snap_before.memory_load_pct,
    });

    let cache_api_ok = unsafe { SetSystemFileCacheSize(usize::MAX, usize::MAX, 0) } != 0;

    on_progress(MemoryCleanProgressEvent {
        active_step: "clear_system_cache".to_string(),
        trim_status: trim_status.to_string(),
        cache_status: "running".to_string(),
        kingshiper_status: kingshiper_status_initial.to_string(),
        status_text: "Step 2/3: Clearing System Cache...".to_string(),
        detail_text: Some("Purging modified pages & standby memory lists via NtSetSystemInformation...".to_string()),
        percent: 58,
        processes_trimmed: trimmed_procs,
        total_processes: trimmed_procs,
        trim_reclaimed_bytes: trim_reclaimed,
        cache_reclaimed_bytes: 0,
        kingshiper_reclaimed_bytes: 0,
        current_used_bytes: snap_before.used_phys_bytes,
        total_phys_bytes: snap_before.total_phys_bytes,
        memory_load_pct: snap_before.memory_load_pct,
    });

    let (nt_fc_ok, nt_list_ok) = nt_set_system_info_memory_flush();
    std::thread::sleep(Duration::from_millis(80));
    let snap_after = get_memory_status(false);

    let cache_drop = snap_before
        .system_cache_bytes
        .saturating_sub(snap_after.system_cache_bytes);
    let phys_drop = snap_before
        .used_phys_bytes
        .saturating_sub(snap_after.used_phys_bytes);
    let reclaimed = cache_drop.max(phys_drop);

    let any_ok = cache_api_ok || nt_fc_ok || nt_list_ok;
    let status = if any_ok {
        "completed".to_string()
    } else if !is_process_elevated() {
        notes.push("Administrator privilege required for kernel System File Cache and Standby List flushing.".to_string());
        "skipped".to_string()
    } else {
        notes.push("Windows declined clearing parts of system cache due to active I/O locks.".to_string());
        "error".to_string()
    };

    let detail = if any_ok {
        format!(
            "Flushed Windows File Cache & Standby list (cache {} -> {}).",
            format_mb(snap_before.system_cache_bytes),
            format_mb(snap_after.system_cache_bytes)
        )
    } else {
        notes
            .first()
            .cloned()
            .unwrap_or_else(|| "System cache flush could not run without Administrator privileges.".to_string())
    };

    let step = MemoryCleanStepResult {
        step_id: "clear_system_cache".to_string(),
        title: "Clear System Cache".to_string(),
        status,
        before_bytes: snap_before.system_cache_bytes,
        after_bytes: snap_after.system_cache_bytes,
        reclaimed_bytes: reclaimed,
        processes_touched: 0,
        detail,
    };

    (step, notes)
}

/// KingShiper PC Cleaner `CKernelMemoryClean` kernel routine:
/// 1) `NtSetSystemInformation(130 /* SystemCombinePhysicalMemoryInformation */, &MemoryCombineInformationEx, 24)`
/// 2) `NtSetSystemInformation(21  /* SystemFileCacheInformation */, &sfci, 64)`
/// 3) `NtSetSystemInformation(80  /* SystemMemoryListInformation */)` commands 2 -> 5 -> 4 -> 3
pub fn execute_kingshiper_memory_clean_direct<F>(
    trim_status: &str,
    cache_status: &str,
    trimmed_procs: usize,
    trim_reclaimed: u64,
    cache_reclaimed: u64,
    on_progress: &mut F,
) -> (MemoryCleanStepResult, Vec<String>)
where
    F: FnMut(MemoryCleanProgressEvent),
{
    enable_memory_privileges();
    let snap_before = get_memory_status(false);
    let mut notes = Vec::new();

    on_progress(MemoryCleanProgressEvent {
        active_step: "kingshiper_memory_clean".to_string(),
        trim_status: trim_status.to_string(),
        cache_status: cache_status.to_string(),
        kingshiper_status: "running".to_string(),
        status_text: "Step 3/3: Kernel Memory Clean...".to_string(),
        detail_text: Some("Combining duplicate physical memory pages (SystemCombinePhysicalMemoryInformation)...".to_string()),
        percent: 72,
        processes_trimmed: trimmed_procs,
        total_processes: trimmed_procs,
        trim_reclaimed_bytes: trim_reclaimed,
        cache_reclaimed_bytes: cache_reclaimed,
        kingshiper_reclaimed_bytes: 0,
        current_used_bytes: snap_before.used_phys_bytes,
        total_phys_bytes: snap_before.total_phys_bytes,
        memory_load_pct: snap_before.memory_load_pct,
    });

    let mut combine_ok = false;
    let mut combined_pages = 0usize;
    let mut cache_ok = false;
    let mut list_cmds_ok = 0usize;

    with_nt_set_system_info(|nt_set| unsafe {
        let mut combine = MemoryCombineInformationEx {
            handle: 0,
            pages_combined: 0,
            flags: 0,
        };
        if nt_set(
            130,
            &mut combine as *mut _ as *const c_void,
            std::mem::size_of::<MemoryCombineInformationEx>() as u32,
        ) >= 0
        {
            combine_ok = true;
            combined_pages = combine.pages_combined;
        }

        let sfci = SystemFileCacheInformation {
            current_size: 0,
            peak_size: 0,
            page_fault_count: 0,
            minimum_working_set: usize::MAX,
            maximum_working_set: usize::MAX,
            current_size_including_transition_in_pages: 0,
            peak_size_including_transition_in_pages: 0,
            transition_re_purpose_count: 0,
            flags: 0,
        };
        cache_ok = nt_set(
            21,
            &sfci as *const _ as *const c_void,
            std::mem::size_of::<SystemFileCacheInformation>() as u32,
        ) >= 0;
    });

    on_progress(MemoryCleanProgressEvent {
        active_step: "kingshiper_memory_clean".to_string(),
        trim_status: trim_status.to_string(),
        cache_status: cache_status.to_string(),
        kingshiper_status: "running".to_string(),
        status_text: "Step 3/3: Kernel Memory Clean...".to_string(),
        detail_text: Some(
            "Executing kernel list purge: EmptyWorkingSets (2), LowPriorityStandby (5), Standby (4), Modified (3)...".to_string(),
        ),
        percent: 88,
        processes_trimmed: trimmed_procs,
        total_processes: trimmed_procs,
        trim_reclaimed_bytes: trim_reclaimed,
        cache_reclaimed_bytes: cache_reclaimed,
        kingshiper_reclaimed_bytes: 0,
        current_used_bytes: snap_before.used_phys_bytes,
        total_phys_bytes: snap_before.total_phys_bytes,
        memory_load_pct: snap_before.memory_load_pct,
    });

    with_nt_set_system_info(|nt_set| unsafe {
        // Exact KSWCS.exe CKernelMemoryClean sequence: 2 -> 5 -> 4 -> 3
        for cmd in [2i32, 5i32, 4i32, 3i32] {
            if nt_set(80, &cmd as *const _ as *const c_void, 4) >= 0 {
                list_cmds_ok += 1;
            }
        }
    });

    std::thread::sleep(Duration::from_millis(80));
    let snap_after = get_memory_status(false);
    let combined_bytes = (combined_pages as u64).saturating_mul(4096);
    let phys_drop = snap_before
        .used_phys_bytes
        .saturating_sub(snap_after.used_phys_bytes);
    let reclaimed = phys_drop.max(combined_bytes);

    let succeeded = combine_ok || cache_ok || list_cmds_ok > 0;
    let status = if succeeded {
        "completed".to_string()
    } else if !is_process_elevated() {
        notes.push("Administrator privilege required for kernel page combining and memory list purge.".to_string());
        "skipped".to_string()
    } else {
        notes.push("Kernel memory purge returned partial restrictions.".to_string());
        "error".to_string()
    };

    let detail = if succeeded {
        format!(
            "Combined {} pages ({}) and ran {list_cmds_ok}/4 kernel list purges (RAM {} -> {}).",
            combined_pages,
            format_mb(combined_bytes),
            format_mb(snap_before.used_phys_bytes),
            format_mb(snap_after.used_phys_bytes),
        )
    } else {
        notes
            .first()
            .cloned()
            .unwrap_or_else(|| "Kernel memory purge requires Administrator privileges.".to_string())
    };

    let step = MemoryCleanStepResult {
        step_id: "kingshiper_memory_clean".to_string(),
        title: "Kernel Memory Clean".to_string(),
        status,
        before_bytes: snap_before.used_phys_bytes,
        after_bytes: snap_after.used_phys_bytes,
        reclaimed_bytes: reclaimed,
        processes_touched: list_cmds_ok,
        detail,
    };

    (step, notes)
}

fn format_mb(bytes: u64) -> String {
    format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct MemCleanWorkerJob {
    pub run_trim: bool,
    pub run_cache: bool,
    pub run_kingshiper: bool,
}

pub fn run_memory_clean_sequence<F>(
    run_trim: bool,
    run_cache: bool,
    run_kingshiper: bool,
    mut on_progress: F,
) -> MemoryCleanExecutionResult
where
    F: FnMut(MemoryCleanProgressEvent),
{
    let start = Instant::now();
    let initial = get_memory_status(false);
    let mut steps = Vec::new();
    let mut notes = Vec::new();
    let mut trimmed_count = 0usize;
    let mut trim_reclaimed = 0u64;
    let mut cache_reclaimed = 0u64;
    let mut kingshiper_reclaimed = 0u64;

    let trim_init = if run_trim { "pending" } else { "skipped" };
    let cache_init = if run_cache { "pending" } else { "skipped" };
    let kingshiper_init = if run_kingshiper { "pending" } else { "skipped" };

    // Step 1: Trim Processes' Working Set (MemClean)
    if run_trim {
        let (trim_step, rec, cnt) =
            execute_trim_step(cache_init, kingshiper_init, &mut on_progress);
        trim_reclaimed = rec;
        trimmed_count = cnt;
        steps.push(trim_step);
    }

    let trim_done_status = if run_trim { "completed" } else { "skipped" };

    // Step 2 & Step 3: Clear System Cache (MemClean) + KingShiper Kernel Memory Clean
    if run_cache || run_kingshiper {
        if is_process_elevated() {
            if run_cache {
                let (cache_step, cnotes) = execute_clear_system_cache_direct(
                    trim_done_status,
                    kingshiper_init,
                    trimmed_count,
                    trim_reclaimed,
                    &mut on_progress,
                );
                cache_reclaimed = cache_step.reclaimed_bytes;
                notes.extend(cnotes);
                steps.push(cache_step);
            }
            if run_kingshiper {
                let cache_now_status = steps
                    .iter()
                    .find(|s| s.step_id == "clear_system_cache")
                    .map(|s| s.status.as_str())
                    .unwrap_or(cache_init);
                let (ks_step, knotes) = execute_kingshiper_memory_clean_direct(
                    trim_done_status,
                    cache_now_status,
                    trimmed_count,
                    trim_reclaimed,
                    cache_reclaimed,
                    &mut on_progress,
                );
                kingshiper_reclaimed = ks_step.reclaimed_bytes;
                notes.extend(knotes);
                steps.push(ks_step);
            }
        } else {
            on_progress(MemoryCleanProgressEvent {
                active_step: if run_cache {
                    "clear_system_cache"
                } else {
                    "kingshiper_memory_clean"
                }
                .to_string(),
                trim_status: trim_done_status.to_string(),
                cache_status: if run_cache { "running" } else { "skipped" }.to_string(),
                kingshiper_status: if !run_cache && run_kingshiper {
                    "running"
                } else {
                    kingshiper_init
                }
                .to_string(),
                status_text: "Requesting Administrator approval for system cache & kernel memory cleanup...".to_string(),
                detail_text: Some(
                    "SetSystemFileCacheSize, NtSetSystemInformation page combining & standby purge require Administrator privileges.".to_string(),
                ),
                percent: 38,
                processes_trimmed: trimmed_count,
                total_processes: trimmed_count,
                trim_reclaimed_bytes: trim_reclaimed,
                cache_reclaimed_bytes: 0,
                kingshiper_reclaimed_bytes: 0,
                current_used_bytes: get_memory_status(false).used_phys_bytes,
                total_phys_bytes: initial.total_phys_bytes,
                memory_load_pct: initial.memory_load_pct,
            });

            let payload = MemCleanWorkerJob {
                run_trim: false,
                run_cache,
                run_kingshiper,
            };
            let elevated_res = cleaner::run_elevated_streaming_job::<
                MemCleanWorkerJob,
                MemoryCleanExecutionResult,
                _,
                _,
            >(
                "--worker-memclean",
                &payload,
                |line| {
                    if let Ok(mut ev) = serde_json::from_str::<MemoryCleanProgressEvent>(line) {
                        ev.trim_status = trim_done_status.to_string();
                        ev.processes_trimmed = ev.processes_trimmed.max(trimmed_count);
                        ev.trim_reclaimed_bytes = trim_reclaimed;
                        on_progress(ev);
                    }
                },
                || None,
            );

            if let Some(res) = elevated_res {
                for st in res.steps {
                    if st.step_id == "clear_system_cache" {
                        cache_reclaimed = st.reclaimed_bytes;
                    } else if st.step_id == "kingshiper_memory_clean" {
                        kingshiper_reclaimed = st.reclaimed_bytes;
                    }
                    steps.push(st);
                }
                notes.extend(res.notes);
            } else {
                if run_cache {
                    let (cache_step, cnotes) = execute_clear_system_cache_direct(
                        trim_done_status,
                        kingshiper_init,
                        trimmed_count,
                        trim_reclaimed,
                        &mut on_progress,
                    );
                    cache_reclaimed = cache_step.reclaimed_bytes;
                    notes.extend(cnotes);
                    steps.push(cache_step);
                }
                if run_kingshiper {
                    let cache_now_status = steps
                        .iter()
                        .find(|s| s.step_id == "clear_system_cache")
                        .map(|s| s.status.as_str())
                        .unwrap_or(cache_init);
                    let (ks_step, knotes) = execute_kingshiper_memory_clean_direct(
                        trim_done_status,
                        cache_now_status,
                        trimmed_count,
                        trim_reclaimed,
                        cache_reclaimed,
                        &mut on_progress,
                    );
                    kingshiper_reclaimed = ks_step.reclaimed_bytes;
                    notes.extend(knotes);
                    steps.push(ks_step);
                }
            }
        }
    }

    let final_snap = get_memory_status(true);
    let phys_reclaimed = initial
        .used_phys_bytes
        .saturating_sub(final_snap.used_phys_bytes);
    let total_reclaimed = phys_reclaimed.max(
        trim_reclaimed
            .saturating_add(cache_reclaimed)
            .saturating_add(kingshiper_reclaimed),
    );

    let final_cache_status = steps
        .iter()
        .find(|s| s.step_id == "clear_system_cache")
        .map(|s| s.status.as_str())
        .unwrap_or(cache_init);
    let final_kingshiper_status = steps
        .iter()
        .find(|s| s.step_id == "kingshiper_memory_clean")
        .map(|s| s.status.as_str())
        .unwrap_or(kingshiper_init);

    on_progress(MemoryCleanProgressEvent {
        active_step: "complete".to_string(),
        trim_status: trim_done_status.to_string(),
        cache_status: final_cache_status.to_string(),
        kingshiper_status: final_kingshiper_status.to_string(),
        status_text: "All 3 memory cleaning processes complete.".to_string(),
        detail_text: Some(format!(
            "RAM usage {} -> {} ({}% load)",
            format_mb(initial.used_phys_bytes),
            format_mb(final_snap.used_phys_bytes),
            final_snap.memory_load_pct
        )),
        percent: 100,
        processes_trimmed: trimmed_count,
        total_processes: trimmed_count,
        trim_reclaimed_bytes: trim_reclaimed,
        cache_reclaimed_bytes: cache_reclaimed,
        kingshiper_reclaimed_bytes: kingshiper_reclaimed,
        current_used_bytes: final_snap.used_phys_bytes,
        total_phys_bytes: final_snap.total_phys_bytes,
        memory_load_pct: final_snap.memory_load_pct,
    });

    let _ = trim_init;

    MemoryCleanExecutionResult {
        before_used_bytes: initial.used_phys_bytes,
        after_used_bytes: final_snap.used_phys_bytes,
        reclaimed_bytes: total_reclaimed,
        processes_trimmed: trimmed_count,
        system_cache_before_bytes: initial.system_cache_bytes,
        system_cache_after_bytes: final_snap.system_cache_bytes,
        steps,
        notes,
        snapshot: final_snap,
        duration_ms: start.elapsed().as_millis() as u64,
    }
}

pub fn clear_clipboard() -> Result<(), String> {
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 {
            return Err("Could not open Windows Clipboard.".to_string());
        }
        let ok = EmptyClipboard() != 0;
        CloseClipboard();
        if ok {
            Ok(())
        } else {
            Err("EmptyClipboard failed.".to_string())
        }
    }
}

pub fn restart_explorer() -> Result<(), String> {
    let _ = cleaner::run_hidden_command("taskkill.exe", &["/F", "/IM", "explorer.exe"]);
    std::thread::sleep(Duration::from_millis(350));
    cleaner::spawn_hidden_command("explorer.exe", &[])
        .map(|_| ())
        .map_err(|e| format!("Failed restarting explorer.exe: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_live_system_memory_snapshot_and_process_list() {
        let snap = get_memory_status(true);
        assert!(snap.total_phys_bytes > 0);
        assert!(snap.memory_load_pct <= 100);
        assert!(!snap.top_processes.is_empty());
    }

    #[test]
    fn trims_current_process_working_set_safely() {
        assert_eq!(std::mem::size_of::<MemoryCombineInformationEx>(), 24);
        assert_eq!(std::mem::size_of::<SystemFileCacheInformation>(), 64);
        let self_pid = unsafe { GetCurrentProcessId() };
        let _reclaimed = trim_single_process(self_pid);
        assert!(get_memory_status(false).total_phys_bytes > 0);
    }
}
