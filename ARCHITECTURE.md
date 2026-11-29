# Priexo Complete Cleaner — Architecture

Priexo Complete Cleaner (`Priexo Cleaner`) is a native Windows desktop system-maintenance suite combining a **Rust + Win32 API backend** (`src-tauri/src/`) with a **React 19 + TypeScript Iridescent Liquid Glass UI** (`src/`) packaged in **Tauri 2**.

## Stack & Modules

| Module | Responsibility |
|---|---|
| `src-tauri/src/cleaner.rs` | **All-in-One C Disk Cleanup engine** (KingShiper-derived): scans and cleans 5 Specified Program categories and 15 Rarely Used System categories using native Win32 handle/disposition APIs, token privileges, and Recycle Bin shell APIs. |
| `src-tauri/src/diskmax.rs` | **Disk Cleaner & Optimizer engine** (Koshy John DiskMax v7.33-derived): Current User & Other Users cleanup across 13 clutter categories, MRU registry tracks, 5 web browsers with SQLite `VACUUM`, per-drive Deep Scan, Windows Defrag/TRIM optimization, Event Logs, and `WinSxS` DISM cleanup (`Quick`, `Detailed`, `Complete` presets). |
| `src-tauri/src/memclean.rs` | **RAM / Memory Cleaner engine** (Koshy John MemClean-derived): enumerates active processes (`Toolhelp` + `K32GetProcessMemoryInfo`), trims process working sets (`K32EmptyWorkingSet` / `SetProcessWorkingSetSize`), flushes system file cache & standby memory (`SetSystemFileCacheSize` + `NtSetSystemInformation`), clears Windows Clipboard, and restarts Windows Explorer. |
| `src-tauri/src/uninstall.rs` | **Uninstaller & Software Health engine** (IObit Uninstaller-inspired): enumerates Win32/MSI programs and Windows Store (Appx/UWP) packages, runs quiet/interactive uninstallers or Force Remove with process guards, performs Powerful Scan residual file/registry cleanup, and runs Software Health checks (leftovers, redundant files, broken uninstallers, startup & firewall permissions). |
| `src-tauri/src/safety.rs` | **Path Safety Guard**: normalizes filesystem paths and blocks raw deletion across critical Windows OS roots, boot/hive/paging files, and user personal directories. |
| `src-tauri/src/volumecache.rs` & `system_info.rs` | Fixed-drive enumeration, virtual memory status inspection, elevation detection, and NTFS volume scanning helpers. |
| `src/` | React 19 + TypeScript + Zustand frontend featuring dedicated views (`CleanerGridView`, `DiskCleanerOptimizerView`, `MemoryCleanerView`, `UninstallView`) and Obsidian / Iridescent Liquid Glass CSS design tokens (`src/design/tokens.css`). |
