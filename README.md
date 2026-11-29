<p align="center">
  <img src="app-icon-256.png" width="120" alt="Priexo Complete Cleaner">
</p>

<h1 align="center">Priexo Complete Cleaner</h1>

<p align="center">
  <b>All-in-One Windows Cleanup, Disk Optimizer, RAM Cleaner &amp; Uninstaller Suite.</b><br>
  Powered by professional-grade native Rust &amp; Win32 engines in an Iridescent Liquid Glass Tauri 2 desktop app.
</p>

<p align="center">
  <a href="https://github.com/VSBUGATHA/priexo-complete-cleaner/releases/latest"><img alt="Release v1.0.0" src="https://img.shields.io/badge/release-v1.0.0-6461f2?style=flat-square"></a>
  <a href="LICENSE"><img alt="MIT License" src="https://img.shields.io/badge/license-MIT-3dd68c?style=flat-square"></a>
  <img alt="Platform" src="https://img.shields.io/badge/Windows%2010%2F11-x64-5fb4ff?style=flat-square">
  <img alt="Engines" src="https://img.shields.io/badge/4%20Native%20Engines-Disk%20·%20Optimize%20·%20RAM%20·%20Uninstall-c084fc?style=flat-square">
  <img alt="Tech" src="https://img.shields.io/badge/Rust%20%2B%20Win32-Tauri%202%20%2B%20React%2019-f472b6?style=flat-square">
</p>

<p align="center">
  <a href="https://github.com/VSBUGATHA/priexo-complete-cleaner/releases/latest"><b>⬇ Download v1.0.0 (Windows x64)</b></a> ·
  <a href="https://vsbugatha.github.io/priexo-complete-cleaner/"><b>🎬 Interactive Presentation</b></a> ·
  <a href="#-four-professional-grade-engines"><b>Core Engines</b></a> ·
  <a href="#-safety-first-architecture"><b>Safety Guards</b></a> ·
  <a href="ARCHITECTURE.md"><b>Architecture</b></a>
</p>

---

**Priexo Complete Cleaner** (`Priexo Cleaner_1.0.0_x64-setup.exe`) is an open-source, all-in-one Windows system cleaner, optimizer, memory trimmer, and uninstaller. Rather than wrapping generic shell scripts, it integrates four dedicated **Rust + native Win32 API engines** inspired by proven, prominent professional-grade Windows utilities—delivering deep disk reclamation, SSD/HDD optimization, RAM cache trimming, and residual-free uninstallation behind one unified Iridescent Liquid Glass interface.

Free, open source (MIT License), standalone, zero telemetry, zero ads.

---

## 🚀 Four Professional-Grade Engines

### 1. 🧹 All-in-One C Disk Cleanup (`src-tauri/src/cleaner.rs` · *KingShiper-derived engine*)
Comprehensive C: drive cleanup with category-by-category previews and native Win32 file disposition APIs:
- **Specified Programs (5 Categories):** Temp Files, Microsoft Apps, Log Files, System Cache, and Recycle Bin.
- **Rarely Used System Files (15 Categories):** Office Cache, `Windows.old`, Leftover Installation Files, Virtual Memory Relocation inspection, Help Files, System Dump Files, Hibernation Files, System Backups, System Update Cache, Windows Defender Data, Diagnostic Data, Thumbnail Cache, Driver Backups, `Windows.~BT`, and `WinSxS`.

### 2. 💿 Disk Cleaner & Optimizer (`src-tauri/src/diskmax.rs` · *Koshy John DiskMax v7.33-derived engine*)
Multi-phase disk maintenance and drive optimization with **Quick**, **Detailed**, and **Complete** presets:
- **User & Multi-User Clutter Cleanup:** 13 user clutter categories, MRU registry tracks, and cleanup across 5 web browsers including SQLite `VACUUM` database compaction.
- **Per-Drive Deep Maintenance:** Recycle Bin purge, safe Drive Root junk scan, Deep Scan extensions (`.log`, `.old`, `.prv`, `.chk`, `.swp`, `.bak`, `.gid`, `.wbk`, `.tmp`, `.dmp`), and native **Windows Defrag / SSD TRIM** optimization.
- **System & WinSxS Optimization:** Windows System & Update caches, Event Logs, and `WinSxS` DISM component store cleanup.

### 3. 🧠 RAM / Memory Cleaner (`src-tauri/src/memclean.rs` · *Koshy John MemClean-derived engine*)
Low-overhead memory management using native Windows NT & Process Status APIs:
- **Process Working-Set Trimming:** Enumerates running processes via Toolhelp + `K32GetProcessMemoryInfo` and trims unused working sets (`K32EmptyWorkingSet` / `SetProcessWorkingSetSize`).
- **System File Cache & Standby Flush:** Acquires `SeIncreaseQuotaPrivilege` / `SeProfileSingleProcessPrivilege` to flush system file cache (`SetSystemFileCacheSize`) and standby memory lists (`NtSetSystemInformation`).
- **Live Telemetry & Utilities:** Real-time RAM, Pagefile, and Commit Charge gauges, Windows Clipboard clear, and safe Windows Explorer restart.

### 4. 🗑 Uninstaller & Software Health (`src-tauri/src/uninstall.rs` · *IObit Uninstaller-inspired engine*)
Complete application lifecycle and leftover removal for desktop and Windows Store software:
- **Programs Manager:** Discovers Win32/MSI installations from 32-bit/64-bit registry hives, executes quiet or interactive uninstallers, offers **Force Remove** with process guards, and runs a **Powerful Scan** to clean residual files and registry keys.
- **Software Health Diagnostics:** Scans and repairs Uninstallation Leftovers, Redundant Files, Installation Files, Broken Uninstallers, and Startup & Firewall Permissions.
- **Windows Store (Appx / UWP) Apps:** Enumerates localized Store apps with protection guards (`Remove-AppxPackage`) and post-removal UWP leftover cleanup.

---

## 🛡 Safety-First Architecture

Built-in path normalization and hard-coded guardrails in `src-tauri/src/safety.rs` verify every target before deletion:
- **Protected OS & Boot Roots:** Blocks raw deletion of Windows system directories, registry hives, boot structures, and paging files while permitting only verified safe cache/log subpaths.
- **Personal File Protection:** Protects active user profile folders (`Documents`, `Desktop`, `Pictures`, etc.) from accidental cleanup sweeps.
- **Transparent Previews:** Every cleaner and leftover module reports exact file paths, category totals, and estimated reclaimable bytes prior to execution.

---

## ⬇ Download & Verification (v1.0.0)

Grab the Windows x64 installer or full open-source code from **[Releases → v1.0.0](https://github.com/VSBUGATHA/priexo-complete-cleaner/releases/latest)**:

| Artifact | Platform | Size | SHA-256 |
|---|---|---|---|
| `Priexo.Cleaner_1.0.0_x64-setup.exe` | Windows 10 / 11 (x64 NSIS Installer) | 3.24 MB (`3,400,645` bytes) | `04C55EEEA943756AE1E347C4137130AD492540C0FD570FF1C4CB6052AA2D2EE9` |
| `priexo-complete-cleaner-1.0.0-source.zip` | Full Rust + React + Tauri 2 Source | 817 KB (`836,306` bytes) | `52584E17FB60857194177FB6802FFFE7FF8CD8F2A781C61D6004BD39C44DE10E` |

Verify in Windows PowerShell:

```powershell
Get-FileHash ".\Priexo Cleaner_1.0.0_x64-setup.exe" -Algorithm SHA256
```

---

## 🧱 Repository Layout

```text
src-tauri/src/cleaner.rs      All-in-One C Disk Cleanup engine (5 specified + 15 rarely used categories)
src-tauri/src/diskmax.rs      Disk Cleaner & Optimizer engine (presets, Deep Scan, SQLite VACUUM, TRIM/Defrag)
src-tauri/src/memclean.rs     RAM / Memory Cleaner engine (working-set trim, standby/system cache flush)
src-tauri/src/uninstall.rs    Programs, Software Health & Windows Store (Appx) uninstaller engine
src-tauri/src/safety.rs       OS & personal directory path safety guards
src/                          React 19 + TypeScript + Zustand UI (Obsidian & Iridescent Liquid Glass)
```

See [ARCHITECTURE.md](ARCHITECTURE.md) for module details and [BUILD.md](BUILD.md) for local build instructions.

---

## 📄 License

**Priexo Complete Cleaner** is open-source software licensed under the **[MIT License](LICENSE)** (`Copyright (c) 2026 VSBUGATHA and Priexo Complete Cleaner contributors`).
