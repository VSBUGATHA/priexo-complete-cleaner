//! Path safety guards ensuring critical OS files, active user documents,
//! and sensitive credential stores can never be raw-deleted.

use crate::models::DriveInfo;
use std::path::Path;

/// Normalizes a filesystem path into lowercase backslash form without `\\?\` prefix.
pub fn normalize_path_str(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('/', "\\");
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    stripped.trim_end_matches('\\').to_ascii_lowercase()
}

fn user_profile_lower() -> Option<String> {
    std::env::var("USERPROFILE")
        .ok()
        .map(|s| s.trim_end_matches('\\').to_ascii_lowercase())
}

fn is_safe_defender_subpath(norm: &str) -> bool {
    const SAFE_DEFENDER_SUBS: &[&str] = &[
        r"c:\programdata\microsoft\windows defender\scans\history",
        r"c:\programdata\microsoft\windows defender\support",
        r"c:\programdata\microsoft\windows defender\localcopy",
        r"c:\programdata\microsoft\windows defender\definition updates\backup",
    ];
    SAFE_DEFENDER_SUBS
        .iter()
        .any(|p| norm == *p || norm.starts_with(&format!("{p}\\")))
}

fn is_safe_system32_subpath(norm: &str) -> bool {
    norm.starts_with(r"c:\windows\system32\logfiles\")
        || (norm.starts_with(r"c:\windows\system32\winevt\logs\archive-") && norm.ends_with(".evtx"))
        || norm.starts_with(r"c:\windows\system32\config\regback\")
        || norm.starts_with(r"c:\windows\system32\config\systemprofile\appdata\locallow\microsoft\cryptneturlcache\")
        || (norm.starts_with(r"c:\windows\system32\spool\drivers\")
            && norm.contains(r"\pcc\")
            && (norm.ends_with(".cab") || norm.ends_with(".log")))
        || (norm.starts_with(r"c:\windows\system32\config\systemprofile\appdata\local\datasharing\storage\")
            && norm.ends_with(".log"))
        || (norm.starts_with(r"c:\windows\system32\wbem\logs\") && norm.ends_with(".log"))
}

fn is_safe_security_log(norm: &str) -> bool {
    norm.starts_with(r"c:\windows\security\logs\")
        && (norm.ends_with(".log") || norm.ends_with(".txt"))
}

fn is_safe_syswow64_subpath(norm: &str) -> bool {
    norm.starts_with(r"c:\windows\syswow64\config\systemprofile\appdata\locallow\microsoft\cryptneturlcache\")
}

fn is_safe_assembly_subpath(norm: &str) -> bool {
    const SAFE_ASSEMBLY_ROOTS: &[&str] = &[
        r"c:\windows\assembly\temp",
        r"c:\windows\assembly\nativeimages_v2.0.50727_32",
        r"c:\windows\assembly\nativeimages_v2.0.50727_64",
        r"c:\windows\assembly\nativeimages_v4.0.30319_32",
        r"c:\windows\assembly\nativeimages_v4.0.30319_64",
    ];
    SAFE_ASSEMBLY_ROOTS
        .iter()
        .any(|p| norm == *p || norm.starts_with(&format!("{p}\\")))
}

fn is_safe_dotnet_subpath(norm: &str) -> bool {
    (norm.starts_with(r"c:\windows\microsoft.net\framework\")
        || norm.starts_with(r"c:\windows\microsoft.net\framework64\"))
        && norm.ends_with(".log")
}

/// Returns true if `path` belongs to a protected OS root, user personal directory,
/// or critical Windows boot/hive/paging file that must never be raw-deleted.
pub fn is_protected_path(path: &Path) -> bool {
    let norm = normalize_path_str(path);
    if norm.is_empty() {
        return true;
    }

    // Drive roots like "c:" or "d:"
    if norm.len() <= 2 && norm.ends_with(':') {
        return true;
    }

    const CRITICAL_WIN_ROOTS: &[&str] = &[
        r"c:\windows\system32",
        r"c:\windows\syswow64",
        r"c:\windows\winsxs",
        r"c:\windows\boot",
        r"c:\windows\fonts",
        r"c:\windows\servicing",
        r"c:\windows\systemresources",
        r"c:\windows\globalization",
        r"c:\windows\policydefinitions",
        r"c:\windows\inf",
        r"c:\windows\assembly",
        r"c:\windows\microsoft.net",
        r"c:\windows\security",
        r"c:\windows\systemapps",
        r"c:\program files",
        r"c:\program files (x86)",
        r"c:\programdata\microsoft\crypto",
        r"c:\programdata\microsoft\protect",
        r"c:\programdata\microsoft\windows defender",
        r"c:\users",
        r"c:\recovery",
        r"c:\$winreagent",
        r"c:\efi",
    ];

    for root in CRITICAL_WIN_ROOTS {
        if norm == *root {
            return true;
        }
        if *root == r"c:\windows\system32" && is_safe_system32_subpath(&norm) {
            continue;
        }
        if *root == r"c:\windows\syswow64" && is_safe_syswow64_subpath(&norm) {
            continue;
        }
        if *root == r"c:\windows\assembly" && is_safe_assembly_subpath(&norm) {
            continue;
        }
        if *root == r"c:\windows\microsoft.net" && is_safe_dotnet_subpath(&norm) {
            continue;
        }
        if *root == r"c:\programdata\microsoft\windows defender" && is_safe_defender_subpath(&norm) {
            continue;
        }
        if *root == r"c:\windows\inf"
            && norm.starts_with(r"c:\windows\inf\")
            && norm.ends_with(".log")
        {
            continue;
        }
        if *root == r"c:\windows\security" && is_safe_security_log(&norm) {
            continue;
        }
        if *root != r"c:\users" && norm.starts_with(&format!("{root}\\")) {
            return true;
        }
    }

    if norm == r"c:\windows" || norm == r"c:\programdata" {
        return true;
    }

    if let Some(up) = user_profile_lower() {
        if norm == up {
            return true;
        }
        let personal_dirs = [
            "documents",
            "desktop",
            "pictures",
            "videos",
            "music",
            "favorites",
            "links",
            "contacts",
            "searches",
            "saved games",
            "onedrive",
            "downloads",
            ".ssh",
            ".gnupg",
            ".aws",
            ".kube",
            "appdata",
            r"appdata\roaming",
            r"appdata\local",
            r"appdata\local\microsoft\credentials",
            r"appdata\roaming\microsoft\credentials",
            r"appdata\roaming\microsoft\protect",
            r"appdata\roaming\microsoft\crypto",
            r"appdata\roaming\microsoft\vault",
        ];
        for sub in personal_dirs {
            let full = format!("{up}\\{sub}");
            if norm == full {
                return true;
            }
            if !sub.starts_with("appdata")
                || sub.contains("credentials")
                || sub.contains("protect")
                || sub.contains("crypto")
                || sub.contains("vault")
            {
                if norm.starts_with(&format!("{full}\\")) {
                    return true;
                }
            }
        }
    }

    if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
        let f = file_name.to_ascii_lowercase();
        const PROTECTED_FILES: &[&str] = &[
            "pagefile.sys",
            "hiberfil.sys",
            "swapfile.sys",
            "bootmgr",
            "bootnxt",
            "ntldr",
            "ntuser.dat",
            "ntuser.dat.log1",
            "ntuser.dat.log2",
            "usrclass.dat",
            "desktop.ini",
            "thumbs.db",
            "ntoskrnl.exe",
            "hal.dll",
            "explorer.exe",
        ];
        if PROTECTED_FILES.contains(&f.as_str()) {
            return true;
        }
    }

    // Never allow deleting system binaries inside C:\Windows except known staging/temp/upgrade/NGEN cache cleanup targets
    if norm.starts_with(r"c:\windows\")
        && !norm.starts_with(r"c:\windows\temp\")
        && !norm.starts_with(r"c:\windows\softwaredistribution\download\")
        && !norm.starts_with(r"c:\windows\downloaded program files\")
        && !is_safe_assembly_subpath(&norm)
    {
        if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
            let e = ext.to_ascii_lowercase();
            if matches!(
                e.as_str(),
                "exe" | "dll" | "sys" | "drv" | "ocx" | "cpl" | "msi" | "cat" | "inf"
            ) {
                return true;
            }
        }
    }

    false
}

/// Validates whether a candidate file or folder may be deleted by cleanup routines.
pub fn is_safe_to_delete(path: &Path, user_exclusions: &[String]) -> Result<(), String> {
    if is_protected_path(path) {
        return Err(format!("Blocked protected path: {}", path.display()));
    }

    let norm = normalize_path_str(path);
    for excl in user_exclusions {
        let ex_norm = normalize_path_str(Path::new(excl));
        if !ex_norm.is_empty() && (norm == ex_norm || norm.starts_with(&format!("{ex_norm}\\"))) {
            return Err(format!("Skipped user-excluded path: {}", path.display()));
        }
    }

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return Err(format!("Skipped symbolic link: {}", path.display()));
        }
    }

    Ok(())
}

/// Validates that a Virtual Memory relocation target is a real, non-system fixed drive with headroom.
pub fn validate_relocation_drive(drive_letter: &str, drives: &[DriveInfo], min_free_bytes: u64) -> Result<String, String> {
    let trimmed = drive_letter.trim().trim_end_matches('\\').to_ascii_uppercase();
    if trimmed.len() != 2 || !trimmed.ends_with(':') {
        return Err("Invalid target drive format for virtual memory relocation.".to_string());
    }
    if trimmed == "C:" {
        return Err("Virtual memory relocation requires a non-system fixed drive other than C:.".to_string());
    }
    let found = drives
        .iter()
        .find(|d| !d.is_system_drive && d.letter.eq_ignore_ascii_case(&trimmed))
        .ok_or_else(|| format!("Target drive {trimmed} is not an available local fixed drive."))?;
    if found.free_bytes < min_free_bytes {
        return Err(format!(
            "Target drive {trimmed} lacks enough free space for pagefile.sys."
        ));
    }
    Ok(found.letter.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protects_critical_paths_and_allows_safe_caches() {
        assert!(is_protected_path(Path::new(r"C:\")));
        assert!(is_protected_path(Path::new(r"C:\Windows\System32\kernel32.dll")));
        assert!(is_protected_path(Path::new(r"C:\Windows\WinSxS\Manifests\foo.manifest")));
        assert!(is_protected_path(Path::new(r"C:\pagefile.sys")));
        assert!(is_protected_path(Path::new(r"C:\hiberfil.sys")));
        assert!(is_protected_path(Path::new(
            r"C:\ProgramData\Microsoft\Windows Defender\Quarantine\item.bin"
        )));

        assert!(!is_protected_path(Path::new(r"C:\Windows\Temp\test.tmp")));
        assert!(!is_protected_path(Path::new(
            r"C:\ProgramData\Microsoft\Windows Defender\Support\MPLog.log"
        )));
        assert!(!is_protected_path(Path::new(
            r"C:\Windows\System32\LogFiles\WMI\trace.etl"
        )));
        assert!(!is_protected_path(Path::new(
            r"C:\Windows\INF\setupapi.dev.log"
        )));
        assert!(!is_protected_path(Path::new(
            r"C:\Windows\System32\spool\drivers\x64\PCC\prnms003.cab"
        )));
        assert!(!is_protected_path(Path::new(
            r"C:\Windows\System32\wbem\Logs\wbemcore.log"
        )));
        assert!(!is_protected_path(Path::new(
            r"C:\Windows\security\logs\winlogon.log"
        )));
        assert!(!is_protected_path(Path::new(
            r"C:\Windows\CbsTemp\cbstemp_001.cab"
        )));
        assert!(is_protected_path(Path::new(
            r"C:\Windows\System32\catroot2\edb.log"
        )));
        assert!(!is_protected_path(Path::new(
            r"C:\Windows\assembly\NativeImages_v4.0.30319_64\mscorlib\hash\mscorlib.ni.dll"
        )));
        assert!(is_protected_path(Path::new(
            r"C:\Windows\assembly\GAC_MSIL\System\v4.0\System.dll"
        )));
        assert!(is_protected_path(Path::new(
            r"C:\Windows\WinSxS\Temp\PendingDeletes\test.dll"
        )));
    }

    #[test]
    fn respects_user_exclusions() {
        let ex = vec![r"C:\Windows\Temp\KeepMe".to_string()];
        assert!(is_safe_to_delete(Path::new(r"C:\Windows\Temp\KeepMe\a.tmp"), &ex).is_err());
        assert!(is_safe_to_delete(Path::new(r"C:\Windows\Temp\Other\a.tmp"), &ex).is_ok());
    }
}
