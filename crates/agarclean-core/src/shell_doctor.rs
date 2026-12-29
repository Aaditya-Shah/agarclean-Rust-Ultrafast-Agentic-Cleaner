use serde::{Deserialize, Serialize};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartupEntry {
    pub name: String,
    pub source: String,
    pub command: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellIssue {
    pub severity: String,
    pub area: String,
    pub summary: String,
    pub detail: String,
    pub fix_hint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShellDoctorReport {
    pub os: String,
    pub startups: Vec<StartupEntry>,
    pub disconnected_drives: Vec<String>,
    pub icon_cache_zero_bytes: usize,
    pub icon_cache_to_delete_exists: bool,
    pub issues: Vec<ShellIssue>,
    pub admin_script_preview: String,
}

pub fn diagnose() -> ShellDoctorReport {
    let mut startups = Vec::new();
    let mut disconnected_drives = Vec::new();
    let mut issues = Vec::new();
    let mut zero_bytes = 0usize;
    let mut to_delete_exists = false;

    #[cfg(target_os = "windows")]
    {
        // 1. Inspect HKCU Run startup entries
        if let Ok(out) = Command::new("reg")
            .args(["query", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with("HKEY_") {
                    continue;
                }
                let parts: Vec<&str> = t.splitn(3, "    ").collect();
                if parts.len() >= 3 {
                    startups.push(StartupEntry {
                        name: parts[0].trim().to_string(),
                        source: "HKCU\\Run".to_string(),
                        command: parts[2].trim().to_string(),
                    });
                }
            }
        }

        // 2. Inspect User Startup folder
        if let Ok(appdata) = std::env::var("APPDATA") {
            let sdir = PathBuf::from(appdata).join(r"Microsoft\Windows\Start Menu\Programs\Startup");
            if let Ok(rd) = fs::read_dir(sdir) {
                for ent in rd.filter_map(Result::ok) {
                    let name = ent.file_name().to_string_lossy().to_string();
                    if name.eq_ignore_ascii_case("desktop.ini") {
                        continue;
                    }
                    startups.push(StartupEntry {
                        name,
                        source: "User Startup Folder".to_string(),
                        command: ent.path().to_string_lossy().to_string(),
                    });
                }
            }
        }

        // 3. Detect disconnected network drives (net use)
        if let Ok(out) = Command::new("net").arg("use").output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if line.trim_start().starts_with("Disconnected") {
                    disconnected_drives.push(line.trim().to_string());
                }
            }
        }
        if !disconnected_drives.is_empty() {
            issues.push(ShellIssue {
                severity: "medium".to_string(),
                area: "Network Drives".to_string(),
                summary: format!("{} disconnected mapped drive(s) found", disconnected_drives.len()),
                detail: disconnected_drives.join(" | "),
                fix_hint: "Run: net use <DRIVE>: /delete /y to stop File Explorer stalls.".to_string(),
            });
        }

        // 4. Inspect Icon Cache health
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let exp_dir = PathBuf::from(local).join(r"Microsoft\Windows\Explorer");
            to_delete_exists = exp_dir.join("IconCacheToDelete").exists();
            if let Ok(rd) = fs::read_dir(&exp_dir) {
                for ent in rd.filter_map(Result::ok) {
                    let name = ent.file_name().to_string_lossy().to_lowercase();
                    if name.starts_with("iconcache") && name.ends_with(".db") {
                        let len = ent.metadata().map(|m| m.len()).unwrap_or(0);
                        if len == 0 {
                            zero_bytes += 1;
                        }
                    }
                }
            }
            if zero_bytes > 0 || to_delete_exists {
                issues.push(ShellIssue {
                    severity: "high".to_string(),
                    area: "Icon Cache".to_string(),
                    summary: format!("{} zero-byte iconcache file(s), IconCacheToDelete={}", zero_bytes, to_delete_exists),
                    detail: "Corrupted or locked icon cache causes blank white drive/folder icons in File Explorer.".to_string(),
                    fix_hint: "Stop explorer.exe + SearchHost + StartMenuExperienceHost, delete iconcache*.db & IconCacheToDelete, then relaunch explorer.exe detached.".to_string(),
                });
            }
        }

        // 5. Check common HKCU\Software\Classes Explorer overrides
        for (label, key) in [
            ("This PC override", r"HKCU\Software\Classes\CLSID\{20D04FE0-3AEA-1069-A2D8-08002B30309D}\shell\open\command"),
            ("Recycle Bin override", r"HKCU\Software\Classes\CLSID\{645FF040-5081-101B-9F08-00AA002F954E}\shell\open\command"),
            ("File Open Dialog override", r"HKCU\Software\Classes\CLSID\{DC1C5A9C-E88A-4dde-A5A1-60F82A20AEF7}\InprocServer32"),
            ("File Save Dialog override", r"HKCU\Software\Classes\CLSID\{C0B4E2F3-BA21-4773-8DBA-335EC946EB8B}\InprocServer32"),
            ("Directory open override", r"HKCU\Software\Classes\Directory\shell\open\command"),
            ("Folder open override", r"HKCU\Software\Classes\Folder\shell\open\command"),
        ] {
            if let Ok(out) = Command::new("reg").args(["query", key, "/ve"]).output() {
                if out.status.success() {
                    let val = String::from_utf8_lossy(&out.stdout)
                        .lines()
                        .find(|l| l.contains("REG_"))
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    issues.push(ShellIssue {
                        severity: "medium".to_string(),
                        area: "Shell Hijack / Override".to_string(),
                        summary: label.to_string(),
                        detail: val,
                        fix_hint: format!("Delete key '{}' only if you want default Windows Explorer restored.", key),
                    });
                }
            }
        }
    }

    let admin_script_preview = [
        "# AgarClean Generated Elevated Repair & Cleanup Script",
        "# Review carefully and run in PowerShell as Administrator.",
        "DISM /Online /Cleanup-Image /RestoreHealth",
        "sfc /scannow",
        "DISM /Online /Cleanup-Image /StartComponentCleanup",
    ]
    .join("\n");

    ShellDoctorReport {
        os: std::env::consts::OS.to_string(),
        startups,
        disconnected_drives,
        icon_cache_zero_bytes: zero_bytes,
        icon_cache_to_delete_exists: to_delete_exists,
        issues,
        admin_script_preview,
    }
}

/// Safely disconnects a mapped Windows network drive (e.g. "G:").
pub fn disconnect_network_drive(drive_letter: &str) -> anyhow::Result<String> {
    #[cfg(target_os = "windows")]
    {
        let clean = drive_letter.trim().trim_end_matches('\\').to_uppercase();
        let drv = if clean.ends_with(':') { clean } else { format!("{}:", clean) };
        if drv.len() != 2 || !drv.chars().next().unwrap_or('0').is_ascii_alphabetic() {
            anyhow::bail!("Invalid drive letter: {}", drive_letter);
        }
        let out = Command::new("net").args(["use", &drv, "/delete", "/y"]).output()?;
        if out.status.success() {
            return Ok(format!("Disconnected {}", drv));
        }
        anyhow::bail!("{}", String::from_utf8_lossy(&out.stderr).trim());
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = drive_letter;
        anyhow::bail!("Disconnecting mapped drives is only supported on Windows.")
    }
}
