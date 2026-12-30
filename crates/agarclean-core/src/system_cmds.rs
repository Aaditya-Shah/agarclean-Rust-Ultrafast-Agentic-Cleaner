use crate::audit::{self, AuditEvent};
use crate::AppPaths;
use serde::{Deserialize, Serialize};
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemCommandPreset {
    pub id: String,
    pub label: String,
    pub category: String,
    pub command: String,
    pub description: String,
    pub risk: String, // "low" | "medium" | "high"
    pub requires_admin: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandRunResult {
    pub command: String,
    pub elevated: bool,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub elapsed_ms: u128,
}

/// Checks if the current process has Administrator / root privileges.
pub fn is_elevated() -> bool {
    #[cfg(target_os = "windows")]
    {
        if let Ok(out) = Command::new("net").arg("session").output() {
            return out.status.success();
        }
        false
    }
    #[cfg(not(target_os = "windows"))]
    {
        Command::new("id")
            .arg("-u")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim() == "0")
            .unwrap_or(false)
    }
}

/// Triggers an OS UAC elevation prompt to relaunch AgarClean as Administrator.
pub fn relaunch_elevated(args: &[String]) -> anyhow::Result<String> {
    #[cfg(target_os = "windows")]
    {
        let exe = std::env::current_exe()?;
        let exe_s = exe.to_string_lossy().replace('\'', "''");
        let arg_part = if args.is_empty() {
            String::new()
        } else {
            let joined = args
                .iter()
                .map(|a| format!("'{}'", a.replace('\'', "''")))
                .collect::<Vec<_>>()
                .join(",");
            format!(" -ArgumentList {}", joined)
        };
        let ps = format!("Start-Process -FilePath '{}'{} -Verb RunAs", exe_s, arg_part);
        let status = Command::new("powershell")
            .args(["-NoProfile", "-Command", &ps])
            .status()?;
        if status.success() {
            return Ok("UAC elevation prompt launched.".to_string());
        }
        anyhow::bail!("Elevation was cancelled or denied by the OS.");
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = args;
        anyhow::bail!("Automatic UAC relaunch is Windows-only. Re-run with sudo agarclean.")
    }
}

/// Curated system maintenance & diagnostics commands with risk levels.
pub fn preset_commands() -> Vec<SystemCommandPreset> {
    vec![
        SystemCommandPreset {
            id: "dns_flush".into(),
            label: "Flush DNS Cache".into(),
            category: "Network".into(),
            command: "ipconfig /flushdns".into(),
            description: "Clears stale local DNS resolver records.".into(),
            risk: "low".into(),
            requires_admin: false,
        },
        SystemCommandPreset {
            id: "net_use_list".into(),
            label: "List Mapped Drives".into(),
            category: "Network".into(),
            command: "net use".into(),
            description: "Shows active and disconnected SMB drive mappings.".into(),
            risk: "low".into(),
            requires_admin: false,
        },
        SystemCommandPreset {
            id: "disk_health".into(),
            label: "Check Physical Disk Health".into(),
            category: "Storage".into(),
            command: "Get-PhysicalDisk | Select-Object FriendlyName, MediaType, HealthStatus, OperationalStatus, @{N='SizeGB';E={[math]::Round($_.Size/1GB,1)}} | Format-Table -AutoSize".into(),
            description: "Reads SMART health status and sizes of all physical drives.".into(),
            risk: "low".into(),
            requires_admin: false,
        },
        SystemCommandPreset {
            id: "top_mem_procs".into(),
            label: "Top Memory Processes".into(),
            category: "System".into(),
            command: "Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 15 ProcessName, Id, @{N='RAM_MB';E={[math]::Round($_.WorkingSet64/1MB,1)}} | Format-Table -AutoSize".into(),
            description: "Shows the 15 processes currently consuming the most RAM.".into(),
            risk: "low".into(),
            requires_admin: false,
        },
        SystemCommandPreset {
            id: "icon_cache_status".into(),
            label: "Inspect Explorer Icon Cache".into(),
            category: "Explorer".into(),
            command: "Get-ChildItem \"$env:LOCALAPPDATA\\Microsoft\\Windows\\Explorer\" -Filter 'iconcache*' -Force | Select-Object Name, Length, LastWriteTime | Format-Table -AutoSize".into(),
            description: "Checks for 0-byte or corrupted Windows iconcache databases.".into(),
            risk: "low".into(),
            requires_admin: false,
        },
        SystemCommandPreset {
            id: "startup_items".into(),
            label: "List Startup Programs".into(),
            category: "System".into(),
            command: "Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location | Format-Table -AutoSize".into(),
            description: "Displays all user and system startup commands.".into(),
            risk: "low".into(),
            requires_admin: false,
        },
        SystemCommandPreset {
            id: "dism_restore".into(),
            label: "DISM RestoreHealth".into(),
            category: "Repair".into(),
            command: "DISM /Online /Cleanup-Image /RestoreHealth".into(),
            description: "Repairs corrupted Windows component store files.".into(),
            risk: "medium".into(),
            requires_admin: true,
        },
        SystemCommandPreset {
            id: "sfc_scan".into(),
            label: "SFC System File Check".into(),
            category: "Repair".into(),
            command: "sfc /scannow".into(),
            description: "Verifies and restores protected Windows system DLLs.".into(),
            risk: "medium".into(),
            requires_admin: true,
        },
        SystemCommandPreset {
            id: "winsxs_cleanup".into(),
            label: "WinSxS Component Cleanup".into(),
            category: "Storage".into(),
            command: "DISM /Online /Cleanup-Image /StartComponentCleanup".into(),
            description: "Removes superseded Windows Update component backups.".into(),
            risk: "medium".into(),
            requires_admin: true,
        },
        SystemCommandPreset {
            id: "empty_recycle".into(),
            label: "Empty Recycle Bin".into(),
            category: "Storage".into(),
            command: "Clear-RecycleBin -Force -ErrorAction SilentlyContinue; Write-Output 'Recycle Bin cleared.'".into(),
            description: "Permanently deletes items currently in the Recycle Bin.".into(),
            risk: "high".into(),
            requires_admin: false,
        },
        SystemCommandPreset {
            id: "power_schemes".into(),
            label: "List Power Plans".into(),
            category: "System".into(),
            command: "powercfg /list".into(),
            description: "Shows active and available Windows power plans.".into(),
            risk: "low".into(),
            requires_admin: false,
        },
        SystemCommandPreset {
            id: "installed_apps".into(),
            label: "List Installed Programs".into(),
            category: "System".into(),
            command: "Get-ItemProperty 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*','HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | Sort-Object DisplayName | Select-Object DisplayName, DisplayVersion | Format-Table -AutoSize".into(),
            description: "Lists installed desktop applications and versions.".into(),
            risk: "low".into(),
            requires_admin: false,
        },
    ]
}

/// Classifies command risk to guard against accidental destructive commands.
pub fn classify_command_risk(command: &str) -> &'static str {
    let l = command.to_lowercase();
    if l.contains("format ")
        || l.contains("diskpart")
        || l.contains("remove-item")
        || l.contains("del ")
        || l.contains("rd /s")
        || l.contains("rmdir")
        || l.contains("rm -rf")
        || l.contains("clear-recyclebin")
        || l.contains("reg delete")
    {
        return "high";
    }
    if l.contains("dism") || l.contains("sfc ") || l.contains("net use") || l.contains("stop-process") || l.contains("taskkill") || l.contains("set-") || l.contains("disable-") {
        return "medium";
    }
    "low"
}

/// Executes a PowerShell/shell command with explicit confirmation logging.
pub fn run_command(paths_cfg: &AppPaths, command: &str, confirmed: bool) -> anyhow::Result<CommandRunResult> {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        anyhow::bail!("Command cannot be empty.");
    }
    let risk = classify_command_risk(trimmed);
    if !confirmed && risk != "low" {
        anyhow::bail!("Confirmation required for {} risk command: {}", risk, trimmed);
    }

    let start = Instant::now();
    #[cfg(target_os = "windows")]
    let out = Command::new("powershell")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", trimmed])
        .output()?;
    #[cfg(not(target_os = "windows"))]
    let out = Command::new("sh").args(["-c", trimmed]).output()?;

    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    let elevated = is_elevated();

    let _ = audit::record(
        paths_cfg,
        &AuditEvent::new(
            "system_command",
            if code == 0 { "ok" } else { "error" },
            trimmed.to_string(),
            None,
            0,
            None,
            format!("exit={} risk={} elevated={}", code, risk, elevated),
        ),
    );

    Ok(CommandRunResult {
        command: trimmed.to_string(),
        elevated,
        exit_code: code,
        stdout,
        stderr,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

/// Opens a native OS folder or file picker dialog so users never have to paste paths manually.
pub fn pick_native_path(mode: &str) -> anyhow::Result<Option<String>> {
    #[cfg(target_os = "windows")]
    {
        let script = if mode == "file" {
            "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.OpenFileDialog; $d.Title = 'Select a file'; if ($d.ShowDialog() -eq 'OK') { $d.FileName }"
        } else {
            "Add-Type -AssemblyName System.Windows.Forms; $d = New-Object System.Windows.Forms.FolderBrowserDialog; $d.Description = 'Select a folder'; $d.ShowNewFolderButton = $true; if ($d.ShowDialog() -eq 'OK') { $d.SelectedPath }"
        };
        let out = Command::new("powershell")
            .args(["-NoProfile", "-STA", "-Command", script])
            .output()?;
        let val = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if val.is_empty() { Ok(None) } else { Ok(Some(val)) }
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = mode;
        Ok(None)
    }
}
