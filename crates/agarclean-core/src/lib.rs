pub mod agent;
pub mod archives;
pub mod audit;
pub mod backup;
pub mod cleaner;
pub mod compression;
pub mod duplicates;
pub mod github_kit;
pub mod mcp;
pub mod providers;
pub mod scanner;
pub mod secrets;
pub mod shell_doctor;
pub mod system_cmds;

use std::fs;
use std::path::{Path, PathBuf};

/// Centralized runtime paths for AgarClean.
/// Respects `AGARCLEAN_HOME` so users can keep configs/caches off their OS drive.
#[derive(Debug, Clone)]
pub struct AppPaths {
    pub home: PathBuf,
    pub audit_dir: PathBuf,
    pub providers_file: PathBuf,
    pub keys_file: PathBuf,
    pub models_cache_file: PathBuf,
    pub config_file: PathBuf,
}

impl AppPaths {
    pub fn resolve() -> Self {
        let home = if let Ok(custom) = std::env::var("AGARCLEAN_HOME") {
            let trimmed = custom.trim();
            if !trimmed.is_empty() {
                PathBuf::from(trimmed)
            } else {
                default_home()
            }
        } else {
            default_home()
        };

        let audit_dir = home.join("audit_logs");
        let _ = fs::create_dir_all(&audit_dir);

        Self {
            providers_file: home.join("providers.json"),
            keys_file: home.join("keys.enc.json"),
            models_cache_file: home.join("models_cache.json"),
            config_file: home.join("config.json"),
            audit_dir,
            home,
        }
    }
}

fn default_home() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        let open_code_f = PathBuf::from(r"F:\Mini_C_Drive\Program Files\OpenCode\agarclean");
        if Path::new(r"F:\Mini_C_Drive\Program Files\OpenCode").exists() {
            return open_code_f;
        }
    }
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("agarclean")
}

/// Human-readable byte formatting (base 1024).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{} B", bytes)
    } else {
        format!("{:.2} {}", val, UNITS[idx])
    }
}

/// Returns true if a path looks like a critical OS directory or protected backup folder.
pub fn is_protected_path(path: &Path) -> bool {
    let norm = path.to_string_lossy().replace('/', "\\").to_lowercase();
    let blocked_prefixes = [
        "c:\\windows",
        "c:\\program files",
        "c:\\program files (x86)",
        "c:\\programdata\\microsoft",
        "c:\\system volume information",
        "c:\\recovery",
        "c:\\boot",
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/etc",
        "/System",
    ];
    for p in blocked_prefixes {
        let lp = p.to_lowercase();
        if norm == lp || norm.starts_with(&format!("{}\\", lp)) || norm.starts_with(&format!("{}/", lp)) {
            return true;
        }
    }
    // Never delete backup/copy directories automatically
    if norm.contains(" - copy") || norm.contains("master_backups") || norm.contains("final_pre_format_safe_backup") {
        return true;
    }
    false
}

/// Checks if a directory entry is a symlink or Windows NTFS junction/reparse point.
pub fn is_reparse_or_symlink(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return true;
    };
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    false
}

/// Computes SHA-256 hex digest of a file using streaming reads.
pub fn sha256_file(path: &Path) -> anyhow::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;

    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 256 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Computes fast BLAKE3 partial hash over first + last 64 KB of a file.
pub fn partial_blake3(path: &Path, size: u64) -> anyhow::Result<String> {
    use std::io::{Read, Seek, SeekFrom};

    const CHUNK: usize = 64 * 1024;
    let mut file = fs::File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    hasher.update(&size.to_le_bytes());

    let mut buf = vec![0u8; CHUNK];
    let n = file.read(&mut buf)?;
    hasher.update(&buf[..n]);

    if size > (CHUNK as u64) * 2 {
        file.seek(SeekFrom::End(-(CHUNK as i64)))?;
        let n2 = file.read(&mut buf)?;
        hasher.update(&buf[..n2]);
    }
    Ok(hasher.finalize().to_hex().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_format_bytes() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.00 KB");
        assert_eq!(format_bytes(1024 * 1024 * 5), "5.00 MB");
        assert_eq!(format_bytes(1024u64.pow(3) * 2), "2.00 GB");
    }

    #[test]
    fn test_protected_paths() {
        assert!(is_protected_path(Path::new(r"C:\Windows\System32\cmd.exe")));
        assert!(is_protected_path(Path::new(r"F:\MASTER_BACKUPS\photo.jpg")));
        assert!(is_protected_path(Path::new(r"D:\notes - Copy\a.txt")));
        assert!(!is_protected_path(Path::new(r"E:\temp\cache\file.tmp")));
    }
}
