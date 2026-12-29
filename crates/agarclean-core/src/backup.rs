use crate::audit::{self, AuditEvent};
use crate::{format_bytes, is_protected_path, is_reparse_or_symlink, sha256_file, AppPaths};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupItemResult {
    pub source: String,
    pub destination: String,
    pub pack: String,
    pub bytes: u64,
    pub sha256: String,
    pub verified: bool,
    pub deleted_source: bool,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupReport {
    pub source_root: String,
    pub backup_root: String,
    pub dry_run: bool,
    pub total_files: usize,
    pub total_bytes: u64,
    pub total_human: String,
    pub verified_files: usize,
    pub skipped_files: usize,
    pub error_files: usize,
    pub manifest_csv: Option<String>,
    pub items: Vec<BackupItemResult>,
}

/// Classifies a file into its organized AgarClean backup pack.
pub fn classify_backup_pack(path: &Path) -> &'static str {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();
    let lower = path.to_string_lossy().to_lowercase();

    if matches!(
        ext.as_str(),
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "heic" | "bmp" | "raw" | "cr2" | "mp4" | "mkv"
            | "mov" | "avi" | "webm" | "wmv" | "mp3" | "wav" | "flac" | "m4a"
    ) {
        return "PHOTO_VIDEO_PACK_BACKUPS";
    }
    if matches!(
        ext.as_str(),
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" | "tex" | "csv"
            | "epub" | "step" | "stl" | "iges"
    ) {
        return "DOCS_PDF_PACK_BACKUPS";
    }
    if matches!(ext.as_str(), "exe" | "msi" | "apk" | "xapk" | "msix" | "dmg" | "deb") {
        return "APKS_EXE_INSTALLERS";
    }
    if lower.contains(".ssh")
        || lower.contains(".env")
        || lower.contains("auth.json")
        || lower.contains("opencode.db")
        || lower.contains("config")
    {
        return "PRE_FORMAT_SAFE_BACKUP";
    }
    "MISC_ARCHIVE_BACKUP"
}

/// Zero-trust copy -> SHA-256 verify -> optional safe source delete.
/// Never deletes a source file unless destination SHA-256 matches exactly.
pub fn run_backup(
    paths_cfg: &AppPaths,
    source_root: &Path,
    backup_root: &Path,
    organize_by_pack: bool,
    delete_verified_source: bool,
    dry_run: bool,
    max_files: usize,
) -> anyhow::Result<BackupReport> {
    if !source_root.exists() {
        anyhow::bail!("Source path does not exist: {}", source_root.display());
    }
    if !dry_run {
        fs::create_dir_all(backup_root)?;
    }

    let mut items = Vec::new();
    let mut total_bytes = 0u64;
    let mut verified_files = 0usize;
    let mut skipped_files = 0usize;
    let mut error_files = 0usize;

    for entry in WalkDir::new(source_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_reparse_or_symlink(e.path()))
        .filter_map(Result::ok)
    {
        if max_files > 0 && items.len() >= max_files {
            break;
        }
        if !entry.file_type().is_file() {
            continue;
        }
        let src = entry.path();
        let rel = src.strip_prefix(source_root).unwrap_or(src);
        let pack = if organize_by_pack {
            classify_backup_pack(src)
        } else {
            "FULL_COPY"
        };
        let dst: PathBuf = backup_root.join(pack).join(rel);
        let bytes = entry.metadata().map(|m| m.len()).unwrap_or(0);
        total_bytes += bytes;

        if dry_run {
            items.push(BackupItemResult {
                source: src.to_string_lossy().to_string(),
                destination: dst.to_string_lossy().to_string(),
                pack: pack.to_string(),
                bytes,
                sha256: String::new(),
                verified: false,
                deleted_source: false,
                status: "planned".to_string(),
            });
            continue;
        }

        if let Some(parent) = dst.parent() {
            if let Err(e) = fs::create_dir_all(parent) {
                error_files += 1;
                items.push(BackupItemResult {
                    source: src.to_string_lossy().to_string(),
                    destination: dst.to_string_lossy().to_string(),
                    pack: pack.to_string(),
                    bytes,
                    sha256: String::new(),
                    verified: false,
                    deleted_source: false,
                    status: format!("mkdir_error: {}", e),
                });
                continue;
            }
        }

        let src_hash = match sha256_file(src) {
            Ok(h) => h,
            Err(e) => {
                error_files += 1;
                items.push(BackupItemResult {
                    source: src.to_string_lossy().to_string(),
                    destination: dst.to_string_lossy().to_string(),
                    pack: pack.to_string(),
                    bytes,
                    sha256: String::new(),
                    verified: false,
                    deleted_source: false,
                    status: format!("hash_error: {}", e),
                });
                continue;
            }
        };

        // If identical file already exists at destination, skip copy cleanly
        let mut already_verified = false;
        if dst.exists() {
            if let Ok(dst_hash) = sha256_file(&dst) {
                if dst_hash == src_hash {
                    already_verified = true;
                    skipped_files += 1;
                }
            }
        }

        if !already_verified {
            if let Err(e) = fs::copy(src, &dst) {
                error_files += 1;
                items.push(BackupItemResult {
                    source: src.to_string_lossy().to_string(),
                    destination: dst.to_string_lossy().to_string(),
                    pack: pack.to_string(),
                    bytes,
                    sha256: src_hash,
                    verified: false,
                    deleted_source: false,
                    status: format!("copy_error: {}", e),
                });
                continue;
            }
        }

        let dst_hash = sha256_file(&dst).unwrap_or_default();
        let verified = dst_hash == src_hash;
        let mut deleted_source = false;

        if verified {
            verified_files += 1;
            if delete_verified_source && !is_protected_path(src) {
                if trash::delete(src).is_ok() {
                    deleted_source = true;
                }
            }
            let _ = audit::record(
                paths_cfg,
                &AuditEvent::new(
                    "backup_verified",
                    "ok",
                    src.to_string_lossy().to_string(),
                    Some(dst.to_string_lossy().to_string()),
                    bytes,
                    Some(src_hash.clone()),
                    if deleted_source {
                        "Copied, SHA-256 verified, source moved to Recycle Bin"
                    } else if already_verified {
                        "Already backed up with matching SHA-256"
                    } else {
                        "Copied and SHA-256 verified"
                    },
                ),
            );
        } else {
            error_files += 1;
        }

        items.push(BackupItemResult {
            source: src.to_string_lossy().to_string(),
            destination: dst.to_string_lossy().to_string(),
            pack: pack.to_string(),
            bytes,
            sha256: src_hash,
            verified,
            deleted_source,
            status: if !verified {
                "hash_mismatch".to_string()
            } else if already_verified {
                "already_present_verified".to_string()
            } else if deleted_source {
                "verified_and_recycled_source".to_string()
            } else {
                "verified".to_string()
            },
        });
    }

    let manifest_csv = if !dry_run {
        let mpath = backup_root.join("BACKUP_MANIFEST.csv");
        if let Ok(mut wtr) = csv::Writer::from_path(&mpath) {
            let _ = wtr.write_record(["source", "destination", "pack", "bytes", "sha256", "verified", "deleted_source", "status"]);
            for it in &items {
                let _ = wtr.write_record([
                    it.source.as_str(),
                    it.destination.as_str(),
                    it.pack.as_str(),
                    &it.bytes.to_string(),
                    it.sha256.as_str(),
                    &it.verified.to_string(),
                    &it.deleted_source.to_string(),
                    it.status.as_str(),
                ]);
            }
            let _ = wtr.flush();
            Some(mpath.to_string_lossy().to_string())
        } else {
            None
        }
    } else {
        None
    };

    Ok(BackupReport {
        source_root: source_root.to_string_lossy().to_string(),
        backup_root: backup_root.to_string_lossy().to_string(),
        dry_run,
        total_files: items.len(),
        total_bytes,
        total_human: format_bytes(total_bytes),
        verified_files,
        skipped_files,
        error_files,
        manifest_csv,
        items,
    })
}
