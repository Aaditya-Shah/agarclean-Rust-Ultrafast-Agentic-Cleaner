use crate::format_bytes;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveEntry {
    pub name: String,
    pub compressed_bytes: u64,
    pub uncompressed_bytes: u64,
    pub is_dir: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArchiveReport {
    pub path: String,
    pub format: String,
    pub total_entries: usize,
    pub total_uncompressed_bytes: u64,
    pub total_uncompressed_human: String,
    pub media_entries: usize,
    pub doc_entries: usize,
    pub entries: Vec<ArchiveEntry>,
    pub recommendation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecoveredFileHint {
    pub path: String,
    pub detected_ext: String,
    pub mime: String,
    pub size_bytes: u64,
    pub size_human: String,
}

pub fn inspect_archive(path: &Path, limit: usize) -> anyhow::Result<ArchiveReport> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    match ext.as_str() {
        "zip" => inspect_zip(path, limit),
        "7z" | "rar" => inspect_with_7z(path, &ext, limit),
        _ => anyhow::bail!("Unsupported archive format: .{}", ext),
    }
}

fn inspect_zip(path: &Path, limit: usize) -> anyhow::Result<ArchiveReport> {
    let file = File::open(path)?;
    let mut archive = zip::ZipArchive::new(file)?;
    let total_entries = archive.len();
    let mut total_uncompressed = 0u64;
    let mut media = 0usize;
    let mut docs = 0usize;
    let mut entries = Vec::new();

    for i in 0..total_entries {
        let Ok(f) = archive.by_index(i) else {
            continue;
        };
        let name = f.name().to_string();
        let is_dir = f.is_dir();
        if !is_dir {
            total_uncompressed += f.size();
            let lower = name.to_lowercase();
            if [".jpg", ".jpeg", ".png", ".webp", ".mp4", ".mov", ".mkv", ".heic"]
                .iter()
                .any(|e| lower.ends_with(e))
            {
                media += 1;
            } else if [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".md", ".txt"]
                .iter()
                .any(|e| lower.ends_with(e))
            {
                docs += 1;
            }
        }
        if entries.len() < limit {
            entries.push(ArchiveEntry {
                name,
                compressed_bytes: f.compressed_size(),
                uncompressed_bytes: f.size(),
                is_dir,
            });
        }
    }

    let recommendation = build_recommendation(total_entries, media, docs);

    Ok(ArchiveReport {
        path: path.to_string_lossy().to_string(),
        format: "zip".to_string(),
        total_entries,
        total_uncompressed_bytes: total_uncompressed,
        total_uncompressed_human: format_bytes(total_uncompressed),
        media_entries: media,
        doc_entries: docs,
        entries,
        recommendation,
    })
}

fn inspect_with_7z(path: &Path, ext: &str, limit: usize) -> anyhow::Result<ArchiveReport> {
    let seven_zip = find_7z().ok_or_else(|| anyhow::anyhow!("7-Zip (7z.exe) not found for .{} inspection", ext))?;
    let out = Command::new(seven_zip)
        .args(["l", "-slt", &path.to_string_lossy()])
        .output()?;
    if !out.status.success() {
        anyhow::bail!("7z failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut entries = Vec::new();
    let mut total_uncompressed = 0u64;
    let mut total_entries = 0usize;
    let mut media = 0usize;
    let mut docs = 0usize;

    let mut cur_name = String::new();
    let mut cur_size = 0u64;
    let mut cur_packed = 0u64;
    let mut cur_dir = false;
    let mut in_files = false;

    for line in text.lines() {
        if line.starts_with("----------") {
            in_files = true;
            continue;
        }
        if !in_files {
            continue;
        }
        if let Some(v) = line.strip_prefix("Path = ") {
            if !cur_name.is_empty() {
                total_entries += 1;
                if !cur_dir {
                    total_uncompressed += cur_size;
                    let lower = cur_name.to_lowercase();
                    if [".jpg", ".jpeg", ".png", ".webp", ".mp4", ".mov", ".mkv"].iter().any(|e| lower.ends_with(e)) {
                        media += 1;
                    } else if [".pdf", ".doc", ".docx", ".xlsx", ".pptx", ".md", ".txt"].iter().any(|e| lower.ends_with(e)) {
                        docs += 1;
                    }
                }
                if entries.len() < limit {
                    entries.push(ArchiveEntry {
                        name: std::mem::take(&mut cur_name),
                        compressed_bytes: cur_packed,
                        uncompressed_bytes: cur_size,
                        is_dir: cur_dir,
                    });
                } else {
                    cur_name.clear();
                }
            }
            cur_name = v.to_string();
            cur_size = 0;
            cur_packed = 0;
            cur_dir = false;
        } else if let Some(v) = line.strip_prefix("Size = ") {
            cur_size = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("Packed Size = ") {
            cur_packed = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("Folder = ") {
            cur_dir = v.trim() == "+";
        }
    }
    if !cur_name.is_empty() {
        total_entries += 1;
        if !cur_dir {
            total_uncompressed += cur_size;
        }
        if entries.len() < limit {
            entries.push(ArchiveEntry {
                name: cur_name,
                compressed_bytes: cur_packed,
                uncompressed_bytes: cur_size,
                is_dir: cur_dir,
            });
        }
    }

    Ok(ArchiveReport {
        path: path.to_string_lossy().to_string(),
        format: ext.to_string(),
        total_entries,
        total_uncompressed_bytes: total_uncompressed,
        total_uncompressed_human: format_bytes(total_uncompressed),
        media_entries: media,
        doc_entries: docs,
        entries,
        recommendation: build_recommendation(total_entries, media, docs),
    })
}

fn build_recommendation(total: usize, media: usize, docs: usize) -> String {
    if total == 0 {
        return "Empty archive".to_string();
    }
    let mp = (media * 100) / total;
    let dp = (docs * 100) / total;
    if mp >= 80 {
        format!("Mostly media ({}%). Safe to move zipped into PHOTO_VIDEO_PACK_BACKUPS.", mp)
    } else if dp >= 70 {
        format!("Mostly documents ({}%). Safe to move zipped into DOCS_PDF_PACK_BACKUPS.", dp)
    } else {
        format!("Mixed archive ({}% media, {}% docs). Extract selectively before cleaning.", mp, dp)
    }
}

pub fn find_7z() -> Option<String> {
    if Path::new(r"C:\Program Files\7-Zip\7z.exe").exists() {
        return Some(r"C:\Program Files\7-Zip\7z.exe".to_string());
    }
    if let Ok(out) = Command::new("7z").arg("i").output() {
        if out.status.success() {
            return Some("7z".to_string());
        }
    }
    None
}

/// Scans a folder for extensionless files and identifies their real file type via magic bytes.
/// Great for recovering WhatsApp/Android media and PDFs missing extensions.
pub fn detect_extensionless_files(root: &Path, limit: usize) -> Vec<RecoveredFileHint> {
    let mut results = Vec::new();
    let Ok(rd) = fs::read_dir(root) else {
        return results;
    };
    for ent in rd.filter_map(Result::ok) {
        if results.len() >= limit {
            break;
        }
        let path = ent.path();
        if !path.is_file() || path.extension().is_some() {
            continue;
        }
        let Ok(mut f) = File::open(&path) else {
            continue;
        };
        let mut head = [0u8; 16];
        let Ok(n) = f.read(&mut head) else {
            continue;
        };
        if n < 4 {
            continue;
        }
        let detected = sniff_magic(&head[..n]);
        if let Some((ext, mime)) = detected {
            let size = ent.metadata().map(|m| m.len()).unwrap_or(0);
            results.push(RecoveredFileHint {
                path: path.to_string_lossy().to_string(),
                detected_ext: ext.to_string(),
                mime: mime.to_string(),
                size_bytes: size,
                size_human: format_bytes(size),
            });
        }
    }
    results
}

fn sniff_magic(h: &[u8]) -> Option<(&'static str, &'static str)> {
    if h.starts_with(&[0xFF, 0xD8, 0xFF]) {
        return Some(("jpg", "image/jpeg"));
    }
    if h.starts_with(&[0x89, b'P', b'N', b'G']) {
        return Some(("png", "image/png"));
    }
    if h.starts_with(b"%PDF") {
        return Some(("pdf", "application/pdf"));
    }
    if h.starts_with(b"GIF8") {
        return Some(("gif", "image/gif"));
    }
    if h.len() >= 12 && &h[0..4] == b"RIFF" && &h[8..12] == b"WEBP" {
        return Some(("webp", "image/webp"));
    }
    if h.len() >= 8 && &h[4..8] == b"ftyp" {
        return Some(("mp4", "video/mp4"));
    }
    if h.starts_with(&[0x50, 0x4B, 0x03, 0x04]) {
        return Some(("zip", "application/zip"));
    }
    if h.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        return Some(("7z", "application/x-7z-compressed"));
    }
    None
}
