use crate::archives::find_7z;
use crate::audit::{self, AuditEvent};
use crate::{format_bytes, is_reparse_or_symlink, sha256_file, AppPaths};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Instant;
use walkdir::WalkDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompressionResult {
    pub input: String,
    pub output: String,
    pub format: String,
    pub level: u8,
    pub encrypted: bool,
    pub files_packed: usize,
    pub original_bytes: u64,
    pub original_human: String,
    pub compressed_bytes: u64,
    pub compressed_human: String,
    pub saved_percent: f64,
    pub sha256: String,
    pub elapsed_ms: u128,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtractResult {
    pub archive: String,
    pub destination: String,
    pub format: String,
    pub files_extracted: usize,
    pub elapsed_ms: u128,
}

fn dir_or_file_stats(path: &Path) -> (u64, usize) {
    if path.is_file() {
        return (fs::metadata(path).map(|m| m.len()).unwrap_or(0), 1);
    }
    let mut bytes = 0u64;
    let mut count = 0usize;
    for ent in WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_reparse_or_symlink(e.path()))
        .filter_map(Result::ok)
    {
        if ent.file_type().is_file() {
            bytes += ent.metadata().map(|m| m.len()).unwrap_or(0);
            count += 1;
        }
    }
    (bytes, count)
}

/// Compresses a file or directory to `.zip` (pure Rust) or `.7z` (LZMA2 via 7-Zip if installed).
pub fn compress_path(
    paths_cfg: &AppPaths,
    input: &Path,
    output: &Path,
    format: &str,
    level: u8,
    passphrase: Option<&str>,
) -> anyhow::Result<CompressionResult> {
    if !input.exists() {
        anyhow::bail!("Input path not found: {}", input.display());
    }
    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let start = Instant::now();
    let fmt = format.trim().to_lowercase();
    let lvl = level.min(9);
    let (original_bytes, files_packed) = dir_or_file_stats(input);
    let mut encrypted = false;

    match fmt.as_str() {
        "zip" => {
            if passphrase.map(|p| !p.is_empty()).unwrap_or(false) {
                if let Some(sz) = find_7z() {
                    run_7z_compress(&sz, input, output, "zip", lvl, passphrase)?;
                    encrypted = true;
                } else {
                    anyhow::bail!("Encrypted ZIP requires 7-Zip installed. Use format 'zip' without passphrase or install 7-Zip.");
                }
            } else {
                write_native_zip(input, output, lvl)?;
            }
        }
        "7z" => {
            let sz = find_7z().ok_or_else(|| anyhow::anyhow!("7-Zip (7z.exe) not found. Install 7-Zip or choose 'zip' format."))?;
            run_7z_compress(&sz, input, output, "7z", lvl, passphrase)?;
            encrypted = passphrase.map(|p| !p.is_empty()).unwrap_or(false);
        }
        other => anyhow::bail!("Unsupported compression format '{}'. Use 'zip' or '7z'.", other),
    }

    let compressed_bytes = fs::metadata(output).map(|m| m.len()).unwrap_or(0);
    let saved_pct = if original_bytes > 0 {
        let ratio = (1.0 - (compressed_bytes as f64 / original_bytes as f64)) * 100.0;
        (ratio * 10.0).round() / 10.0
    } else {
        0.0
    };
    let digest = sha256_file(output).unwrap_or_default();

    let _ = audit::record(
        paths_cfg,
        &AuditEvent::new(
            "compress",
            "ok",
            input.to_string_lossy().to_string(),
            Some(output.to_string_lossy().to_string()),
            compressed_bytes,
            Some(digest.clone()),
            format!("{} L{} ({:.1}% saved)", fmt, lvl, saved_pct),
        ),
    );

    Ok(CompressionResult {
        input: input.to_string_lossy().to_string(),
        output: output.to_string_lossy().to_string(),
        format: fmt,
        level: lvl,
        encrypted,
        files_packed,
        original_bytes,
        original_human: format_bytes(original_bytes),
        compressed_bytes,
        compressed_human: format_bytes(compressed_bytes),
        saved_percent: saved_pct,
        sha256: digest,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

fn write_native_zip(input: &Path, output: &Path, level: u8) -> anyhow::Result<()> {
    let out_file = File::create(output)?;
    let mut zip = ZipWriter::new(out_file);
    let method = if level == 0 {
        CompressionMethod::Stored
    } else {
        CompressionMethod::Deflated
    };
    let opts = SimpleFileOptions::default()
        .compression_method(method)
        .compression_level(if level == 0 { None } else { Some(level as i64) });

    let mut buf = Vec::with_capacity(64 * 1024);

    if input.is_file() {
        let name = input
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "file".into());
        zip.start_file(name, opts)?;
        let mut f = File::open(input)?;
        buf.clear();
        f.read_to_end(&mut buf)?;
        zip.write_all(&buf)?;
    } else {
        for ent in WalkDir::new(input)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || !is_reparse_or_symlink(e.path()))
            .filter_map(Result::ok)
        {
            let p = ent.path();
            let rel = p.strip_prefix(input).unwrap_or(p);
            if rel.as_os_str().is_empty() {
                continue;
            }
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if ent.file_type().is_dir() {
                zip.add_directory(format!("{}/", rel_str), opts)?;
            } else if ent.file_type().is_file() {
                zip.start_file(rel_str, opts)?;
                let mut f = File::open(p)?;
                buf.clear();
                f.read_to_end(&mut buf)?;
                zip.write_all(&buf)?;
            }
        }
    }

    zip.finish()?;
    Ok(())
}

fn run_7z_compress(
    sz: &str,
    input: &Path,
    output: &Path,
    fmt: &str,
    level: u8,
    passphrase: Option<&str>,
) -> anyhow::Result<()> {
    let mut cmd = Command::new(sz);
    cmd.arg("a")
        .arg(format!("-t{}", fmt))
        .arg(format!("-mx={}", level))
        .arg("-y");
    if let Some(pass) = passphrase {
        if !pass.is_empty() {
            cmd.arg(format!("-p{}", pass));
            if fmt == "7z" {
                cmd.arg("-mhe=on");
            }
        }
    }
    cmd.arg(output.to_string_lossy().to_string());
    if input.is_dir() {
        cmd.arg(format!("{}\\*", input.to_string_lossy().trim_end_matches(['\\', '/'])));
    } else {
        cmd.arg(input.to_string_lossy().to_string());
    }
    let out = cmd.output()?;
    if !out.status.success() {
        anyhow::bail!("7-Zip failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(())
}

/// Extracts `.zip` (pure Rust) or `.7z`/`.rar`/`.tar` (via 7-Zip if installed).
pub fn extract_archive(
    paths_cfg: &AppPaths,
    archive: &Path,
    destination: &Path,
    passphrase: Option<&str>,
) -> anyhow::Result<ExtractResult> {
    if !archive.exists() {
        anyhow::bail!("Archive not found: {}", archive.display());
    }
    fs::create_dir_all(destination)?;
    let start = Instant::now();
    let ext = archive
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    let count = if ext == "zip" && passphrase.map(|p| p.is_empty()).unwrap_or(true) {
        let f = File::open(archive)?;
        let mut za = zip::ZipArchive::new(f)?;
        let mut extracted = 0usize;
        for i in 0..za.len() {
            let mut item = za.by_index(i)?;
            let Some(rel) = item.enclosed_name().map(PathBuf::from) else {
                continue;
            };
            let outpath = destination.join(rel);
            if item.is_dir() {
                fs::create_dir_all(&outpath)?;
            } else {
                if let Some(p) = outpath.parent() {
                    fs::create_dir_all(p)?;
                }
                let mut outfile = File::create(&outpath)?;
                std::io::copy(&mut item, &mut outfile)?;
                extracted += 1;
            }
        }
        extracted
    } else {
        let sz = find_7z().ok_or_else(|| anyhow::anyhow!("7-Zip required to extract .{} or encrypted archives.", ext))?;
        let mut cmd = Command::new(sz);
        cmd.arg("x").arg("-y").arg(format!("-o{}", destination.to_string_lossy()));
        if let Some(p) = passphrase {
            if !p.is_empty() {
                cmd.arg(format!("-p{}", p));
            }
        }
        cmd.arg(archive.to_string_lossy().to_string());
        let out = cmd.output()?;
        if !out.status.success() {
            anyhow::bail!("7-Zip extract failed: {}", String::from_utf8_lossy(&out.stderr));
        }
        dir_or_file_stats(destination).1
    };

    let _ = audit::record(
        paths_cfg,
        &AuditEvent::new(
            "extract",
            "ok",
            archive.to_string_lossy().to_string(),
            Some(destination.to_string_lossy().to_string()),
            0,
            None,
            format!("Extracted {} files", count),
        ),
    );

    Ok(ExtractResult {
        archive: archive.to_string_lossy().to_string(),
        destination: destination.to_string_lossy().to_string(),
        format: ext,
        files_extracted: count,
        elapsed_ms: start.elapsed().as_millis(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zip_compress_and_extract_roundtrip() {
        let tmp = std::env::temp_dir().join(format!("agarclean_zip_test_{}", uuid::Uuid::new_v4()));
        let src = tmp.join("src");
        let dst = tmp.join("dst");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("hello.txt"), "AgarClean compression test payload! ".repeat(50)).unwrap();
        let archive = tmp.join("test.zip");
        let paths = AppPaths::resolve();

        let cres = compress_path(&paths, &src, &archive, "zip", 6, None).unwrap();
        assert!(cres.compressed_bytes > 0);
        assert!(cres.saved_percent > 50.0);

        let eres = extract_archive(&paths, &archive, &dst, None).unwrap();
        assert_eq!(eres.files_extracted, 1);
        assert!(dst.join("hello.txt").exists());

        let _ = fs::remove_dir_all(&tmp);
    }
}
