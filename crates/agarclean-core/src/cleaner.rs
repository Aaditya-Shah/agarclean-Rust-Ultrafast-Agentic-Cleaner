use crate::audit::{self, AuditEvent};
use crate::{format_bytes, is_reparse_or_symlink, AppPaths};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CacheTarget {
    pub id: String,
    pub label: String,
    pub category: String,
    pub path: String,
    pub exists: bool,
    pub bytes: u64,
    pub human: String,
    pub files: u64,
    pub risk: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CleanResult {
    pub dry_run: bool,
    pub cleaned_targets: Vec<String>,
    pub skipped_targets: Vec<String>,
    pub errors: Vec<String>,
    pub reclaimed_bytes: u64,
    pub reclaimed_human: String,
}

fn candidate_targets() -> Vec<(&'static str, &'static str, &'static str, Option<PathBuf>, &'static str, &'static str)> {
    let mut list = Vec::new();
    let home = dirs::home_dir();
    let local = dirs::cache_dir();

    if let Some(ref h) = home {
        list.push(("bun_cache", "Bun Install Cache", "dev_cache", Some(h.join(".bun").join("install").join("cache")), "low", "Auto-recreated on next bun install."));
        list.push(("cargo_cache", "Cargo Registry Cache", "dev_cache", Some(h.join(".cargo").join("registry").join("cache")), "low", "Downloaded crates cache."));
        list.push(("wasm_pack", "wasm-pack Cache", "dev_cache", Some(h.join(".wasm-pack")), "low", "Auto-recreated when running wasm-pack."));
        list.push(("npm_cache_unix", "npm Cache (~/.npm)", "dev_cache", Some(h.join(".npm")), "low", "Safe to purge; auto-recreated."));
    }
    if let Some(ref c) = local {
        list.push(("os_temp", "User Temp Directory", "temp", Some(std::env::temp_dir()), "low", "In-use files are skipped safely."));
        list.push(("npm_cache", "npm Cache", "dev_cache", Some(c.join("npm-cache")), "low", "Auto-recreated on npm install."));
        list.push(("pip_cache", "pip Cache", "dev_cache", Some(c.join("pip").join("cache")), "low", "Auto-recreated on pip install."));
        list.push(("uv_cache", "uv Python Cache", "dev_cache", Some(c.join("uv").join("cache")), "low", "Safe to clear; locked files skipped."));
        list.push(("ms_playwright", "Playwright Browsers Cache", "dev_cache", Some(c.join("ms-playwright")), "medium", "Large (~1 GB); re-downloadable via playwright install."));
        list.push(("crash_dumps", "Crash Dumps", "temp", Some(c.join("CrashDumps")), "low", "Old crash minidumps."));
        list.push(("d3d_cache", "Direct3D Shader Cache", "gpu_cache", Some(c.join("D3DSCache")), "low", "Auto-rebuilt by GPU drivers."));
        list.push(("chrome_cache", "Chrome Disk Cache", "browser_cache", Some(c.join("Google").join("Chrome").join("User Data").join("Default").join("Cache")), "low", "Logins, cookies, and bookmarks are untouched."));
        list.push(("edge_cache", "Edge Disk Cache", "browser_cache", Some(c.join("Microsoft").join("Edge").join("User Data").join("Default").join("Cache")), "low", "Logins and bookmarks are untouched."));
    }

    #[cfg(target_os = "windows")]
    {
        list.push(("win_c_tmp", "C:\\tmp Scratch", "temp", Some(PathBuf::from(r"C:\tmp")), "low", "Legacy scratch folder."));
        if let Ok(cargo_home) = std::env::var("CARGO_HOME") {
            let p = PathBuf::from(cargo_home).join("registry").join("cache");
            list.push(("cargo_home_cache", "CARGO_HOME Registry Cache", "dev_cache", Some(p), "low", "Downloaded crate archives only."));
        }
    }

    list
}

fn dir_size(path: &Path) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    for ent in WalkDir::new(path)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_reparse_or_symlink(e.path()))
        .filter_map(Result::ok)
    {
        if ent.file_type().is_file() {
            if let Ok(m) = ent.metadata() {
                bytes += m.len();
                files += 1;
            }
        }
    }
    (bytes, files)
}

pub fn discover_safe_caches() -> Vec<CacheTarget> {
    let mut out = Vec::new();
    for (id, label, category, opt_path, risk, note) in candidate_targets() {
        let Some(p) = opt_path else { continue };
        let exists = p.exists();
        let (bytes, files) = if exists { dir_size(&p) } else { (0, 0) };
        out.push(CacheTarget {
            id: id.to_string(),
            label: label.to_string(),
            category: category.to_string(),
            path: p.to_string_lossy().to_string(),
            exists,
            bytes,
            human: format_bytes(bytes),
            files,
            risk: risk.to_string(),
            note: note.to_string(),
        });
    }
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    out
}

/// Cleans contents of selected safe cache IDs (defaults to dry_run = true for safety).
/// Removes child entries inside the cache directory while keeping the root directory intact.
pub fn clean_caches(paths_cfg: &AppPaths, target_ids: &[String], dry_run: bool) -> CleanResult {
    let all = discover_safe_caches();
    let mut cleaned = Vec::new();
    let mut skipped = Vec::new();
    let mut errors = Vec::new();
    let mut reclaimed = 0u64;

    for target in all {
        if !target_ids.is_empty() && !target_ids.iter().any(|id| id == &target.id) {
            continue;
        }
        if !target.exists || target.bytes == 0 {
            skipped.push(format!("{} (empty or missing)", target.id));
            continue;
        }
        if dry_run {
            reclaimed += target.bytes;
            cleaned.push(format!("{} ({})", target.label, target.human));
            continue;
        }

        let dir = PathBuf::from(&target.path);
        let mut target_freed = 0u64;
        if let Ok(rd) = fs::read_dir(&dir) {
            for ent in rd.filter_map(Result::ok) {
                let p = ent.path();
                if is_reparse_or_symlink(&p) {
                    continue;
                }
                let sz = if p.is_dir() {
                    dir_size(&p).0
                } else {
                    fs::metadata(&p).map(|m| m.len()).unwrap_or(0)
                };
                let res = if p.is_dir() {
                    fs::remove_dir_all(&p)
                } else {
                    fs::remove_file(&p)
                };
                match res {
                    Ok(_) => target_freed += sz,
                    Err(e) => {
                        if errors.len() < 25 {
                            errors.push(format!("{}: {}", p.display(), e));
                        }
                    }
                }
            }
        }
        reclaimed += target_freed;
        cleaned.push(format!("{} ({})", target.label, format_bytes(target_freed)));
        let _ = audit::record(
            paths_cfg,
            &AuditEvent::new(
                "clean_cache",
                "ok",
                target.path.clone(),
                None,
                target_freed,
                None,
                format!("Cleaned safe cache: {}", target.label),
            ),
        );
    }

    CleanResult {
        dry_run,
        cleaned_targets: cleaned,
        skipped_targets: skipped,
        errors,
        reclaimed_bytes: reclaimed,
        reclaimed_human: format_bytes(reclaimed),
    }
}
