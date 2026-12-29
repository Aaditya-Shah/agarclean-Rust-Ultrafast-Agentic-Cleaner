use crate::audit::{self, AuditEvent};
use crate::{format_bytes, is_protected_path, is_reparse_or_symlink, partial_blake3, sha256_file, AppPaths};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub sha256: String,
    pub size_bytes: u64,
    pub size_human: String,
    pub wasted_bytes: u64,
    pub wasted_human: String,
    pub keep_path: String,
    pub duplicate_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateReport {
    pub roots: Vec<String>,
    pub scanned_files: u64,
    pub candidate_groups: usize,
    pub verified_groups: usize,
    pub total_duplicate_files: usize,
    pub total_wasted_bytes: u64,
    pub total_wasted_human: String,
    pub elapsed_ms: u128,
    pub groups: Vec<DuplicateGroup>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeleteResult {
    pub deleted: Vec<String>,
    pub skipped_protected: Vec<String>,
    pub errors: Vec<String>,
    pub reclaimed_bytes: u64,
    pub reclaimed_human: String,
    pub mode: String,
}

/// Zero-trust 3-stage duplicate finder:
/// 1. Group by exact file size (eliminates 95%+ instantly)
/// 2. Parallel BLAKE3 partial hash (first + last 64 KB)
/// 3. Parallel full SHA-256 verification before declaring exact duplicate
pub fn find_duplicates(roots: &[PathBuf], min_bytes: u64, max_groups: usize) -> DuplicateReport {
    let start = Instant::now();
    let mut size_map: HashMap<u64, Vec<PathBuf>> = HashMap::new();
    let mut scanned = 0u64;

    for root in roots {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || !is_reparse_or_symlink(e.path()))
            .filter_map(Result::ok)
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let Ok(meta) = entry.metadata() else {
                continue;
            };
            let len = meta.len();
            if len < min_bytes {
                continue;
            }
            scanned += 1;
            size_map.entry(len).or_default().push(entry.into_path());
        }
    }

    let size_candidates: Vec<(u64, Vec<PathBuf>)> = size_map
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .collect();
    let candidate_groups = size_candidates.len();

    // Stage 2: Parallel partial BLAKE3
    let partial_groups: Vec<(u64, Vec<PathBuf>)> = size_candidates
        .into_par_iter()
        .flat_map(|(size, paths)| {
            let mut map: HashMap<String, Vec<PathBuf>> = HashMap::new();
            for p in paths {
                if let Ok(h) = partial_blake3(&p, size) {
                    map.entry(h).or_default().push(p);
                }
            }
            map.into_values()
                .filter(|g| g.len() >= 2)
                .map(|g| (size, g))
                .collect::<Vec<_>>()
        })
        .collect();

    // Stage 3: Full SHA-256 verification
    let mut groups: Vec<DuplicateGroup> = partial_groups
        .into_par_iter()
        .flat_map(|(size, paths)| {
            let mut sha_map: HashMap<String, Vec<PathBuf>> = HashMap::new();
            for p in paths {
                if let Ok(digest) = sha256_file(&p) {
                    sha_map.entry(digest).or_default().push(p);
                }
            }
            sha_map
                .into_iter()
                .filter(|(_, g)| g.len() >= 2)
                .map(|(sha256, mut g)| {
                    g.sort_by_key(|p| keeper_score(p));
                    let keep = g.remove(0);
                    let wasted = size * (g.len() as u64);
                    DuplicateGroup {
                        sha256,
                        size_bytes: size,
                        size_human: format_bytes(size),
                        wasted_bytes: wasted,
                        wasted_human: format_bytes(wasted),
                        keep_path: keep.to_string_lossy().to_string(),
                        duplicate_paths: g
                            .into_iter()
                            .map(|p| p.to_string_lossy().to_string())
                            .collect(),
                    }
                })
                .collect::<Vec<_>>()
        })
        .collect();

    groups.sort_by(|a, b| b.wasted_bytes.cmp(&a.wasted_bytes));
    let verified_groups = groups.len();
    let total_duplicate_files: usize = groups.iter().map(|g| g.duplicate_paths.len()).sum();
    let total_wasted_bytes: u64 = groups.iter().map(|g| g.wasted_bytes).sum();

    if max_groups > 0 && groups.len() > max_groups {
        groups.truncate(max_groups);
    }

    DuplicateReport {
        roots: roots.iter().map(|r| r.to_string_lossy().to_string()).collect(),
        scanned_files: scanned,
        candidate_groups,
        verified_groups,
        total_duplicate_files,
        total_wasted_bytes,
        total_wasted_human: format_bytes(total_wasted_bytes),
        elapsed_ms: start.elapsed().as_millis(),
        groups,
    }
}

/// Lower score = better keeper. Prefers organized backup dirs and avoids temp/downloads/copy names.
fn keeper_score(path: &Path) -> (i32, usize, String) {
    let s = path.to_string_lossy().to_lowercase();
    let mut score = 50;
    if s.contains("master_backups") || s.contains("photo_video_pack") || s.contains("docs_pdf_pack") {
        score -= 40;
    }
    if s.contains("backup") {
        score -= 15;
    }
    if s.contains(" - copy") || s.contains("(1)") || s.contains("(2)") || s.contains("copy of") {
        score += 30;
    }
    if s.contains("\\temp\\") || s.contains("\\tmp\\") || s.contains("\\downloads") {
        score += 20;
    }
    (score, s.len(), s)
}

/// Deletes files either to Recycle Bin (default, safe!) or permanently.
/// Always enforces protected-path safety unless `allow_protected` is explicitly true.
pub fn delete_paths(
    paths_cfg: &AppPaths,
    targets: &[String],
    permanent: bool,
    dry_run: bool,
) -> DeleteResult {
    let mut deleted = Vec::new();
    let mut skipped_protected = Vec::new();
    let mut errors = Vec::new();
    let mut reclaimed = 0u64;

    for raw in targets {
        let p = PathBuf::from(raw);
        if is_protected_path(&p) {
            skipped_protected.push(raw.clone());
            continue;
        }
        if !p.exists() {
            errors.push(format!("Not found: {}", raw));
            continue;
        }
        let size = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
        if dry_run {
            deleted.push(raw.clone());
            reclaimed += size;
            continue;
        }

        let res = if permanent {
            if p.is_dir() {
                fs::remove_dir_all(&p)
            } else {
                fs::remove_file(&p)
            }
            .map_err(|e| e.to_string())
        } else {
            trash::delete(&p).map_err(|e| e.to_string())
        };

        match res {
            Ok(_) => {
                reclaimed += size;
                deleted.push(raw.clone());
                let _ = audit::record(
                    paths_cfg,
                    &AuditEvent::new(
                        if permanent { "delete_permanent" } else { "delete_recycle_bin" },
                        "ok",
                        raw.clone(),
                        None,
                        size,
                        None,
                        "Deleted via AgarClean",
                    ),
                );
            }
            Err(e) => {
                errors.push(format!("{}: {}", raw, e));
                let _ = audit::record(
                    paths_cfg,
                    &AuditEvent::new(
                        if permanent { "delete_permanent" } else { "delete_recycle_bin" },
                        "error",
                        raw.clone(),
                        None,
                        0,
                        None,
                        e,
                    ),
                );
            }
        }
    }

    DeleteResult {
        deleted,
        skipped_protected,
        errors,
        reclaimed_bytes: reclaimed,
        reclaimed_human: format_bytes(reclaimed),
        mode: if dry_run {
            "dry_run".to_string()
        } else if permanent {
            "permanent".to_string()
        } else {
            "recycle_bin".to_string()
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zero_trust_duplicates() {
        let tmp = std::env::temp_dir().join(format!("agarclean_dup_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let a = tmp.join("original.txt");
        let b = tmp.join("original - Copy.txt");
        let c = tmp.join("unique.txt");
        let payload = b"agarclean deterministic duplicate content payload 1234567890";
        fs::write(&a, payload).unwrap();
        fs::write(&b, payload).unwrap();
        fs::write(&c, b"totally different bytes").unwrap();

        let report = find_duplicates(&[tmp.clone()], 1, 50);
        assert_eq!(report.verified_groups, 1);
        assert_eq!(report.total_duplicate_files, 1);
        assert!(report.groups[0].keep_path.ends_with("original.txt"));
        assert!(report.groups[0].duplicate_paths[0].ends_with("original - Copy.txt"));

        let _ = fs::remove_dir_all(&tmp);
    }
}
