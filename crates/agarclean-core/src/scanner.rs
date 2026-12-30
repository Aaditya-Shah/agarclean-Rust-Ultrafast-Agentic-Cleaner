use crate::{format_bytes, is_reparse_or_symlink};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::Instant;
use sysinfo::Disks;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DriveInfo {
    pub name: String,
    pub mount_point: String,
    pub file_system: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
    pub used_percent: f64,
    pub total_human: String,
    pub available_human: String,
    pub used_human: String,
    pub kind: String,
    pub is_removable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryStat {
    pub category: String,
    pub files: u64,
    pub bytes: u64,
    pub human: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FolderSize {
    pub path: String,
    pub bytes: u64,
    pub human: String,
    pub files: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFile {
    pub path: String,
    pub bytes: u64,
    pub human: String,
    pub extension: String,
    pub category: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub root: String,
    pub total_files: u64,
    pub total_dirs: u64,
    pub total_bytes: u64,
    pub total_human: String,
    pub skipped_entries: u64,
    pub elapsed_ms: u128,
    pub categories: Vec<CategoryStat>,
    pub top_folders: Vec<FolderSize>,
    pub largest_files: Vec<LargeFile>,
    pub empty_dirs: Vec<String>,
}

/// Hierarchical folder tree node for Ubuntu Baobab-style sunburst & treemap disk maps.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskMapNode {
    pub name: String,
    pub path: String,
    pub bytes: u64,
    pub human: String,
    pub files: u64,
    pub percent_of_parent: f64,
    pub is_dir: bool,
    pub category: String,
    pub children: Vec<DiskMapNode>,
}

/// Builds a fast hierarchical Disk Map tree up to `max_depth` levels, keeping the largest
/// `max_children` entries per folder and folding tiny siblings into an `(other items)` node.
pub fn build_disk_map(root: &Path, max_depth: usize, max_children: usize) -> DiskMapNode {
    let depth_cap = max_depth.clamp(1, 5);
    let children_cap = max_children.clamp(4, 24);
    let mut node = build_map_recursive(root, 0, depth_cap, children_cap);
    node.percent_of_parent = 100.0;
    node
}

fn build_map_recursive(path: &Path, depth: usize, max_depth: usize, max_children: usize) -> DiskMapNode {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| path.to_string_lossy().to_string());

    let mut total_bytes = 0u64;
    let mut total_files = 0u64;
    let mut raw_children: Vec<DiskMapNode> = Vec::new();

    if depth < max_depth {
        if let Ok(rd) = fs::read_dir(path) {
            for ent in rd.filter_map(Result::ok) {
                let p = ent.path();
                if is_reparse_or_symlink(&p) {
                    continue;
                }
                let Ok(ft) = ent.file_type() else {
                    continue;
                };
                if ft.is_dir() {
                    let child = build_map_recursive(&p, depth + 1, max_depth, max_children);
                    total_bytes += child.bytes;
                    total_files += child.files;
                    if child.bytes > 0 {
                        raw_children.push(child);
                    }
                } else if ft.is_file() {
                    let sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                    total_bytes += sz;
                    total_files += 1;
                    if sz > 0 {
                        let fname = p
                            .file_name()
                            .map(|n| n.to_string_lossy().to_string())
                            .unwrap_or_default();
                        raw_children.push(DiskMapNode {
                            name: fname,
                            path: p.to_string_lossy().to_string(),
                            bytes: sz,
                            human: format_bytes(sz),
                            files: 1,
                            percent_of_parent: 0.0,
                            is_dir: false,
                            category: classify_path(&p).to_string(),
                            children: Vec::new(),
                        });
                    }
                }
            }
        }
    } else {
        // Leaf directory at depth cap: sum quickly via WalkDir
        for ent in WalkDir::new(path)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || !is_reparse_or_symlink(e.path()))
            .filter_map(Result::ok)
        {
            if ent.file_type().is_file() {
                if let Ok(m) = ent.metadata() {
                    total_bytes += m.len();
                    total_files += 1;
                }
            }
        }
    }

    raw_children.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    let mut kept: Vec<DiskMapNode> = Vec::new();
    let mut other_bytes = 0u64;
    let mut other_files = 0u64;

    for (idx, mut c) in raw_children.into_iter().enumerate() {
        let pct = if total_bytes > 0 {
            ((c.bytes as f64 / total_bytes as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };
        if idx < max_children && pct >= 0.4 {
            c.percent_of_parent = pct;
            kept.push(c);
        } else {
            other_bytes += c.bytes;
            other_files += c.files;
        }
    }

    if other_bytes > 0 {
        let pct = if total_bytes > 0 {
            ((other_bytes as f64 / total_bytes as f64) * 1000.0).round() / 10.0
        } else {
            0.0
        };
        kept.push(DiskMapNode {
            name: "(other items)".to_string(),
            path: path.to_string_lossy().to_string(),
            bytes: other_bytes,
            human: format_bytes(other_bytes),
            files: other_files,
            percent_of_parent: pct,
            is_dir: false,
            category: "other".to_string(),
            children: Vec::new(),
        });
    }

    DiskMapNode {
        name,
        path: path.to_string_lossy().to_string(),
        bytes: total_bytes,
        human: format_bytes(total_bytes),
        files: total_files,
        percent_of_parent: 0.0,
        is_dir: true,
        category: classify_path(path).to_string(),
        children: kept,
    }
}

/// Automatically discovered user/project folder for zero-typing navigation and Autopilot.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SmartTarget {
    pub label: String,
    pub path: String,
    pub kind: String, // "user" | "drive" | "projects" | "archives"
    pub exists: bool,
    pub quick_bytes: u64,
    pub quick_human: String,
    pub file_count: u64,
}

/// Self-discovers common user folders, drives, and project roots so users never have to paste paths.
pub fn discover_smart_targets() -> Vec<SmartTarget> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();

    let mut push_target = |label: &str, p: std::path::PathBuf, kind: &str, shallow: bool| {
        let key = p.to_string_lossy().to_lowercase();
        if !p.exists() || !seen.insert(key) {
            return;
        }
        let (bytes, files) = if shallow {
            quick_folder_estimate(&p, 2, 1500)
        } else {
            (0, 0)
        };
        out.push(SmartTarget {
            label: label.to_string(),
            path: p.to_string_lossy().to_string(),
            kind: kind.to_string(),
            exists: true,
            quick_bytes: bytes,
            quick_human: if shallow { format_bytes(bytes) } else { "Drive".to_string() },
            file_count: files,
        });
    };

    if let Some(d) = dirs::desktop_dir() { push_target("Desktop", d, "user", true); }
    if let Some(d) = dirs::download_dir() { push_target("Downloads", d, "user", true); }
    if let Some(d) = dirs::document_dir() { push_target("Documents", d, "user", true); }
    if let Some(d) = dirs::picture_dir() { push_target("Pictures", d, "user", true); }
    if let Some(d) = dirs::video_dir() { push_target("Videos", d, "user", true); }
    if let Some(d) = dirs::audio_dir() { push_target("Music", d, "user", true); }

    for d in list_drives() {
        let mp = std::path::PathBuf::from(&d.mount_point);
        for candidate in ["PROJECTS", "Projects", "Project", "Code", "Work", "Dev"] {
            let sub = mp.join(candidate);
            if sub.is_dir() {
                push_target(&format!("{} ({})", candidate, d.mount_point.trim_end_matches('\\')), sub, "projects", true);
            }
        }
        push_target(&format!("Drive {}", d.mount_point.trim_end_matches('\\')), mp, "drive", false);
    }

    out
}

fn quick_folder_estimate(root: &Path, max_depth: usize, max_files: u64) -> (u64, u64) {
    let mut bytes = 0u64;
    let mut files = 0u64;
    for ent in WalkDir::new(root)
        .max_depth(max_depth)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_reparse_or_symlink(e.path()))
        .filter_map(Result::ok)
    {
        if files >= max_files {
            break;
        }
        if ent.file_type().is_file() {
            bytes += ent.metadata().map(|m| m.len()).unwrap_or(0);
            files += 1;
        }
    }
    (bytes, files)
}

/// Attempts to locate real disk path(s) matching a dropped filename + approximate byte size.
pub fn resolve_by_name_and_size(file_name: &str, approx_size: Option<u64>, limit: usize) -> Vec<String> {
    let target = file_name.trim().to_lowercase();
    if target.is_empty() {
        return Vec::new();
    }
    let mut roots = Vec::new();
    if let Some(d) = dirs::desktop_dir() { roots.push(d); }
    if let Some(d) = dirs::download_dir() { roots.push(d); }
    if let Some(d) = dirs::document_dir() { roots.push(d); }
    if let Some(d) = dirs::picture_dir() { roots.push(d); }
    if let Some(d) = dirs::video_dir() { roots.push(d); }
    if let Some(d) = dirs::audio_dir() { roots.push(d); }
    for d in list_drives() {
        let mp = std::path::PathBuf::from(&d.mount_point);
        if mp.exists() {
            for sub in ["PROJECTS", "Projects", "Project", "MASTER_BACKUPS"] {
                let p = mp.join(sub);
                if p.exists() { roots.push(p); }
            }
            roots.push(mp);
        }
    }

    let mut matches = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for root in roots {
        if matches.len() >= limit {
            break;
        }
        for ent in WalkDir::new(&root)
            .max_depth(3)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| e.depth() == 0 || !is_reparse_or_symlink(e.path()))
            .filter_map(Result::ok)
        {
            if matches.len() >= limit {
                break;
            }
            let ename = ent.file_name().to_string_lossy().to_lowercase();
            if ename != target {
                continue;
            }
            if let Some(sz) = approx_size {
                if ent.file_type().is_file() {
                    let real_sz = ent.metadata().map(|m| m.len()).unwrap_or(0);
                    if real_sz != sz {
                        continue;
                    }
                }
            }
            let full = ent.path().to_string_lossy().to_string();
            if seen.insert(full.to_lowercase()) {
                matches.push(full);
            }
        }
    }
    matches
}

pub fn list_drives() -> Vec<DriveInfo> {
    let disks = Disks::new_with_refreshed_list();
    let mut out = Vec::new();
    for d in disks.list() {
        let total = d.total_space();
        if total == 0 {
            continue;
        }
        let avail = d.available_space();
        let used = total.saturating_sub(avail);
        let pct = if total > 0 {
            (used as f64 / total as f64) * 100.0
        } else {
            0.0
        };
        out.push(DriveInfo {
            name: d.name().to_string_lossy().to_string(),
            mount_point: d.mount_point().to_string_lossy().to_string(),
            file_system: d.file_system().to_string_lossy().to_string(),
            total_bytes: total,
            available_bytes: avail,
            used_bytes: used,
            used_percent: (pct * 10.0).round() / 10.0,
            total_human: format_bytes(total),
            available_human: format_bytes(avail),
            used_human: format_bytes(used),
            kind: format!("{:?}", d.kind()),
            is_removable: d.is_removable(),
        });
    }
    out.sort_by(|a, b| a.mount_point.cmp(&b.mount_point));
    out
}

pub fn classify_path(path: &Path) -> &'static str {
    let lower = path.to_string_lossy().replace('/', "\\").to_lowercase();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_lowercase();

    if lower.contains("\\node_modules\\") {
        return "node_modules";
    }
    if lower.contains("\\target\\debug\\") || lower.contains("\\target\\release\\") {
        return "rust_target";
    }
    if lower.contains("\\cache\\")
        || lower.contains("\\code cache\\")
        || lower.contains("\\gpucache\\")
        || lower.contains("\\.cargo\\registry\\")
        || lower.contains("\\npm-cache\\")
        || lower.contains("\\pip\\cache\\")
        || lower.contains("\\uv\\cache\\")
        || lower.contains("\\.bun\\install\\cache\\")
        || lower.contains("\\d3dscache\\")
    {
        return "cache";
    }
    if lower.contains("\\temp\\") || lower.contains("\\tmp\\") || lower.contains("\\crashdumps\\") {
        return "temp";
    }
    if matches!(
        ext.as_str(),
        "exe" | "msi" | "apk" | "xapk" | "msix" | "dmg" | "deb" | "rpm" | "appimage"
    ) {
        return "installers";
    }
    if matches!(
        ext.as_str(),
        "jpg" | "jpeg" | "png" | "gif" | "webp" | "heic" | "bmp" | "svg" | "raw" | "cr2" | "mp4"
            | "mkv" | "mov" | "avi" | "webm" | "wmv" | "mp3" | "wav" | "flac" | "m4a" | "ogg"
    ) {
        return "media";
    }
    if matches!(
        ext.as_str(),
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "md" | "csv" | "tex"
            | "epub"
    ) {
        return "documents";
    }
    if matches!(ext.as_str(), "zip" | "7z" | "rar" | "tar" | "gz" | "bz2" | "xz" | "iso") {
        return "archives";
    }
    if matches!(ext.as_str(), "sys" | "dmp" | "vhdx" | "vmdk" | "ova") {
        return "system_virtual";
    }
    if matches!(
        ext.as_str(),
        "rs" | "py" | "js" | "ts" | "tsx" | "jsx" | "go" | "java" | "cpp" | "c" | "h" | "json"
            | "toml" | "yaml" | "yml" | "html" | "css" | "sql" | "sh" | "ps1" | "bat"
    ) {
        return "code";
    }
    "other"
}

pub fn scan_storage(root: &Path, max_depth: Option<usize>, top_n: usize) -> ScanReport {
    let start = Instant::now();
    let mut total_files = 0u64;
    let mut total_dirs = 0u64;
    let mut total_bytes = 0u64;
    let mut skipped = 0u64;

    let mut cat_map: HashMap<&'static str, (u64, u64)> = HashMap::new();
    let mut top_folder_map: HashMap<String, (u64, u64)> = HashMap::new();
    let mut large_files: Vec<LargeFile> = Vec::new();
    let mut empty_dirs: Vec<String> = Vec::new();

    let mut walker = WalkDir::new(root).follow_links(false);
    if let Some(depth) = max_depth {
        walker = walker.max_depth(depth);
    }

    let root_comp_count = root.components().count();

    for entry in walker.into_iter().filter_entry(|e| {
        if e.depth() == 0 {
            return true;
        }
        !is_reparse_or_symlink(e.path())
    }) {
        let Ok(ent) = entry else {
            skipped += 1;
            continue;
        };
        let path = ent.path();
        let ft = ent.file_type();

        if ft.is_dir() {
            if ent.depth() > 0 {
                total_dirs += 1;
                if empty_dirs.len() < 200 {
                    if let Ok(mut rd) = fs::read_dir(path) {
                        if rd.next().is_none() {
                            empty_dirs.push(path.to_string_lossy().to_string());
                        }
                    }
                }
            }
            continue;
        }

        if !ft.is_file() {
            continue;
        }

        let Ok(meta) = ent.metadata() else {
            skipped += 1;
            continue;
        };

        let size = meta.len();
        total_files += 1;
        total_bytes += size;

        let cat = classify_path(path);
        let entry_cat = cat_map.entry(cat).or_insert((0, 0));
        entry_cat.0 += 1;
        entry_cat.1 += size;

        // Bucket under direct child folder of root
        let comps: Vec<_> = path.components().collect();
        let bucket = if comps.len() > root_comp_count + 1 {
            let mut p = root.to_path_buf();
            p.push(comps[root_comp_count].as_os_str());
            p.to_string_lossy().to_string()
        } else {
            format!("{} (root files)", root.to_string_lossy())
        };
        let fb = top_folder_map.entry(bucket).or_insert((0, 0));
        fb.0 += 1;
        fb.1 += size;

        // Track largest files (keep list bounded)
        if large_files.len() < top_n.max(20) {
            large_files.push(LargeFile {
                path: path.to_string_lossy().to_string(),
                bytes: size,
                human: format_bytes(size),
                extension: path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_lowercase(),
                category: cat.to_string(),
            });
            if large_files.len() == top_n.max(20) {
                large_files.sort_by(|a, b| b.bytes.cmp(&a.bytes));
            }
        } else if let Some(last) = large_files.last() {
            if size > last.bytes {
                large_files.pop();
                large_files.push(LargeFile {
                    path: path.to_string_lossy().to_string(),
                    bytes: size,
                    human: format_bytes(size),
                    extension: path
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("")
                        .to_lowercase(),
                    category: cat.to_string(),
                });
                large_files.sort_by(|a, b| b.bytes.cmp(&a.bytes));
            }
        }
    }

    large_files.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    large_files.truncate(top_n);

    let mut categories: Vec<CategoryStat> = cat_map
        .into_iter()
        .map(|(k, (files, bytes))| CategoryStat {
            category: k.to_string(),
            files,
            bytes,
            human: format_bytes(bytes),
        })
        .collect();
    categories.sort_by(|a, b| b.bytes.cmp(&a.bytes));

    let mut top_folders: Vec<FolderSize> = top_folder_map
        .into_iter()
        .map(|(path, (files, bytes))| FolderSize {
            path,
            bytes,
            human: format_bytes(bytes),
            files,
        })
        .collect();
    top_folders.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    top_folders.truncate(top_n);

    ScanReport {
        root: root.to_string_lossy().to_string(),
        total_files,
        total_dirs,
        total_bytes,
        total_human: format_bytes(total_bytes),
        skipped_entries: skipped,
        elapsed_ms: start.elapsed().as_millis(),
        categories,
        top_folders,
        largest_files: large_files,
        empty_dirs,
    }
}

pub fn find_large_files(root: &Path, min_bytes: u64, limit: usize) -> Vec<LargeFile> {
    let mut found = Vec::new();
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
        let size = meta.len();
        if size >= min_bytes {
            let path = entry.path();
            found.push(LargeFile {
                path: path.to_string_lossy().to_string(),
                bytes: size,
                human: format_bytes(size),
                extension: path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("")
                    .to_lowercase(),
                category: classify_path(path).to_string(),
            });
        }
    }
    found.sort_by(|a, b| b.bytes.cmp(&a.bytes));
    found.truncate(limit);
    found
}
