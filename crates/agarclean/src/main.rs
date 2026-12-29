use agarclean_core::{
    agent::{self, AgentMessage},
    archives, audit, backup, cleaner, duplicates, format_bytes, github_kit, mcp,
    providers::{self, ProviderConfig},
    scanner, secrets, shell_doctor, AppPaths,
};
use axum::{
    extract::State,
    http::{header, HeaderMap, StatusCode},
    response::{Html, IntoResponse, Json, Response},
    routing::{get, post},
    Router,
};
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use tokio::net::TcpListener;

const INDEX_HTML: &str = include_str!("../ui/index.html");
const STYLES_CSS: &str = include_str!("../ui/styles.css");
const APP_JS: &str = include_str!("../ui/app.js");
const LOGO_SVG: &str = include_str!("../../../assets/logo-mark.svg");

#[derive(Parser)]
#[command(
    name = "agarclean",
    version,
    about = "AgarClean: ultrafast Rust storage purifier, zero-trust dedupe, SHA-256 backup verifier, AES-256 vault, MCP server, and multi-provider AI agentic cleaner."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Launch the AgarClean desktop UI (default when run with no arguments)
    Gui {
        #[arg(long, default_value_t = 0)]
        port: u16,
        #[arg(long)]
        no_open: bool,
    },
    /// Run the built-in stdio JSON-RPC 2.0 MCP server (for OpenCode, Claude Code, Antigravity, Cursor)
    Mcp,
    /// List drives and space breakdown
    Drives {
        #[arg(long)]
        json: bool,
    },
    /// Scan a drive or directory for wasted space, categories, largest files, and empty dirs
    Scan {
        #[arg(short, long, default_value = ".")]
        path: String,
        #[arg(long)]
        max_depth: Option<usize>,
        #[arg(long, default_value_t = 25)]
        top: usize,
        #[arg(long)]
        json: bool,
    },
    /// Zero-trust 3-stage duplicate finder (size -> BLAKE3 -> SHA-256)
    Dupes {
        #[arg(short, long, required = true)]
        path: Vec<String>,
        #[arg(long, default_value_t = 1)]
        min_mb: u64,
        #[arg(long, default_value_t = 100)]
        max_groups: usize,
        #[arg(long)]
        recycle: bool,
        #[arg(long)]
        json: bool,
    },
    /// Discover or clean safe rebuildable caches (dry-run by default)
    Clean {
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        target: Vec<String>,
        #[arg(long)]
        json: bool,
    },
    /// Inspect .zip or .7z archive contents
    Archive {
        #[arg(short, long)]
        path: String,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
    /// Copy, organize into packs, and SHA-256 verify a backup
    Backup {
        #[arg(short, long)]
        source: String,
        #[arg(short, long)]
        dest: String,
        #[arg(long)]
        flat: bool,
        #[arg(long)]
        recycle_source: bool,
        #[arg(long)]
        apply: bool,
        #[arg(long)]
        json: bool,
    },
    /// Scan a folder for leaked API keys, tokens, and private keys
    Secrets {
        #[arg(short, long, default_value = ".")]
        path: String,
        #[arg(long)]
        fail_on_hit: bool,
        #[arg(long)]
        json: bool,
    },
    /// Encrypt or decrypt a file using AES-256-GCM (.agvault)
    Vault {
        #[arg(value_enum)]
        mode: VaultMode,
        #[arg(short, long)]
        input: String,
        #[arg(short, long)]
        output: String,
        #[arg(long)]
        passphrase: String,
    },
    /// Generate a selective GitHub backup/restore kit with secret-scan gate
    GithubKit {
        #[arg(short, long)]
        source: String,
        #[arg(short, long)]
        out: String,
        #[arg(long, default_value = "Aaditya-Shah")]
        owner: String,
        #[arg(long)]
        repo: String,
        #[arg(long)]
        public: bool,
    },
    /// Audit Windows startups, disconnected network drives, icon cache, and shell hijacks
    ShellDoctor {
        #[arg(long)]
        json: bool,
    },
    /// Refresh or list live models from an AI provider (openrouter, openai, anthropic, gemini, groq, ollama, etc.)
    Models {
        #[arg(short, long, default_value = "openrouter")]
        provider: String,
        #[arg(long)]
        refresh: bool,
        #[arg(long)]
        filter: Option<String>,
        #[arg(long)]
        json: bool,
    },
    /// Store or clear an encrypted provider API key locally
    SetKey {
        #[arg(short, long)]
        provider: String,
        #[arg(short, long)]
        key: String,
    },
    /// Run the AI agentic cleaning assistant from the CLI
    Agent {
        prompt: String,
        #[arg(short, long)]
        provider: Option<String>,
        #[arg(short, long)]
        model: Option<String>,
        #[arg(long, default_value = "approve")]
        mode: String,
    },
    /// Show recent audit log events
    Audit {
        #[arg(long, default_value_t = 30)]
        limit: usize,
        #[arg(long)]
        json: bool,
    },
}

#[derive(clap::ValueEnum, Clone)]
enum VaultMode {
    Pack,
    Unpack,
}

#[derive(Clone)]
struct AppState {
    paths: AppPaths,
    token: String,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let paths = AppPaths::resolve();

    match cli.command.unwrap_or(Commands::Gui {
        port: 0,
        no_open: false,
    }) {
        Commands::Gui { port, no_open } => start_gui(paths, port, no_open).await?,
        Commands::Mcp => mcp::run_stdio_server(&paths)?,
        Commands::Drives { json } => {
            let drives = scanner::list_drives();
            if json {
                println!("{}", serde_json::to_string_pretty(&drives)?);
            } else {
                println!("{:<10} {:<10} {:<12} {:<12} {:<8} {}", "Mount", "FS", "Free", "Total", "Used%", "Name");
                for d in drives {
                    println!(
                        "{:<10} {:<10} {:<12} {:<12} {:<7.1}% {}",
                        d.mount_point, d.file_system, d.available_human, d.total_human, d.used_percent, d.name
                    );
                }
            }
        }
        Commands::Scan { path, max_depth, top, json } => {
            let rep = scanner::scan_storage(&PathBuf::from(&path), max_depth, top);
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("AgarClean Scan: {}", rep.root);
                println!("Files: {} | Dirs: {} | Size: {} | Time: {} ms | Skipped: {}", rep.total_files, rep.total_dirs, rep.total_human, rep.elapsed_ms, rep.skipped_entries);
                println!("\nCategories:");
                for c in &rep.categories {
                    println!("  {:<16} {:>10}  ({} files)", c.category, c.human, c.files);
                }
                println!("\nTop Folders:");
                for f in rep.top_folders.iter().take(12) {
                    println!("  {:>10}  {}", f.human, f.path);
                }
                println!("\nLargest Files:");
                for f in rep.largest_files.iter().take(12) {
                    println!("  {:>10}  [{}] {}", f.human, f.category, f.path);
                }
            }
        }
        Commands::Dupes { path, min_mb, max_groups, recycle, json } => {
            let roots: Vec<PathBuf> = path.into_iter().map(PathBuf::from).collect();
            let rep = duplicates::find_duplicates(&roots, min_mb * 1024 * 1024, max_groups);
            if json && !recycle {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Zero-Trust Duplicate Scan: {} files | {} verified groups | {} duplicate files | {} reclaimable | {} ms",
                    rep.scanned_files, rep.verified_groups, rep.total_duplicate_files, rep.total_wasted_human, rep.elapsed_ms
                );
                for g in rep.groups.iter().take(20) {
                    println!("\n  [{} wasted | SHA-256 {}]", g.wasted_human, &g.sha256[..12]);
                    println!("    KEEP: {}", g.keep_path);
                    for d in &g.duplicate_paths {
                        println!("    DUPE: {}", d);
                    }
                }
                if recycle {
                    let targets: Vec<String> = rep.groups.iter().flat_map(|g| g.duplicate_paths.clone()).collect();
                    let res = duplicates::delete_paths(&paths, &targets, false, false);
                    println!("\nRecycled {} file(s), reclaimed {}", res.deleted.len(), res.reclaimed_human);
                    if !res.skipped_protected.is_empty() {
                        println!("Skipped protected: {}", res.skipped_protected.len());
                    }
                    if !res.errors.is_empty() {
                        println!("Errors: {}", res.errors.len());
                    }
                }
            }
        }
        Commands::Clean { apply, target, json } => {
            if !apply && target.is_empty() {
                let caches = cleaner::discover_safe_caches();
                if json {
                    println!("{}", serde_json::to_string_pretty(&caches)?);
                } else {
                    let total: u64 = caches.iter().map(|c| c.bytes).sum();
                    println!("Safe Caches Found (Total: {} | Dry-run preview; pass --apply to clean):", format_bytes(total));
                    for c in caches {
                        if c.exists {
                            println!("  {:<18} {:>10}  [{}]  {} ({})", c.id, c.human, c.risk, c.label, c.path);
                        }
                    }
                }
            } else {
                let res = cleaner::clean_caches(&paths, &target, !apply);
                if json {
                    println!("{}", serde_json::to_string_pretty(&res)?);
                } else {
                    println!("Mode: {} | Reclaimed: {}", if res.dry_run { "DRY RUN" } else { "CLEANED" }, res.reclaimed_human);
                    for t in res.cleaned_targets {
                        println!("  + {}", t);
                    }
                    for e in res.errors {
                        println!("  ! {}", e);
                    }
                }
            }
        }
        Commands::Archive { path, limit, json } => {
            let rep = archives::inspect_archive(&PathBuf::from(&path), limit)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("Archive: {} ({})", rep.path, rep.format);
                println!("Entries: {} | Uncompressed: {} | Media: {} | Docs: {}", rep.total_entries, rep.total_uncompressed_human, rep.media_entries, rep.doc_entries);
                println!("Recommendation: {}", rep.recommendation);
                for e in rep.entries.iter().take(25) {
                    println!("  {:>10}  {}", format_bytes(e.uncompressed_bytes), e.name);
                }
            }
        }
        Commands::Backup { source, dest, flat, recycle_source, apply, json } => {
            let rep = backup::run_backup(&paths, &PathBuf::from(&source), &PathBuf::from(&dest), !flat, recycle_source, !apply, 0)?;
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!(
                    "Backup ({}): {} files | {} | Verified: {} | Errors: {}",
                    if rep.dry_run { "DRY RUN" } else { "VERIFIED" },
                    rep.total_files,
                    rep.total_human,
                    rep.verified_files,
                    rep.error_files
                );
                if let Some(m) = rep.manifest_csv {
                    println!("Manifest CSV: {}", m);
                }
            }
        }
        Commands::Secrets { path, fail_on_hit, json } => {
            let rep = secrets::scan_secrets(&PathBuf::from(&path), 200);
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("Secret Scan: {} files scanned | {} findings | Blocked for GitHub: {}", rep.files_scanned, rep.findings_count, rep.blocked_for_github);
                for f in &rep.findings {
                    println!("  [{}] {}:{} ({}) {}", f.severity, f.path, f.line, f.rule, f.redacted_preview);
                }
            }
            if fail_on_hit && rep.blocked_for_github {
                std::process::exit(2);
            }
        }
        Commands::Vault { mode, input, output, passphrase } => match mode {
            VaultMode::Pack => {
                secrets::pack_file_vault(&PathBuf::from(&input), &PathBuf::from(&output), &passphrase)?;
                println!("Encrypted vault written: {}", output);
            }
            VaultMode::Unpack => {
                let dst = secrets::unpack_file_vault(&PathBuf::from(&input), &PathBuf::from(&output), &passphrase)?;
                println!("Decrypted file restored: {}", dst);
            }
        },
        Commands::GithubKit { source, out, owner, repo, public } => {
            let rep = github_kit::generate_kit(&PathBuf::from(&source), &PathBuf::from(&out), &owner, &repo, !public)?;
            println!("{}", serde_json::to_string_pretty(&rep)?);
        }
        Commands::ShellDoctor { json } => {
            let rep = shell_doctor::diagnose();
            if json {
                println!("{}", serde_json::to_string_pretty(&rep)?);
            } else {
                println!("AgarClean Shell Doctor ({})", rep.os);
                println!("Startups: {} | Disconnected Drives: {} | Zero-byte IconCache: {} | Issues: {}", rep.startups.len(), rep.disconnected_drives.len(), rep.icon_cache_zero_bytes, rep.issues.len());
                for i in &rep.issues {
                    println!("  [{}] {}: {} -> {}", i.severity, i.area, i.summary, i.fix_hint);
                }
            }
        }
        Commands::Models { provider, refresh, filter, json } => {
            let models = if refresh {
                providers::refresh_models(&paths, &provider).await?
            } else {
                providers::load_models_cache(&paths)
                    .by_provider
                    .get(&provider)
                    .cloned()
                    .unwrap_or_default()
            };
            let filtered: Vec<_> = if let Some(ref f) = filter {
                let lf = f.to_lowercase();
                models.into_iter().filter(|m| m.id.to_lowercase().contains(&lf) || m.name.to_lowercase().contains(&lf)).collect()
            } else {
                models
            };
            if json {
                println!("{}", serde_json::to_string_pretty(&filtered)?);
            } else if filtered.is_empty() {
                println!("No cached models for '{}'. Run with --refresh to fetch live models.", provider);
            } else {
                println!("{} models for '{}':", filtered.len(), provider);
                for m in filtered.iter().take(60) {
                    let ctx = m.context_length.map(|c| format!("{} ctx", c)).unwrap_or_default();
                    println!("  {:<46} {:<14} {}", m.id, ctx, m.name);
                }
            }
        }
        Commands::SetKey { provider, key } => {
            providers::set_api_key(&paths, &provider, &key)?;
            println!("Encrypted API key saved for provider '{}'.", provider);
        }
        Commands::Agent { prompt, provider, model, mode } => {
            let res = agent::run_agent(&paths, provider.as_deref(), model.as_deref(), &mode, &prompt, &[]).await?;
            println!("[{} / {} | mode={}]\n", res.provider_id, res.model, res.safety_mode);
            for tc in &res.tool_traces {
                println!("  [tool: {} -> {}]", tc.tool, tc.status);
            }
            println!("\n{}", res.reply);
        }
        Commands::Audit { limit, json } => {
            let events = audit::read_recent(&paths, limit);
            if json {
                println!("{}", serde_json::to_string_pretty(&events)?);
            } else {
                for e in events {
                    println!("[{}] {:<18} {:<6} {:>10}  {}", e.timestamp.format("%Y-%m-%d %H:%M"), e.action, e.status, format_bytes(e.bytes_affected), e.target);
                }
            }
        }
    }

    Ok(())
}

async fn start_gui(paths: AppPaths, port: u16, no_open: bool) -> anyhow::Result<()> {
    let token = uuid::Uuid::new_v4().to_string();
    let state = Arc::new(AppState {
        paths: paths.clone(),
        token: token.clone(),
    });

    let app = Router::new()
        .route("/", get(serve_index))
        .route("/styles.css", get(serve_css))
        .route("/app.js", get(serve_js))
        .route("/logo.svg", get(serve_logo))
        .route("/api/bootstrap", get(api_bootstrap))
        .route("/api/drives", get(api_drives))
        .route("/api/scan", post(api_scan))
        .route("/api/dupes", post(api_dupes))
        .route("/api/delete", post(api_delete))
        .route("/api/caches", get(api_caches))
        .route("/api/caches/clean", post(api_clean_caches))
        .route("/api/archive/inspect", post(api_inspect_archive))
        .route("/api/archive/extensionless", post(api_extensionless))
        .route("/api/backup", post(api_backup))
        .route("/api/secrets/scan", post(api_secrets_scan))
        .route("/api/vault/pack", post(api_vault_pack))
        .route("/api/vault/unpack", post(api_vault_unpack))
        .route("/api/github-kit", post(api_github_kit))
        .route("/api/shell-doctor", get(api_shell_doctor))
        .route("/api/shell-doctor/disconnect", post(api_disconnect_drive))
        .route("/api/providers", get(api_get_providers))
        .route("/api/providers/save", post(api_save_provider))
        .route("/api/providers/key", post(api_set_provider_key))
        .route("/api/providers/refresh-models", post(api_refresh_models))
        .route("/api/agent/chat", post(api_agent_chat))
        .route("/api/audit", get(api_audit))
        .with_state(state);

    let listener = TcpListener::bind(("127.0.0.1", port)).await?;
    let addr = listener.local_addr()?;
    let url = format!("http://127.0.0.1:{}/?token={}", addr.port(), token);

    println!("AgarClean Desktop UI running at {}", url);
    println!("Config & encrypted key store: {}", paths.home.display());
    println!("Press Ctrl+C to stop.");

    if !no_open {
        open_app_window(&url);
    }

    axum::serve(listener, app).await?;
    Ok(())
}

fn open_app_window(url: &str) {
    #[cfg(target_os = "windows")]
    {
        for browser in [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        ] {
            if std::path::Path::new(browser).exists() {
                if Command::new(browser).arg(format!("--app={}", url)).arg("--window-size=1320,860").spawn().is_ok() {
                    return;
                }
            }
        }
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

fn check_auth(headers: &HeaderMap, expected: &str) -> Result<(), Response> {
    let provided = headers
        .get("x-agarclean-token")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if provided != expected {
        return Err((StatusCode::UNAUTHORIZED, Json(json!({ "error": "Unauthorized local session token" }))).into_response());
    }
    Ok(())
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn serve_css() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], STYLES_CSS)
}

async fn serve_js() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/javascript; charset=utf-8")], APP_JS)
}

async fn serve_logo() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "image/svg+xml")], LOGO_SVG)
}

async fn api_bootstrap(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    let drives = scanner::list_drives();
    let caches = cleaner::discover_safe_caches();
    let cache_bytes: u64 = caches.iter().map(|c| c.bytes).sum();
    let (active_provider, provs) = providers::load_state(&st.paths);
    let audit_events = audit::read_recent(&st.paths, 15);
    let exe_path = std::env::current_exe()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|_| "agarclean".into());

    Json(json!({
        "version": env!("CARGO_PKG_VERSION"),
        "home": st.paths.home.to_string_lossy(),
        "exe_path": exe_path,
        "drives": drives,
        "reclaimable_cache_bytes": cache_bytes,
        "reclaimable_cache_human": format_bytes(cache_bytes),
        "active_provider": active_provider,
        "providers": provs,
        "audit_recent": audit_events
    }))
    .into_response()
}

async fn api_drives(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    Json(scanner::list_drives()).into_response()
}

#[derive(Deserialize)]
struct ScanReq { path: String, max_depth: Option<usize>, top: Option<usize> }
async fn api_scan(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<ScanReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    let path = PathBuf::from(req.path);
    if !path.exists() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": format!("Path not found: {}", path.display()) }))).into_response();
    }
    let top = req.top.unwrap_or(25).clamp(5, 200);
    let depth = req.max_depth;
    let res = tokio::task::spawn_blocking(move || scanner::scan_storage(&path, depth, top)).await;
    match res {
        Ok(rep) => Json(rep).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct DupesReq { paths: Vec<String>, min_mb: Option<u64>, max_groups: Option<usize> }
async fn api_dupes(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<DupesReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    let roots: Vec<PathBuf> = req.paths.into_iter().filter(|s| !s.trim().is_empty()).map(PathBuf::from).collect();
    if roots.is_empty() {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "Provide at least one folder or drive path." }))).into_response();
    }
    let min_b = req.min_mb.unwrap_or(1) * 1024 * 1024;
    let max_g = req.max_groups.unwrap_or(100);
    let res = tokio::task::spawn_blocking(move || duplicates::find_duplicates(&roots, min_b, max_g)).await;
    match res {
        Ok(rep) => Json(rep).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct DeleteReq { targets: Vec<String>, permanent: Option<bool>, dry_run: Option<bool> }
async fn api_delete(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<DeleteReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    let paths = st.paths.clone();
    let res = tokio::task::spawn_blocking(move || {
        duplicates::delete_paths(&paths, &req.targets, req.permanent.unwrap_or(false), req.dry_run.unwrap_or(true))
    }).await;
    match res {
        Ok(rep) => Json(rep).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_caches(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    let res = tokio::task::spawn_blocking(cleaner::discover_safe_caches).await;
    match res {
        Ok(c) => Json(c).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct CleanReq { target_ids: Vec<String>, dry_run: Option<bool> }
async fn api_clean_caches(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<CleanReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    let paths = st.paths.clone();
    let res = tokio::task::spawn_blocking(move || cleaner::clean_caches(&paths, &req.target_ids, req.dry_run.unwrap_or(true))).await;
    match res {
        Ok(c) => Json(c).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct PathReq { path: String }
async fn api_inspect_archive(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<PathReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    let res = tokio::task::spawn_blocking(move || archives::inspect_archive(&PathBuf::from(req.path), 120)).await;
    match res {
        Ok(Ok(rep)) => Json(rep).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_extensionless(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<PathReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    let res = tokio::task::spawn_blocking(move || archives::detect_extensionless_files(&PathBuf::from(req.path), 200)).await;
    match res {
        Ok(list) => Json(list).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct BackupReq { source: String, dest: String, organize: Option<bool>, recycle_source: Option<bool>, dry_run: Option<bool> }
async fn api_backup(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<BackupReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    let paths = st.paths.clone();
    let res = tokio::task::spawn_blocking(move || {
        backup::run_backup(
            &paths,
            &PathBuf::from(req.source),
            &PathBuf::from(req.dest),
            req.organize.unwrap_or(true),
            req.recycle_source.unwrap_or(false),
            req.dry_run.unwrap_or(true),
            2000,
        )
    }).await;
    match res {
        Ok(Ok(rep)) => Json(rep).into_response(),
        Ok(Err(e)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_secrets_scan(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<PathReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    let res = tokio::task::spawn_blocking(move || secrets::scan_secrets(&PathBuf::from(req.path), 150)).await;
    match res {
        Ok(rep) => Json(rep).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct VaultReq { input: String, output: String, passphrase: String }
async fn api_vault_pack(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<VaultReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    match secrets::pack_file_vault(&PathBuf::from(&req.input), &PathBuf::from(&req.output), &req.passphrase) {
        Ok(_) => Json(json!({ "ok": true, "output": req.output })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_vault_unpack(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<VaultReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    match secrets::unpack_file_vault(&PathBuf::from(&req.input), &PathBuf::from(&req.output), &req.passphrase) {
        Ok(dst) => Json(json!({ "ok": true, "restored": dst })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct GhKitReq { source: String, out: String, owner: String, repo: String, private: Option<bool> }
async fn api_github_kit(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<GhKitReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    match github_kit::generate_kit(&PathBuf::from(req.source), &PathBuf::from(req.out), &req.owner, &req.repo, req.private.unwrap_or(true)) {
        Ok(rep) => Json(rep).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_shell_doctor(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    let res = tokio::task::spawn_blocking(shell_doctor::diagnose).await;
    match res {
        Ok(rep) => Json(rep).into_response(),
        Err(e) => (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct DriveReq { drive: String }
async fn api_disconnect_drive(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<DriveReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    match shell_doctor::disconnect_network_drive(&req.drive) {
        Ok(msg) => Json(json!({ "ok": true, "message": msg })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_get_providers(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    let (active, list) = providers::load_state(&st.paths);
    let cache = providers::load_models_cache(&st.paths);
    Json(json!({
        "active_provider": active,
        "providers": list,
        "models_cache": cache
    })).into_response()
}

#[derive(Deserialize, Serialize)]
struct SaveProviderReq {
    active_provider: String,
    providers: Vec<ProviderConfig>,
}
async fn api_save_provider(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<SaveProviderReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    if let Err(e) = providers::save_state(&st.paths, &req.active_provider, &req.providers) {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e.to_string() }))).into_response();
    }
    let (active, list) = providers::load_state(&st.paths);
    Json(json!({ "ok": true, "active_provider": active, "providers": list })).into_response()
}

#[derive(Deserialize)]
struct KeyReq { provider_id: String, api_key: String }
async fn api_set_provider_key(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<KeyReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    match providers::set_api_key(&st.paths, &req.provider_id, &req.api_key) {
        Ok(_) => {
            let (active, list) = providers::load_state(&st.paths);
            Json(json!({ "ok": true, "active_provider": active, "providers": list })).into_response()
        }
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct RefreshReq { provider_id: String }
async fn api_refresh_models(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<RefreshReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    match providers::refresh_models(&st.paths, &req.provider_id).await {
        Ok(models) => Json(json!({ "ok": true, "provider_id": req.provider_id, "count": models.len(), "models": models })).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

#[derive(Deserialize)]
struct ChatReq {
    provider_id: Option<String>,
    model: Option<String>,
    safety_mode: Option<String>,
    prompt: String,
    history: Option<Vec<AgentMessage>>,
}
async fn api_agent_chat(State(st): State<Arc<AppState>>, headers: HeaderMap, Json(req): Json<ChatReq>) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    match agent::run_agent(
        &st.paths,
        req.provider_id.as_deref(),
        req.model.as_deref(),
        req.safety_mode.as_deref().unwrap_or("approve"),
        &req.prompt,
        req.history.as_deref().unwrap_or(&[]),
    ).await {
        Ok(reply) => Json(reply).into_response(),
        Err(e) => (StatusCode::BAD_REQUEST, Json(json!({ "error": e.to_string() }))).into_response(),
    }
}

async fn api_audit(State(st): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    if let Err(r) = check_auth(&headers, &st.token) { return r; }
    Json(audit::read_recent(&st.paths, 100)).into_response()
}
