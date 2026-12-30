<p align="center">
  <img src="assets/logo-banner.svg" alt="AgarClean banner" width="560">
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10B981.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/rust-2021_edition-0E141B.svg" alt="Rust 2021">
  <img src="https://img.shields.io/badge/version-v0.3.0-10B981.svg" alt="Version v0.3.0">
  <img src="https://img.shields.io/badge/MCP-stdio_JSON--RPC_2.0-10B981.svg" alt="MCP Ready">
</p>

AgarClean is a fast Rust storage purifier built around zero-trust verification: never guess duplicates by filename, never leak API keys in plaintext, never delete a backup source before matching SHA-256, and let both humans (Desktop Studio / CLI) and AI agents (MCP / Multi-Provider Agent) operate on real measured disk state.

## Screenshots

### Overview (Dark & Light Themes)
Unified storage pool hero bar, symmetrical radial utilization gauges across all connected drives, live privilege status, and append-only audit trail.

<p align="center">
  <img src="assets/screenshots/overview-dark.png" alt="AgarClean Overview Dark Mode" width="49%">
  <img src="assets/screenshots/overview-light.png" alt="AgarClean Overview Light Mode" width="49%">
</p>

### Interactive Disk Map (Ubuntu Baobab-Style Sunburst & Treemap)
Concentric multi-level SVG sunburst ring and treemap toggle with live hover telemetry, click-to-zoom breadcrumbs, and quick folder actions (`Zoom In`, `Open`, `Compress`, `Recycle`).

<p align="center">
  <img src="assets/screenshots/disk-map-sunburst.png" alt="AgarClean Sunburst Disk Map" width="49%">
  <img src="assets/screenshots/disk-map-treemap.png" alt="AgarClean Treemap Disk Map" width="49%">
</p>

### Rich Markdown AI Agent Chat & System Commands Console
Left: XSS-safe rendered GFM tables, headings, inline code chips, fenced code blocks, and collapsible Rust tool-call traces *(example preview layout shown)*. Right: 12 curated maintenance command cards with risk badges (`low`, `medium · Admin`, `high`), one-click **Request Admin (UAC)**, and custom command runner.

<p align="center">
  <img src="assets/screenshots/ai-agent-chat.png" alt="AgarClean AI Agent Markdown Chat" width="49%">
  <img src="assets/screenshots/commands-mcp.png" alt="AgarClean System Commands Console" width="49%">
</p>

## What AgarClean Includes

- **Auto Pilot & Self-Discovery (`discover` / `/api/autopilot`)**: Automatically finds `Desktop`, `Downloads`, `Documents`, `Pictures`, `Videos`, `Music`, drives, project roots, safe caches, shell issues, and compressible folders in one click — no manual path pasting required.
- **Drag & Drop + Native OS Browse Picker**: Drop any file or folder anywhere on the AgarClean window to automatically locate it and open a 1-click action menu (`Auto Zip`, `Disk Map`, `Find Duplicates`, `Scan for Secrets`, `Inspect Archive`, `Ask AI Agent`), or click `Browse` next to path inputs.
- **Smart Auto-Zipper (`auto-zip`)**: Auto-picks the best format (`.7z` LZMA2 if 7-Zip is available, otherwise native Rust `.zip`), skips wasting CPU on already-compressed media, writes timestamped archives, verifies SHA-256, and optionally recycles originals after verification.
- **Desktop Studio UI (`agarclean` / `agarclean gui`)**: Single-binary embedded `axum` local app with layered obsidian dark mode and full light mode parity, radial drive gauges, interactive Baobab-style Disk Map, Compression studio, Markdown AI chat, and zero external CDN dependencies.
- **Ubuntu Baobab-Style Disk Map (`disk-map`)**: Fast hierarchical folder size mapper rendered as a colorful multi-ring sunburst or treemap with breadcrumbs and synced folder actions.
- **Zero-Trust 3-Stage Duplicate Finder (`dupes`)**: Exact byte size, parallel 64 KB BLAKE3 partial hash (`rayon`), and full SHA-256 verification before flagging any duplicate. Smart keeper ranking, Recycle Bin deletion by default, protected-path guard.
- **Compression & Extraction Studio (`compress` / `extract`)**: Native Rust `.zip` and 7-Zip LZMA2 `.7z` (with optional AES-256 header encryption), level slider `0-9`, live savings percentage, and SHA-256 verification.
- **SHA-256 Verified Backup & Pack Organizer (`backup`)**: Auto-sorts into `PHOTO_VIDEO_PACK_BACKUPS`, `DOCS_PDF_PACK_BACKUPS`, `APKS_EXE_INSTALLERS`, `PRE_FORMAT_SAFE_BACKUP`, writes `BACKUP_MANIFEST.csv`, and only optionally recycles sources after a matching SHA-256.
- **Archive Inspector & Magic-Byte Recovery (`archive`)**: Inspects `.zip` / `.7z` archives and detects extensionless media/PDF files (`.jpg`, `.png`, `.webp`, `.gif`, `.mp4`, `.pdf`, `.zip`, `.7z`) by binary header bytes.
- **Secret Scanner & AES-256-GCM Vault (`secrets` / `vault`)**: Pre-push GitHub secret scanner with redacted previews and pure-Rust `.agvault` encryption/decryption (PBKDF2-HMAC-SHA256, 120,000 iterations).
- **Selective GitHub Backup Kit Generator (`github-kit`)**: Generates `manifest.json`, `RESTORE_SELECTIVE.bat`, and secret-gated `PUSH_SAFE.ps1`.
- **Admin Elevation + `--yolo` Aggressive Mode + Safe Confirmations (`elevate` / `cmd`)**: One-click Windows UAC elevation, 12 curated maintenance command presets, custom command runner, and explicit confirmation modals before medium/high-risk changes.
- **Windows Shell Doctor (`shell-doctor`)**: Checks HKCU Run startups, Startup folder scripts, disconnected mapped drives (with one-click disconnect), Icon Cache health, and `HKCU\Software\Classes` Explorer/dialog overrides.
- **11 AI Providers + Live Model Refresh + Encrypted Key Store**: OpenRouter, OpenAI, Anthropic, Google Gemini, Groq, DeepSeek, Together AI, Mistral, Ollama (Local), LM Studio (Local), and Custom OpenAI-Compatible. API keys are encrypted locally in `keys.enc.json` (AES-256-GCM). Click **Refresh Models** to query live `/models` endpoints.
- **Built-in MCP Server (`agarclean mcp`)**: Standards-compliant stdio JSON-RPC 2.0 server exposing AgarClean tools to OpenCode, Claude Code, Antigravity, and Cursor.

## Quick Start

### Download Prebuilt Windows Binary

Grab `agarclean-windows-x86_64.exe` and `SHA256SUMS.txt` from the [Latest Release](https://github.com/Aaditya-Shah/agarclean/releases/latest).

### Build from Source

```bash
git clone https://github.com/Aaditya-Shah/agarclean.git
cd agarclean
cargo build --release --bin agarclean
```

### Launch Desktop UI

```bash
agarclean
# or custom port / headless server mode
agarclean gui --port 7788 --no-open
```

Config, encrypted API key store, model cache, and audit logs live under `AGARCLEAN_HOME` (if set) or the OS config directory. On Windows, if `F:\Mini_C_Drive\Program Files\OpenCode` exists, AgarClean stores its state there automatically to keep the OS drive clean.

### CLI Usage

```bash
agarclean drives
agarclean disk-map --path E:\ --max-depth 3
agarclean scan --path D:\ --top 20
agarclean dupes --path D:\Photos --min-mb 2
agarclean clean                                          # dry-run preview
agarclean clean --apply                                  # clean safe caches
agarclean compress -i D:\Notes -o Notes.zip --format zip -l 6
agarclean compress -i D:\Keys -o Keys.7z --format 7z --passphrase "..."
agarclean extract -i Notes.zip -d D:\Restored
agarclean archive --path backup.zip
agarclean backup --source D:\Docs --dest F:\BACKUP --apply
agarclean secrets --path .\my-repo --fail-on-hit
agarclean vault pack -i .env -o env.agvault --passphrase "your-passphrase"
agarclean vault unpack -i env.agvault -o .\restored --passphrase "your-passphrase"
agarclean github-kit --source .\my-app --out F:\KITS\my-app --owner Aaditya-Shah --repo my-app
agarclean elevate --yolo
agarclean cmd "ipconfig /flushdns" --confirm
agarclean shell-doctor
agarclean set-key --provider openrouter --key sk-or-v1-...
agarclean models --provider openrouter --refresh --filter claude
agarclean agent "Audit my drives and safe caches" --provider openrouter --mode approve
agarclean audit --limit 25
```

Pass `--json` to most commands for machine-readable output.

### MCP Server Setup

```json
{
  "mcpServers": {
    "agarclean": {
      "command": "agarclean",
      "args": ["mcp"]
    }
  }
}
```

Exposed MCP tools: `list_drives`, `disk_map`, `scan_storage`, `find_duplicates`, `list_safe_caches`, `clean_safe_caches`, `compress_path`, `scan_secrets`, `inspect_archive`, `shell_doctor`, `run_system_command`, `plan_backup`, and `recent_audit_logs`.

## Safety Model

1. **Dry-run by default** on cleanup, backup, and agent actions.
2. **Protected path guard** blocks deleting OS directories and backup folders (`MASTER_BACKUPS`, `FINAL_PRE_FORMAT_SAFE_BACKUP`, `* - Copy`).
3. **Recycle Bin first** for duplicate, folder, and empty-directory removal.
4. **Full SHA-256 verification** required before marking duplicates or recycling verified backup sources.
5. **Localhost + per-session token** on the embedded UI server (`127.0.0.1` only, `x-agarclean-token` required on every `/api/*` request).

## License

[MIT](LICENSE)
