<p align="center">
  <img src="assets/logo-banner.svg" alt="AgarClean banner" width="560">
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-10B981.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/rust-2021_edition-0E141B.svg" alt="Rust 2021">
  <img src="https://img.shields.io/badge/MCP-stdio_JSON--RPC_2.0-10B981.svg" alt="MCP Ready">
</p>

AgarClean is a fast Rust storage purifier built around zero-trust verification: never guess duplicates by filename, never leak API keys in plaintext, never delete a backup source before matching SHA-256, and let both humans (Desktop UI / CLI) and AI agents (MCP / Multi-Provider Agent) operate on real measured disk state.

## What AgarClean Includes

- **Desktop Studio UI (`agarclean` / `agarclean gui`)**: Single-binary local webview app with dark and light themes, live drive telemetry, storage category breakdown, duplicate review queue, safe cache cleaner, backup verifier, secret scanner, AES-256-GCM vault, AI agent chat, live provider model switcher, and Shell Doctor.
- **Zero-Trust 3-Stage Duplicate Finder**: Groups by exact byte size, hashes first + last 64 KB with BLAKE3 in parallel (`rayon`), and verifies full SHA-256 before flagging any duplicate. Ranks keepers toward organized backup directories and defaults to Recycle Bin deletion.
- **SHA-256 Verified Backup & Organizer**: Auto-classifies files into `PHOTO_VIDEO_PACK_BACKUPS`, `DOCS_PDF_PACK_BACKUPS`, `APKS_EXE_INSTALLERS`, `PRE_FORMAT_SAFE_BACKUP`, and `MISC_ARCHIVE_BACKUP`. Copies, verifies destination SHA-256, writes `BACKUP_MANIFEST.csv`, and only optionally recycles the source after a matching hash.
- **Archive Inspector & Magic-Byte Recovery**: Inspects `.zip` (native Rust) and `.7z` (via `7z` CLI if installed) archives and identifies extensionless media/PDF files (`.jpg`, `.png`, `.webp`, `.gif`, `.mp4`, `.pdf`, `.zip`, `.7z`) by header bytes.
- **Secret Scanner & AES-256-GCM Vault**: Scans repos for API keys, tokens, and private keys before GitHub pushes (with redacted previews only) and encrypts sensitive files into `.agvault` envelopes using AES-256-GCM with PBKDF2-HMAC-SHA256 (120,000 iterations).
- **Selective GitHub Backup Kit Generator**: Creates `manifest.json`, `RESTORE_SELECTIVE.bat`, and secret-gated `PUSH_SAFE.ps1`.
- **Windows Shell Doctor**: Checks HKCU Run startups, Startup folder scripts, disconnected mapped drives (with one-click disconnect), Icon Cache health (zero-byte `iconcache*.db` and `IconCacheToDelete`), and `HKCU\Software\Classes` Explorer/dialog overrides.
- **Multi-Provider AI Agent with Live Model Refresh**: Built-in support for **OpenRouter**, **OpenAI**, **Anthropic**, **Google Gemini**, **Groq**, **DeepSeek**, **Together AI**, **Mistral**, **Ollama (Local)**, **LM Studio (Local)**, and **Custom OpenAI-Compatible** endpoints. API keys are encrypted locally in `keys.enc.json` (AES-256-GCM) and never echoed back to the UI. Click **Refresh Models** to query live `/models` endpoints and pick any model.
- **Built-in MCP Server (`agarclean mcp`)**: Standards-compliant stdio JSON-RPC 2.0 server exposing AgarClean tools to OpenCode, Claude Code, Antigravity, and Cursor.
- **Append-Only Audit Logs**: Every backup, recycle, and clean event writes structured JSONL + CSV records.

## Quick Start

### Build from Source

```bash
git clone https://github.com/Aaditya-Shah/agarclean.git
cd agarclean
cargo build --release --bin agarclean
```

The single compiled binary lives at `target/release/agarclean` (`target\release\agarclean.exe` on Windows).

### Launch Desktop UI

```bash
agarclean
# or specify port / skip browser launch
agarclean gui --port 7788 --no-open
```

Config, encrypted API key store, model cache, and audit logs live under `AGARCLEAN_HOME` (if set) or the OS config directory. On Windows, if `F:\Mini_C_Drive\Program Files\OpenCode` exists, AgarClean stores its state there automatically to keep the OS drive clean.

### CLI Usage

```bash
agarclean drives
agarclean scan --path D:\ --top 20
agarclean dupes --path D:\Photos --min-mb 2
agarclean clean                         # dry-run preview
agarclean clean --apply                 # clean safe rebuildable caches
agarclean archive --path backup.zip
agarclean backup --source D:\Docs --dest F:\BACKUP --apply
agarclean secrets --path .\my-repo --fail-on-hit
agarclean vault pack -i .env -o env.agvault --passphrase "your-passphrase"
agarclean vault unpack -i env.agvault -o .\restored --passphrase "your-passphrase"
agarclean github-kit --source .\my-app --out F:\KITS\my-app --owner Aaditya-Shah --repo my-app
agarclean shell-doctor
agarclean set-key --provider openrouter --key sk-or-v1-...
agarclean models --provider openrouter --refresh --filter claude
agarclean agent "Audit my drives and safe caches" --provider openrouter --mode approve
agarclean audit --limit 25
```

Pass `--json` to most commands for machine-readable output.

### MCP Server Setup

Add AgarClean to OpenCode, Claude Code, Antigravity, or Cursor MCP configuration:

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

Exposed MCP tools: `list_drives`, `scan_storage`, `find_duplicates`, `list_safe_caches`, `clean_safe_caches`, `scan_secrets`, `inspect_archive`, `shell_doctor`, `plan_backup`, and `recent_audit_logs`.

## Safety Model

1. **Dry-run by default** on cleanup, backup, and agent actions.
2. **Protected path guard** blocks deleting OS directories and backup folders (`MASTER_BACKUPS`, `FINAL_PRE_FORMAT_SAFE_BACKUP`, `* - Copy`).
3. **Recycle Bin first** for duplicate and empty-folder removal.
4. **Full SHA-256 verification** required before marking duplicates or recycling verified backup sources.
5. **Localhost + per-session token** on the embedded UI server (`127.0.0.1` only, `x-agarclean-token` required on every `/api/*` request).

## License

[MIT](LICENSE)
