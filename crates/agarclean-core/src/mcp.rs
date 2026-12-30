use crate::agent;
use crate::AppPaths;
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};

fn mcp_tools_list() -> Value {
    json!([
        {
            "name": "discover_folders",
            "description": "Self-discover user folders (Desktop, Downloads, Documents, Pictures, Videos, Music), drives, and project roots automatically.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "auto_compress",
            "description": "Smart auto-zipper choosing optimal format (.7z or .zip), level, and safe output path automatically.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "recycle_original": { "type": "boolean" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "list_drives",
            "description": "List all local drives with total, used, and available space.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "scan_storage",
            "description": "Scan a drive or folder and return categories, top folders, largest files, and empty directories.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "max_depth": { "type": "integer" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "find_duplicates",
            "description": "Zero-trust 3-stage duplicate finder (size -> partial BLAKE3 -> full SHA-256).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "min_mb": { "type": "integer" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "list_safe_caches",
            "description": "List safe rebuildable caches (browser, npm, bun, cargo, pip, uv, temp, crash dumps) and sizes.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "clean_safe_caches",
            "description": "Clean safe caches. Defaults to dry_run=true for safety.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "target_ids": { "type": "array", "items": { "type": "string" } },
                    "dry_run": { "type": "boolean" }
                }
            }
        },
        {
            "name": "scan_secrets",
            "description": "Scan files or directories for leaked API keys, tokens, and private keys.",
            "inputSchema": {
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }
        },
        {
            "name": "inspect_archive",
            "description": "Inspect .zip or .7z archive contents and suggest move-zipped vs extract.",
            "inputSchema": {
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"]
            }
        },
        {
            "name": "shell_doctor",
            "description": "Audit Windows startup entries, disconnected mapped drives, icon cache health, and shell hijacks.",
            "inputSchema": { "type": "object", "properties": {} }
        },
        {
            "name": "plan_backup",
            "description": "Dry-run plan for organized SHA-256 verified backup.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "source": { "type": "string" },
                    "destination": { "type": "string" }
                },
                "required": ["source", "destination"]
            }
        },
        {
            "name": "disk_map",
            "description": "Build a hierarchical Ubuntu Baobab-style folder size map for a drive or directory.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "path": { "type": "string" },
                    "max_depth": { "type": "integer" }
                },
                "required": ["path"]
            }
        },
        {
            "name": "compress_path",
            "description": "Compress a file or folder into .zip or .7z (returns approval prompt unless yolo mode).",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "input": { "type": "string" },
                    "output": { "type": "string" },
                    "format": { "type": "string" },
                    "level": { "type": "integer" }
                },
                "required": ["input", "output"]
            }
        },
        {
            "name": "run_system_command",
            "description": "Execute a safe read-only system command (medium/high risk commands require explicit user confirmation).",
            "inputSchema": {
                "type": "object",
                "properties": { "command": { "type": "string" } },
                "required": ["command"]
            }
        },
        {
            "name": "recent_audit_logs",
            "description": "Return recent AgarClean JSONL/CSV audit events.",
            "inputSchema": { "type": "object", "properties": {} }
        }
    ])
}

/// Runs a standards-compliant stdio JSON-RPC 2.0 MCP server.
/// Works directly with OpenCode, Claude Code, Antigravity, and Cursor.
pub fn run_stdio_server(paths: &AppPaths) -> anyhow::Result<()> {
    let stdin = io::stdin();
    let mut stdout = io::stdout();

    for line in stdin.lock().lines() {
        let Ok(raw) = line else { break };
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let req: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|v| v.as_str()).unwrap_or("");
        let params = req.get("params").cloned().unwrap_or(json!({}));

        let resp_opt = match method {
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "agarclean",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            })),
            "notifications/initialized" => None,
            "ping" => Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": { "tools": mcp_tools_list() }
            })),
            "tools/call" => {
                let tname = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
                let args = params.get("arguments").cloned().unwrap_or(json!({}));
                let (status, payload) = agent::execute_tool(paths, tname, &args, "approve");
                let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".into());
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{ "type": "text", "text": text }],
                        "isError": status != "ok"
                    }
                }))
            }
            _ => {
                if id.is_some() {
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32601, "message": format!("Method not found: {}", method) }
                    }))
                } else {
                    None
                }
            }
        };

        if let Some(resp) = resp_opt {
            writeln!(stdout, "{}", serde_json::to_string(&resp)?)?;
            stdout.flush()?;
        }
    }
    Ok(())
}
