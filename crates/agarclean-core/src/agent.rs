use crate::archives;
use crate::audit;
use crate::backup;
use crate::cleaner;
use crate::compression;
use crate::duplicates;
use crate::providers::{self, ProviderConfig};
use crate::scanner;
use crate::secrets;
use crate::shell_doctor;
use crate::system_cmds;
use crate::AppPaths;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentMessage {
    pub role: String, // "user" | "assistant"
    pub content: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToolCallTrace {
    pub tool: String,
    pub args: Value,
    pub status: String,
    pub summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentReply {
    pub provider_id: String,
    pub model: String,
    pub safety_mode: String,
    pub reply: String,
    pub tool_traces: Vec<ToolCallTrace>,
}

const SYSTEM_PROMPT: &str = r#"You are AgarClean, an autonomous Rust storage purifier, auto-compressor, and backup verification assistant.
You MUST be proactive and do the research yourself instead of asking the user to copy-paste paths:
1. When the user mentions "my files", "downloads", "projects", "drives", or asks what to clean/zip/backup, immediately call `discover_folders` and/or `list_drives` + `list_safe_caches` yourself.
2. Prefer real tool calls over guessing. Always report exact measured numbers from tool output in clean Markdown tables.
3. For auto-compression requests ("zip this", "auto compress"), call `auto_compress` which smart-picks optimal format (.7z or .zip), level, and timestamped output path automatically.
4. Never suggest deleting backup folders, OS directories, or unverified files.
5. Keep responses crisp, structured, and easy for non-technical users to act on."#;

pub fn openai_tool_specs() -> Value {
    json!([
        {
            "type": "function",
            "function": {
                "name": "discover_folders",
                "description": "Self-discover user folders (Desktop, Downloads, Documents, Pictures, Videos, Music), drives, and project roots automatically without asking the user for paths.",
                "parameters": { "type": "object", "properties": {} }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "auto_compress",
                "description": "Smart auto-zipper: automatically chooses optimal format (.7z or .zip), level, and safe timestamped output path. Executes automatically in safe_auto or yolo mode.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "File or folder path to auto-compress" },
                        "recycle_original": { "type": "boolean", "description": "Optional: recycle original after verified archive" }
                    },
                    "required": ["path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "list_drives",
                "description": "List all local drives with total, used, and free bytes.",
                "parameters": { "type": "object", "properties": {} }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "scan_storage",
                "description": "Scan a directory or drive and return category breakdown, top folders, largest files, and empty directories.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Directory or drive path to scan" },
                        "max_depth": { "type": "integer", "description": "Optional max traversal depth" }
                    },
                    "required": ["path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "find_duplicates",
                "description": "Run zero-trust 3-stage duplicate finder (size -> BLAKE3 -> SHA-256).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "min_mb": { "type": "integer", "description": "Minimum file size in MB (default 1)" }
                    },
                    "required": ["path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "list_safe_caches",
                "description": "Discover safe rebuildable caches (browser, npm, bun, cargo, pip, uv, temp, crash dumps) and their byte sizes.",
                "parameters": { "type": "object", "properties": {} }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "clean_safe_caches",
                "description": "Clean safe caches. Defaults to dry_run=true unless safety_mode is safe_auto.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "target_ids": { "type": "array", "items": { "type": "string" } },
                        "dry_run": { "type": "boolean" }
                    }
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "scan_secrets",
                "description": "Scan a folder for leaked API keys, tokens, or private keys before uploading to GitHub.",
                "parameters": {
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "inspect_archive",
                "description": "Inspect contents of a .zip or .7z archive and recommend whether to move zipped or extract.",
                "parameters": {
                    "type": "object",
                    "properties": { "path": { "type": "string" } },
                    "required": ["path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "shell_doctor",
                "description": "Diagnose Windows startup entries, disconnected network drives, icon cache health, and shell overrides.",
                "parameters": { "type": "object", "properties": {} }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "plan_backup",
                "description": "Plan an organized SHA-256 verified backup (dry-run only from agent).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "source": { "type": "string" },
                        "destination": { "type": "string" }
                    },
                    "required": ["source", "destination"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "disk_map",
                "description": "Build a hierarchical Ubuntu Baobab-style folder size map for a path or drive.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string" },
                        "max_depth": { "type": "integer", "description": "1-4, default 2" }
                    },
                    "required": ["path"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "compress_path",
                "description": "Compress a file or folder to .zip or .7z (only executes when safety_mode is yolo; otherwise plans safely).",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "input": { "type": "string" },
                        "output": { "type": "string" },
                        "format": { "type": "string", "description": "zip or 7z" },
                        "level": { "type": "integer", "description": "0-9" }
                    },
                    "required": ["input", "output"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "run_system_command",
                "description": "Run a read-only or maintenance shell command. Destructive commands always require user confirmation.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "command": { "type": "string" }
                    },
                    "required": ["command"]
                }
            }
        },
        {
            "type": "function",
            "function": {
                "name": "recent_audit_logs",
                "description": "Return recent AgarClean audit events.",
                "parameters": { "type": "object", "properties": {} }
            }
        }
    ])
}

pub fn execute_tool(paths: &AppPaths, name: &str, args: &Value, safety_mode: &str) -> (String, Value) {
    match name {
        "discover_folders" => {
            let t = scanner::discover_smart_targets();
            ("ok".into(), serde_json::to_value(t).unwrap_or(json!([])))
        }
        "auto_compress" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            let rec = args.get("recycle_original").and_then(|v| v.as_bool()).unwrap_or(false);
            if safety_mode != "yolo" && safety_mode != "safe_auto" {
                return (
                    "needs_approval".into(),
                    json!({ "status": "requires_user_approval", "action": "auto_compress", "path": p, "recycle_original": rec }),
                );
            }
            // Never auto-recycle originals unless explicitly yolo mode
            let safe_rec = rec && safety_mode == "yolo";
            match compression::auto_compress_smart(paths, &PathBuf::from(p), None, safe_rec) {
                Ok((res, did_recycle)) => ("ok".into(), json!({ "result": res, "recycled_original": did_recycle })),
                Err(e) => ("error".into(), json!({ "error": e.to_string() })),
            }
        }
        "list_drives" => {
            let d = scanner::list_drives();
            ("ok".into(), serde_json::to_value(d).unwrap_or(json!([])))
        }
        "scan_storage" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let depth = args.get("max_depth").and_then(|v| v.as_u64()).map(|n| n as usize);
            let rep = scanner::scan_storage(&PathBuf::from(p), depth, 15);
            ("ok".into(), serde_json::to_value(rep).unwrap_or(json!({})))
        }
        "find_duplicates" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let min_mb = args.get("min_mb").and_then(|v| v.as_u64()).unwrap_or(1);
            let rep = duplicates::find_duplicates(&[PathBuf::from(p)], min_mb * 1024 * 1024, 25);
            ("ok".into(), serde_json::to_value(rep).unwrap_or(json!({})))
        }
        "list_safe_caches" => {
            let c = cleaner::discover_safe_caches();
            ("ok".into(), serde_json::to_value(c).unwrap_or(json!([])))
        }
        "clean_safe_caches" => {
            let ids: Vec<String> = args
                .get("target_ids")
                .and_then(|v| v.as_array())
                .map(|arr| arr.iter().filter_map(|i| i.as_str().map(String::from)).collect())
                .unwrap_or_default();
            let req_dry = args.get("dry_run").and_then(|v| v.as_bool()).unwrap_or(true);
            let effective_dry = if safety_mode == "safe_auto" || safety_mode == "yolo" {
                req_dry
            } else {
                true
            };
            let res = cleaner::clean_caches(paths, &ids, effective_dry);
            ("ok".into(), serde_json::to_value(res).unwrap_or(json!({})))
        }
        "disk_map" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let depth = args.get("max_depth").and_then(|v| v.as_u64()).unwrap_or(2) as usize;
            let tree = scanner::build_disk_map(&PathBuf::from(p), depth, 12);
            ("ok".into(), serde_json::to_value(tree).unwrap_or(json!({})))
        }
        "compress_path" => {
            let inp = args.get("input").and_then(|v| v.as_str()).unwrap_or("");
            let out = args.get("output").and_then(|v| v.as_str()).unwrap_or("");
            let fmt = args.get("format").and_then(|v| v.as_str()).unwrap_or("zip");
            let lvl = args.get("level").and_then(|v| v.as_u64()).unwrap_or(6) as u8;
            if safety_mode != "yolo" {
                return (
                    "needs_approval".into(),
                    json!({ "status": "requires_user_approval", "action": "compress_path", "input": inp, "output": out, "format": fmt, "level": lvl }),
                );
            }
            match compression::compress_path(paths, &PathBuf::from(inp), &PathBuf::from(out), fmt, lvl, None) {
                Ok(r) => ("ok".into(), serde_json::to_value(r).unwrap_or(json!({}))),
                Err(e) => ("error".into(), json!({ "error": e.to_string() })),
            }
        }
        "run_system_command" => {
            let cmd = args.get("command").and_then(|v| v.as_str()).unwrap_or("");
            let risk = system_cmds::classify_command_risk(cmd);
            if risk == "high" || (risk == "medium" && safety_mode != "yolo") {
                return (
                    "needs_approval".into(),
                    json!({ "status": "requires_user_confirmation", "risk": risk, "command": cmd, "message": "Use the System Commands tab to confirm and execute this command safely." }),
                );
            }
            match system_cmds::run_command(paths, cmd, safety_mode == "yolo") {
                Ok(r) => ("ok".into(), serde_json::to_value(r).unwrap_or(json!({}))),
                Err(e) => ("error".into(), json!({ "error": e.to_string() })),
            }
        }
        "scan_secrets" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or(".");
            let rep = secrets::scan_secrets(&PathBuf::from(p), 30);
            ("ok".into(), serde_json::to_value(rep).unwrap_or(json!({})))
        }
        "inspect_archive" => {
            let p = args.get("path").and_then(|v| v.as_str()).unwrap_or("");
            match archives::inspect_archive(&PathBuf::from(p), 40) {
                Ok(r) => ("ok".into(), serde_json::to_value(r).unwrap_or(json!({}))),
                Err(e) => ("error".into(), json!({ "error": e.to_string() })),
            }
        }
        "shell_doctor" => {
            let r = shell_doctor::diagnose();
            ("ok".into(), serde_json::to_value(r).unwrap_or(json!({})))
        }
        "plan_backup" => {
            let src = args.get("source").and_then(|v| v.as_str()).unwrap_or("");
            let dst = args.get("destination").and_then(|v| v.as_str()).unwrap_or("");
            match backup::run_backup(paths, &PathBuf::from(src), &PathBuf::from(dst), true, false, true, 100) {
                Ok(r) => ("ok".into(), serde_json::to_value(r).unwrap_or(json!({}))),
                Err(e) => ("error".into(), json!({ "error": e.to_string() })),
            }
        }
        "recent_audit_logs" => {
            let logs = audit::read_recent(paths, 25);
            ("ok".into(), serde_json::to_value(logs).unwrap_or(json!([])))
        }
        _ => ("error".into(), json!({ "error": format!("Unknown tool: {}", name) })),
    }
}

pub async fn run_agent(
    paths: &AppPaths,
    provider_id: Option<&str>,
    model_override: Option<&str>,
    safety_mode: &str,
    user_prompt: &str,
    history: &[AgentMessage],
) -> anyhow::Result<AgentReply> {
    let (active_id, list) = providers::load_state(paths);
    let pid = provider_id.unwrap_or(&active_id).to_string();
    let provider: ProviderConfig = list
        .into_iter()
        .find(|p| p.id == pid)
        .ok_or_else(|| anyhow::anyhow!("Unknown provider: {}", pid))?;

    let model = model_override
        .filter(|m| !m.trim().is_empty())
        .map(String::from)
        .unwrap_or_else(|| provider.selected_model.clone());
    if model.trim().is_empty() {
        anyhow::bail!("No model selected for {}. Refresh models and choose one first.", provider.name);
    }

    let api_key = providers::get_api_key(paths, &pid);
    if provider.requires_key && api_key.is_none() {
        anyhow::bail!("API key missing for {}. Add it in Providers & Keys first.", provider.name);
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()?;

    let mut traces = Vec::new();

    match provider.kind.as_str() {
        "anthropic" => {
            let key = api_key.unwrap_or_default();
            let mut msgs: Vec<Value> = history
                .iter()
                .map(|m| json!({ "role": m.role, "content": m.content }))
                .collect();
            msgs.push(json!({ "role": "user", "content": user_prompt }));
            let url = format!("{}/messages", provider.base_url.trim_end_matches('/'));
            let resp = client
                .post(&url)
                .header("x-api-key", key)
                .header("anthropic-version", "2023-06-01")
                .json(&json!({
                    "model": model,
                    "max_tokens": 1200,
                    "system": SYSTEM_PROMPT,
                    "messages": msgs
                }))
                .send()
                .await?;
            let status = resp.status();
            let body: Value = resp.json().await?;
            if !status.is_success() {
                anyhow::bail!("Anthropic HTTP {}: {}", status, body);
            }
            let text = body
                .get("content")
                .and_then(|c| c.as_array())
                .and_then(|arr| arr.first())
                .and_then(|item| item.get("text"))
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .to_string();
            Ok(AgentReply {
                provider_id: pid,
                model,
                safety_mode: safety_mode.into(),
                reply: text,
                tool_traces: traces,
            })
        }
        "gemini" => {
            let key = api_key.unwrap_or_default();
            let url = format!(
                "{}/models/{}:generateContent?key={}",
                provider.base_url.trim_end_matches('/'),
                model,
                key
            );
            let mut contents: Vec<Value> = history
                .iter()
                .map(|m| json!({ "role": if m.role == "assistant" { "model" } else { "user" }, "parts": [{ "text": m.content }] }))
                .collect();
            contents.push(json!({ "role": "user", "parts": [{ "text": user_prompt }] }));
            let resp = client
                .post(&url)
                .json(&json!({
                    "system_instruction": { "parts": [{ "text": SYSTEM_PROMPT }] },
                    "contents": contents
                }))
                .send()
                .await?;
            let status = resp.status();
            let body: Value = resp.json().await?;
            if !status.is_success() {
                anyhow::bail!("Gemini HTTP {}: {}", status, body);
            }
            let text = body
                .get("candidates")
                .and_then(|c| c.as_array())
                .and_then(|arr| arr.first())
                .and_then(|cand| cand.get("content"))
                .and_then(|ct| ct.get("parts"))
                .and_then(|p| p.as_array())
                .and_then(|arr| arr.first())
                .and_then(|item| item.get("text"))
                .and_then(|t| t.as_str())
                .unwrap_or("")
                .to_string();
            Ok(AgentReply {
                provider_id: pid,
                model,
                safety_mode: safety_mode.into(),
                reply: text,
                tool_traces: traces,
            })
        }
        "ollama" => {
            let url = format!("{}/api/chat", provider.base_url.trim_end_matches('/'));
            let mut msgs = vec![json!({ "role": "system", "content": SYSTEM_PROMPT })];
            for m in history {
                msgs.push(json!({ "role": m.role, "content": m.content }));
            }
            msgs.push(json!({ "role": "user", "content": user_prompt }));
            let resp = client
                .post(&url)
                .json(&json!({ "model": model, "messages": msgs, "stream": false }))
                .send()
                .await?;
            let status = resp.status();
            let body: Value = resp.json().await?;
            if !status.is_success() {
                anyhow::bail!("Ollama HTTP {}: {}", status, body);
            }
            let text = body
                .get("message")
                .and_then(|m| m.get("content"))
                .and_then(|c| c.as_str())
                .unwrap_or("")
                .to_string();
            Ok(AgentReply {
                provider_id: pid,
                model,
                safety_mode: safety_mode.into(),
                reply: text,
                tool_traces: traces,
            })
        }
        _ => {
            // OpenAI-compatible tool-calling loop (OpenRouter, OpenAI, Groq, DeepSeek, Together, Mistral, LM Studio, Custom)
            let url = format!("{}/chat/completions", provider.base_url.trim_end_matches('/'));
            let tools = openai_tool_specs();
            let mut msgs = vec![json!({ "role": "system", "content": SYSTEM_PROMPT })];
            for m in history {
                msgs.push(json!({ "role": m.role, "content": m.content }));
            }
            msgs.push(json!({ "role": "user", "content": user_prompt }));

            for _step in 0..5 {
                let mut req = client.post(&url).json(&json!({
                    "model": model,
                    "messages": msgs,
                    "tools": tools,
                    "tool_choice": "auto"
                }));
                if let Some(ref k) = api_key {
                    req = req.bearer_auth(k);
                }
                if pid == "openrouter" {
                    req = req
                        .header("HTTP-Referer", "https://github.com/Aaditya-Shah/agarclean")
                        .header("X-Title", "AgarClean");
                }
                let resp = req.send().await?;
                let status = resp.status();
                let body: Value = resp.json().await?;
                if !status.is_success() {
                    anyhow::bail!("{} HTTP {}: {}", provider.name, status, body);
                }

                let choice_msg = body
                    .get("choices")
                    .and_then(|c| c.as_array())
                    .and_then(|a| a.first())
                    .and_then(|f| f.get("message"))
                    .cloned()
                    .unwrap_or(json!({}));

                let tool_calls = choice_msg
                    .get("tool_calls")
                    .and_then(|v| v.as_array())
                    .cloned()
                    .unwrap_or_default();

                if tool_calls.is_empty() {
                    let content = choice_msg
                        .get("content")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    return Ok(AgentReply {
                        provider_id: pid,
                        model,
                        safety_mode: safety_mode.into(),
                        reply: content,
                        tool_traces: traces,
                    });
                }

                msgs.push(choice_msg);
                for tc in tool_calls {
                    let tc_id = tc.get("id").and_then(|v| v.as_str()).unwrap_or("call_1");
                    let fn_name = tc
                        .get("function")
                        .and_then(|f| f.get("name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    let arg_str = tc
                        .get("function")
                        .and_then(|f| f.get("arguments"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("{}");
                    let args: Value = serde_json::from_str(arg_str).unwrap_or(json!({}));
                    let (t_status, t_result) = execute_tool(paths, fn_name, &args, safety_mode);
                    let result_str = serde_json::to_string(&t_result).unwrap_or_else(|_| "{}".into());
                    let summary = if result_str.len() > 200 {
                        format!("{}...", &result_str[..200])
                    } else {
                        result_str.clone()
                    };
                    traces.push(ToolCallTrace {
                        tool: fn_name.to_string(),
                        args,
                        status: t_status,
                        summary,
                    });
                    // Cap tool payload size sent back to model
                    let clipped = if result_str.len() > 14_000 {
                        format!("{}...(truncated)", &result_str[..14_000])
                    } else {
                        result_str
                    };
                    msgs.push(json!({
                        "role": "tool",
                        "tool_call_id": tc_id,
                        "content": clipped
                    }));
                }
            }

            Ok(AgentReply {
                provider_id: pid,
                model,
                safety_mode: safety_mode.into(),
                reply: "Reached maximum tool steps. Review the collected tool results above.".into(),
                tool_traces: traces,
            })
        }
    }
}
