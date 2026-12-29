use crate::secrets::{decrypt_bytes, encrypt_bytes};
use crate::AppPaths;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub id: String,
    pub name: String,
    pub kind: String, // "openai_compat" | "anthropic" | "gemini" | "ollama"
    pub base_url: String,
    pub models_url: String,
    pub requires_key: bool,
    pub selected_model: String,
    pub enabled: bool,
    pub has_key: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelInfo {
    pub id: String,
    pub name: String,
    pub provider_id: String,
    pub context_length: Option<u64>,
    pub pricing_prompt: Option<String>,
    pub pricing_completion: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModelsCache {
    pub updated_at: DateTime<Utc>,
    pub by_provider: HashMap<String, Vec<ModelInfo>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ProvidersFile {
    active_provider: String,
    providers: Vec<ProviderConfig>,
}

pub fn default_providers() -> Vec<ProviderConfig> {
    vec![
        ProviderConfig {
            id: "openrouter".into(),
            name: "OpenRouter".into(),
            kind: "openai_compat".into(),
            base_url: "https://openrouter.ai/api/v1".into(),
            models_url: "https://openrouter.ai/api/v1/models".into(),
            requires_key: true,
            selected_model: "anthropic/claude-sonnet-4".into(),
            enabled: true,
            has_key: false,
        },
        ProviderConfig {
            id: "openai".into(),
            name: "OpenAI".into(),
            kind: "openai_compat".into(),
            base_url: "https://api.openai.com/v1".into(),
            models_url: "https://api.openai.com/v1/models".into(),
            requires_key: true,
            selected_model: "gpt-4.1-mini".into(),
            enabled: true,
            has_key: false,
        },
        ProviderConfig {
            id: "anthropic".into(),
            name: "Anthropic".into(),
            kind: "anthropic".into(),
            base_url: "https://api.anthropic.com/v1".into(),
            models_url: "https://api.anthropic.com/v1/models".into(),
            requires_key: true,
            selected_model: "claude-sonnet-4-20250514".into(),
            enabled: true,
            has_key: false,
        },
        ProviderConfig {
            id: "gemini".into(),
            name: "Google Gemini".into(),
            kind: "gemini".into(),
            base_url: "https://generativelanguage.googleapis.com/v1beta".into(),
            models_url: "https://generativelanguage.googleapis.com/v1beta/models".into(),
            requires_key: true,
            selected_model: "gemini-2.5-flash".into(),
            enabled: true,
            has_key: false,
        },
        ProviderConfig {
            id: "groq".into(),
            name: "Groq".into(),
            kind: "openai_compat".into(),
            base_url: "https://api.groq.com/openai/v1".into(),
            models_url: "https://api.groq.com/openai/v1/models".into(),
            requires_key: true,
            selected_model: "llama-3.3-70b-versatile".into(),
            enabled: true,
            has_key: false,
        },
        ProviderConfig {
            id: "deepseek".into(),
            name: "DeepSeek".into(),
            kind: "openai_compat".into(),
            base_url: "https://api.deepseek.com/v1".into(),
            models_url: "https://api.deepseek.com/models".into(),
            requires_key: true,
            selected_model: "deepseek-chat".into(),
            enabled: true,
            has_key: false,
        },
        ProviderConfig {
            id: "together".into(),
            name: "Together AI".into(),
            kind: "openai_compat".into(),
            base_url: "https://api.together.xyz/v1".into(),
            models_url: "https://api.together.xyz/v1/models".into(),
            requires_key: true,
            selected_model: "meta-llama/Llama-3.3-70B-Instruct-Turbo".into(),
            enabled: true,
            has_key: false,
        },
        ProviderConfig {
            id: "mistral".into(),
            name: "Mistral".into(),
            kind: "openai_compat".into(),
            base_url: "https://api.mistral.ai/v1".into(),
            models_url: "https://api.mistral.ai/v1/models".into(),
            requires_key: true,
            selected_model: "mistral-small-latest".into(),
            enabled: true,
            has_key: false,
        },
        ProviderConfig {
            id: "ollama".into(),
            name: "Ollama (Local)".into(),
            kind: "ollama".into(),
            base_url: "http://127.0.0.1:11434".into(),
            models_url: "http://127.0.0.1:11434/api/tags".into(),
            requires_key: false,
            selected_model: "llama3.2".into(),
            enabled: true,
            has_key: false,
        },
        ProviderConfig {
            id: "lmstudio".into(),
            name: "LM Studio (Local)".into(),
            kind: "openai_compat".into(),
            base_url: "http://127.0.0.1:1234/v1".into(),
            models_url: "http://127.0.0.1:1234/v1/models".into(),
            requires_key: false,
            selected_model: "local-model".into(),
            enabled: true,
            has_key: false,
        },
        ProviderConfig {
            id: "custom".into(),
            name: "Custom OpenAI-Compatible".into(),
            kind: "openai_compat".into(),
            base_url: "http://127.0.0.1:8080/v1".into(),
            models_url: "http://127.0.0.1:8080/v1/models".into(),
            requires_key: false,
            selected_model: "".into(),
            enabled: true,
            has_key: false,
        },
    ]
}

fn machine_passphrase() -> String {
    let user = std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .unwrap_or_else(|_| "agarclean-user".into());
    let host = std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "agarclean-host".into());
    format!("agarclean-local-keystore::{}:{}", host, user)
}

fn load_keys_map(paths: &AppPaths) -> HashMap<String, String> {
    let Ok(raw) = fs::read_to_string(&paths.keys_file) else {
        return HashMap::new();
    };
    let Ok((_, bytes)) = decrypt_bytes(&raw, &machine_passphrase()) else {
        return HashMap::new();
    };
    serde_json::from_slice(&bytes).unwrap_or_default()
}

fn save_keys_map(paths: &AppPaths, map: &HashMap<String, String>) -> anyhow::Result<()> {
    fs::create_dir_all(&paths.home)?;
    let plain = serde_json::to_vec(map)?;
    let enc = encrypt_bytes(&plain, &machine_passphrase(), "agarclean-keys.json")?;
    fs::write(&paths.keys_file, enc)?;
    Ok(())
}

pub fn set_api_key(paths: &AppPaths, provider_id: &str, api_key: &str) -> anyhow::Result<()> {
    let mut map = load_keys_map(paths);
    let trimmed = api_key.trim();
    if trimmed.is_empty() {
        map.remove(provider_id);
    } else {
        map.insert(provider_id.to_string(), trimmed.to_string());
    }
    save_keys_map(paths, &map)
}

pub fn get_api_key(paths: &AppPaths, provider_id: &str) -> Option<String> {
    if let Some(k) = load_keys_map(paths).get(provider_id).cloned() {
        if !k.trim().is_empty() {
            return Some(k);
        }
    }
    // Also honor standard environment variables as non-persisted fallback
    let env_name = match provider_id {
        "openrouter" => "OPENROUTER_API_KEY",
        "openai" => "OPENAI_API_KEY",
        "anthropic" => "ANTHROPIC_API_KEY",
        "gemini" => "GEMINI_API_KEY",
        "groq" => "GROQ_API_KEY",
        "deepseek" => "DEEPSEEK_API_KEY",
        "together" => "TOGETHER_API_KEY",
        "mistral" => "MISTRAL_API_KEY",
        _ => "",
    };
    if !env_name.is_empty() {
        if let Ok(val) = std::env::var(env_name) {
            if !val.trim().is_empty() {
                return Some(val);
            }
        }
    }
    None
}

pub fn load_state(paths: &AppPaths) -> (String, Vec<ProviderConfig>) {
    let file_state = fs::read_to_string(&paths.providers_file)
        .ok()
        .and_then(|s| serde_json::from_str::<ProvidersFile>(&s).ok());
    let (active, mut providers) = match file_state {
        Some(pf) => (pf.active_provider, pf.providers),
        None => ("openrouter".to_string(), default_providers()),
    };
    let keys = load_keys_map(paths);
    for p in &mut providers {
        p.has_key = keys.contains_key(&p.id) || get_api_key(paths, &p.id).is_some();
    }
    (active, providers)
}

pub fn save_state(paths: &AppPaths, active_provider: &str, providers: &[ProviderConfig]) -> anyhow::Result<()> {
    fs::create_dir_all(&paths.home)?;
    let mut sanitized = providers.to_vec();
    for p in &mut sanitized {
        p.has_key = false;
    }
    let pf = ProvidersFile {
        active_provider: active_provider.to_string(),
        providers: sanitized,
    };
    fs::write(&paths.providers_file, serde_json::to_string_pretty(&pf)?)?;
    Ok(())
}

pub fn load_models_cache(paths: &AppPaths) -> ModelsCache {
    fs::read_to_string(&paths.models_cache_file)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| ModelsCache {
            updated_at: Utc::now(),
            by_provider: HashMap::new(),
        })
}

pub fn save_models_cache(paths: &AppPaths, cache: &ModelsCache) -> anyhow::Result<()> {
    fs::create_dir_all(&paths.home)?;
    fs::write(&paths.models_cache_file, serde_json::to_string_pretty(cache)?)?;
    Ok(())
}

/// Fetches live models from any supported provider API and updates the local cache.
pub async fn refresh_models(paths: &AppPaths, provider_id: &str) -> anyhow::Result<Vec<ModelInfo>> {
    let (_, providers) = load_state(paths);
    let provider = providers
        .into_iter()
        .find(|p| p.id == provider_id)
        .ok_or_else(|| anyhow::anyhow!("Unknown provider: {}", provider_id))?;

    let api_key = get_api_key(paths, provider_id);
    if provider.requires_key && api_key.is_none() && provider_id != "openrouter" {
        anyhow::bail!("API key required for {}. Save it in the Providers vault first.", provider.name);
    }

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .build()?;

    let mut req = client.get(&provider.models_url);
    match provider.kind.as_str() {
        "anthropic" => {
            if let Some(ref k) = api_key {
                req = req.header("x-api-key", k).header("anthropic-version", "2023-06-01");
            }
        }
        "gemini" => {
            if let Some(ref k) = api_key {
                req = req.query(&[("key", k)]);
            }
        }
        "ollama" => {}
        _ => {
            if let Some(ref k) = api_key {
                req = req.bearer_auth(k);
            }
        }
    }

    let resp = req.send().await?;
    let status = resp.status();
    let body: serde_json::Value = resp.json().await.unwrap_or_default();
    if !status.is_success() {
        anyhow::bail!("Provider {} returned HTTP {}: {}", provider.name, status, body);
    }

    let mut models = Vec::new();
    match provider.kind.as_str() {
        "ollama" => {
            if let Some(arr) = body.get("models").and_then(|v| v.as_array()) {
                for m in arr {
                    if let Some(id) = m.get("name").and_then(|v| v.as_str()) {
                        models.push(ModelInfo {
                            id: id.to_string(),
                            name: id.to_string(),
                            provider_id: provider_id.to_string(),
                            context_length: None,
                            pricing_prompt: Some("local".into()),
                            pricing_completion: Some("free".into()),
                        });
                    }
                }
            }
        }
        "gemini" => {
            if let Some(arr) = body.get("models").and_then(|v| v.as_array()) {
                for m in arr {
                    let raw = m.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    let id = raw.strip_prefix("models/").unwrap_or(raw);
                    if id.is_empty() {
                        continue;
                    }
                    let display = m.get("displayName").and_then(|v| v.as_str()).unwrap_or(id);
                    models.push(ModelInfo {
                        id: id.to_string(),
                        name: display.to_string(),
                        provider_id: provider_id.to_string(),
                        context_length: m.get("inputTokenLimit").and_then(|v| v.as_u64()),
                        pricing_prompt: None,
                        pricing_completion: None,
                    });
                }
            }
        }
        _ => {
            if let Some(arr) = body.get("data").and_then(|v| v.as_array()) {
                for m in arr {
                    let Some(id) = m.get("id").and_then(|v| v.as_str()) else {
                        continue;
                    };
                    let name = m
                        .get("name")
                        .or_else(|| m.get("display_name"))
                        .and_then(|v| v.as_str())
                        .unwrap_or(id);
                    let ctx = m
                        .get("context_length")
                        .or_else(|| m.get("top_provider").and_then(|tp| tp.get("context_length")))
                        .and_then(|v| v.as_u64());
                    let p_in = m
                        .get("pricing")
                        .and_then(|p| p.get("prompt"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    let p_out = m
                        .get("pricing")
                        .and_then(|p| p.get("completion"))
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string());
                    models.push(ModelInfo {
                        id: id.to_string(),
                        name: name.to_string(),
                        provider_id: provider_id.to_string(),
                        context_length: ctx,
                        pricing_prompt: p_in,
                        pricing_completion: p_out,
                    });
                }
            }
        }
    }

    models.sort_by(|a, b| a.id.cmp(&b.id));

    let mut cache = load_models_cache(paths);
    cache.updated_at = Utc::now();
    cache.by_provider.insert(provider_id.to_string(), models.clone());
    save_models_cache(paths, &cache)?;

    Ok(models)
}
