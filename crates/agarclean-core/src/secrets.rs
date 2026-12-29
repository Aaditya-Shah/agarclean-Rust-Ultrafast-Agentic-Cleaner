use crate::is_reparse_or_symlink;
use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use hmac::Hmac;
use pbkdf2::pbkdf2;
use rand::RngCore;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretFinding {
    pub path: String,
    pub line: usize,
    pub rule: String,
    pub severity: String,
    pub redacted_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecretScanReport {
    pub root: String,
    pub files_scanned: usize,
    pub findings_count: usize,
    pub blocked_for_github: bool,
    pub findings: Vec<SecretFinding>,
}

fn secret_rules() -> Vec<(&'static str, &'static str, Regex)> {
    vec![
        ("openrouter_key", "critical", Regex::new(r"sk-or-v1-[A-Za-z0-9]{20,}").unwrap()),
        ("openai_key", "critical", Regex::new(r"sk-(?:proj-)?[A-Za-z0-9_-]{32,}").unwrap()),
        ("anthropic_key", "critical", Regex::new(r"sk-ant-[A-Za-z0-9_-]{24,}").unwrap()),
        ("github_token", "critical", Regex::new(r"gh[pousr]_[A-Za-z0-9]{30,}").unwrap()),
        ("aws_access_key", "critical", Regex::new(r"AKIA[0-9A-Z]{16}").unwrap()),
        ("google_api_key", "high", Regex::new(r"AIza[0-9A-Za-z_-]{35}").unwrap()),
        ("groq_key", "high", Regex::new(r"gsk_[A-Za-z0-9]{24,}").unwrap()),
        ("stripe_key", "critical", Regex::new(r"(?:sk|rk)_live_[0-9A-Za-z]{20,}").unwrap()),
        ("slack_token", "high", Regex::new(r"xox[baprs]-[0-9A-Za-z-]{20,}").unwrap()),
        ("private_key_block", "critical", Regex::new(r"-----BEGIN (?:RSA |OPENSSH |EC |DSA )?PRIVATE KEY-----").unwrap()),
        (
            "env_secret_assign",
            "medium",
            Regex::new(r"(?i)(?:api[_-]?key|secret|access[_-]?token|password)\s*[:=]\s*['\x22]?[A-Za-z0-9_\-\./+=]{20,}").unwrap(),
        ),
    ]
}

pub fn redact_secret(raw: &str) -> String {
    if raw.len() <= 8 {
        return "[REDACTED]".to_string();
    }
    let head = &raw[..4];
    let tail = &raw[raw.len() - 4..];
    format!("{}****{}", head, tail)
}

pub fn scan_secrets(root: &Path, max_findings: usize) -> SecretScanReport {
    let rules = secret_rules();
    let mut files_scanned = 0usize;
    let mut findings = Vec::new();

    let iter = if root.is_file() {
        vec![root.to_path_buf()]
    } else {
        WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_entry(|e| {
                let name = e.file_name().to_string_lossy().to_lowercase();
                if matches!(name.as_str(), ".git" | "node_modules" | "target" | "dist" | "build") {
                    return false;
                }
                e.depth() == 0 || !is_reparse_or_symlink(e.path())
            })
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_file())
            .map(|e| e.into_path())
            .collect()
    };

    for path in iter {
        if findings.len() >= max_findings {
            break;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.len() > 2 * 1024 * 1024 {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        if matches!(
            ext.as_str(),
            "png" | "jpg" | "jpeg" | "gif" | "webp" | "mp4" | "mkv" | "zip" | "7z" | "exe" | "dll"
                | "pdf" | "woff" | "woff2" | "ico" | "db" | "sqlite" | "agvault"
        ) {
            continue;
        }

        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        files_scanned += 1;

        for (line_idx, line) in content.lines().enumerate() {
            if findings.len() >= max_findings {
                break;
            }
            for (rule_name, sev, re) in &rules {
                if let Some(m) = re.find(line) {
                    findings.push(SecretFinding {
                        path: path.to_string_lossy().to_string(),
                        line: line_idx + 1,
                        rule: (*rule_name).to_string(),
                        severity: (*sev).to_string(),
                        redacted_preview: redact_secret(m.as_str()),
                    });
                    break;
                }
            }
        }
    }

    SecretScanReport {
        root: root.to_string_lossy().to_string(),
        files_scanned,
        findings_count: findings.len(),
        blocked_for_github: !findings.is_empty(),
        findings,
    }
}

#[derive(Serialize, Deserialize)]
struct VaultEnvelope {
    version: u8,
    kdf: String,
    iterations: u32,
    salt_b64: String,
    nonce_b64: String,
    ciphertext_b64: String,
    filename: String,
}

fn derive_key(passphrase: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    let _ = pbkdf2::<Hmac<Sha256>>(passphrase.as_bytes(), salt, iterations, &mut key);
    key
}

/// Encrypts raw bytes into an AES-256-GCM envelope using PBKDF2-HMAC-SHA256.
pub fn encrypt_bytes(plaintext: &[u8], passphrase: &str, label: &str) -> anyhow::Result<String> {
    if passphrase.len() < 6 {
        anyhow::bail!("Passphrase must be at least 6 characters.");
    }
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let iterations = 120_000u32;
    let key = derive_key(passphrase, &salt, iterations);

    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| anyhow::anyhow!("Cipher init error: {}", e))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ct = cipher
        .encrypt(nonce, plaintext)
        .map_err(|e| anyhow::anyhow!("Encrypt error: {}", e))?;

    let env = VaultEnvelope {
        version: 1,
        kdf: "pbkdf2-hmac-sha256".to_string(),
        iterations,
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ct),
        filename: label.to_string(),
    };
    Ok(serde_json::to_string_pretty(&env)?)
}

/// Decrypts an AES-256-GCM envelope created by `encrypt_bytes`.
pub fn decrypt_bytes(envelope_json: &str, passphrase: &str) -> anyhow::Result<(String, Vec<u8>)> {
    let env: VaultEnvelope = serde_json::from_str(envelope_json)?;
    let salt = B64.decode(&env.salt_b64)?;
    let nonce_bytes = B64.decode(&env.nonce_b64)?;
    let ct = B64.decode(&env.ciphertext_b64)?;
    let key = derive_key(passphrase, &salt, env.iterations);

    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|e| anyhow::anyhow!("Cipher init error: {}", e))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let pt = cipher
        .decrypt(nonce, ct.as_ref())
        .map_err(|_| anyhow::anyhow!("Decryption failed: wrong passphrase or corrupted vault."))?;
    Ok((env.filename, pt))
}

/// Packs a single file into an encrypted `.agvault` file.
pub fn pack_file_vault(input: &Path, output: &Path, passphrase: &str) -> anyhow::Result<()> {
    let mut data = Vec::new();
    File::open(input)?.read_to_end(&mut data)?;
    let label = input
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "secret.bin".to_string());
    let json = encrypt_bytes(&data, passphrase, &label)?;
    let mut out = File::create(output)?;
    out.write_all(json.as_bytes())?;
    Ok(())
}

/// Unpacks an `.agvault` file back to disk.
pub fn unpack_file_vault(vault_path: &Path, output_dir: &Path, passphrase: &str) -> anyhow::Result<String> {
    let json = fs::read_to_string(vault_path)?;
    let (label, data) = decrypt_bytes(&json, passphrase)?;
    fs::create_dir_all(output_dir)?;
    let dst = output_dir.join(label);
    fs::write(&dst, data)?;
    Ok(dst.to_string_lossy().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_vault_roundtrip() {
        let fake_tok = ["sk-or-v1", "testsecret1234567890abcdef"].join("-");
        let msg = format!("OPENROUTER_API_KEY={}", fake_tok);
        let enc = encrypt_bytes(msg.as_bytes(), "strong-pass-99", ".env").unwrap();
        assert!(!enc.contains("sk-or-v1"));
        let (label, dec) = decrypt_bytes(&enc, "strong-pass-99").unwrap();
        assert_eq!(label, ".env");
        assert_eq!(dec, msg.as_bytes());
        assert!(decrypt_bytes(&enc, "wrong-pass").is_err());
    }

    #[test]
    fn test_secret_regex() {
        let tmp = std::env::temp_dir().join(format!("agarclean_sec_test_{}", uuid::Uuid::new_v4()));
        fs::create_dir_all(&tmp).unwrap();
        let f = tmp.join(".env");
        let fake_key = ["sk", "proj", "1234567890abcdefghijklmnopqrstuvwxyz12345"].join("-");
        fs::write(&f, format!("OPENAI_KEY={}\n", fake_key)).unwrap();
        let rep = scan_secrets(&tmp, 20);
        assert!(rep.blocked_for_github);
        assert!(rep.findings_count >= 1);
        assert!(!rep.findings[0].redacted_preview.contains("1234567890abcdef"));
        let _ = fs::remove_dir_all(&tmp);
    }
}
