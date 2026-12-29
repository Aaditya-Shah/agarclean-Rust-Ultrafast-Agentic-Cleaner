use crate::AppPaths;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub action: String,
    pub status: String,
    pub target: String,
    pub destination: Option<String>,
    pub bytes_affected: u64,
    pub sha256: Option<String>,
    pub detail: String,
}

impl AuditEvent {
    pub fn new(
        action: impl Into<String>,
        status: impl Into<String>,
        target: impl Into<String>,
        destination: Option<String>,
        bytes_affected: u64,
        sha256: Option<String>,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            action: action.into(),
            status: status.into(),
            target: target.into(),
            destination,
            bytes_affected,
            sha256,
            detail: detail.into(),
        }
    }
}

pub fn jsonl_path(paths: &AppPaths) -> PathBuf {
    paths.audit_dir.join("agarclean_audit.jsonl")
}

pub fn csv_path(paths: &AppPaths) -> PathBuf {
    paths.audit_dir.join("agarclean_audit.csv")
}

pub fn record(paths: &AppPaths, event: &AuditEvent) -> anyhow::Result<()> {
    fs::create_dir_all(&paths.audit_dir)?;

    // Append JSONL
    let jp = jsonl_path(paths);
    let mut jf = OpenOptions::new().create(true).append(true).open(&jp)?;
    writeln!(jf, "{}", serde_json::to_string(event)?)?;

    // Append CSV
    let cp = csv_path(paths);
    let exists = cp.exists() && fs::metadata(&cp).map(|m| m.len() > 0).unwrap_or(false);
    let mut wtr = csv::WriterBuilder::new()
        .has_headers(!exists)
        .from_writer(OpenOptions::new().create(true).append(true).open(&cp)?);
    if !exists {
        wtr.write_record([
            "id",
            "timestamp",
            "action",
            "status",
            "target",
            "destination",
            "bytes_affected",
            "sha256",
            "detail",
        ])?;
    }
    wtr.write_record([
        event.id.as_str(),
        &event.timestamp.to_rfc3339(),
        event.action.as_str(),
        event.status.as_str(),
        event.target.as_str(),
        event.destination.as_deref().unwrap_or(""),
        &event.bytes_affected.to_string(),
        event.sha256.as_deref().unwrap_or(""),
        event.detail.as_str(),
    ])?;
    wtr.flush()?;
    Ok(())
}

pub fn read_recent(paths: &AppPaths, limit: usize) -> Vec<AuditEvent> {
    let jp = jsonl_path(paths);
    let Ok(file) = fs::File::open(jp) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut events: Vec<AuditEvent> = reader
        .lines()
        .map_while(Result::ok)
        .filter_map(|line| serde_json::from_str::<AuditEvent>(&line).ok())
        .collect();
    events.reverse();
    events.truncate(limit);
    events
}
