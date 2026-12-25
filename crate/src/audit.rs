use chrono::Utc;
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

#[derive(Debug, Serialize)]
pub struct AuditEntry<'a> {
    pub ts: String,
    pub service: &'a str,
    pub mode: &'a str,
    pub tier: &'a str,
    pub action: &'a str,
    pub target: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub outcome: &'a str,
}

pub fn append_audit_log(
    log_path: &Path,
    service: &str,
    mode: &str,
    tier: &str,
    action: &str,
    target: &str,
    status: Option<u16>,
    outcome: &str,
) {
    if let Some(parent) = log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }

    let entry = AuditEntry {
        ts: Utc::now().to_rfc3339(),
        service,
        mode,
        tier,
        action,
        target,
        status,
        outcome,
    };

    if let Ok(line) = serde_json::to_string(&entry) {
        if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(log_path) {
            let _ = writeln!(file, "{line}");
        }
    }
}
