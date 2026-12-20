//! Outbound bridge from APEX findings to `redguard`'s `POST /api/v1/reddog`
//! correlation endpoint and defensive replay bundles.

use apex_support::db::DBFinding;
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::OnceLock;

/// Matches `redguard/src/hub.rs` `MAX_REDDOG_BODY_BYTES = 4 MiB`.
pub const REDGUARD_MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedguardCorrelationReport {
    pub schema_version: String,
    pub tool: String,
    pub generated_at: String,
    pub findings: Vec<RedguardCorrelationFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedguardCorrelationFinding {
    pub rule_id: String,
    pub severity: String,
    pub cwe: Vec<String>,
    pub title: String,
    pub location: String,
    pub fingerprint: String,
    pub verification_status: String,
    pub har_entry_ids: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    PayloadTooLarge { bytes: usize, max: usize },
    Serialize(String),
}

impl std::fmt::Display for BundleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PayloadTooLarge { bytes, max } => {
                write!(f, "redguard payload {bytes} bytes exceeds limit {max} bytes")
            }
            Self::Serialize(e) => write!(f, "serialize error: {e}"),
        }
    }
}

impl std::error::Error for BundleError {}

fn cwe_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?i)\bCWE-(\d+)\b").expect("valid CWE regex"))
}

/// Extracts deduplicated `CWE-<id>` identifiers from finding metadata and body text.
pub fn extract_cwes(f: &DBFinding) -> Vec<String> {
    let mut set = BTreeSet::new();
    for text in [
        f.name.as_str(),
        f.report.as_str(),
        f.vuln_class.as_str(),
        f.summary.as_str(),
        f.evidence.as_str(),
    ] {
        for cap in cwe_regex().captures_iter(text) {
            if let Some(num) = cap.get(1) {
                set.insert(format!("CWE-{}", num.as_str()));
            }
        }
    }
    set.into_iter().collect()
}

fn normalize_redguard_severity(sev: &str) -> String {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => "CRITICAL".to_string(),
        "high" => "HIGH".to_string(),
        "medium" | "moderate" => "MEDIUM".to_string(),
        "low" => "LOW".to_string(),
        _ => "INFO".to_string(),
    }
}

/// Converts APEX `DBFinding` rows into a `redguard`-compatible correlation report.
pub fn build_redguard_report(
    findings: &[DBFinding],
    har_map: &std::collections::HashMap<i64, Vec<String>>,
    generated_at: DateTime<Utc>,
) -> RedguardCorrelationReport {
    let items = findings
        .iter()
        .map(|f| {
            let rule_id = if !f.vuln_class.trim().is_empty() {
                format!("apex/{}", f.vuln_class.trim())
            } else {
                format!("apex/finding-{}", f.id)
            };
            let location = f
                .traffic_bindings
                .iter()
                .find_map(|tb| (!tb.snapshot.url.trim().is_empty()).then(|| tb.snapshot.url.trim().to_string()))
                .unwrap_or_else(|| format!("finding:{}", f.id));
            RedguardCorrelationFinding {
                rule_id,
                severity: normalize_redguard_severity(&f.severity),
                cwe: extract_cwes(f),
                title: f.name.clone(),
                location,
                fingerprint: format!("apex/v1:{}", f.id),
                verification_status: f.verification_status.clone(),
                har_entry_ids: har_map.get(&f.id).cloned().unwrap_or_default(),
            }
        })
        .collect();

    RedguardCorrelationReport {
        schema_version: "1.0".to_string(),
        tool: "apex".to_string(),
        generated_at: generated_at.to_rfc3339(),
        findings: items,
    }
}

/// Serializes the correlation report to JSON while enforcing `redguard`'s 4 MiB body cap.
pub fn encode_redguard_report(report: &RedguardCorrelationReport) -> Result<Vec<u8>, BundleError> {
    let bytes = serde_json::to_vec(report).map_err(|e| BundleError::Serialize(e.to_string()))?;
    if bytes.len() > REDGUARD_MAX_BODY_BYTES {
        return Err(BundleError::PayloadTooLarge {
            bytes: bytes.len(),
            max: REDGUARD_MAX_BODY_BYTES,
        });
    }
    Ok(bytes)
}
