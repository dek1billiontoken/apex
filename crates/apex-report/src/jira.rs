//! Jira Cloud / Server REST v3 issue payload builder using Atlassian Document Format (ADF)
//! with idempotent fingerprint labels and evidence digest references.

use apex_support::db::DBFinding;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JiraExportConfig {
    pub project_key: String,
    pub issue_type: String,
    pub apex_public_url: String,
}

impl Default for JiraExportConfig {
    fn default() -> Self {
        Self {
            project_key: "SEC".to_string(),
            issue_type: "Bug".to_string(),
            apex_public_url: String::new(),
        }
    }
}

fn jira_priority(sev: &str) -> &'static str {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => "Highest",
        "high" => "High",
        "medium" | "moderate" => "Medium",
        "low" => "Low",
        _ => "Lowest",
    }
}

/// Builds a Jira REST v3 `/rest/api/3/issue` JSON payload with ADF description
/// and an idempotent label `apex-fp:<id>` for duplicate-safe upserts.
pub fn build_jira_issue_payload(
    f: &DBFinding,
    cfg: &JiraExportConfig,
    evidence_sha256s: &[String],
) -> Value {
    let mut labels = vec!["apex".to_string(), format!("apex-fp:{}", f.id)];
    if !f.vuln_class.trim().is_empty() {
        labels.push(
            f.vuln_class
                .trim()
                .to_ascii_lowercase()
                .replace(' ', "-"),
        );
    }

    let mut content_blocks = vec![json!({
        "type": "paragraph",
        "content": [{
            "type": "text",
            "text": format!(
                "Severity: {} | Status: {} | Verification: {}",
                f.severity.to_uppercase(),
                f.status,
                f.verification_status
            )
        }]
    })];

    let summary_body = if !f.summary.trim().is_empty() {
        f.summary.trim()
    } else {
        "See APEX finding details."
    };
    content_blocks.push(json!({
        "type": "paragraph",
        "content": [{ "type": "text", "text": summary_body }]
    }));

    if !evidence_sha256s.is_empty() {
        let digests = evidence_sha256s.join(", ");
        content_blocks.push(json!({
            "type": "paragraph",
            "content": [{ "type": "text", "text": format!("Evidence SHA-256: {digests}") }]
        }));
    }

    if !cfg.apex_public_url.trim().is_empty() {
        let base = cfg.apex_public_url.trim_end_matches('/');
        let link = format!("{base}/findings/{}", f.id);
        content_blocks.push(json!({
            "type": "paragraph",
            "content": [{
                "type": "text",
                "text": link.clone(),
                "marks": [{ "type": "link", "attrs": { "href": link } }]
            }]
        }));
    }

    json!({
        "fields": {
            "project": { "key": cfg.project_key },
            "issuetype": { "name": cfg.issue_type },
            "summary": format!("[APEX][{}] {}", f.severity.to_uppercase(), f.name),
            "priority": { "name": jira_priority(&f.severity) },
            "labels": labels,
            "description": {
                "type": "doc",
                "version": 1,
                "content": content_blocks
            }
        }
    })
}
