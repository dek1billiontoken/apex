//! DefectDojo REST API v2 finding & import-scan payload builder.

use apex_support::db::DBFinding;
use serde::{Deserialize, Serialize};
use crate::redguard_bundle::extract_cwes;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DefectDojoFinding {
    pub title: String,
    pub severity: String,
    pub description: String,
    pub mitigation: String,
    pub cwe: Option<i32>,
    pub unique_id_from_tool: String,
    pub verified: bool,
    pub active: bool,
    pub endpoints: Vec<String>,
    pub tags: Vec<String>,
}

fn dd_severity(sev: &str) -> &'static str {
    match sev.trim().to_ascii_lowercase().as_str() {
        "critical" => "Critical",
        "high" => "High",
        "medium" | "moderate" => "Medium",
        "low" => "Low",
        _ => "Info",
    }
}

fn first_cwe_number(f: &DBFinding) -> Option<i32> {
    extract_cwes(f)
        .into_iter()
        .find_map(|c| c.strip_prefix("CWE-")?.parse::<i32>().ok())
}

/// Maps APEX `DBFinding` rows into DefectDojo v2 generic finding payloads.
pub fn build_defectdojo_findings(findings: &[DBFinding]) -> Vec<DefectDojoFinding> {
    findings
        .iter()
        .map(|f| {
            let endpoints: Vec<String> = f
                .traffic_bindings
                .iter()
                .map(|tb| tb.snapshot.url.trim().to_string())
                .filter(|u| !u.is_empty())
                .collect();
            let mut tags = vec!["apex".to_string()];
            if !f.vuln_class.trim().is_empty() {
                tags.push(f.vuln_class.trim().to_ascii_lowercase());
            }
            let verified = f.verification_status.eq_ignore_ascii_case("verified");
            let active = !f.status.eq_ignore_ascii_case("false_positive")
                && !f.status.eq_ignore_ascii_case("resolved");

            DefectDojoFinding {
                title: f.name.clone(),
                severity: dd_severity(&f.severity).to_string(),
                description: if !f.summary.trim().is_empty() {
                    f.summary.clone()
                } else {
                    f.report.clone()
                },
                mitigation: f.verification_note.clone(),
                cwe: first_cwe_number(f),
                unique_id_from_tool: format!("apex-finding-{}", f.id),
                verified,
                active,
                endpoints,
                tags,
            }
        })
        .collect()
}
