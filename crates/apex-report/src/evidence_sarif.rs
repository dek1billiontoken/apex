//! Enriches SARIF 2.1.0 output with `apex-evidence` SHA-256 artifacts and attachments.

use apex_support::db::DBFinding;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};

use crate::sarif::findings_sarif_json;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceRef {
    pub traffic_id: i64,
    pub sha256_hex: String,
    pub mime_type: String,
}

/// Emits SARIF 2.1.0 JSON enriched with `runs[0].artifacts[]` (SHA-256 digests)
/// and per-result `attachments[]` linking each finding to its captured traffic evidence.
pub fn findings_sarif_with_evidence(
    findings: &[DBFinding],
    evidence_by_finding: &HashMap<i64, Vec<EvidenceRef>>,
    generated_at: DateTime<Utc>,
) -> Value {
    let mut doc = findings_sarif_json(findings, generated_at);
    let mut artifacts_map: BTreeMap<String, Value> = BTreeMap::new();

    if let Some(run) = doc
        .get_mut("runs")
        .and_then(Value::as_array_mut)
        .and_then(|r| r.first_mut())
    {
        if let Some(results) = run.get_mut("results").and_then(Value::as_array_mut) {
            for res in results.iter_mut() {
                let fid = res
                    .get("properties")
                    .and_then(|p| p.get("finding_id"))
                    .and_then(Value::as_i64);
                let Some(finding_id) = fid else { continue };
                let Some(refs) = evidence_by_finding.get(&finding_id) else {
                    continue;
                };
                if refs.is_empty() {
                    continue;
                }
                let mut attachments = Vec::with_capacity(refs.len());
                for er in refs {
                    let uri = format!("evidence://traffic/{}", er.traffic_id);
                    artifacts_map.entry(uri.clone()).or_insert_with(|| {
                        json!({
                            "location": { "uri": uri },
                            "mimeType": if er.mime_type.is_empty() { "application/octet-stream" } else { er.mime_type.as_str() },
                            "hashes": { "sha-256": er.sha256_hex }
                        })
                    });
                    attachments.push(json!({
                        "description": { "text": format!("Captured traffic evidence #{}", er.traffic_id) },
                        "artifactLocation": { "uri": format!("evidence://traffic/{}", er.traffic_id) }
                    }));
                }
                if let Some(obj) = res.as_object_mut() {
                    obj.insert("attachments".to_string(), Value::Array(attachments));
                }
            }
        }

        if !artifacts_map.is_empty() {
            if let Some(run_obj) = run.as_object_mut() {
                run_obj.insert(
                    "artifacts".to_string(),
                    Value::Array(artifacts_map.into_values().collect()),
                );
            }
        }
    }

    doc
}
