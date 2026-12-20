use apex_report::defectdojo::build_defectdojo_findings;
use apex_report::evidence_sarif::{findings_sarif_with_evidence, EvidenceRef};
use apex_report::jira::{build_jira_issue_payload, JiraExportConfig};
use apex_support::db::{DBFinding, TrafficBinding};
use chrono::Utc;
use std::collections::HashMap;

fn sample_finding() -> DBFinding {
    let mut tb = TrafficBinding::default();
    tb.id = 99;
    tb.snapshot.url = "https://target.local/api/orders/1".to_string();
    let mut f = DBFinding::default();
    f.id = 7;
    f.name = "IDOR on Orders API (CWE-639)".to_string();
    f.vuln_class = "idor".to_string();
    f.severity = "high".to_string();
    f.status = "confirmed".to_string();
    f.verification_status = "verified".to_string();
    f.summary = "User B accessed User A order #1".to_string();
    f.traffic_bindings = vec![tb];
    f
}

#[test]
fn sarif_includes_evidence_artifacts_and_attachments() {
    let f = sample_finding();
    let ev = HashMap::from([(
        7_i64,
        vec![EvidenceRef {
            traffic_id: 99,
            sha256_hex: "a".repeat(64),
            mime_type: "application/http".to_string(),
        }],
    )]);
    let doc = findings_sarif_with_evidence(&[f], &ev, Utc::now());
    assert_eq!(doc["runs"][0]["artifacts"][0]["hashes"]["sha-256"], "a".repeat(64));
    assert_eq!(
        doc["runs"][0]["results"][0]["attachments"][0]["artifactLocation"]["uri"],
        "evidence://traffic/99"
    );
}

#[test]
fn defectdojo_and_jira_exporters_map_fields_cleanly() {
    let f = sample_finding();
    let dd = build_defectdojo_findings(&[f.clone()]);
    assert_eq!(dd.len(), 1);
    assert_eq!(dd[0].severity, "High");
    assert_eq!(dd[0].cwe, Some(639));
    assert!(dd[0].verified);
    assert!(dd[0].active);
    assert_eq!(dd[0].endpoints, vec!["https://target.local/api/orders/1"]);

    let jira = build_jira_issue_payload(
        &f,
        &JiraExportConfig {
            project_key: "SEC".to_string(),
            issue_type: "Bug".to_string(),
            apex_public_url: "https://apex.internal".to_string(),
        },
        &["deadbeef".to_string()],
    );
    assert_eq!(jira["fields"]["project"]["key"], "SEC");
    assert_eq!(jira["fields"]["priority"]["name"], "High");
    assert_eq!(jira["fields"]["description"]["type"], "doc");
    assert!(jira["fields"]["labels"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v == "apex-fp:7"));
}

#[test]
fn sarif_auto_evidence_derives_deterministic_sha256_from_traffic_bindings() {
    let mut f = sample_finding();
    f.traffic_bindings.clear();
    f.traffic_bindings.push(apex_support::db::TrafficBinding {
        id: 901,
        role: "poc".to_string(),
        note: "SQLi cookie proof".to_string(),
        snapshot: apex_support::db::TrafficSnapshot {
            method: "GET".to_string(),
            url: "https://target.example/api/cookie-lookup".to_string(),
            status: 200,
        },
    });
    let bytes1 = apex_report::evidence_sarif::findings_sarif_auto_evidence(&[f.clone()], Utc::now());
    let bytes2 = apex_report::evidence_sarif::findings_sarif_auto_evidence(&[f], Utc::now());
    let v1: serde_json::Value = serde_json::from_slice(&bytes1).expect("valid sarif json");
    let v2: serde_json::Value = serde_json::from_slice(&bytes2).expect("valid sarif json");
    let h1 = v1["runs"][0]["artifacts"][0]["hashes"]["sha-256"].as_str().unwrap();
    let h2 = v2["runs"][0]["artifacts"][0]["hashes"]["sha-256"].as_str().unwrap();
    assert_eq!(h1.len(), 64);
    assert_eq!(h1, h2);
    assert_eq!(
        v1["runs"][0]["results"][0]["attachments"][0]["artifactLocation"]["uri"],
        "evidence://traffic/901"
    );
}
