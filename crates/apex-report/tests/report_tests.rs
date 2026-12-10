use apex_report::{
    csv_cell, detailed_report, fenced_block, finding_filename, findings_csv, findings_markdown,
    markdown, single_finding_markdown, unbalanced_fence, Input,
};
use apex_support::db::{
    Completeness, CoverageLedger, DBFinding, FindingQuality, Node, TrafficBinding, TrafficSnapshot,
    VERIFICATION_VERIFIED,
};
use chrono::{TimeZone, Utc};
use std::collections::HashMap;

#[test]
fn test_markdown_report_renders_and_filters_triage() {
    let mut assets = HashMap::new();
    assets.insert("url".to_string(), 3);
    assets.insert("host".to_string(), 1);

    let mut qmap = HashMap::new();
    qmap.insert(
        1,
        FindingQuality {
            id: 10,
            poe_level: 4,
            verification_status: VERIFICATION_VERIFIED.to_string(),
            traffic_count: 2,
            report: "Full details here".to_string(),
            evidence_version: 2,
            report_evidence_version: 1,
            ..Default::default()
        },
    );

    let findings = vec![
        Node {
            id: 1,
            payload: br#"{"vulnclass":"SQLi","name":"Login SQLi","severity":"critical","summary":"Bypass","evidence":{"poc":"' OR 1=1--"}}"#.to_vec(),
            ..Default::default()
        },
        Node {
            id: 2,
            payload: br#"{"vulnclass":"XSS","name":"FP XSS","severity":"low","status":"false_positive"}"#.to_vec(),
            ..Default::default()
        },
    ];

    let out = markdown(&Input {
        title: "Acme".to_string(),
        goal: "Test API".to_string(),
        generated_at: Utc.with_ymd_and_hms(2026, 12, 10, 0, 0, 0).unwrap(),
        asset_counts: assets,
        findings,
        coverage: Some(CoverageLedger {
            completeness: Some(Completeness {
                state: "partial".to_string(),
                caveat: "WAF blocked /admin".to_string(),
            }),
            entries: vec![serde_json::json!({})],
            gaps: vec!["/admin".to_string()],
        }),
        quality: Some(qmap),
    });

    assert!(out.contains("Confirmed findings: **1**"));
    assert!(out.contains("Left out after triage (false positive, duplicate or ignored): 1"));
    assert!(out.contains("host 1, url 3"));
    assert!(out.contains("The evidence has changed; the detailed report needs updating."));
    assert!(out.contains("Coverage gaps"));
}

#[test]
fn test_findings_export_markdown_csv_and_filename() {
    let now = Utc.with_ymd_and_hms(2026, 12, 10, 1, 2, 3).unwrap();
    let f = DBFinding {
        id: 42,
        name: "SQL injection / union".to_string(),
        vuln_class: "SQLi".to_string(),
        severity: "critical".to_string(),
        status: "confirmed".to_string(),
        summary: "=cmd|' /C calc'!A0".to_string(),
        evidence: "```sql\nSELECT 1\n```".to_string(),
        traffic_count: 1,
        traffic_bindings: vec![TrafficBinding {
            id: 9,
            role: "exploit".to_string(),
            note: "triggered 500".to_string(),
            snapshot: TrafficSnapshot {
                method: "POST".to_string(),
                url: "https://example.com/login".to_string(),
                status: 500,
            },
        }],
        created_at: now,
        ..Default::default()
    };

    let md = findings_markdown(&[f.clone()], now);
    assert!(md.contains("| Critical | 1 |"));
    assert!(md.contains("````")); // fencedBlock longer than inner ```

    let single = single_finding_markdown(&f, now);
    assert!(single.contains("evidence/42/9/request.http"));

    let fname = finding_filename(&f);
    assert_eq!(fname, "critical_SQL_injection_union_42.md");

    let csv_bytes = findings_csv(&[f]);
    let csv_str = String::from_utf8(csv_bytes).unwrap();
    assert!(csv_str.starts_with('\u{feff}'));
    assert!(csv_str.contains("'=cmd|' /C calc'!A0"));
    assert_eq!(csv_cell("+1+1"), "'+1+1");
}

#[test]
fn test_detailed_report_closes_unbalanced_fence_on_truncation() {
    let body = format!("```python\n{}\n```", "x".repeat(9000));
    let out = detailed_report(&body, "**Detailed report:**");
    assert!(out.contains("_Detailed report truncated at 8 KiB"));
    assert!(!unbalanced_fence(&out));
    assert!(fenced_block("```").starts_with("````"));
}
