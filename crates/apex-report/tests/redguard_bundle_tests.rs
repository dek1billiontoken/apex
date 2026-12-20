use apex_report::redguard_bundle::{
    build_redguard_report, encode_redguard_report, extract_cwes,
};
use apex_support::db::{DBFinding, TrafficBinding};
use chrono::Utc;
use std::collections::HashMap;

#[test]
fn builds_redguard_correlation_report_with_cwes_and_har_ids() {
    let mut f = DBFinding::default();
    f.id = 42;
    f.name = "SQL Injection in /api/login (CWE-89)".to_string();
    f.vuln_class = "sqli".to_string();
    f.severity = "critical".to_string();
    f.traffic_bindings = vec![{ let mut tb = TrafficBinding::default(); tb.snapshot.url = "https://target.local/api/login".to_string(); tb }];
    f.summary = "Confirmed boolean-based SQLi (cwe-89, CWE-20).".to_string();
    f.verification_status = "verified".to_string();

    assert_eq!(extract_cwes(&f), vec!["CWE-20", "CWE-89"]);

    let har_map = HashMap::from([(42_i64, vec!["ex-101".to_string(), "ex-102".to_string()])]);
    let report = build_redguard_report(&[f], &har_map, Utc::now());
    assert_eq!(report.tool, "apex");
    assert_eq!(report.findings.len(), 1);
    assert_eq!(report.findings[0].rule_id, "apex/sqli");
    assert_eq!(report.findings[0].severity, "CRITICAL");
    assert_eq!(report.findings[0].cwe, vec!["CWE-20", "CWE-89"]);
    assert_eq!(report.findings[0].har_entry_ids, vec!["ex-101", "ex-102"]);

    let encoded = encode_redguard_report(&report).expect("within 4MiB cap");
    let parsed: serde_json::Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(parsed["findings"][0]["location"], "https://target.local/api/login");
}
