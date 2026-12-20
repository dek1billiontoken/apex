use apex_agent::reddog_ingest::{
    build_import_plan, normalize_static_path, parse_reddog_input, ReddogImportOptions,
};

#[test]
fn parses_reddog_json_and_ranks_kev_reachable_first() {
    let raw = r#"{
      "tool": "reddog",
      "version": "0.8.0",
      "scan_id": "scan-1",
      "findings": [
        {
          "fingerprint": "fp-low",
          "scanner": "sast",
          "rule_id": "rust.weak_hash",
          "severity": "low",
          "title": "Weak hash",
          "location": {"type": "file", "path": ".\\src\\util.rs", "line": 42}
        },
        {
          "fingerprint": "fp-kev",
          "scanner": "sca",
          "rule_id": "CVE-2025-1234",
          "severity": "high",
          "title": "Reachable KEV RCE",
          "cve": ["CVE-2025-1234"],
          "location": {"type": "network", "host": "api.lab.local", "port": 8443, "service": "https"},
          "exploit": {"kev": true, "epss": 0.91},
          "reachability": {"status": "referenced", "call_path": {"reached": true, "path": ["main", "vuln"]}}
        },
        {
          "fingerprint": "fp-suppressed",
          "scanner": "sast",
          "rule_id": "rust.ignored",
          "severity": "critical",
          "title": "Suppressed finding",
          "status": {"kind": "suppressed", "reason": "false positive"}
        },
        {
          "fingerprint": "fp-dup",
          "duplicate_of": "fp-kev",
          "scanner": "sca",
          "rule_id": "CVE-2025-1234",
          "severity": "high",
          "title": "Dup"
        }
      ]
    }"#;

    let findings = parse_reddog_input(raw).expect("parse reddog json");
    let plan = build_import_plan(&findings, &ReddogImportOptions::default());

    assert_eq!(plan.total_seen, 4);
    assert_eq!(plan.skipped_suppressed, 1);
    assert_eq!(plan.skipped_duplicate, 1);
    assert_eq!(plan.targets.len(), 2);

    assert_eq!(plan.targets[0].external_fingerprint, "reddog/v1:fp-kev");
    assert_eq!(plan.targets[0].priority, 95); // 70 + 15 (KEV) + 10 (reached)
    assert_eq!(plan.targets[0].normalized_location, "https://api.lab.local:8443");

    assert_eq!(plan.targets[1].external_fingerprint, "reddog/v1:fp-low");
    assert_eq!(plan.targets[1].normalized_location, "src/util.rs:42");
    assert_eq!(normalize_static_path("./a\\b\\c.rs"), "a/b/c.rs");
}

#[test]
fn parses_reddog_sarif_input() {
    let sarif = r#"{
      "version": "2.1.0",
      "runs": [{
        "results": [{
          "ruleId": "sast/sqli",
          "level": "error",
          "message": {"text": "SQL injection in login"},
          "partialFingerprints": {"reddog/v1": "sarif-fp-1"},
          "properties": {"severity": "critical", "scanner": "sast"},
          "locations": [{"physicalLocation": {"artifactLocation": {"uri": "src/auth.rs"}, "region": {"startLine": 19}}}]
        }]
      }]
    }"#;

    let findings = parse_reddog_input(sarif).expect("parse sarif");
    let plan = build_import_plan(&findings, &ReddogImportOptions::default());
    assert_eq!(plan.targets.len(), 1);
    assert_eq!(plan.targets[0].external_fingerprint, "reddog/v1:sarif-fp-1");
    assert_eq!(plan.targets[0].priority, 85);
    assert_eq!(plan.targets[0].normalized_location, "src/auth.rs:19");
}
