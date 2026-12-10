use apex_report::{
    csv_cell, detailed_report, detailed_report_full, fenced_block, finding_filename,
    findings_csv, findings_markdown, markdown, single_finding_markdown, unbalanced_fence, Input,
    REPORT_MAX_GAPS, REPORT_MAX_REPORT_BYTES,
};
use apex_support::db::{
    Completeness, CoverageLedger, DBFinding, FindingQuality, Node, TrafficBinding, TrafficSnapshot,
    VERIFICATION_UNVERIFIED, VERIFICATION_VERIFIED,
};
use chrono::{TimeZone, Utc};
use std::collections::HashMap;

fn report_node(id: i64, severity: &str, name: &str) -> Node {
    let payload = serde_json::json!({
        "vulnclass": "cwe-602",
        "name": name,
        "severity": severity,
        "summary": format!("s{id}"),
        "evidence": { "poc": format!("proof-{id}") }
    });
    Node {
        id,
        payload: serde_json::to_vec(&payload).unwrap(),
        ..Default::default()
    }
}

fn triaged_node(id: i64, name: &str, status: &str) -> Node {
    let payload = serde_json::json!({
        "vulnclass": "cwe-602",
        "name": name,
        "severity": "high",
        "status": status,
        "summary": format!("s{id}"),
        "evidence": { "poc": format!("proof-{id}") }
    });
    Node {
        id,
        payload: serde_json::to_vec(&payload).unwrap(),
        ..Default::default()
    }
}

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
    assert!(md.contains("````"));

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

#[test]
fn test_markdown_coverage_gaps_and_off() {
    let ledger = CoverageLedger {
        completeness: Some(Completeness {
            state: "timeout".to_string(),
            caveat: "Incomplete scan".to_string(),
        }),
        entries: vec![serde_json::json!({})],
        gaps: vec![
            "unrecorded_risk_class sqli".to_string(),
            "needs_follow_up /a xss".to_string(),
        ],
    };
    let md_on = markdown(&Input {
        title: "t".to_string(),
        coverage: Some(ledger),
        ..Default::default()
    });
    for want in [
        "## Coverage gaps",
        "timeout",
        "Incomplete scan",
        "open gaps: 2",
        "- unrecorded_risk_class sqli",
        "- needs_follow_up /a xss",
    ] {
        assert!(md_on.contains(want), "missing {want} in\n{md_on}");
    }

    let md_off = markdown(&Input {
        title: "t".to_string(),
        coverage: None,
        ..Default::default()
    });
    assert!(!md_off.contains("Coverage gaps"));
}

#[test]
fn test_markdown_coverage_gaps_cap() {
    let gaps = (0..REPORT_MAX_GAPS + 30)
        .map(|_| "needs_follow_up /p xss".to_string())
        .collect();
    let md = markdown(&Input {
        title: "t".to_string(),
        coverage: Some(CoverageLedger {
            gaps,
            ..Default::default()
        }),
        ..Default::default()
    });
    assert_eq!(md.matches("\n- needs_follow_up /p xss").count(), REPORT_MAX_GAPS);
    assert!(md.contains("- and 30 more (see the coverage API)"));
}

#[test]
fn test_markdown_finding_quality_and_missing_states() {
    let mut rows = HashMap::new();
    rows.insert(
        8,
        FindingQuality {
            id: 1,
            poe_level: 3,
            verification_status: VERIFICATION_VERIFIED.to_string(),
            traffic_count: 2,
            confidence_rationale: "the 200 carries the victim's order body".to_string(),
            counterevidence: "PATCH on the same id returned 403".to_string(),
            report: "## Overview\n\nclient-supplied header\n\n## Fix\n\nbind role server-side"
                .to_string(),
            evidence_version: 4,
            report_evidence_version: 4,
            ..Default::default()
        },
    );
    rows.insert(
        9,
        FindingQuality {
            id: 2,
            poe_level: 0,
            verification_status: VERIFICATION_UNVERIFIED.to_string(),
            ..Default::default()
        },
    );

    let md = markdown(&Input {
        title: "t".to_string(),
        generated_at: Utc.timestamp_opt(0, 0).unwrap(),
        findings: vec![report_node(8, "high", "BOLA"), report_node(9, "critical", "role header")],
        quality: Some(rows),
        ..Default::default()
    });

    for want in [
        "- **Finding record**: #1",
        "- **PoE level**: 3",
        "- **Verification**: Verified",
        "- **Proof**: 2 bound traffic exchange(s)",
        "**Confidence rationale**:\n\nthe 200 carries the victim's order body",
        "**Counterevidence**:\n\nPATCH on the same id returned 403",
        "**Detailed report:**\n\n## Overview\n\nclient-supplied header",
        "- **Finding record**: #2",
        "- **PoE level**: 0",
        "- **Verification**: Unverified",
        "- **Proof**: no bound traffic evidence",
    ] {
        assert!(md.contains(want), "missing {want} in\n{md}");
    }
    assert_eq!(md.matches("**Counterevidence**").count(), 1);
    assert_eq!(md.matches("**Detailed report:**").count(), 1);
    assert!(!md.contains("The evidence has changed"));

    // No standalone row in quality map -> "not assessed".
    let md_no_row = markdown(&Input {
        title: "t".to_string(),
        findings: vec![report_node(3, "low", "x")],
        quality: Some(HashMap::new()),
        ..Default::default()
    });
    assert!(md_no_row.contains("- **Verification**: not assessed (no finding record"));
    assert!(!md_no_row.contains("- **PoE level**"));

    // Quality lookup unavailable (None) -> "unknown (quality lookup failed".
    let md_unavail = markdown(&Input {
        title: "t".to_string(),
        findings: vec![report_node(3, "low", "x")],
        quality: None,
        ..Default::default()
    });
    assert!(md_unavail.contains("- **Verification**: unknown (quality lookup failed"));
    assert!(!md_unavail.contains("no finding record"));
    assert!(!md_unavail.contains("- **PoE level**"));
    assert!(!md_unavail.contains("- **Proof**"));
}

#[test]
fn test_stale_report_warning_on_both_surfaces() {
    const WARNING: &str = "The evidence has changed; the detailed report needs updating.";
    let row = FindingQuality {
        id: 5,
        poe_level: 2,
        verification_status: VERIFICATION_VERIFIED.to_string(),
        report: "## Overview\n\nstale body".to_string(),
        evidence_version: 7,
        report_evidence_version: 6,
        ..Default::default()
    };
    let mut qmap = HashMap::new();
    qmap.insert(4, row.clone());
    let md = markdown(&Input {
        title: "t".to_string(),
        findings: vec![report_node(4, "high", "stale one")],
        quality: Some(qmap),
        ..Default::default()
    });
    assert_eq!(md.matches(WARNING).count(), 1);
    assert!(md.find(WARNING).unwrap() < md.find("**Detailed report:**").unwrap());

    let f = DBFinding {
        id: 5,
        vuln_class: "cwe-602".to_string(),
        severity: "high".to_string(),
        status: "confirmed".to_string(),
        poe_level: 2,
        verification_status: VERIFICATION_VERIFIED.to_string(),
        report: row.report,
        evidence_version: 7,
        report_evidence_version: 6,
        created_at: Utc.timestamp_opt(0, 0).unwrap(),
        ..Default::default()
    };
    let mut fresh = f.clone();
    fresh.evidence_version = 6;

    let ts = Utc.timestamp_opt(0, 0).unwrap();
    assert_eq!(findings_markdown(&[f.clone()], ts).matches(WARNING).count(), 1);
    assert_eq!(single_finding_markdown(&f, ts).matches(WARNING).count(), 1);
    assert!(!single_finding_markdown(&fresh, ts).contains(WARNING));
    assert!(!findings_markdown(&[fresh], ts).contains(WARNING));
}

#[test]
fn test_markdown_detailed_report_fence_balance_and_truncation() {
    let unclosed = format!(
        "## Evidence\n\n```http\n{}",
        "GET /orders/7 HTTP/1.1\nHost: victim\n\n".repeat(400)
    );
    assert!(unbalanced_fence(unclosed[..REPORT_MAX_REPORT_BYTES].trim()));

    let mut rows = HashMap::new();
    rows.insert(
        1,
        FindingQuality {
            id: 1,
            poe_level: 3,
            verification_status: VERIFICATION_VERIFIED.to_string(),
            report: unclosed,
            ..Default::default()
        },
    );
    rows.insert(
        2,
        FindingQuality {
            id: 2,
            poe_level: 1,
            verification_status: VERIFICATION_UNVERIFIED.to_string(),
            ..Default::default()
        },
    );

    let md = markdown(&Input {
        title: "t".to_string(),
        findings: vec![report_node(1, "high", "first"), report_node(2, "low", "second")],
        quality: Some(rows),
        ..Default::default()
    });
    assert_eq!(md.matches("```").count() % 2, 0);

    let start = md.find("**Detailed report:**").unwrap();
    let end = md.find("### 2.").unwrap();
    let block = &md[start..end];
    assert!(block.contains("_Detailed report truncated at 8 KiB"));
    assert!(block.find("\n```\n").unwrap() < block.find("_Detailed report truncated").unwrap());
    assert!(md.contains("### 2. [LOW] second"));
    assert!(md[end..].contains("- **PoE level**: 1"));

    // Fence-free body must not gain a fence.
    let plain = "word ".repeat(3000);
    assert!(!detailed_report(&plain, "**Detailed report:**").contains("```"));

    // Closed-fence body stays balanced.
    let closed = format!("## Overview\n\n```\nstill readable\n```\n{}", "trailer line\n".repeat(700));
    assert_eq!(
        detailed_report(&closed, "**Detailed report:**")
            .matches("```")
            .count()
            % 2,
        0
    );

    // Multi-byte UTF-8 rune straddling the cap is dropped whole.
    let big = format!("{}€{}", "a".repeat(REPORT_MAX_REPORT_BYTES - 2), "b".repeat(100));
    let got = detailed_report(&big, "**Detailed report:**");
    assert!(got.contains("_Detailed report truncated at 8 KiB"));
    assert!(!got.contains('€'));
    assert!(!got.contains("bbbb"));
    assert!(detailed_report(&format!("€{}", "a".repeat(10)), "**Detailed report:**").contains('€'));
    assert_eq!(detailed_report("   ", "**Detailed report:**"), "");
    assert!(detailed_report_full(&big, "## Detailed Report").contains(&"b".repeat(100)));
}

#[test]
fn test_findings_exports_carry_quality() {
    let ts = Utc.timestamp_opt(0, 0).unwrap();
    let f = DBFinding {
        id: 7,
        vuln_class: "cwe-602".to_string(),
        name: "role header".to_string(),
        severity: "critical".to_string(),
        status: "confirmed".to_string(),
        summary: "sum".to_string(),
        evidence: "ev".to_string(),
        poe_level: 2,
        verification_status: VERIFICATION_UNVERIFIED.to_string(),
        verification_note: "no\nverbatim\nquote".to_string(),
        confidence_rationale: "reason".to_string(),
        counterevidence: "tried X".to_string(),
        traffic_count: 0,
        report: "## Overview\n\nbody".to_string(),
        created_at: ts,
        ..Default::default()
    };

    for (name, md) in [
        ("summary", findings_markdown(&[f.clone()], ts)),
        ("single finding", single_finding_markdown(&f, ts)),
    ] {
        for want in [
            "- **Finding record**: #7",
            "- **PoE level**: 2",
            "- **Verification**: Unverified",
            "- **Verification note**: no verbatim quote",
            "**Confidence rationale**:\n\nreason",
            "**Counterevidence**:\n\ntried X",
        ] {
            assert!(md.contains(want), "{name}: missing {want} in\n{md}");
        }
        assert_eq!(md.matches("- **Proof**").count(), 1, "{name}: {md}");
    }

    assert!(single_finding_markdown(&f, ts).contains("## Detailed Report\n\n## Overview\n\nbody"));
    assert!(
        findings_markdown(&[f.clone()], ts).contains("**Detailed report:**\n\n## Overview\n\nbody")
    );

    let mut bound = f;
    bound.traffic_count = 2;
    bound.traffic_bindings = vec![TrafficBinding {
        id: 1,
        role: "proof".to_string(),
        ..Default::default()
    }];
    let single_bound = single_finding_markdown(&bound, ts);
    assert!(!single_bound.contains("- **Proof**"));
    assert!(single_bound.contains("bindings: 1"));
}

#[test]
fn test_findings_csv_neutralizes_all_formula_prefixes() {
    let out = findings_csv(&[DBFinding {
        id: 7,
        name: r#"=HYPERLINK("http://evil.example/x","x")"#.to_string(),
        vuln_class: "+cmd".to_string(),
        severity: "high".to_string(),
        status: "pending".to_string(),
        report_state: "none".to_string(),
        task_description: "@SUM(1+1)".to_string(),
        created_at: Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap(),
        summary: "-2+3".to_string(),
        ..Default::default()
    }]);
    assert!(out.starts_with(b"\xEF\xBB\xBF"));
    let text = std::str::from_utf8(&out[3..]).unwrap();
    assert!(text.contains(r#"'=HYPERLINK(""http://evil.example/x"",""x"")"#));
    assert!(text.contains(",'+cmd,"));
    assert!(text.contains(",high,"));
    assert!(text.contains(",'@SUM(1+1),"));
    assert!(text.contains(",'-2+3,"));
}

#[test]
fn test_finding_filename_bidi_and_length_cap() {
    let bidi = finding_filename(&DBFinding {
        id: 15,
        severity: "high".to_string(),
        name: "upload\u{202E}gpj.exe".to_string(),
        ..Default::default()
    });
    assert!(!bidi.contains('\u{202E}'));
    assert!(bidi.ends_with("_15.md"));

    let long_prefix = "اختراق_صلاحيات_".repeat(10);
    let f1 = finding_filename(&DBFinding {
        id: 101,
        severity: "high".to_string(),
        name: format!("{long_prefix}أ"),
        ..Default::default()
    });
    let f2 = finding_filename(&DBFinding {
        id: 102,
        severity: "high".to_string(),
        name: format!("{long_prefix}ب"),
        ..Default::default()
    });
    for name in [&f1, &f2] {
        let base = name.strip_suffix(".md").unwrap();
        assert!(base.len() <= 120, "base {base} exceeds 120 bytes");
    }
    assert!(f1.ends_with("_101.md"));
    assert!(f2.ends_with("_102.md"));
    assert_ne!(f1, f2);
}

#[test]
fn test_evidence_with_backtick_fence_stays_in_block() {
    let ev = "HTTP/1.1 200 OK\n\n```\n# injected heading\n[click](http://evil.example)";
    let ts = Utc.timestamp_opt(2, 0).unwrap();
    let f = DBFinding {
        id: 7,
        name: "x".to_string(),
        severity: "high".to_string(),
        evidence: ev.to_string(),
        created_at: Utc.timestamp_opt(1, 0).unwrap(),
        ..Default::default()
    };
    for (name, md) in [
        ("summary", findings_markdown(&[f.clone()], ts)),
        ("single", single_finding_markdown(&f, ts)),
    ] {
        let idx = md.find(ev).expect(name);
        let before = &md[..idx];
        let after = &md[idx + ev.len()..];
        assert!(before.contains("````\n"), "{name}: {md}");
        assert!(after.starts_with("\n````\n"), "{name}: {md}");
    }
}

#[test]
fn test_unknown_severity_sorts_after_low() {
    let md = markdown(&Input {
        title: "t".to_string(),
        findings: vec![
            report_node(1, "info", "banner-disclosure"),
            report_node(2, "low", "cookie-flag"),
            report_node(3, "critical", "rce"),
            report_node(4, "High", "idor"),
            report_node(5, "", "unrated"),
        ],
        ..Default::default()
    });
    let mut last = 0usize;
    for name in ["rce", "idor", "cookie-flag", "banner-disclosure", "unrated"] {
        let idx = md.find(&format!("] {name}\n")).expect(name);
        assert!(idx >= last, "out of order at {name} in\n{md}");
        last = idx;
    }

    let now = Utc::now();
    let fs = vec![
        DBFinding {
            id: 1,
            name: "banner-disclosure".to_string(),
            severity: "informational".to_string(),
            created_at: now,
            ..Default::default()
        },
        DBFinding {
            id: 2,
            name: "cookie-flag".to_string(),
            severity: "low".to_string(),
            created_at: now,
            ..Default::default()
        },
        DBFinding {
            id: 3,
            name: "rce".to_string(),
            severity: "critical".to_string(),
            created_at: now,
            ..Default::default()
        },
    ];
    let exported = findings_markdown(&fs, now);
    let i_rce = exported.find("] rce\n").unwrap();
    let i_cookie = exported.find("] cookie-flag\n").unwrap();
    let i_banner = exported.find("] banner-disclosure\n").unwrap();
    assert!(i_rce < i_cookie && i_cookie < i_banner);
}

#[test]
fn test_markdown_leaves_out_triaged_findings() {
    let findings = vec![
        report_node(1, "high", "real-idor"),
        triaged_node(2, "fp-sqli", "false_positive"),
        triaged_node(3, "dup-xss", "duplicate"),
        report_node(4, "medium", "ignored-by-row"),
        triaged_node(5, "fixed-ssrf", "fixed"),
    ];
    let mut rows = HashMap::new();
    rows.insert(
        4,
        FindingQuality {
            id: 40,
            status: "ignored".to_string(),
            ..Default::default()
        },
    );

    let md = markdown(&Input {
        title: "t".to_string(),
        findings,
        quality: Some(rows),
        ..Default::default()
    });
    for want in [
        "Confirmed findings: **2**",
        "real-idor",
        "fixed-ssrf",
        "Left out after triage (false positive, duplicate or ignored): 3",
    ] {
        assert!(md.contains(want), "missing {want} in\n{md}");
    }
    for gone in ["fp-sqli", "dup-xss", "ignored-by-row"] {
        assert!(!md.contains(gone), "triaged {gone} still present in\n{md}");
    }

    let md_all_triaged = markdown(&Input {
        title: "t".to_string(),
        findings: vec![triaged_node(2, "fp-sqli", "false_positive")],
        ..Default::default()
    });
    assert!(md_all_triaged.contains("Confirmed findings: **0**"));
    assert!(md_all_triaged.contains("_No vulnerabilities confirmed this time._"));
}
