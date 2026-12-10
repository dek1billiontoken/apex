use crate::event::Snapshot;
use crate::filter::{match_filter, parse_filter, Filter};
use crate::{EVENT_FINDING_CREATED, EVENT_FINDING_STATUS_CHANGED};

#[test]
fn test_parse_filter_malformed_falls_back_to_match_all() {
    let cases = [
        ("empty input", ""),
        ("invalid JSON", "{not json"),
        ("truncated JSON", r#"{"min_severity":"#),
        (
            "type mismatch",
            r#"{"min_severity": 123, "task_ids": "abc"}"#,
        ),
        ("top-level array", "[1,2,3]"),
    ];
    for (name, raw) in cases {
        let f = parse_filter(raw.as_bytes());
        assert!(
            f.min_severity.is_empty() && f.task_ids.is_empty() && f.asset_ids.is_empty(),
            "{}: malformed configuration should degrade to a zero-value Filter, got {:?}",
            name,
            f
        );
        let ev = Snapshot {
            kind: EVENT_FINDING_CREATED.to_string(),
            severity: "low".to_string(),
            vulnclass: "XSS".to_string(),
            ..Default::default()
        };
        assert!(
            match_filter(&f, &ev),
            "{}: a zero-value Filter should match all events",
            name
        );
    }
}

#[test]
fn test_match_severity_threshold() {
    let ev = |sev: &str| Snapshot {
        kind: EVENT_FINDING_CREATED.to_string(),
        severity: sev.to_string(),
        ..Default::default()
    };
    let cases = [
        ("", "low", true),
        ("", "critical", true),
        ("high", "critical", true),
        ("high", "high", true),
        ("high", "medium", false),
        ("high", "low", false),
        ("critical", "high", false),
        ("critical", "critical", true),
        ("low", "", false),
        ("low", "unknown", false),
        ("", "", true),
    ];
    for (min, sev, expect) in cases {
        let f = Filter {
            min_severity: min.to_string(),
            ..Default::default()
        };
        let got = match_filter(&f, &ev(sev));
        assert_eq!(got, expect, "min={:?} sev={:?}", min, sev);
    }
}

#[test]
fn test_match_scope_restrictions() {
    let ev = Snapshot {
        kind: EVENT_FINDING_CREATED.to_string(),
        severity: "high".to_string(),
        task_id: 7,
        asset_ids: vec![10, 20],
        vulnclass: "SQL injection".to_string(),
        ..Default::default()
    };
    let cases = [
        ("empty scope = unrestricted", Filter::default(), true),
        (
            "task hit",
            Filter {
                task_ids: vec![7],
                ..Default::default()
            },
            true,
        ),
        (
            "task miss",
            Filter {
                task_ids: vec![8],
                ..Default::default()
            },
            false,
        ),
        (
            "task multi-select with hit",
            Filter {
                task_ids: vec![8, 7],
                ..Default::default()
            },
            true,
        ),
        (
            "assets intersect",
            Filter {
                asset_ids: vec![20, 99],
                ..Default::default()
            },
            true,
        ),
        (
            "assets do not intersect",
            Filter {
                asset_ids: vec![99],
                ..Default::default()
            },
            false,
        ),
        (
            "task and asset both hit",
            Filter {
                task_ids: vec![7],
                asset_ids: vec![10],
                ..Default::default()
            },
            true,
        ),
        (
            "task hit but asset miss",
            Filter {
                task_ids: vec![7],
                asset_ids: vec![99],
                ..Default::default()
            },
            false,
        ),
    ];
    for (name, filter, expect) in cases {
        assert_eq!(match_filter(&filter, &ev), expect, "{}", name);
    }
}

#[test]
fn test_match_vuln_class_keywords() {
    let ev = |class: &str| Snapshot {
        kind: EVENT_FINDING_CREATED.to_string(),
        severity: "high".to_string(),
        vulnclass: class.to_string(),
        ..Default::default()
    };
    let cases = [
        ("empty include = accept all", Filter::default(), "any class", true),
        (
            "include hit",
            Filter {
                vulnclass_include: vec!["SQL".to_string()],
                ..Default::default()
            },
            "SQL injection",
            true,
        ),
        (
            "include miss",
            Filter {
                vulnclass_include: vec!["command execution".to_string()],
                ..Default::default()
            },
            "SQL injection",
            false,
        ),
        (
            "include multi-word any hit",
            Filter {
                vulnclass_include: vec!["command execution".to_string(), "SQL".to_string()],
                ..Default::default()
            },
            "SQL injection",
            true,
        ),
        (
            "case insensitive",
            Filter {
                vulnclass_include: vec!["sql".to_string()],
                ..Default::default()
            },
            "SQL injection",
            true,
        ),
        (
            "exclude hit excludes",
            Filter {
                vulnclass_exclude: vec!["information disclosure".to_string()],
                ..Default::default()
            },
            "information disclosure",
            false,
        ),
        (
            "exclude miss passes",
            Filter {
                vulnclass_exclude: vec!["information disclosure".to_string()],
                ..Default::default()
            },
            "SQL injection",
            true,
        ),
        (
            "exclusion takes precedence over inclusion",
            Filter {
                vulnclass_include: vec!["SQL".to_string()],
                vulnclass_exclude: vec!["injection".to_string()],
                ..Default::default()
            },
            "SQL injection",
            false,
        ),
        (
            "whitespace keywords ignored",
            Filter {
                vulnclass_include: vec!["".to_string(), "  ".to_string()],
                ..Default::default()
            },
            "SQL injection",
            false,
        ),
    ];
    for (name, filter, class, expect) in cases {
        assert_eq!(match_filter(&filter, &ev(class)), expect, "{}", name);
    }
}

#[test]
fn test_match_status_change_requires_opt_in() {
    let ev = Snapshot {
        kind: EVENT_FINDING_STATUS_CHANGED.to_string(),
        severity: "critical".to_string(),
        from_status: "pending".to_string(),
        to_status: "fixed".to_string(),
        ..Default::default()
    };
    assert!(!match_filter(
        &Filter {
            min_severity: "low".to_string(),
            ..Default::default()
        },
        &ev
    ));
    assert!(match_filter(
        &Filter {
            on_status_change: true,
            ..Default::default()
        },
        &ev
    ));
    let created = Snapshot {
        kind: EVENT_FINDING_CREATED.to_string(),
        severity: "critical".to_string(),
        ..Default::default()
    };
    assert!(match_filter(
        &Filter {
            min_severity: "low".to_string(),
            ..Default::default()
        },
        &created
    ));
}
