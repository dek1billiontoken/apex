use serde_json::Value;

use crate::channel::{
    cfg_bool, cfg_int, cfg_strings, is_permanent, CallContext, Channel, ConfigMap,
};
use crate::email::{build_email_message, EmailChannel};
use crate::event::Snapshot;
use crate::filter::{match_filter, parse_filter, Filter};
use crate::tests::helpers::{email_cfg, single_msg, FakeSmtp};
use crate::EVENT_FINDING_CREATED;

#[test]
fn test_email_send_delivers_full_message() {
    let f = FakeSmtp::start();
    f.state.lock().unwrap().advertise_auth = true;
    let mut extra = ConfigMap::new();
    extra.insert("username".to_string(), Value::String("artex".to_string()));
    extra.insert("password".to_string(), Value::String("pw".to_string()));
    let cfg = email_cfg(&f, Some(extra));

    EmailChannel
        .send(&CallContext::default(), &cfg, &single_msg())
        .expect("delivery failed");

    for want in [
        "MAIL FROM:<artex@example.com>",
        "RCPT TO:<a@example.com>",
        "RCPT TO:<b@example.com>",
        "DATA",
        "AUTH",
        "QUIT",
    ] {
        assert!(
            f.saw_command(want),
            "SMTP session missing {:?}, actual: {:?}",
            want,
            f.commands()
        );
    }

    let body = f.body();
    assert!(!body.is_empty());
    assert!(body.contains("Content-Type: text/html"));
    assert!(body.contains("base64"));
    assert!(body.contains("a@example.com, b@example.com"));
}

#[test]
fn test_email_message_has_date_and_message_id() {
    let mut ids = std::collections::HashSet::new();
    for _ in 0..2 {
        let raw = build_email_message(
            "artex@example.com",
            &["a@example.com".to_string()],
            &single_msg(),
        )
        .expect("build_email_message");
        assert!(raw.contains("\r\nDate: "), "missing Date header:\n{}", raw);
        let msg_id_line = raw
            .lines()
            .find(|l| l.starts_with("Message-ID: "))
            .expect("missing Message-ID");
        let id = msg_id_line.trim_start_matches("Message-ID: ").trim();
        assert!(
            id.starts_with('<') && id.ends_with("@example.com>"),
            "Message-ID {:?}, want <...@example.com>",
            id
        );
        ids.insert(id.to_string());
    }
    assert_eq!(ids.len(), 2, "two messages share a Message-ID");
}

#[test]
fn test_email_send_without_auth() {
    let f = FakeSmtp::start();
    let cfg = email_cfg(&f, None);
    EmailChannel
        .send(&CallContext::default(), &cfg, &single_msg())
        .expect("delivery failed");
    assert!(!f.saw_command("AUTH"));
}

#[test]
fn test_email_send_classifies_smtp_replies() {
    let cases = [
        (
            "recipient permanently rejected with 550",
            "550 5.1.1 User unknown",
            "250 OK",
            true,
        ),
        (
            "recipient hits 450 greylisting",
            "450 4.7.1 Greylisting in action",
            "250 OK",
            false,
        ),
        (
            "recipient hits 452 mailbox full",
            "452 4.2.2 Mailbox full",
            "250 OK",
            false,
        ),
        (
            "sender permanently rejected with 553",
            "250 OK",
            "553 5.1.3 Bad address",
            true,
        ),
        (
            "sender hits 451 temporary error",
            "250 OK",
            "451 4.3.0 Temporary failure",
            false,
        ),
    ];
    for (name, rcpt_reply, mail_reply, permanent) in cases {
        let f = FakeSmtp::start();
        {
            let mut st = f.state.lock().unwrap();
            st.rcpt_reply = rcpt_reply.to_string();
            st.mail_reply = mail_reply.to_string();
        }
        let err = EmailChannel
            .send(&CallContext::default(), &email_cfg(&f, None), &single_msg())
            .expect_err(&format!("{}: should error", name));
        assert_eq!(
            is_permanent(Some(&err)),
            permanent,
            "{}: wrong permanent classification ({})",
            name,
            err
        );
        let rcpt_code = rcpt_reply.split_whitespace().next().unwrap();
        let mail_code = mail_reply.split_whitespace().next().unwrap();
        let msg = err.to_string();
        assert!(msg.contains(rcpt_code) || msg.contains(mail_code));
    }
}

#[test]
fn test_email_validate_reports_missing_fields() {
    let cases = [
        (
            "missing host",
            serde_json::json!({"port": 25, "from": "a@b.c", "to": ["d@e.f"]}),
        ),
        (
            "missing port",
            serde_json::json!({"host": "smtp.example.com"}),
        ),
        (
            "port out of range",
            serde_json::json!({"host": "h", "port": 70000, "from": "a@b.c", "to": ["d@e.f"]}),
        ),
        (
            "missing from",
            serde_json::json!({"host": "h", "port": 25, "to": ["d@e.f"]}),
        ),
        (
            "missing to",
            serde_json::json!({"host": "h", "port": 25, "from": "a@b.c"}),
        ),
    ];
    for (name, val) in cases {
        let cfg: ConfigMap = serde_json::from_value(val).unwrap();
        assert!(
            EmailChannel.validate(&cfg).is_err(),
            "{}: should fail validation",
            name
        );
    }
}

#[test]
fn test_email_config_tolerance() {
    let cfg: ConfigMap = serde_json::from_value(serde_json::json!({
        "host": "smtp.example.com",
        "port": "587",
        "from": "a@b.c",
        "to": "d@e.f",
        "tls": "true"
    }))
    .unwrap();
    EmailChannel
        .validate(&cfg)
        .expect("should tolerate numbers in string form");
    assert_eq!(cfg_int(&cfg, "port"), 587);
    assert!(cfg_bool(&cfg, "tls"));
    assert_eq!(cfg_strings(&cfg, "to"), vec!["d@e.f".to_string()]);
}

#[test]
fn test_filter_validate_rejects_typo() {
    for s in ["", "low", "medium", "high", "critical"] {
        let f = Filter {
            min_severity: s.to_string(),
            ..Default::default()
        };
        assert!(f.validate().is_ok(), "valid threshold {:?} rejected", s);
    }
    for s in ["hgih", "HIGH", "severe", "high ", "crit"] {
        let f = Filter {
            min_severity: s.to_string(),
            ..Default::default()
        };
        let err = f
            .validate()
            .expect_err(&format!("invalid threshold {:?} should be rejected", s));
        assert!(err.contains("low") && err.contains("critical"));
    }
}

#[test]
fn test_filter_validate_is_write_time_only() {
    let raw = br#"{"min_severity":"hgih"}"#;
    let f = parse_filter(raw);
    assert_eq!(f.min_severity, "hgih");
    let _ = match_filter(
        &f,
        &Snapshot {
            kind: EVENT_FINDING_CREATED.to_string(),
            severity: "critical".to_string(),
            ..Default::default()
        },
    );
}
