use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::Value;

use crate::channel::{CallContext, Channel, ConfigMap};
use crate::dingtalk::DingTalkChannel;
use crate::email::EmailChannel;
use crate::event::{Item, Message};
use crate::http::{
    is_blocked_dial_ip, parse_url, validate_http_url, AllowLocalTargetsGuard,
    ALLOW_LOCAL_TARGETS_ENV,
};
use crate::tests::helpers::{assert_no_secret, email_cfg, single_msg, FakeSmtp, HttpResp, TestHttpServer};
use crate::tests::redact_test::LEAK_PROBE_TOKEN;

#[test]
fn test_dial_guard_rejects_loopback_by_default() {
    let hit = Arc::new(AtomicBool::new(false));
    let hit_c = Arc::clone(&hit);
    let srv = TestHttpServer::start(move |_| {
        hit_c.store(true, Ordering::SeqCst);
        HttpResp::json(200, r#"{"errcode":0}"#)
    });

    let _guard = AllowLocalTargetsGuard::new(false);
    let mut cfg = ConfigMap::new();
    cfg.insert(
        "webhook".to_string(),
        Value::String(format!("{}/robot/send", srv.url)),
    );
    let msg = Message {
        items: vec![Item {
            severity: "high".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let err = DingTalkChannel
        .send(&CallContext::default(), &cfg, &msg)
        .expect_err("delivery to loopback should not be allowed by default");
    assert!(!hit.load(Ordering::SeqCst), "guard did not work");
    assert!(
        err.to_string().contains(ALLOW_LOCAL_TARGETS_ENV),
        "refusal message should explain how to opt in: {}",
        err
    );
}

#[test]
fn test_dial_guard_allows_loopback_when_opted_in() {
    let srv = TestHttpServer::reply(200, r#"{"errcode":0,"errmsg":"ok"}"#);
    let _guard = AllowLocalTargetsGuard::new(true);
    let mut cfg = ConfigMap::new();
    cfg.insert(
        "webhook".to_string(),
        Value::String(format!("{}/robot/send", srv.url)),
    );
    let msg = Message {
        items: vec![Item {
            severity: "high".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    DingTalkChannel
        .send(&CallContext::default(), &cfg, &msg)
        .expect("delivery should work once explicitly allowed");
}

#[test]
fn test_is_blocked_dial_ip() {
    let blocked = [
        "127.0.0.1",
        "127.1.2.3",
        "::1",
        "169.254.169.254",
        "169.254.1.1",
        "fe80::1",
        "0.0.0.0",
        "::",
        "224.0.0.1",
        "ff02::1",
        "::ffff:127.0.0.1",
    ];
    for s in blocked {
        let ip: IpAddr = s.parse().unwrap();
        assert!(is_blocked_dial_ip(Some(ip)), "{} should be rejected", s);
    }
    assert!(is_blocked_dial_ip(None), "None should be rejected");

    let allowed = [
        "10.0.0.5",
        "172.16.3.4",
        "192.168.1.10",
        "8.8.8.8",
        "2606:4700::1111",
    ];
    for s in allowed {
        let ip: IpAddr = s.parse().unwrap();
        assert!(!is_blocked_dial_ip(Some(ip)), "{} should be allowed", s);
    }
}

#[test]
fn test_validate_http_url_rejects_literal_private_targets() {
    let _guard = AllowLocalTargetsGuard::new(false);
    for raw in [
        "http://127.0.0.1:8080/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]:8080/hook",
    ] {
        assert!(
            validate_http_url(raw).is_err(),
            "{} should be rejected at configuration time",
            raw
        );
    }
    for raw in [
        "https://oapi.dingtalk.com/robot/send",
        "http://10.0.0.9/hook",
    ] {
        assert!(
            validate_http_url(raw).is_ok(),
            "{} should pass validation",
            raw
        );
    }
}

#[test]
fn test_validate_http_url_error_never_leaks_credentials() {
    let cases = [
        format!("http://127.0.0.1/%zz?access_token={}", LEAK_PROBE_TOKEN),
        format!(
            "https://a.example.com:port/x?access_token={}",
            LEAK_PROBE_TOKEN
        ),
        format!("http://[::1?access_token={}", LEAK_PROBE_TOKEN),
    ];
    for raw in &cases {
        assert!(
            parse_url(raw).is_err(),
            "{:?} should have failed to parse",
            raw
        );
        let err = validate_http_url(raw).expect_err("should fail validation");
        assert_no_secret(&err, LEAK_PROBE_TOKEN);
    }
    let _guard = AllowLocalTargetsGuard::new(false);
    let mut cfg = ConfigMap::new();
    cfg.insert("webhook".to_string(), Value::String(cases[0].clone()));
    let err = DingTalkChannel
        .validate(&cfg)
        .expect_err("invalid address should fail validation");
    assert_no_secret(&err, LEAK_PROBE_TOKEN);
}

#[test]
fn test_email_dial_guard_rejects_loopback_by_default() {
    let f = FakeSmtp::start();
    let cfg = email_cfg(&f, None);

    let _guard = AllowLocalTargetsGuard::new(false);
    let err = EmailChannel
        .send(&CallContext::default(), &cfg, &single_msg())
        .expect_err("delivering email to loopback should not be allowed by default");
    assert!(
        !f.saw_command("EHLO") && !f.saw_command("HELO"),
        "SMTP session was established despite guard"
    );
    assert!(
        err.to_string().contains(ALLOW_LOCAL_TARGETS_ENV),
        "refusal message should explain how to opt in: {}",
        err
    );
}

#[test]
fn test_email_dial_guard_allows_loopback_when_opted_in() {
    let f = FakeSmtp::start();
    let cfg = email_cfg(&f, None);

    let _guard = AllowLocalTargetsGuard::new(true);
    EmailChannel
        .send(&CallContext::default(), &cfg, &single_msg())
        .expect("local SMTP should be deliverable once explicitly allowed");
    assert!(f.saw_command("EHLO"), "no EHLO seen");
}
