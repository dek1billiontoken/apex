use std::sync::{Arc, Mutex};

use base64::Engine;
use serde_json::Value;

use crate::channel::{
    get_channel, is_permanent, kinds, permanent, valid_kind, CallContext, Channel, ConfigMap,
    NotifyError,
};
use crate::dingtalk::DingTalkChannel;
use crate::email::{build_email_message, smtp_stage_error};
use crate::event::{Item, Message};
use crate::feishu::FeishuChannel;
use crate::html::html_body;
use crate::telegram::{telegram_html, TelegramChannel};
use crate::tests::helpers::{batch_msg, single_msg, TestHttpServer};
use crate::webhook::WebhookChannel;
use crate::wecom::{WeComChannel, WECOM_MARKDOWN_LIMIT};
use crate::{
    KIND_DINGTALK, KIND_EMAIL, KIND_FEISHU, KIND_SLACK, KIND_TELEGRAM, KIND_WEBHOOK, KIND_WECOM,
};

#[test]
fn test_dingtalk_sends_action_card_when_link_present() {
    let captured = Arc::new(Mutex::new(Value::Null));
    let cap_c = Arc::clone(&captured);
    let srv = TestHttpServer::capture_post(r#"{"errcode":0,"errmsg":"ok"}"#, move |body, _| {
        *cap_c.lock().unwrap() = body.unwrap();
    });
    let mut cfg = ConfigMap::new();
    cfg.insert("webhook".to_string(), Value::String(srv.url.clone()));
    DingTalkChannel
        .send(&CallContext::default(), &cfg, &single_msg())
        .expect("delivery failed");

    let body = captured.lock().unwrap().clone();
    assert_eq!(body["msgtype"], Value::String("actionCard".to_string()));
    assert_eq!(
        body["actionCard"]["singleURL"],
        Value::String("https://artex.local/function/findings/detail?id=42".to_string())
    );
}

#[test]
fn test_dingtalk_falls_back_to_markdown_for_batch() {
    let captured = Arc::new(Mutex::new(Value::Null));
    let cap_c = Arc::clone(&captured);
    let srv = TestHttpServer::capture_post(r#"{"errcode":0,"errmsg":"ok"}"#, move |body, _| {
        *cap_c.lock().unwrap() = body.unwrap();
    });
    let mut cfg = ConfigMap::new();
    cfg.insert("webhook".to_string(), Value::String(srv.url.clone()));
    DingTalkChannel
        .send(&CallContext::default(), &cfg, &batch_msg(3))
        .expect("delivery failed");

    let body = captured.lock().unwrap().clone();
    assert_eq!(body["msgtype"], Value::String("markdown".to_string()));
    assert!(body["markdown"]["text"]
        .as_str()
        .unwrap()
        .contains("in the last 30 minutes"));
}

#[test]
fn test_dingtalk_business_error_is_permanent() {
    let srv = TestHttpServer::reply(200, r#"{"errcode":310000,"errmsg":"keywords not in content"}"#);
    let mut cfg = ConfigMap::new();
    cfg.insert("webhook".to_string(), Value::String(srv.url.clone()));
    let err = DingTalkChannel
        .send(&CallContext::default(), &cfg, &single_msg())
        .expect_err("errcode != 0 should error");
    assert!(is_permanent(Some(&err)));
    assert!(err.to_string().contains("310000"));
}

#[test]
fn test_wecom_truncates_cjk_within_byte_limit() {
    let content_len = Arc::new(Mutex::new(0usize));
    let cl_c = Arc::clone(&content_len);
    let srv = TestHttpServer::capture_post(r#"{"errcode":0,"errmsg":"ok"}"#, move |body, _| {
        let content = body.unwrap()["markdown"]["content"]
            .as_str()
            .unwrap()
            .to_string();
        *cl_c.lock().unwrap() = content.len();
    });
    let mut cfg = ConfigMap::new();
    cfg.insert("webhook".to_string(), Value::String(srv.url.clone()));
    WeComChannel
        .send(&CallContext::default(), &cfg, &batch_msg(200))
        .expect("delivery failed");
    let len = *content_len.lock().unwrap();
    assert!(len > 0 && len <= WECOM_MARKDOWN_LIMIT as usize);
}

#[test]
fn test_wecom_rate_limit_is_retryable_but_key_error_is_permanent() {
    let limited = TestHttpServer::reply(200, r#"{"errcode":45009,"errmsg":"api freq out of limit"}"#);
    let mut cfg1 = ConfigMap::new();
    cfg1.insert("webhook".to_string(), Value::String(limited.url.clone()));
    let err = WeComChannel
        .send(&CallContext::default(), &cfg1, &single_msg())
        .expect_err("45009 should error");
    assert!(!is_permanent(Some(&err)));

    let bad_key = TestHttpServer::reply(200, r#"{"errcode":93000,"errmsg":"invalid webhook url"}"#);
    let mut cfg2 = ConfigMap::new();
    cfg2.insert("webhook".to_string(), Value::String(bad_key.url.clone()));
    let err = WeComChannel
        .send(&CallContext::default(), &cfg2, &single_msg())
        .expect_err("93000 should error");
    assert!(is_permanent(Some(&err)));
}

#[test]
fn test_feishu_card_structure_and_sign() {
    let captured = Arc::new(Mutex::new(Value::Null));
    let cap_c = Arc::clone(&captured);
    let srv = TestHttpServer::capture_post(r#"{"code":0,"msg":"success"}"#, move |body, _| {
        *cap_c.lock().unwrap() = body.unwrap();
    });
    let mut cfg = ConfigMap::new();
    cfg.insert("webhook".to_string(), Value::String(srv.url.clone()));
    cfg.insert("secret".to_string(), Value::String("SECtest123".to_string()));
    FeishuChannel
        .send(&CallContext::default(), &cfg, &single_msg())
        .expect("delivery failed");

    let body = captured.lock().unwrap().clone();
    assert_eq!(body["msg_type"], Value::String("interactive".to_string()));
    assert_eq!(
        body["card"]["header"]["template"],
        Value::String("orange".to_string())
    );
    assert!(!body["sign"].is_null() && !body["timestamp"].is_null());

    let elements = body["card"]["elements"].as_array().unwrap();
    let found_button = elements.iter().any(|e| {
        e["tag"].as_str() == Some("action")
            && e["actions"].as_array().is_some_and(|acts| {
                acts.iter().any(|a| {
                    a["url"].as_str() == Some("https://artex.local/function/findings/detail?id=42")
                })
            })
    });
    assert!(found_button, "no button pointing to detail page");
}

#[test]
fn test_feishu_without_secret_omits_sign() {
    let captured = Arc::new(Mutex::new(Value::Null));
    let cap_c = Arc::clone(&captured);
    let srv = TestHttpServer::capture_post(r#"{"code":0,"msg":"success"}"#, move |body, _| {
        *cap_c.lock().unwrap() = body.unwrap();
    });
    let mut cfg = ConfigMap::new();
    cfg.insert("webhook".to_string(), Value::String(srv.url.clone()));
    FeishuChannel
        .send(&CallContext::default(), &cfg, &single_msg())
        .expect("delivery failed");

    let body = captured.lock().unwrap().clone();
    assert!(body["sign"].is_null() && body["timestamp"].is_null());
}

#[test]
fn test_telegram_escapes_html_in_untrusted_content() {
    let captured = Arc::new(Mutex::new(Value::Null));
    let cap_c = Arc::clone(&captured);
    let srv = TestHttpServer::capture_post(r#"{"ok":true}"#, move |body, _| {
        *cap_c.lock().unwrap() = body.unwrap();
    });
    let mut cfg = ConfigMap::new();
    cfg.insert("bot_token".to_string(), Value::String("tok".to_string()));
    cfg.insert("chat_id".to_string(), Value::String("1".to_string()));
    cfg.insert("base_url".to_string(), Value::String(srv.url.clone()));
    let m = Message {
        items: vec![Item {
            severity: "high".to_string(),
            name: "<script>alert(1)</script>".to_string(),
            summary: "a & b < c".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    TelegramChannel
        .send(&CallContext::default(), &cfg, &m)
        .expect("delivery failed");

    let body = captured.lock().unwrap().clone();
    assert_eq!(body["parse_mode"], Value::String("HTML".to_string()));
    let text = body["text"].as_str().unwrap();
    assert!(!text.contains("<script>"));
    assert!(text.contains("&lt;script&gt;"));
    assert!(text.contains("a &amp; b"));
}

#[test]
fn test_telegram_error_classification() {
    let rate_limited =
        TestHttpServer::reply(200, r#"{"ok":false,"error_code":429,"description":"Too Many Requests"}"#);
    let mut cfg1 = ConfigMap::new();
    cfg1.insert("bot_token".to_string(), Value::String("tok".to_string()));
    cfg1.insert("chat_id".to_string(), Value::String("1".to_string()));
    cfg1.insert(
        "base_url".to_string(),
        Value::String(rate_limited.url.clone()),
    );
    let err = TelegramChannel
        .send(&CallContext::default(), &cfg1, &single_msg())
        .expect_err("429 should error");
    assert!(!is_permanent(Some(&err)));

    let forbidden = TestHttpServer::reply(
        200,
        r#"{"ok":false,"error_code":403,"description":"bot was blocked by the user"}"#,
    );
    let mut cfg2 = ConfigMap::new();
    cfg2.insert("bot_token".to_string(), Value::String("tok".to_string()));
    cfg2.insert("chat_id".to_string(), Value::String("1".to_string()));
    cfg2.insert("base_url".to_string(), Value::String(forbidden.url.clone()));
    let err = TelegramChannel
        .send(&CallContext::default(), &cfg2, &single_msg())
        .expect_err("403 should error");
    assert!(is_permanent(Some(&err)));
}

#[test]
fn test_webhook_default_template_produces_valid_json() {
    let captured = Arc::new(Mutex::new(Value::Null));
    let cap_c = Arc::clone(&captured);
    let srv = TestHttpServer::capture_post(r#"{"ok":true}"#, move |body, _| {
        *cap_c.lock().unwrap() = body.unwrap();
    });
    let mut cfg = ConfigMap::new();
    cfg.insert("url".to_string(), Value::String(srv.url.clone()));
    WebhookChannel
        .send(&CallContext::default(), &cfg, &single_msg())
        .expect("delivery failed");

    let body = captured.lock().unwrap().clone();
    assert_eq!(
        body["title"],
        Value::String(r#"[🟠 High] login page "SQL injection" risk"#.to_string())
    );
    let items = body["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(
        items[0]["summary"],
        Value::String("param id\nunfiltered leads to injection".to_string())
    );
    assert!(items[0]["finding_id"].is_number());
}

#[test]
fn test_webhook_custom_template_and_headers() {
    let captured = Arc::new(Mutex::new((Value::Null, String::new())));
    let cap_c = Arc::clone(&captured);
    let srv = TestHttpServer::capture_post(r#"{"ok":true}"#, move |body, req| {
        let tok = req.headers.get("x-token").cloned().unwrap_or_default();
        *cap_c.lock().unwrap() = (body.unwrap(), tok);
    });
    let cfg: ConfigMap = serde_json::from_value(serde_json::json!({
        "url": srv.url,
        "headers": {"X-Token": "s3cret"},
        "body_template": r#"{"msg": {{json (printf "%d items" .Count)}}, "first": {{json (index .Items 0).Name}}}"#
    }))
    .unwrap();
    WebhookChannel
        .send(&CallContext::default(), &cfg, &batch_msg(3))
        .expect("delivery failed");

    let (body, tok) = captured.lock().unwrap().clone();
    assert_eq!(tok, "s3cret");
    assert_eq!(body["msg"], Value::String("3 items".to_string()));
    assert_eq!(body["first"], Value::String("vuln1".to_string()));
}

#[test]
fn test_webhook_rejects_non_json_render_result() {
    let cfg: ConfigMap = serde_json::from_value(serde_json::json!({
        "url": "https://example.com/hook",
        "body_template": "not json at all"
    }))
    .unwrap();
    let err = WebhookChannel
        .send(&CallContext::default(), &cfg, &single_msg())
        .expect_err("non-JSON should fail");
    assert!(is_permanent(Some(&err)));
}

#[test]
fn test_webhook_validate_catches_bad_config_early() {
    let bad = [
        serde_json::json!({}),
        serde_json::json!({"url": "file:///etc/passwd"}),
        serde_json::json!({"url": "https://example.com", "method": "DELETE"}),
        serde_json::json!({"url": "https://example.com", "body_template": "{{.Items."}),
    ];
    for (i, val) in bad.into_iter().enumerate() {
        let cfg: ConfigMap = serde_json::from_value(val).unwrap();
        assert!(
            WebhookChannel.validate(&cfg).is_err(),
            "config {} should be rejected",
            i
        );
    }
}

#[test]
fn test_email_message_is_well_formed() {
    let msg = build_email_message(
        "artex@example.com",
        &["a@example.com".to_string(), "b@example.com".to_string()],
        &single_msg(),
    )
    .expect("build_email_message");
    assert!(msg.starts_with("From: artex@example.com\r\n"));
    assert!(msg.contains("To: a@example.com, b@example.com\r\n"));
    assert!(msg.contains("Subject: =?utf-8?"));

    let (_, body_b64) = msg.split_once("\r\n\r\n").expect("header/body separator");
    let cleaned = body_b64.replace("\r\n", "");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(cleaned.trim())
        .expect("base64 decode");
    let html = String::from_utf8(decoded).unwrap();
    assert!(html.starts_with("<div"));
    assert!(html.contains(r#""SQL injection""#));
}

#[test]
fn test_email_escapes_structural_injection() {
    let m = Message {
        items: vec![Item {
            severity: "high".to_string(),
            name: "<script>alert(1)</script>".to_string(),
            summary: "a & b > c".to_string(),
            detail_url: r#"https://artex.local/x?a="onmouseover=alert(1)"#.to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let html = html_body(&m, 0);
    assert!(!html.contains("<script>"));
    assert!(html.contains("&lt;script&gt;"));
    assert!(html.contains("a &amp; b &gt; c"));
    assert!(!html.contains(r#"onmouseover=alert(1)">"#));
    assert!(html.contains("&quot;"));
}

#[test]
fn test_channel_validate_reports_missing_fields() {
    let cases = [
        (KIND_DINGTALK, serde_json::json!({}), "Webhook"),
        (KIND_FEISHU, serde_json::json!({}), "Webhook"),
        (KIND_WECOM, serde_json::json!({}), "Webhook"),
        (KIND_SLACK, serde_json::json!({}), "Webhook"),
        (KIND_TELEGRAM, serde_json::json!({}), "Bot Token"),
        (
            KIND_TELEGRAM,
            serde_json::json!({"bot_token": "t"}),
            "Chat ID",
        ),
        (KIND_EMAIL, serde_json::json!({}), "SMTP"),
        (KIND_EMAIL, serde_json::json!({"host": "h"}), "port"),
        (
            KIND_EMAIL,
            serde_json::json!({"host": "h", "port": 587, "from": "f"}),
            "recipient",
        ),
    ];
    for (kind, val, substr) in cases {
        let ch = get_channel(kind).expect("channel registered");
        let cfg: ConfigMap = serde_json::from_value(val).unwrap();
        let err = ch
            .validate(&cfg)
            .expect_err(&format!("{} should fail validation", kind));
        assert!(
            err.contains(substr),
            "{}'s error should mention {:?}, got {:?}",
            kind,
            substr,
            err
        );
    }
}

#[test]
fn test_email_smtp_error_classification() {
    let cases = [
        ("450 4.7.1 Greylisting in action, please come back later", false),
        ("451 4.3.0 Temporary system failure", false),
        ("452 4.2.2 Mailbox full", false),
        ("550 5.1.1 User unknown", true),
        ("553 5.1.3 Bad address syntax", true),
        ("554 5.7.1 Relay access denied", true),
        ("unexpected EOF", false),
        ("", false),
    ];
    for (reply, perm) in cases {
        let err = smtp_stage_error("recipient rejected", reply);
        assert_eq!(is_permanent(Some(&err)), perm, "reply {:?}", reply);
        if !reply.is_empty() {
            assert!(err.to_string().contains(reply));
        }
    }
}

#[test]
fn test_registry_covers_all_kinds() {
    let want = [
        KIND_DINGTALK,
        KIND_EMAIL,
        KIND_FEISHU,
        KIND_SLACK,
        KIND_TELEGRAM,
        KIND_WEBHOOK,
        KIND_WECOM,
    ];
    let got = kinds();
    assert_eq!(got.len(), want.len());
    for k in want {
        assert!(valid_kind(k));
        let ch = get_channel(k).unwrap();
        assert_eq!(ch.kind(), k);
    }
    assert!(!valid_kind("nope"));
}

#[test]
fn test_permanent_error_unwrap() {
    let err = permanent(Some(NotifyError::retryable("sentinel"))).unwrap();
    assert!(is_permanent(Some(&err)));
    assert!(err.to_string().contains("sentinel"));
    assert!(permanent(None).is_none());
    assert!(!is_permanent(None));
}

#[test]
fn test_telegram_keeps_untrusted_fields_on_one_line() {
    let single = Message {
        items: vec![Item {
            severity: "high".to_string(),
            name: "title".to_string(),
            vulnclass: "c\nFake: x".to_string(),
            assets: vec!["h\nq".to_string()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let (text, _) = telegram_html(&single);
    for forged in ["\nFake", "\nq"] {
        assert!(!text.contains(forged), "forged line {:?} in {}", forged, text);
    }
    let mut digest = batch_msg(1);
    digest.items[0].name = "a\n2. Critical · fake entry".to_string();
    let (text, _) = telegram_html(&digest);
    assert!(!text.contains("\n2. Critical"));
}
