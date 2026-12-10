use std::sync::{Arc, Mutex};

use serde_json::Value;

use crate::channel::{is_permanent, CallContext, Channel, ConfigMap};
use crate::event::{Item, Limits, Message};
use crate::http::parse_url;
use crate::render::itoa;
use crate::slack::{
    add_test_slack_host, remove_test_slack_host, slack_text, SlackChannel, SLACK_TEXT_LIMIT,
};
use crate::tests::helpers::{batch_msg, single_msg, HttpResp, TestHttpServer};
use crate::severity_label;

struct SlackHostGuard {
    host: String,
}

impl SlackHostGuard {
    fn register(srv: &TestHttpServer) -> (Self, String) {
        let u = parse_url(&srv.url).expect("parse test server URL");
        let host = u.hostname;
        add_test_slack_host(&host);
        let url = format!("{}/services/T000/B000/XXXX", srv.url);
        (Self { host }, url)
    }
}

impl Drop for SlackHostGuard {
    fn drop(&mut self) {
        remove_test_slack_host(&self.host);
    }
}

#[test]
fn test_slack_validate() {
    let ok = [
        "https://hooks.slack.com/services/T000/B000/XXXX",
        "https://hooks.slack-gov.com/services/T000/B000/XXXX",
        "  https://hooks.slack.com/services/T000/B000/XXXX  ",
        "https://HOOKS.SLACK.COM/services/T000/B000/XXXX",
    ];
    for u in ok {
        let mut cfg = ConfigMap::new();
        cfg.insert("webhook".to_string(), Value::String(u.to_string()));
        assert!(SlackChannel.validate(&cfg).is_ok(), "{:?} should be accepted", u);
    }
    let bad = [
        "",
        "http://hooks.slack.com/services/T000/B000/XXXX",
        "https://hooks.slack.com.evil.com/services/T000/B000/XXXX",
        "https://evil.com/services/T000/B000/XXXX",
        "https://hooks.slack.com/other/T000/XXXX",
        "https://user@hooks.slack.com/services/T000/B000/XXXX",
        "https://hooks.slack.com/services/T0 00/B000/XXXX",
        "not a url XXXX",
    ];
    for u in bad {
        let mut cfg = ConfigMap::new();
        cfg.insert("webhook".to_string(), Value::String(u.to_string()));
        let err = SlackChannel
            .validate(&cfg)
            .expect_err(&format!("{:?} should be rejected", u));
        assert!(
            !err.contains("XXXX"),
            "error for {:?} leaks secret: {}",
            u,
            err
        );
    }
}

#[test]
fn test_slack_declares_webhook_as_secret_and_destination() {
    assert_eq!(SlackChannel.secret_keys(), &["webhook"]);
    assert_eq!(SlackChannel.destination_keys(), &["webhook"]);
    assert_eq!(SlackChannel.default_rate_per_min(), 60);
}

#[test]
fn test_slack_sends_text_payload() {
    let captured = Arc::new(Mutex::new(None));
    let cap_c = Arc::clone(&captured);
    let srv = TestHttpServer::capture_post("ok", move |body, req| {
        *cap_c.lock().unwrap() = Some((
            body.unwrap(),
            req.method.clone(),
            req.headers.get("content-type").cloned().unwrap_or_default(),
        ));
    });
    let (_g, url) = SlackHostGuard::register(&srv);
    let mut cfg = ConfigMap::new();
    cfg.insert("webhook".to_string(), Value::String(url));
    let kept = SlackChannel
        .send(&CallContext::default(), &cfg, &single_msg())
        .expect("send");
    assert_eq!(kept, 1);

    let guard = captured.lock().unwrap();
    let (body, method, ctype) = guard.as_ref().unwrap();
    assert_eq!(method, "POST");
    assert!(ctype.starts_with("application/json"));
    assert_eq!(body["unfurl_links"], Value::Bool(false));
    assert_eq!(body["unfurl_media"], Value::Bool(false));
    let text = body["text"].as_str().unwrap();
    assert!(text.contains(&format!("*[{}]", severity_label("high"))));
    assert!(text.contains("<https://artex.local/function/findings/detail?id=42|View details>"));
}

#[test]
fn test_slack_escapes_untrusted_content() {
    let captured = Arc::new(Mutex::new(String::new()));
    let cap_c = Arc::clone(&captured);
    let srv = TestHttpServer::capture_post("ok", move |body, _| {
        *cap_c.lock().unwrap() = body.unwrap()["text"].as_str().unwrap().to_string();
    });
    let (_g, url) = SlackHostGuard::register(&srv);
    let mut cfg = ConfigMap::new();
    cfg.insert("webhook".to_string(), Value::String(url));
    let m = Message {
        items: vec![Item {
            severity: "high".to_string(),
            name: "<!channel> & <https://evil.example|click>".to_string(),
            summary: "<@U123> a & b".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    SlackChannel
        .send(&CallContext::default(), &cfg, &m)
        .expect("send");
    let text = captured.lock().unwrap().clone();
    for raw in ["<!channel>", "<@U123>", "<https://evil.example|click>"] {
        assert!(!text.contains(raw), "untrusted {:?} leaked: {}", raw, text);
    }
    for want in [
        "&lt;!channel&gt; &amp; &lt;https://evil.example|click&gt;",
        "&lt;@U123&gt; a &amp; b",
    ] {
        assert!(text.contains(want), "missing escaped {:?} in {}", want, text);
    }
}

#[test]
fn test_slack_keeps_plain_mentions_as_text() {
    let captured = Arc::new(Mutex::new(Value::Null));
    let cap_c = Arc::clone(&captured);
    let srv = TestHttpServer::capture_post("ok", move |body, _| {
        *cap_c.lock().unwrap() = body.unwrap();
    });
    let (_g, url) = SlackHostGuard::register(&srv);
    let mut cfg = ConfigMap::new();
    cfg.insert("webhook".to_string(), Value::String(url));
    let m = Message {
        items: vec![Item {
            severity: "high".to_string(),
            name: "Admin panel @channel".to_string(),
            summary: "@here @everyone @admin".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    SlackChannel
        .send(&CallContext::default(), &cfg, &m)
        .expect("send");
    let body = captured.lock().unwrap().clone();
    assert_eq!(body["link_names"], Value::Bool(false));
    let text = body["text"].as_str().unwrap();
    for want in ["Admin panel @channel", "@here @everyone @admin"] {
        assert!(text.contains(want));
    }
    for special in ["<!channel>", "<!here>", "<!everyone>"] {
        assert!(!text.contains(special));
    }
}

#[test]
fn test_slack_digest_packs_within_limit() {
    let mut m = batch_msg(300);
    for (i, it) in m.items.iter_mut().enumerate() {
        it.name = format!("vuln🙂{}", itoa(i as isize));
        it.summary = "漏洞".repeat(50);
    }
    let (text, kept) = slack_text(&m);
    assert!(kept > 0 && kept < 300, "kept = {}", kept);
    assert!(text.chars().count() <= SLACK_TEXT_LIMIT as usize);
    assert!(text.contains("300 total"));
    assert!(text.contains("<https://artex.local/function/findings|View all on the platform>"));

    let (_, kept_small) = slack_text(&batch_msg(3));
    assert_eq!(kept_small, 3);
}

#[test]
fn test_slack_error_classification() {
    let cases = [
        (429u16, "rate_limited", false),
        (404, "no_service", true),
        (500, "rollup_error", false),
    ];
    for (code, body, permanent) in cases {
        let srv = TestHttpServer::start(move |_| HttpResp::json(code, body));
        let (_g, url) = SlackHostGuard::register(&srv);
        let mut cfg = ConfigMap::new();
        cfg.insert("webhook".to_string(), Value::String(url));
        let err = SlackChannel
            .send(&CallContext::default(), &cfg, &single_msg())
            .expect_err("should error");
        assert_eq!(
            is_permanent(Some(&err)),
            permanent,
            "HTTP {} {}: {}",
            code,
            body,
            err
        );
        assert!(!err.to_string().contains("XXXX"));
    }
}

#[test]
fn test_slack_keeps_untrusted_fields_on_one_line() {
    let single = Message {
        items: vec![Item {
            severity: "high".to_string(),
            name: "title".to_string(),
            vulnclass: "c\n*Fake*: x".to_string(),
            assets: vec!["h\n>q".to_string()],
            ..Default::default()
        }],
        ..Default::default()
    };
    let (text, _) = slack_text(&single);
    for forged in ["\n*Fake*", "\n&gt;q"] {
        assert!(!text.contains(forged), "forged line {:?} in {}", forged, text);
    }
    let mut digest = batch_msg(1);
    digest.items[0].name = "a\n2. Critical · *fake* entry".to_string();
    let (text, _) = slack_text(&digest);
    assert!(!text.contains("\n2. Critical"));
}

#[test]
fn test_slack_truncation_keeps_entities_and_links() {
    let mut m = single_msg();
    m.limits = Some(Limits {
        summary_runes: 0,
        assets_shown: 3,
    });
    m.items[0].summary = "&".repeat(5000);
    let (text, _) = slack_text(&m);
    assert!(text.chars().count() <= SLACK_TEXT_LIMIT as usize);
    let suffix = "<https://artex.local/function/findings/detail?id=42|View details>";
    assert!(text.ends_with(suffix));
    let body = text.strip_suffix(suffix).unwrap();
    if let Some(amp) = body.rfind('&') {
        assert!(body[amp..].contains(';'), "entity split: {:?}", &body[amp..]);
    }
}
