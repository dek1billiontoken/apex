use serde_json::Value;

use crate::channel::{CallContext, Channel, ConfigMap};
use crate::dingtalk::DingTalkChannel;
use crate::event::{Item, Message};
use crate::feishu::FeishuChannel;
use crate::http::{
    redact_request_target, redact_transport_error, redact_url_error, redact_urls_in_text, UrlError,
};
use crate::telegram::TelegramChannel;
use crate::tests::helpers::{assert_no_secret, HttpResp, TestHttpServer};
use crate::webhook::WebhookChannel;
use crate::wecom::WeComChannel;

pub const LEAK_PROBE_TOKEN: &str = "LEAKPROBE0123456789abcdef";

#[test]
fn test_channel_errors_never_leak_credentials() {
    let cases: Vec<(&str, Box<dyn Channel>, ConfigMap)> = vec![
        (
            "DingTalk access_token in query",
            Box::new(DingTalkChannel),
            [(
                "webhook".to_string(),
                Value::String(format!(
                    "http://127.0.0.1:1/robot/send?access_token={}",
                    LEAK_PROBE_TOKEN
                )),
            )]
            .into_iter()
            .collect(),
        ),
        (
            "WeCom key in query",
            Box::new(WeComChannel),
            [(
                "webhook".to_string(),
                Value::String(format!(
                    "http://127.0.0.1:1/cgi-bin/webhook/send?key={}",
                    LEAK_PROBE_TOKEN
                )),
            )]
            .into_iter()
            .collect(),
        ),
        (
            "Feishu hook id in last path segment",
            Box::new(FeishuChannel),
            [(
                "webhook".to_string(),
                Value::String(format!(
                    "http://127.0.0.1:1/open-apis/bot/v2/hook/{}",
                    LEAK_PROBE_TOKEN
                )),
            )]
            .into_iter()
            .collect(),
        ),
        (
            "Telegram bot token in the middle of the path",
            Box::new(TelegramChannel),
            [
                (
                    "bot_token".to_string(),
                    Value::String(LEAK_PROBE_TOKEN.to_string()),
                ),
                ("chat_id".to_string(), Value::String("1".to_string())),
                (
                    "base_url".to_string(),
                    Value::String("http://127.0.0.1:1".to_string()),
                ),
            ]
            .into_iter()
            .collect(),
        ),
        (
            "DingTalk signing secret",
            Box::new(DingTalkChannel),
            [
                (
                    "webhook".to_string(),
                    Value::String("http://127.0.0.1:1/robot/send".to_string()),
                ),
                (
                    "secret".to_string(),
                    Value::String(LEAK_PROBE_TOKEN.to_string()),
                ),
            ]
            .into_iter()
            .collect(),
        ),
    ];

    let msg = Message {
        items: vec![Item {
            finding_id: 1,
            severity: "high".to_string(),
            name: "leak probe".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };

    for (name, ch, cfg) in cases {
        let err = ch
            .send(&CallContext::default(), &cfg, &msg)
            .expect_err(&format!("{}: unreachable address should error", name));
        assert_no_secret(&err.to_string(), LEAK_PROBE_TOKEN);
    }
}

#[test]
fn test_channel_errors_never_leak_credentials_in_permanent_path() {
    let cases: Vec<(&str, Box<dyn Channel>, ConfigMap)> = vec![
        (
            "DingTalk address malformed",
            Box::new(DingTalkChannel),
            [(
                "webhook".to_string(),
                Value::String(format!("file:///{}", LEAK_PROBE_TOKEN)),
            )]
            .into_iter()
            .collect(),
        ),
        (
            "WeCom address malformed",
            Box::new(WeComChannel),
            [(
                "webhook".to_string(),
                Value::String(format!("gopher://{}", LEAK_PROBE_TOKEN)),
            )]
            .into_iter()
            .collect(),
        ),
        (
            "Feishu address malformed",
            Box::new(FeishuChannel),
            [(
                "webhook".to_string(),
                Value::String(format!("ftp://{}/hook", LEAK_PROBE_TOKEN)),
            )]
            .into_iter()
            .collect(),
        ),
        (
            "Telegram API address malformed",
            Box::new(TelegramChannel),
            [
                ("bot_token".to_string(), Value::String("tok".to_string())),
                ("chat_id".to_string(), Value::String("1".to_string())),
                (
                    "base_url".to_string(),
                    Value::String(format!("file://{}", LEAK_PROBE_TOKEN)),
                ),
            ]
            .into_iter()
            .collect(),
        ),
        (
            "generic webhook address malformed",
            Box::new(WebhookChannel),
            [(
                "url".to_string(),
                Value::String(format!("javascript:{}", LEAK_PROBE_TOKEN)),
            )]
            .into_iter()
            .collect(),
        ),
    ];

    let msg = Message {
        items: vec![Item {
            severity: "high".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };

    for (name, ch, cfg) in cases {
        let err = ch
            .send(&CallContext::default(), &cfg, &msg)
            .expect_err(&format!("{}: invalid config should error", name));
        assert_no_secret(&err.to_string(), LEAK_PROBE_TOKEN);
    }
}

#[test]
fn test_redact_request_target_keeps_only_scheme_and_host() {
    let cases = [
        (
            "https://oapi.dingtalk.com/robot/send?access_token=S1",
            "https://oapi.dingtalk.com/…",
        ),
        (
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=S2",
            "https://qyapi.weixin.qq.com/…",
        ),
        (
            "https://open.feishu.cn/open-apis/bot/v2/hook/S3",
            "https://open.feishu.cn/…",
        ),
        (
            "https://api.telegram.org/botS4/sendMessage",
            "https://api.telegram.org/…",
        ),
        ("http://10.0.0.5:8080/hook", "http://10.0.0.5:8080/…"),
    ];
    for (inp, want) in cases {
        let got = redact_request_target(inp);
        assert_eq!(got, want, "redact_request_target({:?})", inp);
        if let Some((_, rest)) = inp.split_once("://") {
            if let Some((_, tail)) = rest.split_once('/') {
                if !tail.is_empty() {
                    assert!(!got.contains(tail), "path/query leaked: {}", got);
                }
            }
        }
    }
    for bad in ["", "://", "not a url", "http://"] {
        let got = redact_request_target(bad);
        assert!(!(got.contains(bad) && !bad.is_empty()));
    }
}

#[test]
fn test_redact_transport_error_strips_url() {
    let uerr = UrlError {
        op: "Post".to_string(),
        url: format!(
            "https://api.telegram.org/bot{}/sendMessage",
            LEAK_PROBE_TOKEN
        ),
        err: "dial tcp 127.0.0.1:1: connect: connection refused".to_string(),
    };
    let got = redact_url_error(&uerr);
    assert_no_secret(&got, LEAK_PROBE_TOKEN);
    assert!(got.contains("api.telegram.org"));
    assert!(got.contains("connection refused"));
    assert!(got.contains("Post"));

    let txt = redact_transport_error(&format!(
        "Post \"https://api.telegram.org/bot{}/sendMessage\": connection refused",
        LEAK_PROBE_TOKEN
    ));
    assert_no_secret(&txt, LEAK_PROBE_TOKEN);
}

#[test]
fn test_redact_urls_in_text_handles_fallback() {
    let inp = format!(
        "refusing cross-host redirect (a.example → http://b.example/bot{}/send)",
        LEAK_PROBE_TOKEN
    );
    let got = redact_urls_in_text(&inp);
    assert_no_secret(&got, LEAK_PROBE_TOKEN);
    assert!(got.contains("http://b.example/…"), "got {:?}", got);
    let plain = "dial tcp: connection refused";
    assert_eq!(redact_urls_in_text(plain), plain);
}

#[test]
fn test_cross_host_redirect_refused() {
    let hit = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let hit_c = std::sync::Arc::clone(&hit);
    let target = TestHttpServer::start(move |_| {
        hit_c.store(true, std::sync::atomic::Ordering::SeqCst);
        HttpResp::json(200, r#"{"errcode":0,"errmsg":"ok"}"#)
    });
    let target_url = format!("{}/robot/send?access_token={}", target.url, LEAK_PROBE_TOKEN);
    let redirector =
        TestHttpServer::start(move |_| HttpResp::redirect(307, &target_url));

    let mut cfg = ConfigMap::new();
    cfg.insert(
        "webhook".to_string(),
        Value::String(format!(
            "{}/robot/send?access_token={}",
            redirector.url, LEAK_PROBE_TOKEN
        )),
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
        .expect_err("cross-host redirects should be refused");
    assert!(!hit.load(std::sync::atomic::Ordering::SeqCst));
    assert_no_secret(&err.to_string(), LEAK_PROBE_TOKEN);
}

#[test]
fn test_same_host_redirect_allowed() {
    let srv = TestHttpServer::start(|req| {
        if req.path == "/robot/send" {
            HttpResp::redirect(307, "/robot/send/")
        } else {
            HttpResp::json(200, r#"{"errcode":0,"errmsg":"ok"}"#)
        }
    });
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
        .expect("same-host redirects should be allowed");
}
