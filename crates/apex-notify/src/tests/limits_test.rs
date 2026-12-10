use std::collections::BTreeMap;

use serde_json::Value;

use crate::channel::{Channel, ConfigMap};
use crate::event::{Item, Limits, Message};
use crate::feishu::{feishu_card, FeishuChannel};
use crate::html::html_body;
use crate::markdown::markdown_body;
use crate::render::{itoa, ELLIPSIS};
use crate::telegram::telegram_html;
use crate::tests::helpers::TestHttpServer;

fn limits_item() -> Item {
    let assets = (1..=8).map(|i| format!("host{}", i)).collect();
    Item {
        severity: "high".to_string(),
        name: "title".to_string(),
        summary: "Z".repeat(200),
        assets,
        ..Default::default()
    }
}

fn feishu_content(m: &Message, idx: usize) -> String {
    let (card, _) = feishu_card(m);
    let elements = card["elements"].as_array().expect("elements array");
    assert!(
        idx < elements.len(),
        "card has {} elements, cannot get element {}",
        elements.len(),
        idx
    );
    elements[idx]["text"]["content"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

fn limits_renderings(m: &Message) -> BTreeMap<&'static str, String> {
    let (md, _) = markdown_body(m, 0);
    let (tg, _) = telegram_html(m);
    let feishu_idx = if m.batch { 1 } else { 0 };
    let mut out = BTreeMap::new();
    out.insert("markdown", md);
    out.insert("feishu", feishu_content(m, feishu_idx));
    out.insert("telegram", tg);
    out.insert("email", html_body(m, 0));
    out
}

#[test]
fn test_message_limits_apply_to_single_push() {
    let cases = [
        (
            "unset keeps the 120 / 3 defaults",
            None,
            vec![
                format!("{}{}", "Z".repeat(119), ELLIPSIS),
                "host1, host2, host3 and 5 more".to_string(),
            ],
            vec!["Z".repeat(120), "host4".to_string()],
        ),
        (
            "zero means no truncation",
            Some(Limits::default()),
            vec!["Z".repeat(200), "host7, host8".to_string()],
            vec![ELLIPSIS.to_string(), " more".to_string()],
        ),
        (
            "custom values",
            Some(Limits {
                summary_runes: 10,
                assets_shown: 1,
            }),
            vec![
                format!("{}{}", "Z".repeat(9), ELLIPSIS),
                "host1 and 7 more".to_string(),
            ],
            vec!["Z".repeat(10), "host2".to_string()],
        ),
    ];
    for (name, lim, must, wrong) in cases {
        let m = Message {
            items: vec![limits_item()],
            limits: lim,
            ..Default::default()
        };
        for (channel, got) in limits_renderings(&m) {
            for want in &must {
                assert!(
                    got.contains(want),
                    "{} ({}): missing {:?}:\n{}",
                    name,
                    channel,
                    want,
                    got
                );
            }
            for bad in &wrong {
                assert!(
                    !got.contains(bad),
                    "{} ({}): {:?} should not appear:\n{}",
                    name,
                    channel,
                    bad,
                    got
                );
            }
        }
    }
}

#[test]
fn test_message_limits_apply_to_digest_assets() {
    let mut m = Message {
        batch: true,
        items: vec![limits_item()],
        ..Default::default()
    };
    for (channel, got) in limits_renderings(&m) {
        assert!(
            got.contains("host1, host2, host3 and 5 more"),
            "{}: unset should keep 3 assets:\n{}",
            channel,
            got
        );
    }
    m.limits = Some(Limits::default());
    for (channel, got) in limits_renderings(&m) {
        assert!(
            got.contains("host7, host8") && !got.contains(" more"),
            "{}: 0 should list every asset:\n{}",
            channel,
            got
        );
        assert!(
            !got.contains(&"Z".repeat(60)),
            "{}: the digest summary should stay within 60 characters:\n{}",
            channel,
            got
        );
    }
}

#[test]
fn test_feishu_untruncated_item_stays_within_body_limit() {
    const FEISHU_BODY_LIMIT: usize = 20000;

    let mut huge = limits_item();
    huge.detail_url = "https://artex.local/function/findings/detail?id=42".to_string();
    huge.summary = "漏洞摘要".repeat(3000);
    huge.assets = (1..=1500)
        .map(|i| format!("host{}.example.com", itoa(i)))
        .collect();

    let cases = [
        (
            "single push",
            Message {
                items: vec![huge.clone()],
                limits: Some(Limits::default()),
                ..Default::default()
            },
            0usize,
        ),
        (
            "digest whose first item is oversized",
            Message {
                batch: true,
                window_minutes: 30,
                home_url: "https://artex.local/function/findings".to_string(),
                items: vec![huge.clone(), huge],
                limits: Some(Limits::default()),
                ..Default::default()
            },
            1usize,
        ),
    ];

    for (name, m, idx) in cases {
        let size = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let size_c = std::sync::Arc::clone(&size);
        let srv = TestHttpServer::capture_post(r#"{"code":0,"msg":"success"}"#, move |_, req| {
            size_c.store(req.raw_body.len(), std::sync::atomic::Ordering::SeqCst);
        });
        let mut cfg = ConfigMap::new();
        cfg.insert("webhook".to_string(), Value::String(srv.url.clone()));
        cfg.insert("secret".to_string(), Value::String("SECtest123".to_string()));
        let kept = FeishuChannel
            .send(&Default::default(), &cfg, &m)
            .expect(name);
        assert_eq!(kept, 1, "{}: kept should be 1", name);
        let s = size.load(std::sync::atomic::Ordering::SeqCst);
        assert!(
            s > 0 && s <= FEISHU_BODY_LIMIT,
            "{}: request body of {} bytes, want 1..{}",
            name,
            s,
            FEISHU_BODY_LIMIT
        );
        let content = feishu_content(&m, idx);
        assert!(
            content.ends_with(ELLIPSIS),
            "{}: item should end with ellipsis",
            name
        );
    }
}
