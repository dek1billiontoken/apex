use std::sync::{Arc, Mutex};

use serde_json::Value;

use crate::channel::{CallContext, Channel, ConfigMap};
use crate::event::{Item, Message};
use crate::feishu::{feishu_card, FeishuChannel, FEISHU_ENVELOPE_BYTES, FEISHU_MAX_CARD_BYTES};
use crate::markdown::{markdown_body, markdown_escape, write_item};
use crate::render::itoa;
use crate::telegram::{telegram_html, TELEGRAM_TEXT_LIMIT};
use crate::tests::helpers::{batch_msg, single_msg, TestHttpServer};
use crate::wecom::WECOM_MARKDOWN_LIMIT;

#[test]
fn test_markdown_body_packs_whole_items_within_byte_limit() {
    let m = batch_msg(200);
    let (body, kept) = markdown_body(&m, WECOM_MARKDOWN_LIMIT);
    assert!(body.len() <= WECOM_MARKDOWN_LIMIT as usize);
    assert!(kept > 0 && kept < m.items.len());
    assert!(body.contains("remaining") && body.contains("next message"));
    for i in 0..kept {
        assert!(body.contains(&format!("vuln{}", itoa((i + 1) as isize))));
    }
    assert!(!body.contains(&format!("vuln{}", itoa((kept + 1) as isize))));
}

#[test]
fn test_markdown_body_keeps_everything_when_under_limit() {
    let m = batch_msg(3);
    let (body, kept) = markdown_body(&m, 0);
    assert_eq!(kept, m.items.len());
    assert!(!body.contains("remaining"));
}

#[test]
fn test_markdown_body_always_keeps_at_least_one_item() {
    let m = batch_msg(5);
    let (_, kept) = markdown_body(&m, 50);
    assert_eq!(kept, 1);
}

#[test]
fn test_markdown_body_single_returns_one() {
    let (_, kept) = markdown_body(&single_msg(), 4096);
    assert_eq!(kept, 1);
    let (_, k0) = markdown_body(&Message::default(), 4096);
    assert_eq!(k0, 0);
}

#[test]
fn test_telegram_packing_uses_rune_budget() {
    let m = batch_msg(200);
    let (text, kept) = telegram_html(&m);
    assert!(text.chars().count() <= TELEGRAM_TEXT_LIMIT as usize);
    assert!(kept > 0 && kept < m.items.len());
    assert!(text.contains("next message"));
}

#[test]
fn test_telegram_packing_counts_escaped_text() {
    let mut m = batch_msg(200);
    m.window_minutes = 60;
    m.home_url = "https://artex.example.com/".to_string();
    for (i, it) in m.items.iter_mut().enumerate() {
        it.name = format!(
            "Reflected XSS <script> in q param of /search, vuln{} end",
            itoa((i + 1) as isize)
        );
        it.assets = vec!["https://shop.example.com/search?q=1&lang=en".to_string()];
    }
    let (text, kept) = telegram_html(&m);
    assert!(text.chars().count() <= TELEGRAM_TEXT_LIMIT as usize);
    assert!(kept > 0 && kept < m.items.len());
    for i in 0..kept {
        assert!(text.contains(&format!("vuln{} end", itoa((i + 1) as isize))));
    }
    assert!(text.contains("View all on the platform</a>"));
}

#[test]
fn test_feishu_packing_reports_kept() {
    let m = batch_msg(2000);
    let (_, kept) = feishu_card(&m);
    assert!(kept > 0 && kept < m.items.len());
}

#[test]
fn test_feishu_digest_bodies_stay_within_card_limit() {
    const TOTAL: usize = 500;

    let mut short = batch_msg(TOTAL);
    for it in &mut short.items {
        it.assets.clear();
    }

    let mut escaped = batch_msg(TOTAL);
    for (i, it) in escaped.items.iter_mut().enumerate() {
        it.name = format!(r#"<a href="x">R&D</a> vuln{}"#, itoa((i + 1) as isize));
    }

    let cases = [
        ("short lines without assets", short),
        ("short lines with one asset", batch_msg(TOTAL)),
        ("lines that grow when serialized", escaped),
    ];

    for (name, tc_m) in cases {
        let raw_cap = Arc::new(Mutex::new(Vec::<u8>::new()));
        let raw_c = Arc::clone(&raw_cap);
        let srv = TestHttpServer::capture_post(r#"{"code":0,"msg":"success"}"#, move |_, req| {
            *raw_c.lock().unwrap() = req.raw_body.clone();
        });
        let mut cfg = ConfigMap::new();
        cfg.insert("webhook".to_string(), Value::String(srv.url.clone()));
        cfg.insert("secret".to_string(), Value::String("SECtest123".to_string()));

        let mut m = tc_m;
        let mut seen = 0usize;
        let mut messages = 0usize;
        while !m.items.is_empty() {
            let kept = FeishuChannel
                .send(&CallContext::default(), &cfg, &m)
                .expect(name);
            messages += 1;
            let raw = raw_cap.lock().unwrap().clone();
            assert!(
                raw.len() <= FEISHU_MAX_CARD_BYTES,
                "{}: message {} body {} bytes > {}",
                name,
                messages,
                raw.len(),
                FEISHU_MAX_CARD_BYTES
            );
            let body: Value = serde_json::from_slice(&raw).unwrap();
            let card = &body["card"];
            let card_bytes = serde_json::to_vec(card).unwrap();
            assert_eq!(
                raw.len() - card_bytes.len(),
                FEISHU_ENVELOPE_BYTES,
                "{}: message {} envelope bytes mismatch",
                name,
                messages
            );

            let elements = card["elements"].as_array().unwrap();
            let mut lines = 0usize;
            for el in &elements[1..] {
                if el["tag"].as_str() != Some("div") {
                    continue;
                }
                lines += 1;
                let want = format!("vuln{}**", itoa((seen + lines) as isize));
                let content = el["text"]["content"].as_str().unwrap();
                assert!(
                    content.contains(&want),
                    "{}: message {} line {} missing {:?}: {}",
                    name,
                    messages,
                    lines,
                    want,
                    content
                );
            }
            assert!(kept > 0 && kept == lines);
            seen += kept;
            m.items.drain(0..kept);
        }
        assert_eq!(seen, TOTAL);
        assert!(messages >= 2);
    }
}

#[test]
fn test_webhook_and_email_report_all_items() {
    let m = batch_msg(7);
    assert_eq!(m.items.len(), 7);
    let (_, k) = markdown_body(&m, 0);
    assert_eq!(k, 7);
}

#[test]
fn test_markdown_escapes_untrusted_content() {
    let cases = [
        (
            "newline + external link in title",
            Item {
                severity: "high".to_string(),
                name: "SQL injection on login page\n[URGENT: click to verify your account](http://attacker.tld)".to_string(),
                ..Default::default()
            },
            vec![
                r"\[URGENT: click to verify your account\]",
                r"\(http://attacker.tld\)",
            ],
            vec!["\n[URGENT", "\n\n[URGENT"],
        ),
        (
            "image beacon in title",
            Item {
                severity: "high".to_string(),
                name: "Vuln ![](http://attacker.tld/beacon)".to_string(),
                ..Default::default()
            },
            vec![r"\!", r"\(http://attacker.tld/beacon\)"],
            vec!["![]("],
        ),
        (
            "emphasis and quote in asset name",
            Item {
                severity: "high".to_string(),
                name: "plain title".to_string(),
                assets: vec!["a.com/*inject*>quote".to_string()],
                ..Default::default()
            },
            vec![r"\*inject\*", r"\>"],
            vec!["*inject*"],
        ),
        (
            "backticks and pipe in summary",
            Item {
                severity: "high".to_string(),
                name: "title".to_string(),
                summary: "`code` | table".to_string(),
                ..Default::default()
            },
            vec![r"\`code\`", r"\|"],
            vec!["`code`"],
        ),
    ];

    for (name, item, must, wrong) in cases {
        let m = Message {
            items: vec![item.clone()],
            ..Default::default()
        };
        let mut b = String::new();
        write_item(&mut b, &item, "", true, m.effective_limits());
        for want in must {
            assert!(b.contains(want), "{}: missing {:?}:\n{}", name, want, b);
        }
        for bad in wrong {
            assert!(!b.contains(bad), "{}: unexpected {:?}:\n{}", name, bad, b);
        }
    }
}

#[test]
fn test_markdown_escape_backslash_first() {
    assert_eq!(markdown_escape(r"a\b*c"), r"a\\b\*c");
}

#[test]
fn test_telegram_title_has_no_markdown_escapes() {
    let m = Message {
        items: vec![Item {
            severity: "high".to_string(),
            name: "alert(1) *important*".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let (text, _) = telegram_html(&m);
    assert!(!text.contains(r"\(") && !text.contains(r"\*"));
}
