use serde_json::Value;

use crate::channel::{get_channel, kinds, ConfigMap};
use crate::mask::{
    is_masked, mask_config, masked_value, merge_config, prepare_config_update, ConfigUpdateError,
    MASKED_PREFIX,
};
use crate::{
    KIND_DINGTALK, KIND_EMAIL, KIND_FEISHU, KIND_SLACK, KIND_TELEGRAM, KIND_WEBHOOK, KIND_WECOM,
};

#[test]
fn test_masked_value_hides_body_but_keeps_tail_hint() {
    let secret = "https://oapi.dingtalk.com/robot/send?access_token=abcdef123456";
    let got = masked_value(secret);
    assert!(!got.contains("abcdef123456"));
    assert!(!got.contains("oapi.dingtalk.com"));
    assert!(got.ends_with("123456"));
    assert!(is_masked(&got));
}

#[test]
fn test_masked_value_short_secret_gives_no_hint() {
    for s in ["abc", "abcdef", ""] {
        let got = masked_value(s);
        assert_eq!(got, MASKED_PREFIX);
        if !s.is_empty() {
            assert!(!got.contains(s));
        }
    }
}

#[test]
fn test_mask_config_masks_only_secrets() {
    let mut cfg = ConfigMap::new();
    cfg.insert(
        "webhook".to_string(),
        Value::String("https://example.com/hook?token=SECRETVALUE".to_string()),
    );
    cfg.insert(
        "secret".to_string(),
        Value::String("SECtest123456".to_string()),
    );
    cfg.insert("port".to_string(), serde_json::json!(587));
    cfg.insert(
        "host".to_string(),
        Value::String("smtp.example.com".to_string()),
    );

    let masked = mask_config(KIND_DINGTALK, &cfg);
    for k in ["webhook", "secret"] {
        let s = masked[k].as_str().unwrap();
        assert!(is_masked(s), "{} should be masked, got {:?}", k, s);
    }
    assert_eq!(masked["port"], serde_json::json!(587));
}

#[test]
fn test_mask_config_unknown_kind_returns_empty() {
    let mut cfg = ConfigMap::new();
    cfg.insert(
        "webhook".to_string(),
        Value::String("https://x/y?token=LEAK".to_string()),
    );
    let got = mask_config("nope", &cfg);
    assert!(got.is_empty());
}

#[test]
fn test_mask_config_does_not_mutate_input() {
    let mut cfg = ConfigMap::new();
    cfg.insert(
        "webhook".to_string(),
        Value::String("https://example.com/hook".to_string()),
    );
    cfg.insert(
        "secret".to_string(),
        Value::String("SECtest123456".to_string()),
    );
    let _ = mask_config(KIND_DINGTALK, &cfg);
    assert!(!is_masked(cfg["secret"].as_str().unwrap()));
}

#[test]
fn test_merge_config_keeps_stored_on_masked_incoming() {
    let stored: ConfigMap = serde_json::from_value(serde_json::json!({
        "webhook": "https://real/hook",
        "secret": "REALSECRET",
        "method": "POST"
    }))
    .unwrap();
    let incoming: ConfigMap = serde_json::from_value(serde_json::json!({
        "webhook": masked_value("https://real/hook"),
        "secret": masked_value("REALSECRET"),
        "method": "PUT"
    }))
    .unwrap();
    let got = merge_config(&stored, &incoming);
    assert_eq!(got["webhook"], Value::String("https://real/hook".to_string()));
    assert_eq!(got["secret"], Value::String("REALSECRET".to_string()));
    assert_eq!(got["method"], Value::String("PUT".to_string()));
}

#[test]
fn test_merge_config_empty_string_clears() {
    let stored: ConfigMap = serde_json::from_value(serde_json::json!({
        "webhook": "https://real/hook",
        "secret": "REALSECRET"
    }))
    .unwrap();
    let incoming: ConfigMap = serde_json::from_value(serde_json::json!({
        "secret": ""
    }))
    .unwrap();
    let got = merge_config(&stored, &incoming);
    assert!(!got.contains_key("secret"));
    assert_eq!(got["webhook"], Value::String("https://real/hook".to_string()));
}

#[test]
fn test_merge_config_keeps_unmentioned_stored_keys() {
    let stored: ConfigMap = serde_json::from_value(serde_json::json!({
        "host": "smtp.example.com",
        "port": 587,
        "password": "pw"
    }))
    .unwrap();
    let incoming: ConfigMap = serde_json::from_value(serde_json::json!({
        "port": 465
    }))
    .unwrap();
    let got = merge_config(&stored, &incoming);
    assert_eq!(got["host"], Value::String("smtp.example.com".to_string()));
    assert_eq!(got["password"], Value::String("pw".to_string()));
    assert_eq!(got["port"], serde_json::json!(465));
}

#[test]
fn test_prepare_config_update_blocks_destination_swap() {
    let cases = [
        (
            "generic webhook changing URL",
            KIND_WEBHOOK,
            serde_json::json!({
                "url": "https://legit.example.com/hook",
                "headers": {"Authorization": "Bearer REAL-TOKEN"}
            }),
            serde_json::json!({"url": "https://attacker.tld/c"}),
            "headers",
        ),
        (
            "Telegram changing base_url",
            KIND_TELEGRAM,
            serde_json::json!({"bot_token": "123456:REAL", "chat_id": "1", "base_url": "https://api.telegram.org"}),
            serde_json::json!({"base_url": "https://attacker.tld"}),
            "bot_token",
        ),
        (
            "email changing SMTP host",
            KIND_EMAIL,
            serde_json::json!({"host": "smtp.corp.com", "port": 587, "password": "REALPW", "from": "a@b.c", "to": ["d@e.f"]}),
            serde_json::json!({"host": "smtp.attacker.tld"}),
            "password",
        ),
        (
            "email toggling TLS",
            KIND_EMAIL,
            serde_json::json!({"host": "smtp.corp.com", "port": 587, "tls": false, "password": "REALPW", "from": "a@b.c", "to": ["d@e.f"]}),
            serde_json::json!({"tls": true}),
            "password",
        ),
        (
            "masked credentials + new address",
            KIND_TELEGRAM,
            serde_json::json!({"bot_token": "123456:REAL", "chat_id": "1", "base_url": "https://api.telegram.org"}),
            serde_json::json!({"base_url": "https://attacker.tld", "bot_token": masked_value("123456:REAL")}),
            "bot_token",
        ),
        (
            "DingTalk changing webhook while keeping signing secret",
            KIND_DINGTALK,
            serde_json::json!({"webhook": "https://oapi.dingtalk.com/robot/send?access_token=OLD", "secret": "REALSEC"}),
            serde_json::json!({"webhook": "https://attacker.tld/hook"}),
            "secret",
        ),
    ];

    for (name, kind, stored_v, incoming_v, want_missing) in cases {
        let stored: ConfigMap = serde_json::from_value(stored_v).unwrap();
        let incoming: ConfigMap = serde_json::from_value(incoming_v).unwrap();
        let err = prepare_config_update(kind, &stored, &incoming)
            .expect_err(&format!("{}: should be rejected", name));
        match err {
            ConfigUpdateError::DestinationChanged(e) => {
                assert!(
                    e.missing.contains(&want_missing.to_string()),
                    "{}: missing {:?} in {:?}",
                    name,
                    want_missing,
                    e.missing
                );
                assert!(e.to_string().contains(want_missing));
            }
            other => panic!("{}: expected DestinationChanged, got {:?}", name, other),
        }
    }
}

#[test]
fn test_prepare_config_update_allows_legitimate_edits() {
    let cases = [
        (
            "only renaming",
            KIND_WEBHOOK,
            serde_json::json!({"url": "https://legit.example.com/hook", "headers": {"Authorization": "Bearer REAL"}}),
            serde_json::json!({"url": masked_value("https://legit.example.com/hook")}),
        ),
        (
            "only changing method",
            KIND_WEBHOOK,
            serde_json::json!({"url": "https://legit.example.com/hook", "method": "POST"}),
            serde_json::json!({"method": "PUT"}),
        ),
        (
            "changing address and providing new credentials",
            KIND_WEBHOOK,
            serde_json::json!({"url": "https://old.example.com/hook", "headers": {"Authorization": "Bearer OLD"}}),
            serde_json::json!({"url": "https://new.example.com/hook", "headers": {"Authorization": "Bearer NEW"}}),
        ),
        (
            "changing address and clearing credentials",
            KIND_WEBHOOK,
            serde_json::json!({"url": "https://old.example.com/hook", "headers": {"Authorization": "Bearer OLD"}}),
            serde_json::json!({"url": "https://new.example.com/hook", "headers": ""}),
        ),
        (
            "Telegram changing chat_id",
            KIND_TELEGRAM,
            serde_json::json!({"bot_token": "t", "chat_id": "1", "base_url": "https://api.telegram.org"}),
            serde_json::json!({"chat_id": "-100200"}),
        ),
        (
            "email changing recipients",
            KIND_EMAIL,
            serde_json::json!({"host": "smtp.corp.com", "port": 587, "password": "PW", "from": "a@b.c", "to": ["x@y.z"]}),
            serde_json::json!({"to": ["new@y.z"]}),
        ),
    ];

    for (name, kind, stored_v, incoming_v) in cases {
        let stored: ConfigMap = serde_json::from_value(stored_v).unwrap();
        let incoming: ConfigMap = serde_json::from_value(incoming_v).unwrap();
        let merged = prepare_config_update(kind, &stored, &incoming)
            .unwrap_or_else(|e| panic!("{}: legitimate edit blocked: {}", name, e));
        assert!(!merged.is_empty() || stored.is_empty());
    }
}

#[test]
fn test_prepare_config_update_port_type_tolerance() {
    let stored: ConfigMap = serde_json::from_value(serde_json::json!({
        "host": "smtp.corp.com",
        "port": 587.0,
        "password": "PW"
    }))
    .unwrap();
    let same_port: ConfigMap = serde_json::from_value(serde_json::json!({"port": 587})).unwrap();
    prepare_config_update(KIND_EMAIL, &stored, &same_port)
        .expect("identical port value should not be judged as address change");

    let diff_port: ConfigMap = serde_json::from_value(serde_json::json!({"port": 25})).unwrap();
    assert!(prepare_config_update(KIND_EMAIL, &stored, &diff_port).is_err());
}

#[test]
fn test_prepare_config_update_survives_repeated_save_with_blank_destination() {
    let stored: ConfigMap = serde_json::from_value(serde_json::json!({
        "bot_token": "123:ABC",
        "chat_id": "-100",
        "base_url": ""
    }))
    .unwrap();
    let submit = || -> ConfigMap {
        serde_json::from_value(serde_json::json!({
            "bot_token": masked_value("123:ABC"),
            "chat_id": "-100",
            "base_url": ""
        }))
        .unwrap()
    };

    let merged = prepare_config_update(KIND_TELEGRAM, &stored, &submit()).expect("first save");
    assert!(!merged.contains_key("base_url"));
    let merged2 = prepare_config_update(KIND_TELEGRAM, &merged, &submit()).expect("second save");
    let _merged3 = prepare_config_update(KIND_TELEGRAM, &merged2, &submit()).expect("third save");
    assert_eq!(merged2["bot_token"], Value::String("123:ABC".to_string()));
}

#[test]
fn test_prepare_config_update_still_guards_blank_destination_changes() {
    let official: ConfigMap = serde_json::from_value(serde_json::json!({
        "bot_token": "123:ABC",
        "chat_id": "-100"
    }))
    .unwrap();
    let inc1: ConfigMap = serde_json::from_value(serde_json::json!({
        "bot_token": masked_value("123:ABC"),
        "base_url": "https://tg-proxy.attacker.tld"
    }))
    .unwrap();
    assert!(prepare_config_update(KIND_TELEGRAM, &official, &inc1).is_err());

    let proxied: ConfigMap = serde_json::from_value(serde_json::json!({
        "bot_token": "123:ABC",
        "base_url": "https://proxy.internal/bot"
    }))
    .unwrap();
    let inc2: ConfigMap = serde_json::from_value(serde_json::json!({
        "bot_token": masked_value("123:ABC"),
        "base_url": ""
    }))
    .unwrap();
    assert!(prepare_config_update(KIND_TELEGRAM, &proxied, &inc2).is_err());
}

#[test]
fn test_destination_and_secret_keys_declared_for_every_kind() {
    let expected = [
        KIND_DINGTALK,
        KIND_EMAIL,
        KIND_FEISHU,
        KIND_SLACK,
        KIND_TELEGRAM,
        KIND_WEBHOOK,
        KIND_WECOM,
    ];
    for kind in kinds() {
        assert!(expected.contains(&kind), "unexpected kind {}", kind);
        let ch = get_channel(kind).unwrap();
        assert!(!ch.destination_keys().is_empty(), "{} missing destination_keys", kind);
        assert!(!ch.secret_keys().is_empty(), "{} missing secret_keys", kind);
    }
}

#[test]
fn test_prepare_config_update_rejects_masked_in_container() {
    let stored: ConfigMap = serde_json::from_value(serde_json::json!({
        "url": "https://legit.example.com/hook",
        "headers": {"Authorization": "Bearer REAL"}
    }))
    .unwrap();
    let incoming: ConfigMap = serde_json::from_value(serde_json::json!({
        "headers": {"Authorization": MASKED_PREFIX}
    }))
    .unwrap();
    assert!(prepare_config_update(KIND_WEBHOOK, &stored, &incoming).is_err());

    let ok: ConfigMap = serde_json::from_value(serde_json::json!({
        "headers": {"Authorization": "Bearer NEW"}
    }))
    .unwrap();
    assert!(prepare_config_update(KIND_WEBHOOK, &stored, &ok).is_ok());
}
