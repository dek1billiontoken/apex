use serde_json::Value;

use crate::channel::{is_permanent, Channel, ConfigMap};
use crate::tests::helpers::single_msg;
use crate::webhook::{render_webhook_body, WebhookChannel, WEBHOOK_TEMPLATE_FUNCS};

#[test]
fn test_template_funcs_are_minimal() {
    let mut got: Vec<&str> = WEBHOOK_TEMPLATE_FUNCS.to_vec();
    got.sort();
    assert_eq!(got, vec!["json", "jsons"]);
}

#[test]
fn test_template_cannot_reach_unknown_data() {
    let err = render_webhook_body(r#"{"x": {{.Environment}}, "y": {{.Env}}}"#, &single_msg())
        .expect_err("accessing a non-existent field should error");
    for leak in ["SQL injection", "param id"] {
        assert!(
            !err.contains(leak),
            "template error leaked message content {:?}: {}",
            leak,
            err
        );
    }
}

#[test]
fn test_template_render_fails_permanently() {
    let mut cfg = ConfigMap::new();
    cfg.insert(
        "url".to_string(),
        Value::String("https://example.com/hook".to_string()),
    );
    cfg.insert(
        "body_template".to_string(),
        Value::String("{{.Items.".to_string()),
    );
    assert!(WebhookChannel.validate(&cfg).is_err());
    let err = WebhookChannel
        .send(&Default::default(), &cfg, &single_msg())
        .expect_err("bad template should fail");
    assert!(
        is_permanent(Some(&err)),
        "a bad template should be permanent, got {}",
        err
    );
}

#[test]
fn test_template_can_only_produce_json() {
    let mut ok = ConfigMap::new();
    ok.insert(
        "url".to_string(),
        Value::String("https://example.com/hook".to_string()),
    );
    ok.insert(
        "body_template".to_string(),
        Value::String(r#"{"t":{{json .Title}}}"#.to_string()),
    );
    assert!(WebhookChannel.validate(&ok).is_ok());

    let mut bad = ConfigMap::new();
    bad.insert(
        "url".to_string(),
        Value::String("http://127.0.0.1:1/hook".to_string()),
    );
    bad.insert(
        "body_template".to_string(),
        Value::String("not json {{.Count}}".to_string()),
    );
    let err = WebhookChannel
        .send(&Default::default(), &bad, &single_msg())
        .expect_err("non-JSON should fail");
    assert!(is_permanent(Some(&err)));
    assert!(err.to_string().contains("valid JSON"), "got {}", err);
}
