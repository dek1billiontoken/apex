use serde_json::Value;

use crate::channel::{Channel, ConfigMap};
use crate::email::{build_email_message, message_id_domain, sender_address, EmailChannel};
use crate::event::Message;

#[test]
fn test_message_id_domain_from_commented_address() {
    assert_eq!(
        message_id_domain("Name <a@example.com> (comment)"),
        "example.com"
    );
    assert_eq!(message_id_domain("ops@example.org"), "example.org");
}

#[test]
fn test_message_id_domain_falls_back_to_localhost() {
    for from in ["no-at-sign", "a@", "Name <a@>", ""] {
        assert_eq!(message_id_domain(from), "localhost", "from={:?}", from);
    }
}

#[test]
fn test_build_email_message_refuses_line_breaks_in_headers() {
    let cases = [
        (
            "CRLF in sender",
            "a@example.com\r\nBcc: victim@example.net",
            vec!["b@example.org".to_string()],
        ),
        (
            "LF in sender",
            "a@example.com\nBcc: victim@example.net",
            vec!["b@example.org".to_string()],
        ),
        (
            "CRLF in recipient",
            "a@example.com",
            vec!["b@example.org\r\nBcc: victim@example.net".to_string()],
        ),
    ];
    for (name, from, to) in cases {
        let res = build_email_message(from, &to, &Message::default());
        assert!(res.is_err(), "{}: expected error", name);
    }
}

#[test]
fn test_sender_address_validation() {
    assert!(sender_address("a@example.com\r\nX: y").is_err());
    assert!(sender_address("not an address").is_err());
    let addr = sender_address("Name <a@example.com> (comment)").expect("commented sender");
    assert_eq!(addr, "a@example.com");
}

#[test]
fn test_email_validate_rejects_bad_sender_and_recipients() {
    let mut base = ConfigMap::new();
    base.insert(
        "host".to_string(),
        Value::String("smtp.example.com".to_string()),
    );
    base.insert("port".to_string(), serde_json::json!(587));
    base.insert("to".to_string(), serde_json::json!(["b@example.org"]));

    let mut ok = base.clone();
    ok.insert("from".to_string(), Value::String("a@example.com".to_string()));
    assert!(EmailChannel.validate(&ok).is_ok());
    assert!(EmailChannel.validate(&base).is_err());

    let mut bad = base.clone();
    bad.insert(
        "from".to_string(),
        Value::String("not an address".to_string()),
    );
    assert!(EmailChannel.validate(&bad).is_err());

    let mut crlf = base;
    crlf.insert("from".to_string(), Value::String("a@example.com".to_string()));
    crlf.insert(
        "to".to_string(),
        serde_json::json!(["b@example.org\r\nX: y"]),
    );
    assert!(EmailChannel.validate(&crlf).is_err());
}
