//! Port of artex/server/chat_mentions.go (parsing and value bounding; the
//! DB-backed search/compose handlers need apex-db queries not yet ported).

use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

pub const MAX_CHAT_MENTIONS: usize = 10;

static CHAT_MENTION_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"@\[(finding|asset|company|endpoint|IP|app|domain|subdomain|service)#([0-9]+)(?: [^\]\r\n]*)?\]")
        .expect("valid regex")
});

fn chat_mention_kind(label: &str) -> &'static str {
    match label {
        "finding" => "finding",
        "asset" => "asset",
        "company" => "company",
        "endpoint" => "endpoint",
        "IP" => "ip",
        "app" => "app",
        "domain" => "root_domain",
        "subdomain" => "subdomain",
        _ => "service",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatMentionRef {
    pub kind: String,
    pub id: i64,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ChatMentionInputError(pub String);

pub fn parse_chat_mentions(message: &str) -> Result<Vec<ChatMentionRef>, ChatMentionInputError> {
    let mut refs = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for m in CHAT_MENTION_PATTERN.captures_iter(message) {
        let id = match m[2].parse::<i64>() {
            Ok(id) if id > 0 => id,
            _ => return Err(ChatMentionInputError("Invalid reference ID, please choose again".into())),
        };
        let kind = chat_mention_kind(&m[1]);
        if !seen.insert(format!("{kind}:{id}")) {
            continue;
        }
        refs.push(ChatMentionRef { kind: kind.into(), id, name: m[1].to_string() });
        if refs.len() > MAX_CHAT_MENTIONS {
            return Err(ChatMentionInputError("A message may reference at most 10 records".into()));
        }
    }
    Ok(refs)
}

/// Bounds each string/array, preserving valid JSON and visible truncation.
pub fn bound_chat_mention_value(value: Value) -> Value {
    match value {
        Value::String(s) if s.chars().count() > 16000 => {
            Value::String(s.chars().take(16000).collect::<String>() + "\n[field too long, truncated]")
        }
        Value::Array(mut v) => {
            if v.len() > 100 {
                v.truncate(100);
                v.push(Value::String("[showing only the first 100 items, truncated]".into()));
            }
            Value::Array(v.into_iter().map(bound_chat_mention_value).collect())
        }
        Value::Object(m) => Value::Object(m.into_iter().map(|(k, v)| (k, bound_chat_mention_value(v))).collect()),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_dedupes() {
        let r = parse_chat_mentions("see @[IP#3 1.2.3.4] and @[IP#3] and @[domain#7 x.com]").unwrap();
        assert_eq!(r.len(), 2);
        assert_eq!(r[0], ChatMentionRef { kind: "ip".into(), id: 3, name: "IP".into() });
        assert_eq!(r[1].kind, "root_domain");
        assert!(parse_chat_mentions("@[finding#0]").is_err());
        let many: String = (1..=11).map(|i| format!("@[asset#{i}] ")).collect();
        assert!(parse_chat_mentions(&many).is_err());
    }

    #[test]
    fn bounds_values() {
        let v = bound_chat_mention_value(serde_json::json!({"a": vec![1; 150], "s": "x".repeat(16001)}));
        assert_eq!(v["a"].as_array().unwrap().len(), 101);
        assert!(v["s"].as_str().unwrap().ends_with("truncated]"));
    }
}
