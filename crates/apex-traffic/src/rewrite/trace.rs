use serde::{Deserialize, Serialize};

use crate::crypto_util::{hmac_sha256, sha256_hex};
use super::rule::{Matchers, Phase, Rule, SNAPSHOT_VALUE_MAX};

pub const OUTCOME_APPLIED: &str = "applied";
pub const OUTCOME_SKIPPED: &str = "skipped";
pub const OUTCOME_ERROR: &str = "error";

pub const REASON_STREAM: &str = "not rewritten: stream";
pub const REASON_BINARY: &str = "not rewritten: binary";
pub const REASON_BODY_TOO_LARGE: &str = "not rewritten: body too large";
pub const REASON_CONTENT_ENCODING: &str = "not rewritten: content-encoding";
pub const REASON_NO_BODY_ALLOWED: &str = "not rewritten: no body allowed";
pub const REASON_CONNECTION_HEADER: &str = "header named in Connection";

pub const ERR_CLASS_INVALID_URL: &str = "invalid_url";
pub const ERR_CLASS_EXPANSION: &str = "expansion_limit";
pub const ERR_CLASS_PANIC: &str = "panic";
pub const ERR_CLASS_TRANSPORT: &str = "transport_error";

pub const SOURCE_KIND_RULE: &str = "rule";
pub const SOURCE_KIND_HOOK: &str = "hook";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TraceLine {
    pub phase: Phase,
    pub source_kind: String,
    pub rule_id: i64,
    pub hook_id: i64,
    pub hook_version: i32,
    pub rule_snapshot: String,
    pub action: String,
    pub field: String,
    pub outcome: String,
    pub reason: String,
    pub before_hash: String,
    pub after_hash: String,
    pub after: Option<Vec<u8>>,
}

pub fn sha256_hex_digest(b: &[u8]) -> String {
    sha256_hex(b)
}

pub fn fingerprint_keyed(key: &[u8], b: &[u8]) -> String {
    if key.is_empty() {
        return String::new();
    }
    let mac = hmac_sha256(key, b);
    hex::encode(&mac[..16])
}

#[derive(Serialize)]
struct SnapshotAction {
    #[serde(rename = "type")]
    typ: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    regex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    value: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    sensitive: bool,
    #[serde(skip_serializing_if = "is_zero")]
    value_len: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    value_sha256: String,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

#[derive(Serialize)]
struct SnapshotPayload<'a> {
    id: i64,
    name: &'a str,
    phase: Phase,
    priority: i32,
    matchers: &'a Matchers,
    actions: Vec<SnapshotAction>,
}

pub fn rule_snapshot(r: &Rule) -> String {
    let mut actions = Vec::with_capacity(r.actions.len());
    for a in &r.actions {
        let mut sa = SnapshotAction {
            typ: a.typ.clone(),
            name: a.name.clone(),
            regex: a.regex.clone(),
            value: None,
            sensitive: a.sensitive,
            value_len: 0,
            value_sha256: String::new(),
        };
        if !a.sensitive {
            if a.value.len() > SNAPSHOT_VALUE_MAX {
                sa.value_len = a.value.len();
                sa.value_sha256 = sha256_hex(a.value.as_bytes());
            } else {
                sa.value = Some(a.value.clone());
            }
        }
        actions.push(sa);
    }
    serde_json::to_string(&SnapshotPayload {
        id: r.id,
        name: &r.name,
        phase: r.phase,
        priority: r.priority,
        matchers: &r.matchers,
        actions,
    })
    .unwrap_or_default()
}
