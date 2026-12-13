//! Append-only SHA-256 hash-chained security audit log with secret redaction,
//! OpenTelemetry-style `trace_id`/`span_id`, tamper verification, and JSONL/CSV export.

use chrono::{DateTime, SecondsFormat, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::sync::{LazyLock, Mutex};
use uuid::Uuid;

pub const GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";
pub const REDACTED_VALUE: &str = "[REDACTED]";

static SECRET_VALUE_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        // OpenAI / Anthropic / Stripe-like API keys
        Regex::new(r"\b(sk-[A-Za-z0-9_-]{16,}|sk-ant-[A-Za-z0-9_-]{16,})\b").unwrap(),
        // GitHub tokens
        Regex::new(r"\b(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b").unwrap(),
        // AWS access key IDs
        Regex::new(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b").unwrap(),
        // Bearer tokens
        Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}").unwrap(),
        // Database DSN credentials (postgres://user:pass@host)
        Regex::new(r"(?i)\b(postgres(?:ql)?|mysql|redis|amqp|mongodb(?:\+srv)?)://[^:\s/@]+:[^@\s/]+@").unwrap(),
        // PEM private key blocks
        Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----").unwrap(),
        // Inline KEY=value secret assignments
        Regex::new(r#"(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET|TOKEN|PASSWORD|PASSWD|PRIVATE_KEY)[A-Z0-9_]*)\s*=\s*([^\s'"`;|&]{6,})"#).unwrap(),
    ]
});

fn is_sensitive_key(key: &str) -> bool {
    let k = key.to_ascii_lowercase();
    k.contains("password")
        || k.contains("passwd")
        || k.contains("secret")
        || k.contains("token")
        || k.contains("api_key")
        || k.contains("apikey")
        || k.contains("private_key")
        || k.contains("authorization")
        || k == "cookie"
        || k == "set-cookie"
        || k == "dsn"
        || k.ends_with("_key")
}

/// Redacts secret-shaped substrings in plain text before audit persistence.
pub fn redact_str(input: &str) -> String {
    let mut out = input.to_string();
    for (idx, re) in SECRET_VALUE_PATTERNS.iter().enumerate() {
        out = match idx {
            3 => re.replace_all(&out, "Bearer [REDACTED]").into_owned(),
            4 => re.replace_all(&out, "$1://[REDACTED]@").into_owned(),
            6 => re.replace_all(&out, "$1=[REDACTED]").into_owned(),
            _ => re.replace_all(&out, REDACTED_VALUE).into_owned(),
        };
    }
    out
}

/// Recursively redacts sensitive keys and secret-shaped values inside a JSON payload.
pub fn redact_json(val: &Value) -> Value {
    match val {
        Value::String(s) => Value::String(redact_str(s)),
        Value::Array(arr) => Value::Array(arr.iter().map(redact_json).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_key(k) {
                    out.insert(k.clone(), Value::String(REDACTED_VALUE.to_string()));
                } else {
                    out.insert(k.clone(), redact_json(v));
                }
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Input parameters for appending a new event to the hash chain.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NewAuditEvent {
    #[serde(default)]
    pub trace_id: String,
    #[serde(default)]
    pub span_id: String,
    #[serde(default)]
    pub task_id: Option<i64>,
    #[serde(default)]
    pub actor: String,
    pub event_type: String,
    #[serde(default)]
    pub tool_name: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub risk_level: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub payload_json: Value,
}

/// One persisted, hash-chained security audit event.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainedAuditEvent {
    pub seq: i64,
    pub event_id: String,
    pub trace_id: String,
    pub span_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<i64>,
    pub actor: String,
    pub event_type: String,
    pub tool_name: String,
    pub action: String,
    pub risk_level: String,
    pub summary: String,
    pub payload_json: Value,
    pub prev_hash: String,
    pub event_hash: String,
    pub created_at: DateTime<Utc>,
}

/// Computes the deterministic SHA-256 hash over canonical event fields.
pub fn compute_event_hash(ev: &ChainedAuditEvent) -> String {
    let canonical_payload = canonicalize_json(&ev.payload_json);
    let canonical = serde_json::json!({
        "seq": ev.seq,
        "event_id": ev.event_id,
        "trace_id": ev.trace_id,
        "span_id": ev.span_id,
        "task_id": ev.task_id,
        "actor": ev.actor,
        "event_type": ev.event_type,
        "tool_name": ev.tool_name,
        "action": ev.action,
        "risk_level": ev.risk_level,
        "summary": ev.summary,
        "payload_json": canonical_payload,
        "prev_hash": ev.prev_hash,
        "created_at": ev.created_at.to_rfc3339_opts(SecondsFormat::Micros, true),
    });
    let bytes = serde_json::to_vec(&canonical).expect("canonical JSON serialization");
    hex::encode(Sha256::digest(&bytes))
}

fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = Map::with_capacity(map.len());
            for k in keys {
                sorted.insert(k.clone(), canonicalize_json(&map[k]));
            }
            Value::Object(sorted)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChainVerificationReport {
    pub valid: bool,
    pub checked: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub head_hash: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_tampered_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Re-verifies every link in an ordered sequence of hash-chained audit events.
/// Reports the exact `seq` of the first tampered or broken row.
pub fn verify_chain(events: &[ChainedAuditEvent]) -> ChainVerificationReport {
    if events.is_empty() {
        return ChainVerificationReport {
            valid: true,
            checked: 0,
            head_seq: None,
            head_hash: Some(GENESIS_HASH.to_string()),
            first_tampered_seq: None,
            reason: None,
        };
    }

    let mut expected_prev = GENESIS_HASH.to_string();
    for (idx, ev) in events.iter().enumerate() {
        if ev.prev_hash != expected_prev {
            return ChainVerificationReport {
                valid: false,
                checked: idx + 1,
                head_seq: events.last().map(|e| e.seq),
                head_hash: events.last().map(|e| e.event_hash.clone()),
                first_tampered_seq: Some(ev.seq),
                reason: Some(format!(
                    "prev_hash mismatch at seq {}: expected {}, got {}",
                    ev.seq, expected_prev, ev.prev_hash
                )),
            };
        }
        let recomputed = compute_event_hash(ev);
        if ev.event_hash != recomputed {
            return ChainVerificationReport {
                valid: false,
                checked: idx + 1,
                head_seq: events.last().map(|e| e.seq),
                head_hash: events.last().map(|e| e.event_hash.clone()),
                first_tampered_seq: Some(ev.seq),
                reason: Some(format!(
                    "event_hash mismatch at seq {}: stored {}, recomputed {}",
                    ev.seq, ev.event_hash, recomputed
                )),
            };
        }
        expected_prev = ev.event_hash.clone();
    }

    ChainVerificationReport {
        valid: true,
        checked: events.len(),
        head_seq: events.last().map(|e| e.seq),
        head_hash: events.last().map(|e| e.event_hash.clone()),
        first_tampered_seq: None,
        reason: None,
    }
}

/// Exports audit events as newline-delimited JSON (JSONL).
pub fn export_jsonl(events: &[ChainedAuditEvent]) -> String {
    let mut out = String::new();
    for ev in events {
        if let Ok(line) = serde_json::to_string(ev) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

/// Exports audit events as RFC 4180 CSV.
pub fn export_csv(events: &[ChainedAuditEvent]) -> String {
    let mut out = String::from(
        "seq,event_id,trace_id,span_id,task_id,actor,event_type,tool_name,action,risk_level,summary,prev_hash,event_hash,created_at\n",
    );
    for ev in events {
        let task_str = ev.task_id.map(|t| t.to_string()).unwrap_or_default();
        let fields = [
            ev.seq.to_string(),
            ev.event_id.clone(),
            ev.trace_id.clone(),
            ev.span_id.clone(),
            task_str,
            ev.actor.clone(),
            ev.event_type.clone(),
            ev.tool_name.clone(),
            ev.action.clone(),
            ev.risk_level.clone(),
            ev.summary.clone(),
            ev.prev_hash.clone(),
            ev.event_hash.clone(),
            ev.created_at.to_rfc3339_opts(SecondsFormat::Micros, true),
        ];
        for (i, f) in fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&csv_escape(f));
        }
        out.push('\n');
    }
    out
}

fn csv_escape(field: &str) -> String {
    if field.contains(',') || field.contains('"') || field.contains('\n') || field.contains('\r') {
        format!("\"{}\"", field.replace('"', "\"\""))
    } else {
        field.to_string()
    }
}

/// Thread-safe in-memory hash-chained audit collector used by `Guard` and tests.
pub struct AuditChain {
    events: Mutex<Vec<ChainedAuditEvent>>,
}

impl Default for AuditChain {
    fn default() -> Self {
        Self::new()
    }
}

impl AuditChain {
    pub fn new() -> Self {
        Self {
            events: Mutex::new(Vec::new()),
        }
    }

    pub fn append(&self, input: NewAuditEvent) -> ChainedAuditEvent {
        let mut g = self.events.lock().unwrap();
        let seq = g.last().map(|e| e.seq + 1).unwrap_or(1);
        let prev_hash = g
            .last()
            .map(|e| e.event_hash.clone())
            .unwrap_or_else(|| GENESIS_HASH.to_string());
        let trace_id = if input.trace_id.is_empty() {
            Uuid::new_v4().simple().to_string()
        } else {
            input.trace_id
        };
        let span_id = if input.span_id.is_empty() {
            Uuid::new_v4().simple().to_string()[..16].to_string()
        } else {
            input.span_id
        };
        let actor = if input.actor.trim().is_empty() {
            "system".to_string()
        } else {
            input.actor.trim().to_string()
        };
        let risk_level = if input.risk_level.trim().is_empty() {
            "low".to_string()
        } else {
            input.risk_level.trim().to_string()
        };
        let payload = if input.payload_json.is_null() {
            Value::Object(Map::new())
        } else {
            redact_json(&input.payload_json)
        };
        let mut ev = ChainedAuditEvent {
            seq,
            event_id: Uuid::new_v4().to_string(),
            trace_id,
            span_id,
            task_id: input.task_id,
            actor,
            event_type: input.event_type,
            tool_name: input.tool_name,
            action: input.action,
            risk_level,
            summary: redact_str(&input.summary),
            payload_json: payload,
            prev_hash,
            event_hash: String::new(),
            created_at: Utc::now(),
        };
        ev.event_hash = compute_event_hash(&ev);
        g.push(ev.clone());
        ev
    }

    pub fn events(&self) -> Vec<ChainedAuditEvent> {
        self.events.lock().unwrap().clone()
    }

    pub fn verify(&self) -> ChainVerificationReport {
        let g = self.events.lock().unwrap();
        verify_chain(&g)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redacts_secrets_in_strings_and_json() {
        let raw = "curl -H 'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.abcdef' postgres://apex:s3cr3tPass@db:5432/apex sk-1234567890abcdef123456";
        let clean = redact_str(raw);
        assert!(!clean.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!clean.contains("s3cr3tPass"));
        assert!(!clean.contains("sk-1234567890abcdef123456"));
        assert!(clean.contains("[REDACTED]"));

        let v = redact_json(&json!({
            "api_key": "plain-secret",
            "nested": { "password": "hunter2", "safe": "hello" }
        }));
        assert_eq!(v["api_key"], "[REDACTED]");
        assert_eq!(v["nested"]["password"], "[REDACTED]");
        assert_eq!(v["nested"]["safe"], "hello");
    }

    #[test]
    fn chain_verifies_and_pinpoints_tampered_seq() {
        let chain = AuditChain::new();
        chain.append(NewAuditEvent {
            event_type: "tool.called".into(),
            tool_name: "Bash".into(),
            action: "allow".into(),
            summary: "ls -la".into(),
            ..Default::default()
        });
        chain.append(NewAuditEvent {
            event_type: "tool.blocked".into(),
            tool_name: "Bash".into(),
            action: "block".into(),
            risk_level: "critical".into(),
            summary: "nsenter blocked".into(),
            ..Default::default()
        });
        chain.append(NewAuditEvent {
            event_type: "audit.export".into(),
            actor: "auditor1".into(),
            action: "export".into(),
            summary: "exported jsonl".into(),
            ..Default::default()
        });

        let ok = chain.verify();
        assert!(ok.valid);
        assert_eq!(ok.checked, 3);
        assert_eq!(ok.first_tampered_seq, None);

        // Tamper row 2's summary and verify exact detection.
        let mut tampered = chain.events();
        tampered[1].summary = "modified summary".into();
        let report = verify_chain(&tampered);
        assert!(!report.valid);
        assert_eq!(report.first_tampered_seq, Some(2));
    }

    #[test]
    fn exports_jsonl_and_csv() {
        let chain = AuditChain::new();
        chain.append(NewAuditEvent {
            actor: "alice".into(),
            event_type: "tool.allowed".into(),
            tool_name: "WebFetch".into(),
            action: "allow".into(),
            summary: "fetched, \"quoted\"".into(),
            ..Default::default()
        });
        let evs = chain.events();
        let jsonl = export_jsonl(&evs);
        assert_eq!(jsonl.lines().count(), 1);
        let csv = export_csv(&evs);
        assert_eq!(csv.lines().count(), 2);
        assert!(csv.contains("\"fetched, \"\"quoted\"\"\""));
    }
}
