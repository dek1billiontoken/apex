//! HTTP API of the inbound chat bridges (`server/chatbridge_api.go`). A bridge
//! is addressed by its transport kind; there is one bot per deployment, so one
//! row per kind.

use std::sync::Arc;
use std::time::Instant;

use apex_chatbridge::{Transport, get_transport, kinds, mask_config};
use apex_db::DbError;
use apex_db::chat_bridges::ChatBridge;
use apex_notify::{CallContext, ConfigMap};
use axum::Json;
use axum::body::Body;
use axum::extract::{Path, State};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::Server;
use crate::chatbridge::ChatBridgeStatus;
use crate::conversations::read_body;
use crate::error::{ApiError, ApiResult, ok_json};

/// The body of a save is at most 64 KiB.
const MAX_CHAT_BRIDGE_BODY: usize = 64 << 10;

/// The external form of a bridge. `config` is masked: the bot token comes back as
/// a masked hint, and sending that hint back unchanged keeps the stored token.
#[derive(Debug, Serialize)]
pub struct ChatBridgeDto {
    pub kind: String,
    pub configured: bool,
    pub enabled: bool,
    pub config: ConfigMap,
    pub allowed_chats: Vec<String>,
    pub allowed_users: Vec<String>,
    pub share_text: bool,
    pub secret_keys: Vec<String>,
    pub status: ChatBridgeStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Default, Deserialize)]
pub struct ChatBridgeRequest {
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub config: Option<ConfigMap>,
    #[serde(default)]
    pub allowed_chats: Option<Vec<String>>,
    #[serde(default)]
    pub allowed_users: Option<Vec<String>>,
    #[serde(default)]
    pub share_text: Option<bool>,
}

fn chat_bridge_dto(srv: &Server, kind: &str, b: Option<&ChatBridge>) -> ChatBridgeDto {
    let secret_keys = get_transport(kind)
        .map(|t| t.secret_keys().iter().map(|s| s.to_string()).collect())
        .unwrap_or_default();
    let mut out = ChatBridgeDto {
        kind: kind.to_string(),
        configured: false,
        enabled: false,
        config: ConfigMap::new(),
        allowed_chats: vec![],
        allowed_users: vec![],
        share_text: false,
        secret_keys,
        status: srv.chatbridge.status(kind),
        updated_at: None,
    };
    let Some(b) = b else {
        return out;
    };
    let cfg = b.config.as_object().cloned().unwrap_or_default();
    out.configured = true;
    out.enabled = b.enabled;
    out.config = mask_config(kind, &cfg);
    out.allowed_chats = b.allowed_chats.clone();
    out.allowed_users = b.allowed_users.clone();
    out.share_text = b.share_text;
    out.updated_at = Some(b.updated_at);
    out
}

/// Checks the `{kind}` path value (`chatBridgeKind`).
fn chat_bridge_kind(kind: &str) -> ApiResult<Box<dyn Transport>> {
    get_transport(kind).ok_or_else(|| {
        ApiError::not_found(format!(
            "unknown chat bridge {:?}, available: {}",
            kind,
            kinds().join(", ")
        ))
    })
}

async fn stored_bridge(srv: &Server, kind: &str) -> ApiResult<Option<ChatBridge>> {
    match srv.db().chat_bridge_by_kind(kind).await {
        Ok(b) => Ok(Some(b)),
        Err(DbError::NotFound(_)) => Ok(None),
        Err(e) => Err(ApiError::internal(e.to_string())),
    }
}

pub async fn chat_bridge_list(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let mut out = Vec::new();
    for kind in kinds() {
        let b = stored_bridge(&srv, kind).await?;
        out.push(chat_bridge_dto(&srv, kind, b.as_ref()));
    }
    ok_json(out)
}

pub async fn chat_bridge_save(
    State(srv): State<Arc<Server>>,
    Path(kind): Path<String>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let tr = chat_bridge_kind(&kind)?;
    let kind = tr.kind().to_string();
    let raw = read_body(body, MAX_CHAT_BRIDGE_BODY).await?;
    let req: ChatBridgeRequest = serde_json::from_slice(&raw)
        .map_err(|e| ApiError::bad_request(format!("request body is not valid JSON: {e}")))?;

    let stored = stored_bridge(&srv, &kind).await?;
    let mut stored_cfg = ConfigMap::new();
    let (mut allowed, mut users) = (vec![], vec![]);
    let (mut enabled, mut share) = (false, false);
    if let Some(s) = &stored {
        stored_cfg = s.config.as_object().cloned().unwrap_or_default();
        allowed = s.allowed_chats.clone();
        users = s.allowed_users.clone();
        enabled = s.enabled;
        share = s.share_text;
    }

    let mut cfg = stored_cfg.clone();
    if let Some(incoming) = &req.config {
        cfg = apex_chatbridge::prepare_config_update(&kind, Some(&stored_cfg), incoming)
            .map_err(ApiError::bad_request)?;
    }
    if let Some(c) = &req.allowed_chats {
        allowed = apex_chatbridge::normalize_allowed_chats(tr.as_ref(), c)
            .map_err(ApiError::bad_request)?;
    }
    if let Some(u) = &req.allowed_users {
        users = apex_chatbridge::normalize_allowed_users(tr.as_ref(), u)
            .map_err(ApiError::bad_request)?;
    }
    if let Some(e) = req.enabled {
        enabled = e;
    }
    if let Some(s) = req.share_text {
        share = s;
    }
    // A disabled bridge may hold a partial configuration (the form is saved
    // before the token is at hand); an enabled one must be complete.
    if enabled || cfg_has(&cfg, tr.secret_keys()) {
        tr.validate(&cfg).map_err(ApiError::bad_request)?;
    }

    // Update ids are per bot: a new token makes the old cursor meaningless, so it
    // is cleared in the same statement that stores the token.
    let reset = secrets_changed(tr.as_ref(), &stored_cfg, &cfg);
    let row = ChatBridge {
        kind: kind.clone(),
        enabled,
        config: Value::Object(cfg),
        allowed_chats: allowed,
        allowed_users: users,
        share_text: share,
        ..Default::default()
    };
    let saved = srv
        .db()
        .save_chat_bridge(&row, reset)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    srv.chatbridge.reload(&kind);
    ok_json(chat_bridge_dto(&srv, &kind, Some(&saved)))
}

/// Asks the chat app which bot the stored configuration belongs to. It checks the
/// token without sending any message.
pub async fn chat_bridge_test(
    State(srv): State<Arc<Server>>,
    Path(kind): Path<String>,
) -> ApiResult<Json<Value>> {
    let tr = chat_bridge_kind(&kind)?;
    let Some(b) = stored_bridge(&srv, tr.kind()).await? else {
        return Err(ApiError::bad_request("save the bot token first"));
    };
    let cfg = b.config.as_object().cloned().unwrap_or_default();
    tr.validate(&cfg).map_err(ApiError::bad_request)?;
    let start = Instant::now();
    let me = tokio::task::spawn_blocking(move || tr.identity(&CallContext::background(), &cfg))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        // Transport errors are already free of the token.
        .map_err(|e| ApiError::new(axum::http::StatusCode::BAD_GATEWAY, e.to_string()))?;
    ok_json(json!({ "ok": true, "bot": me, "latency_ms": start.elapsed().as_millis() as i64 }))
}

/// Whether any of `keys` holds a non-blank string.
pub fn cfg_has(cfg: &ConfigMap, keys: &[&str]) -> bool {
    keys.iter().any(|k| {
        cfg.get(*k)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty())
    })
}

/// `fmt.Sprint` of a config value: absent is `<nil>`, a string is itself.
fn sprint(v: Option<&Value>) -> String {
    match v {
        None | Some(Value::Null) => "<nil>".to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(o) => o.to_string(),
    }
}

pub fn secrets_changed(tr: &dyn Transport, before: &ConfigMap, after: &ConfigMap) -> bool {
    tr.secret_keys()
        .iter()
        .any(|k| sprint(before.get(*k)) != sprint(after.get(*k)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(v: Value) -> ConfigMap {
        v.as_object().cloned().unwrap()
    }

    #[test]
    fn cfg_has_ignores_blank_and_non_strings() {
        let keys = ["bot_token"];
        assert!(!cfg_has(&cfg(json!({})), &keys));
        assert!(!cfg_has(&cfg(json!({"bot_token": "  "})), &keys));
        assert!(!cfg_has(&cfg(json!({"bot_token": 5})), &keys));
        assert!(cfg_has(&cfg(json!({"bot_token": " 1:abc "})), &keys));
        assert!(!cfg_has(&cfg(json!({"api_base": "x"})), &keys));
    }

    #[test]
    fn secrets_changed_compares_secret_keys_only() {
        let tr = get_transport("telegram").unwrap();
        let a = cfg(json!({"bot_token": "1:aaa", "api_base": "x"}));
        assert!(!secrets_changed(
            tr.as_ref(),
            &a,
            &cfg(json!({"bot_token": "1:aaa", "api_base": "y"}))
        ));
        assert!(secrets_changed(
            tr.as_ref(),
            &a,
            &cfg(json!({"bot_token": "1:bbb", "api_base": "x"}))
        ));
        assert!(secrets_changed(tr.as_ref(), &cfg(json!({})), &a));
        assert!(secrets_changed(tr.as_ref(), &a, &cfg(json!({}))));
        assert!(!secrets_changed(
            tr.as_ref(),
            &cfg(json!({})),
            &cfg(json!({}))
        ));
    }

    #[test]
    fn unknown_kind_is_404_listing_kinds() {
        let e = chat_bridge_kind("nope").err().unwrap();
        assert_eq!(e.status, axum::http::StatusCode::NOT_FOUND);
        assert!(
            e.message.contains("\"nope\"") && e.message.contains("telegram"),
            "{}",
            e.message
        );
        assert!(chat_bridge_kind("telegram").is_ok());
    }

    #[test]
    fn request_distinguishes_absent_from_empty() {
        let r: ChatBridgeRequest =
            serde_json::from_str(r#"{"allowed_chats":[],"enabled":null}"#).unwrap();
        assert_eq!(r.allowed_chats, Some(vec![]));
        assert!(r.enabled.is_none() && r.allowed_users.is_none() && r.config.is_none());
    }
}
