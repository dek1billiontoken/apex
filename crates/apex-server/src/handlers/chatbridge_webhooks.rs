//! Enterprise ChatBridge interactive webhook handlers (Slack, Discord, Microsoft Teams).
//!
//! Verifies platform signatures / SSRF boundaries and normalizes button clicks into
//! `apex_chatbridge::interactions::ParsedDecision` records.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::Json;
use serde_json::{json, Value};
use std::sync::Arc;

use apex_chatbridge::interactions::{
    parse_discord_interaction, parse_slack_interaction, parse_teams_interaction,
    InteractionOutcome,
};
use apex_chatbridge::webhook_verify::{validate_teams_service_url, verify_slack_signature};

use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

const MAX_WEBHOOK_BODY_BYTES: usize = 512 * 1024;

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// `POST /api/chatbridge/slack/interactions`
///
/// Verifies `X-Slack-Signature` against `APEX_SLACK_SIGNING_SECRET` (fail-closed if unset),
/// parses either raw JSON or `application/x-www-form-urlencoded` `payload=...`, and returns
/// the normalized intercept decision.
pub async fn slack_interactions(
    State(_srv): State<Arc<Server>>,
    headers: HeaderMap,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    if body.is_empty() || body.len() > MAX_WEBHOOK_BODY_BYTES {
        return Err(ApiError::bad_request("invalid slack webhook body size"));
    }
    let secret = std::env::var("APEX_SLACK_SIGNING_SECRET").unwrap_or_default();
    if secret.trim().is_empty() {
        return Err(ApiError::unauthorized("APEX_SLACK_SIGNING_SECRET is not configured"));
    }
    let ts = header_str(&headers, "x-slack-request-timestamp")
        .ok_or_else(|| ApiError::unauthorized("missing X-Slack-Request-Timestamp"))?;
    let sig = header_str(&headers, "x-slack-signature")
        .ok_or_else(|| ApiError::unauthorized("missing X-Slack-Signature"))?;

    let now_unix = chrono::Utc::now().timestamp();
    verify_slack_signature(&secret, ts, sig, &body, now_unix)
        .map_err(|e| ApiError::unauthorized(e.to_string()))?;

    let raw = std::str::from_utf8(&body)
        .map_err(|_| ApiError::bad_request("slack webhook body must be UTF-8"))?;
    let payload_val: Value = if raw.trim_start().starts_with('{') {
        serde_json::from_str(raw).map_err(|e| ApiError::bad_request(e.to_string()))?
    } else {
        let mut decoded = None;
        for (k, v) in url::form_urlencoded::parse(body.as_ref()) {
            if k == "payload" {
                decoded = Some(v.into_owned());
                break;
            }
        }
        let json_str = decoded.ok_or_else(|| ApiError::bad_request("missing payload field"))?;
        serde_json::from_str(&json_str).map_err(|e| ApiError::bad_request(e.to_string()))?
    };

    let decision = parse_slack_interaction(&payload_val)
        .ok_or_else(|| ApiError::bad_request("unrecognized slack block_actions payload"))?;

    ok_json(json!({
        "ok": true,
        "decision": decision,
    }))
}

/// `POST /api/chatbridge/discord/interactions`
///
/// Handles Discord `PING` (`type: 1` -> `{"type": 1}`) and `MESSAGE_COMPONENT` (`type: 3`)
/// approval decisions.
pub async fn discord_interactions(
    State(_srv): State<Arc<Server>>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    if body.is_empty() || body.len() > MAX_WEBHOOK_BODY_BYTES {
        return Err(ApiError::bad_request("invalid discord webhook body size"));
    }
    let payload_val: Value =
        serde_json::from_slice(&body).map_err(|e| ApiError::bad_request(e.to_string()))?;

    match parse_discord_interaction(&payload_val) {
        Some(InteractionOutcome::Ping) => ok_json(json!({ "type": 1 })),
        Some(InteractionOutcome::Decision(decision)) => ok_json(json!({
            "type": 4,
            "data": {
                "content": format!(
                    "Recorded {} decision for pending intercept #{}",
                    if decision.allowed { "ALLOW" } else { "DENY" },
                    decision.pending_id
                )
            },
            "decision": decision,
        })),
        None => Err(ApiError::bad_request("unrecognized discord interaction payload")),
    }
}

/// `POST /api/chatbridge/teams/interactions`
///
/// Enforces Teams Bot Framework `serviceUrl` SSRF allowlist and parses Adaptive Card
/// `Action.Submit` approval decisions.
pub async fn teams_interactions(
    State(_srv): State<Arc<Server>>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    if body.is_empty() || body.len() > MAX_WEBHOOK_BODY_BYTES {
        return Err(ApiError::bad_request("invalid teams webhook body size"));
    }
    let payload_val: Value =
        serde_json::from_slice(&body).map_err(|e| ApiError::bad_request(e.to_string()))?;

    if let Some(service_url) = payload_val.get("serviceUrl").and_then(Value::as_str) {
        validate_teams_service_url(service_url)
            .map_err(|e| ApiError::bad_request(e.to_string()))?;
    }

    let decision = parse_teams_interaction(&payload_val)
        .ok_or_else(|| ApiError::bad_request("unrecognized teams Action.Submit payload"))?;

    ok_json(json!({
        "ok": true,
        "decision": decision,
    }))
}
