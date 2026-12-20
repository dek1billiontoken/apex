//! Webhook signature verification, SSRF guards, and redacted interactive
//! approval card builders for enterprise ChatBridge adapters (Slack, Discord, Teams).

use chrono::{DateTime, Utc};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::outbound::safe_text;

type HmacSha256 = Hmac<Sha256>;

/// Maximum allowed clock skew / replay window in seconds for signed webhooks.
pub const MAX_WEBHOOK_AGE_SECS: i64 = 300;
/// Maximum redacted summary length inside interactive approval cards.
pub const APPROVAL_SUMMARY_MAX_RUNES: usize = 600;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    MissingHeader(&'static str),
    InvalidTimestamp,
    ReplayWindowExceeded { delta_secs: i64 },
    InvalidSignature,
    UntrustedServiceUrl(String),
}

impl std::fmt::Display for VerifyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MissingHeader(h) => write!(f, "missing required header: {h}"),
            Self::InvalidTimestamp => write!(f, "invalid webhook timestamp"),
            Self::ReplayWindowExceeded { delta_secs } => {
                write!(f, "webhook timestamp outside replay window ({delta_secs}s)")
            }
            Self::InvalidSignature => write!(f, "invalid webhook signature"),
            Self::UntrustedServiceUrl(u) => write!(f, "untrusted Teams serviceUrl: {u}"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Verifies a Slack `X-Slack-Signature` (`v0=<hex>`) over `v0:{ts}:{raw_body}`
/// using constant-time comparison and a `±300s` replay guard.
pub fn verify_slack_signature(
    signing_secret: &str,
    timestamp_header: &str,
    signature_header: &str,
    raw_body: &[u8],
    now_unix: i64,
) -> Result<(), VerifyError> {
    if signing_secret.is_empty() {
        return Err(VerifyError::InvalidSignature);
    }
    let ts: i64 = timestamp_header
        .trim()
        .parse()
        .map_err(|_| VerifyError::InvalidTimestamp)?;
    let delta = (now_unix - ts).abs();
    if delta > MAX_WEBHOOK_AGE_SECS {
        return Err(VerifyError::ReplayWindowExceeded { delta_secs: delta });
    }
    let provided_hex = signature_header
        .trim()
        .strip_prefix("v0=")
        .ok_or(VerifyError::InvalidSignature)?;
    let provided = hex::decode(provided_hex).map_err(|_| VerifyError::InvalidSignature)?;

    let mut mac =
        HmacSha256::new_from_slice(signing_secret.as_bytes()).map_err(|_| VerifyError::InvalidSignature)?;
    mac.update(b"v0:");
    mac.update(timestamp_header.trim().as_bytes());
    mac.update(b":");
    mac.update(raw_body);
    let expected = mac.finalize().into_bytes();

    if provided.len() == expected.len() && bool::from(provided.ct_eq(expected.as_slice())) {
        Ok(())
    } else {
        Err(VerifyError::InvalidSignature)
    }
}

/// Validates that a Microsoft Teams Bot Framework `serviceUrl` is HTTPS and
/// hosted on an official Bot Framework / Traffic Manager domain (SSRF guard).
pub fn validate_teams_service_url(raw_url: &str) -> Result<(), VerifyError> {
    let parsed = url::Url::parse(raw_url.trim())
        .map_err(|_| VerifyError::UntrustedServiceUrl(raw_url.to_string()))?;
    if parsed.scheme() != "https" {
        return Err(VerifyError::UntrustedServiceUrl(raw_url.to_string()));
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| VerifyError::UntrustedServiceUrl(raw_url.to_string()))?
        .to_ascii_lowercase();
    let allowed = host == "smba.trafficmanager.net"
        || host.ends_with(".botframework.com")
        || host.ends_with(".trafficmanager.net");
    if allowed {
        Ok(())
    } else {
        Err(VerifyError::UntrustedServiceUrl(raw_url.to_string()))
    }
}

/// Platform-agnostic interactive intercept approval card payload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalCard {
    pub pending_id: i64,
    pub tool_name: String,
    pub risk_level: String,
    pub summary: String,
    pub reasons: Vec<String>,
    pub expires_at: DateTime<Utc>,
    pub detail_url: String,
}

impl ApprovalCard {
    /// Returns a copy with `summary` and `reasons` scrubbed via `outbound::safe_text`.
    pub fn redacted(&self, secrets: &[String]) -> Self {
        Self {
            pending_id: self.pending_id,
            tool_name: self.tool_name.clone(),
            risk_level: self.risk_level.clone(),
            summary: safe_text(&self.summary, secrets, APPROVAL_SUMMARY_MAX_RUNES),
            reasons: self
                .reasons
                .iter()
                .map(|r| safe_text(r, secrets, 200))
                .collect(),
            expires_at: self.expires_at,
            detail_url: self.detail_url.clone(),
        }
    }

    /// Builds a Slack Block Kit interactive approval message with `allow`/`deny` actions.
    pub fn to_slack_blocks(&self, secrets: &[String]) -> Value {
        let c = self.redacted(secrets);
        json!({
            "blocks": [
                {
                    "type": "header",
                    "text": { "type": "plain_text", "text": format!("[{}] APEX Intercept #{}", c.risk_level.to_uppercase(), c.pending_id) }
                },
                {
                    "type": "section",
                    "text": { "type": "mrkdwn", "text": format!("*Tool:* `{}`\n{}", c.tool_name, c.summary) }
                },
                {
                    "type": "actions",
                    "elements": [
                        {
                            "type": "button",
                            "style": "primary",
                            "text": { "type": "plain_text", "text": "Allow" },
                            "action_id": format!("apex:decide:{}:allow", c.pending_id),
                            "value": "allow"
                        },
                        {
                            "type": "button",
                            "style": "danger",
                            "text": { "type": "plain_text", "text": "Deny" },
                            "action_id": format!("apex:decide:{}:deny", c.pending_id),
                            "value": "deny"
                        }
                    ]
                }
            ]
        })
    }

    /// Builds a Discord Interaction payload with `allowed_mentions: { parse: [] }` and buttons.
    pub fn to_discord_payload(&self, secrets: &[String]) -> Value {
        let c = self.redacted(secrets);
        json!({
            "allowed_mentions": { "parse": [] },
            "embeds": [{
                "title": format!("[{}] APEX Intercept #{} — {}", c.risk_level.to_uppercase(), c.pending_id, c.tool_name),
                "description": c.summary,
                "url": c.detail_url
            }],
            "components": [{
                "type": 1,
                "components": [
                    { "type": 2, "style": 3, "label": "Allow", "custom_id": format!("apex:decide:{}:allow", c.pending_id) },
                    { "type": 2, "style": 4, "label": "Deny", "custom_id": format!("apex:decide:{}:deny", c.pending_id) }
                ]
            }]
        })
    }

    /// Builds a Microsoft Teams Adaptive Card v1.4 payload with `Action.Submit` buttons.
    pub fn to_teams_adaptive_card(&self, secrets: &[String]) -> Value {
        let c = self.redacted(secrets);
        json!({
            "type": "AdaptiveCard",
            "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
            "version": "1.4",
            "body": [
                { "type": "TextBlock", "size": "Medium", "weight": "Bolder", "text": format!("[{}] APEX Intercept #{}", c.risk_level.to_uppercase(), c.pending_id) },
                { "type": "TextBlock", "wrap": true, "text": format!("Tool: {} — {}", c.tool_name, c.summary) }
            ],
            "actions": [
                { "type": "Action.Submit", "title": "Allow", "data": { "action": "apex:decide", "pending_id": c.pending_id, "decision": "allow" } },
                { "type": "Action.Submit", "title": "Deny", "data": { "action": "apex:decide", "pending_id": c.pending_id, "decision": "deny" } }
            ]
        })
    }
}
