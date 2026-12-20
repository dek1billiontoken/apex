//! Interactive `allow`/`deny` intercept decision parsers for Slack Block Kit,
//! Discord Message Components, and Microsoft Teams Adaptive Cards.

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedDecision {
    pub platform: &'static str,
    pub pending_id: i64,
    pub allowed: bool,
    pub actor_id: String,
    pub channel_id: String,
    pub message_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InteractionOutcome {
    Ping,
    Decision(ParsedDecision),
}

fn parse_action_id(action_id: &str) -> Option<(i64, bool)> {
    // Format: "apex:decide:<pending_id>:allow|deny"
    let mut parts = action_id.trim().split(':');
    if parts.next()? != "apex" || parts.next()? != "decide" {
        return None;
    }
    let pending_id: i64 = parts.next()?.parse().ok()?;
    let allowed = match parts.next()? {
        "allow" | "allowed" => true,
        "deny" | "denied" => false,
        _ => return None,
    };
    Some((pending_id, allowed))
}

/// Parses a Slack `block_actions` interaction JSON payload.
pub fn parse_slack_interaction(v: &Value) -> Option<ParsedDecision> {
    if v.get("type").and_then(Value::as_str) != Some("block_actions") {
        return None;
    }
    let action_id = v
        .get("actions")
        .and_then(Value::as_array)
        .and_then(|a| a.first())
        .and_then(|a| a.get("action_id"))
        .and_then(Value::as_str)?;
    let (pending_id, allowed) = parse_action_id(action_id)?;
    let actor_id = v
        .get("user")
        .and_then(|u| u.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let channel_id = v
        .get("channel")
        .and_then(|c| c.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let message_id = v
        .get("message")
        .and_then(|m| m.get("ts"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    Some(ParsedDecision {
        platform: "slack",
        pending_id,
        allowed,
        actor_id,
        channel_id,
        message_id,
    })
}

/// Parses a Discord Interactions payload (`type: 1` PING or `type: 3` MESSAGE_COMPONENT).
pub fn parse_discord_interaction(v: &Value) -> Option<InteractionOutcome> {
    match v.get("type").and_then(Value::as_u64)? {
        1 => Some(InteractionOutcome::Ping),
        3 => {
            let custom_id = v
                .get("data")
                .and_then(|d| d.get("custom_id"))
                .and_then(Value::as_str)?;
            let (pending_id, allowed) = parse_action_id(custom_id)?;
            let actor_id = v
                .get("member")
                .and_then(|m| m.get("user"))
                .and_then(|u| u.get("id"))
                .or_else(|| v.get("user").and_then(|u| u.get("id")))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let channel_id = v
                .get("channel_id")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let message_id = v
                .get("message")
                .and_then(|m| m.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Some(InteractionOutcome::Decision(ParsedDecision {
                platform: "discord",
                pending_id,
                allowed,
                actor_id,
                channel_id,
                message_id,
            }))
        }
        _ => None,
    }
}

/// Parses a Microsoft Teams Bot Framework Adaptive Card `Action.Submit` activity payload.
pub fn parse_teams_interaction(v: &Value) -> Option<ParsedDecision> {
    let val = v.get("value")?;
    if val.get("action").and_then(Value::as_str) != Some("apex:decide") {
        return None;
    }
    let pending_id = val.get("pending_id").and_then(Value::as_i64)?;
    let allowed = match val.get("decision").and_then(Value::as_str)? {
        "allow" | "allowed" => true,
        "deny" | "denied" => false,
        _ => return None,
    };
    let actor_id = v
        .get("from")
        .and_then(|f| f.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let channel_id = v
        .get("conversation")
        .and_then(|c| c.get("id"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let message_id = v
        .get("replyToId")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    Some(ParsedDecision {
        platform: "teams",
        pending_id,
        allowed,
        actor_id,
        channel_id,
        message_id,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_slack_discord_and_teams_decisions() {
        let slack = json!({
            "type": "block_actions",
            "user": {"id": "U123"},
            "channel": {"id": "C999"},
            "message": {"ts": "1766.001"},
            "actions": [{"action_id": "apex:decide:42:allow"}]
        });
        let sd = parse_slack_interaction(&slack).unwrap();
        assert_eq!(sd.platform, "slack");
        assert_eq!(sd.pending_id, 42);
        assert!(sd.allowed);
        assert_eq!(sd.actor_id, "U123");

        assert_eq!(
            parse_discord_interaction(&json!({"type": 1})),
            Some(InteractionOutcome::Ping)
        );
        let discord = json!({
            "type": 3,
            "channel_id": "CH1",
            "member": {"user": {"id": "D456"}},
            "message": {"id": "M789"},
            "data": {"custom_id": "apex:decide:42:deny"}
        });
        let Some(InteractionOutcome::Decision(dd)) = parse_discord_interaction(&discord) else {
            panic!("expected discord decision");
        };
        assert_eq!(dd.platform, "discord");
        assert_eq!(dd.pending_id, 42);
        assert!(!dd.allowed);

        let teams = json!({
            "from": {"id": "29:teams-user"},
            "conversation": {"id": "19:conv"},
            "replyToId": "act-55",
            "value": {"action": "apex:decide", "pending_id": 42, "decision": "allow"}
        });
        let td = parse_teams_interaction(&teams).unwrap();
        assert_eq!(td.platform, "teams");
        assert_eq!(td.pending_id, 42);
        assert!(td.allowed);
        assert_eq!(td.message_id, "act-55");
    }
}
