use axum::extract::{Path, State};
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use tracing::warn;

use apex_db::secrets::traffic_trace_key;
use apex_db::traffic_rewrite::TrafficRewriteRule;
use apex_traffic::crypto_util::canonical_header_key;
use apex_traffic::rewrite::{
    self, Action, ErrorLog, LastError, Matchers, Options as RewriteOptions, Phase, Rule,
    ACTION_DELETE_HEADER,
};

use crate::error::{ok_json, ApiError, ApiResult};
use crate::manager::Manager;
use crate::Server;

pub const REWRITE_UNDECODABLE: &str = "the stored rule cannot be decoded";

/// An action on the wire. The value of a sensitive action is never returned:
/// a read leaves `value` out and sets `value_set`. On update, a sensitive action
/// sent without a value keeps the stored one, provided the stored rule has
/// exactly one sensitive action of the same type, canonical header name, and
/// regex.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RewriteActionDto {
    #[serde(rename = "type")]
    pub typ: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub regex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub sensitive: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub value_set: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RewriteRuleReq {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub phase: Phase,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub matchers: Matchers,
    #[serde(default)]
    pub actions: Vec<RewriteActionDto>,
    #[serde(default)]
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RewriteRuleDto {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub phase: String,
    pub priority: i32,
    pub matchers: Matchers,
    pub actions: Vec<RewriteActionDto>,
    pub note: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub load_error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<LastError>,
}

fn parse_phase(s: &str) -> Result<Phase, String> {
    match s.trim().to_ascii_lowercase().as_str() {
        "request" | "" => Ok(Phase::Request),
        "response" => Ok(Phase::Response),
        other => Err(format!("invalid rewrite phase {other:?}")),
    }
}

pub fn decode_rewrite_rule(row: &TrafficRewriteRule) -> Result<Rule, String> {
    let phase = parse_phase(&row.phase)?;
    let matchers: Matchers = if row.matchers.is_null() {
        Matchers::default()
    } else {
        serde_json::from_value(row.matchers.clone())
            .map_err(|e| format!("decode matchers: {e}"))?
    };
    let actions: Vec<Action> = if row.actions.is_null() {
        Vec::new()
    } else {
        serde_json::from_value(row.actions.clone())
            .map_err(|e| format!("decode actions: {e}"))?
    };
    Ok(Rule {
        id: row.id,
        name: row.name.clone(),
        enabled: row.enabled,
        phase,
        priority: row.priority,
        matchers,
        actions,
        note: row.note.clone(),
    })
}

pub fn encode_rewrite_rule(r: &Rule) -> TrafficRewriteRule {
    let matchers = serde_json::to_value(&r.matchers).unwrap_or(Value::Null);
    let actions = serde_json::to_value(&r.actions).unwrap_or(Value::Null);
    TrafficRewriteRule {
        id: r.id,
        name: r.name.clone(),
        enabled: r.enabled,
        phase: r.phase.as_str().to_string(),
        priority: r.priority,
        matchers,
        actions,
        note: r.note.clone(),
        ..Default::default()
    }
}

impl RewriteRuleReq {
    /// Builds the `Rule` described by this request. `stored` is the existing
    /// rule being updated (`None` on create): it supplies sensitive values the
    /// request omitted.
    pub fn into_rule(&self, stored: Option<&Rule>) -> Result<Rule, String> {
        let mut r = Rule {
            id: stored.map(|s| s.id).unwrap_or(0),
            name: self.name.clone(),
            enabled: self.enabled,
            phase: self.phase,
            priority: self.priority,
            matchers: self.matchers.clone(),
            actions: Vec::with_capacity(self.actions.len()),
            note: self.note.clone(),
        };
        let mut kept = false;
        for (i, a) in self.actions.iter().enumerate() {
            let mut out = Action {
                typ: a.typ.clone(),
                name: a.name.clone(),
                regex: a.regex.clone(),
                value: String::new(),
                sensitive: a.sensitive,
            };
            if let Some(val) = &a.value {
                out.value = val.clone();
            } else if a.sensitive && a.typ != ACTION_DELETE_HEADER {
                let Some(old_rule) = stored else {
                    return Err(format!(
                        "action {} ({}): a sensitive action needs a value",
                        i + 1,
                        a.typ
                    ));
                };
                let canon_req = canonical_header_key(&a.name);
                let matches: Vec<&Action> = old_rule
                    .actions
                    .iter()
                    .filter(|old| {
                        old.sensitive
                            && old.typ == a.typ
                            && canonical_header_key(&old.name) == canon_req
                            && old.regex == a.regex
                    })
                    .collect();
                if matches.len() != 1 {
                    return Err(format!(
                        "action {} ({}): {} stored sensitive actions match its type, header name and regex, exactly one is needed to keep a value: send the value",
                        i + 1,
                        a.typ,
                        matches.len()
                    ));
                }
                out.value = matches[0].value.clone();
                kept = true;
            }
            r.actions.push(out);
        }
        if kept {
            if let Some(old_rule) = stored {
                if !old_rule
                    .matchers
                    .host
                    .eq_ignore_ascii_case(&self.matchers.host)
                {
                    return Err(
                        "destination changed (host matcher) while a stored sensitive value was kept: send the value again or clear it; stored secrets are not written to a new destination"
                            .to_string(),
                    );
                }
            }
        }
        Ok(r)
    }
}

/// Renders a stored row without the value of any sensitive action.
pub fn rewrite_rule_dto(
    row: &TrafficRewriteRule,
    load_errors: &HashMap<i64, String>,
    error_log: Option<&ErrorLog>,
) -> RewriteRuleDto {
    let mut out = RewriteRuleDto {
        id: row.id,
        name: row.name.clone(),
        enabled: row.enabled,
        phase: row.phase.clone(),
        priority: row.priority,
        matchers: Matchers::default(),
        actions: Vec::new(),
        note: row.note.clone(),
        created_at: row.created_at,
        updated_at: row.updated_at,
        load_error: String::new(),
        last_error: None,
    };
    let r = match decode_rewrite_rule(row) {
        Ok(r) => r,
        Err(_) => {
            out.load_error = REWRITE_UNDECODABLE.to_string();
            return out;
        }
    };
    out.matchers = r.matchers;
    for a in r.actions {
        let mut d = RewriteActionDto {
            typ: a.typ.clone(),
            name: a.name,
            regex: a.regex,
            value: None,
            sensitive: a.sensitive,
            value_set: false,
        };
        if a.sensitive {
            d.value_set = a.typ != ACTION_DELETE_HEADER;
        } else {
            d.value = Some(a.value);
        }
        out.actions.push(d);
    }
    if let Some(err) = load_errors.get(&row.id) {
        out.load_error = err.clone();
    }
    if let Some(log) = error_log {
        out.last_error = log.get(row.id);
    }
    out
}

pub async fn reload_rewrite_rules(mgr: &Manager) {
    let rows = match mgr.pg().list_traffic_rewrite_rules().await {
        Ok(r) => r,
        Err(e) => {
            warn!(err = %e, "[traffic] rewrite rules not reloaded");
            return;
        }
    };
    let mut rules = Vec::with_capacity(rows.len());
    for row in &rows {
        match decode_rewrite_rule(row) {
            Ok(r) => rules.push(r),
            Err(_) => {
                warn!(rule_id = row.id, "[traffic] rewrite rule not loaded: {REWRITE_UNDECODABLE}");
            }
        }
    }
    let set = rewrite::compile(
        &rules,
        RewriteOptions {
            trace_key: traffic_trace_key().unwrap_or_default(),
            errors: Some(ErrorLog::new()),
        },
    );
    for (id, reason) in set.load_errors() {
        warn!(rule_id = *id, reason = %reason, "[traffic] rewrite rule not loaded");
    }
    if let Some(tr) = mgr.traffic() {
        tr.set_rewrite_rules(Some(Arc::new(set)));
    }
}

pub async fn rewrite_list_rules(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let rows = srv.db().list_traffic_rewrite_rules().await?;
    let load_errs = srv
        .mgr
        .traffic()
        .and_then(|t| t.rewrite_rules())
        .map(|s| s.load_errors().clone())
        .unwrap_or_default();
    let rules: Vec<RewriteRuleDto> = rows
        .iter()
        .map(|r| rewrite_rule_dto(r, &load_errs, None))
        .collect();
    ok_json(json!({ "rules": rules }))
}

pub async fn rewrite_create_rule(
    State(srv): State<Arc<Server>>,
    Json(req): Json<RewriteRuleReq>,
) -> ApiResult<Json<Value>> {
    let mut rule = req
        .into_rule(None)
        .map_err(|e| ApiError::bad_request(format!("invalid rewrite rule: {e}")))?;
    rule.enabled = false;
    rewrite::validate(&rule)
        .map_err(|e| ApiError::bad_request(format!("invalid rewrite rule: {e}")))?;
    let row = srv
        .db()
        .create_traffic_rewrite_rule(encode_rewrite_rule(&rule))
        .await?;
    reload_rewrite_rules(&srv.mgr).await;
    ok_json(rewrite_rule_dto(&row, &HashMap::new(), None))
}

pub async fn rewrite_update_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(req): Json<RewriteRuleReq>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("bad rule id"));
    }
    let row = srv
        .db()
        .update_traffic_rewrite_rule(id, move |stored| {
            let keep = decode_rewrite_rule(&stored).ok();
            let rule = req
                .into_rule(keep.as_ref())
                .map_err(|e| apex_db::DbError::InvalidArgument(format!("invalid rewrite rule: {e}")))?;
            rewrite::validate(&rule)
                .map_err(|e| apex_db::DbError::InvalidArgument(format!("invalid rewrite rule: {e}")))?;
            Ok(encode_rewrite_rule(&rule))
        })
        .await?;
    reload_rewrite_rules(&srv.mgr).await;
    ok_json(rewrite_rule_dto(&row, &HashMap::new(), None))
}

pub async fn rewrite_delete_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("bad rule id"));
    }
    srv.db().delete_traffic_rewrite_rule(id).await?;
    reload_rewrite_rules(&srv.mgr).await;
    ok_json(json!({ "deleted": id }))
}

#[derive(Deserialize)]
pub struct RewriteToggleBody {
    pub enabled: bool,
}

pub async fn rewrite_toggle_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(req): Json<RewriteToggleBody>,
) -> ApiResult<Json<Value>> {
    if id <= 0 {
        return Err(ApiError::bad_request("bad rule id"));
    }
    if req.enabled {
        let stored = srv.db().get_traffic_rewrite_rule(id).await?;
        let rule = decode_rewrite_rule(&stored)
            .map_err(|e| ApiError::bad_request(format!("invalid rewrite rule: {e}")))?;
        rewrite::validate(&rule)
            .map_err(|e| ApiError::bad_request(format!("invalid rewrite rule: {e}")))?;
    }
    srv.db()
        .toggle_traffic_rewrite_rule(id, req.enabled)
        .await?;
    reload_rewrite_rules(&srv.mgr).await;
    ok_json(json!({ "ok": true, "enabled": req.enabled }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_traffic::rewrite::ACTION_SET_HEADER;

    #[test]
    fn sensitive_action_is_redacted_in_dto() {
        let rule = Rule {
            id: 7,
            name: "auth-inject".to_string(),
            enabled: true,
            phase: Phase::Request,
            priority: 1,
            matchers: Matchers {
                host: "api.example.test".to_string(),
                ..Default::default()
            },
            actions: vec![
                Action {
                    typ: ACTION_SET_HEADER.to_string(),
                    name: "Authorization".to_string(),
                    value: "Bearer top-secret".to_string(),
                    sensitive: true,
                    ..Default::default()
                },
                Action {
                    typ: ACTION_SET_HEADER.to_string(),
                    name: "X-Debug".to_string(),
                    value: "1".to_string(),
                    sensitive: false,
                    ..Default::default()
                },
            ],
            note: String::new(),
        };
        let mut row = encode_rewrite_rule(&rule);
        row.id = 7;

        let dto = rewrite_rule_dto(&row, &HashMap::new(), None);
        assert_eq!(dto.actions.len(), 2);
        assert!(dto.actions[0].sensitive);
        assert!(dto.actions[0].value_set);
        assert_eq!(dto.actions[0].value, None);
        assert!(!dto.actions[1].sensitive);
        assert_eq!(dto.actions[1].value.as_deref(), Some("1"));
    }

    #[test]
    fn into_rule_preserves_sensitive_value_only_when_unambiguous_and_same_host() {
        let stored = Rule {
            id: 1,
            name: "r1".to_string(),
            enabled: true,
            phase: Phase::Request,
            priority: 1,
            matchers: Matchers {
                host: "API.Example.Test".to_string(),
                ..Default::default()
            },
            actions: vec![Action {
                typ: ACTION_SET_HEADER.to_string(),
                name: "x-api-key".to_string(),
                value: "secret-val".to_string(),
                sensitive: true,
                ..Default::default()
            }],
            note: String::new(),
        };

        // Omitted value on create -> error
        let req_create = RewriteRuleReq {
            name: "r1".to_string(),
            phase: Phase::Request,
            matchers: Matchers {
                host: "api.example.test".to_string(),
                ..Default::default()
            },
            actions: vec![RewriteActionDto {
                typ: ACTION_SET_HEADER.to_string(),
                name: "X-Api-Key".to_string(),
                sensitive: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        assert!(req_create.into_rule(None).is_err());

        // Same host (case-insensitive) + canonical header match -> keeps stored value
        let kept = req_create.into_rule(Some(&stored)).unwrap();
        assert_eq!(kept.actions[0].value, "secret-val");

        // Changed host while keeping sensitive value -> error
        let mut req_changed_host = req_create;
        req_changed_host.matchers.host = "evil.example.test".to_string();
        assert!(req_changed_host.into_rule(Some(&stored)).is_err());
    }
}
