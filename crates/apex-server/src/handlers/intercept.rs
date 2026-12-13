use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Extension;
use axum::Json;
use chrono::{DateTime, Duration, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::auth::SessionClaims;
use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::login_limit::client_ip;
use crate::Server;

#[derive(Deserialize)]
pub struct ToggleBody {
    pub enabled: bool,
}

#[derive(Deserialize, Default)]
pub struct LimitQuery {
    #[serde(default)]
    pub page: Option<i64>,
    #[serde(default)]
    pub size: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
}

pub fn format_rules_response<T: serde::Serialize>(rules: Vec<T>) -> Value {
    json!({ "rules": rules })
}

pub async fn intercept_list_rules(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let rules = srv.db().list_intercept_rules().await?;
    ok_json(format_rules_response(rules))
}

/// One rule as the form posts it (Go: `interceptRuleReq`).
#[derive(Deserialize, Default)]
pub struct InterceptRuleReq {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub priority: i32,
    #[serde(default)]
    pub match_target: String,
    #[serde(default)]
    pub match_type: String,
    #[serde(default)]
    pub pattern: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub timeout_enabled: bool,
    #[serde(default)]
    pub timeout_seconds: i32,
    #[serde(default)]
    pub timeout_action: String,
    #[serde(default)]
    pub expires_at: Option<DateTime<Utc>>,
    #[serde(default)]
    pub ttl_seconds: Option<i64>,
}

const MAX_RULE_TTL_SECONDS: i64 = 365 * 24 * 3600;

/// Resolves an optional time-boxed expiration from either an explicit RFC3339
/// `expires_at` timestamp or a relative `ttl_seconds` duration.
pub fn resolve_rule_expiry(
    expires_at: Option<DateTime<Utc>>,
    ttl_seconds: Option<i64>,
    now: DateTime<Utc>,
) -> Result<Option<DateTime<Utc>>, String> {
    if expires_at.is_some() && ttl_seconds.is_some() {
        return Err("specify either expires_at or ttl_seconds, not both".to_string());
    }
    if let Some(ttl) = ttl_seconds {
        if ttl <= 0 || ttl > MAX_RULE_TTL_SECONDS {
            return Err(format!(
                "ttl_seconds must be between 1 and {MAX_RULE_TTL_SECONDS}"
            ));
        }
        return Ok(Some(now + Duration::seconds(ttl)));
    }
    if let Some(dt) = expires_at {
        if dt <= now {
            return Err("expires_at must be in the future".to_string());
        }
        return Ok(Some(dt));
    }
    Ok(None)
}

/// Returns true when a pending approval must satisfy Two-Person Approval
/// (high/critical risk AND at least 2 active approvers configured so single-admin
/// deployments never deadlock).
pub fn requires_two_person_approval(risk_level: &str, active_approvers: i64) -> bool {
    matches!(risk_level, "high" | "critical") && active_approvers >= 2
}

/// Go: `validateInterceptRuleReq`. An allow rule over an argv pattern is held
/// to the always-allow denylist, so a shell or interpreter can never be
/// allowed wholesale.
pub fn validate_intercept_rule_req(req: &InterceptRuleReq) -> Result<(), String> {
    if req.name.is_empty() {
        return Err("name cannot be empty".to_string());
    }
    if req.match_target != "tool_name" && req.match_target != "tool_input" {
        return Err("match_target must be tool_name or tool_input".to_string());
    }
    match req.match_type.as_str() {
        "string" | "regex" => {}
        "argv" => {
            if req.match_target != "tool_input" {
                return Err("an argv rule matches tool_input (the Bash command)".to_string());
            }
            let tokens = apex_intercept::argv::parse_argv_pattern(&req.pattern)
                .map_err(|e| format!("invalid argv pattern: {e}"))?;
            if req.action == "allow" {
                apex_intercept::argv::check_argv_allow(&tokens)?;
            }
        }
        _ => return Err("match_type must be string, regex or argv".to_string()),
    }
    if req.pattern.is_empty() {
        return Err("pattern cannot be empty".to_string());
    }
    if !matches!(req.action.as_str(), "allow" | "deny" | "ask") {
        return Err("action must be allow, deny or ask".to_string());
    }
    if req.match_type == "regex" {
        regex::Regex::new(&req.pattern)
            .map_err(|e| format!("pattern is not a valid regular expression: {e}"))?;
    }
    Ok(())
}

pub async fn intercept_create_rule(
    State(srv): State<Arc<Server>>,
    Json(rule): Json<InterceptRuleReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    validate_intercept_rule_req(&rule).map_err(ApiError::bad_request)?;
    let expires_at =
        resolve_rule_expiry(rule.expires_at, rule.ttl_seconds, Utc::now()).map_err(ApiError::bad_request)?;
    let created = srv
        .db()
        .create_intercept_rule_with_expiry(
            &rule.name,
            &rule.match_target,
            &rule.match_type,
            &rule.pattern,
            &rule.action,
            &rule.message,
            rule.priority,
            rule.enabled,
            rule.timeout_enabled,
            rule.timeout_seconds,
            &rule.timeout_action,
            expires_at,
        )
        .await?;
    srv.interceptor.invalidate();
    created_json(created)
}

pub async fn intercept_update_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(rule): Json<InterceptRuleReq>,
) -> ApiResult<Json<Value>> {
    validate_intercept_rule_req(&rule).map_err(ApiError::bad_request)?;
    let expires_at =
        resolve_rule_expiry(rule.expires_at, rule.ttl_seconds, Utc::now()).map_err(ApiError::bad_request)?;
    let updated = srv
        .db()
        .update_intercept_rule_with_expiry(
            id,
            &rule.name,
            &rule.match_target,
            &rule.match_type,
            &rule.pattern,
            &rule.action,
            &rule.message,
            rule.priority,
            rule.enabled,
            rule.timeout_enabled,
            rule.timeout_seconds,
            &rule.timeout_action,
            expires_at,
        )
        .await?;
    srv.interceptor.invalidate();
    ok_json(updated)
}

pub async fn intercept_delete_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.db().delete_intercept_rule(id).await?;
    srv.interceptor.invalidate();
    Ok(StatusCode::NO_CONTENT)
}

pub async fn intercept_toggle_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<ToggleBody>,
) -> ApiResult<Json<Value>> {
    srv.db().toggle_intercept_rule(id, body.enabled).await?;
    srv.interceptor.invalidate();
    ok_json(json!({ "ok": true, "id": id, "enabled": body.enabled }))
}

pub async fn task_intercept_list_rules(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let rules = srv.db().assets().list_task_intercept_rules(id).await?;
    ok_json(rules)
}

pub async fn task_intercept_create_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(inp): Json<apex_db::task_intercept::TaskInterceptRuleInput>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let expires_at = resolve_rule_expiry(inp.expires_at, None, Utc::now())
        .map_err(ApiError::bad_request)?;
    let created = srv
        .db()
        .assets()
        .create_task_intercept_rule_with_expiry(
            id,
            &inp.action,
            &inp.kind,
            &inp.pattern,
            &inp.note,
            inp.enabled,
            expires_at,
        )
        .await?;
    created_json(created)
}

pub async fn task_intercept_update_rule(
    State(srv): State<Arc<Server>>,
    Path((id, rid)): Path<(i64, i64)>,
    Json(inp): Json<apex_db::task_intercept::TaskInterceptRuleInput>,
) -> ApiResult<Json<Value>> {
    let expires_at = resolve_rule_expiry(inp.expires_at, None, Utc::now())
        .map_err(ApiError::bad_request)?;
    let updated = srv
        .db()
        .assets()
        .update_task_intercept_rule_with_expiry(
            id,
            rid,
            &inp.action,
            &inp.kind,
            &inp.pattern,
            &inp.note,
            inp.enabled,
            expires_at,
        )
        .await?;
    ok_json(updated)
}

pub async fn task_intercept_delete_rule(
    State(srv): State<Arc<Server>>,
    Path((id, rid)): Path<(i64, i64)>,
) -> ApiResult<StatusCode> {
    if !srv.db().assets().delete_task_intercept_rule(id, rid).await? {
        return Err(ApiError::not_found("task intercept rule not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn task_intercept_toggle_rule(
    State(srv): State<Arc<Server>>,
    Path((id, rid)): Path<(i64, i64)>,
    Json(body): Json<ToggleBody>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .assets()
        .toggle_task_intercept_rule(id, rid, body.enabled)
        .await?;
    ok_json(json!({ "ok": true, "task_id": id, "rule_id": rid, "enabled": body.enabled }))
}

pub async fn asset_intercept_list_rules(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let rules = srv.db().list_asset_intercept_rules().await?;
    ok_json(format_rules_response(rules))
}

pub async fn asset_intercept_create_rule(
    State(srv): State<Arc<Server>>,
    Json(rule): Json<apex_db::asset_intercept::AssetInterceptRule>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let created = srv
        .db()
        .create_asset_intercept_rule(&rule.kind, &rule.pattern, &rule.note, rule.enabled)
        .await?;
    created_json(created)
}

pub async fn asset_intercept_update_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(rule): Json<apex_db::asset_intercept::AssetInterceptRule>,
) -> ApiResult<Json<Value>> {
    let updated = srv
        .db()
        .update_asset_intercept_rule(id, &rule.kind, &rule.pattern, &rule.note, rule.enabled)
        .await?;
    ok_json(updated)
}

pub async fn asset_intercept_delete_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.db().delete_asset_intercept_rule(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn asset_intercept_toggle_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<ToggleBody>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .toggle_asset_intercept_rule(id, body.enabled)
        .await?;
    ok_json(json!({ "ok": true, "id": id, "enabled": body.enabled }))
}

/// A pending row plus its risk score (Go: `interceptPendingDTO`). The score is
/// computed on read, never stored.
fn pending_dto(p: &apex_db::intercept::InterceptPending) -> Value {
    let input = serde_json::to_vec(&p.tool_input).unwrap_or_default();
    let (level, score, reasons) = crate::chatbridge_approvals::score_risk_report(&p.tool_name, &input);
    let mut v = serde_json::to_value(p).unwrap_or(Value::Null);
    if let Value::Object(m) = &mut v {
        m.insert(
            "risk".to_string(),
            json!({ "level": level, "score": score, "reasons": reasons }),
        );
    }
    v
}

pub async fn intercept_list_pending(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let items = srv.db().list_pending_intercepts().await?;
    let out: Vec<Value> = items.iter().map(pending_dto).collect();
    ok_json(json!({ "pending": out }))
}

pub async fn intercept_get_one(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let item = srv
        .db()
        .get_intercept_pending(id)
        .await?
        .ok_or_else(|| ApiError::not_found("not found"))?;
    ok_json(pending_dto(&item))
}

/// Go: `maxBatchDecide`.
const MAX_BATCH_DECIDE: usize = 100;

const SANDBOX_GATE_APPROVAL_NOTE: &str = "Target-gate approval clears the tool approval gate only; in APEX_SANDBOX=required mode, worker egress still requires an operator-approved Task Scope entry (POST /api/tasks/{id}/scope) or task allow rule.";

#[derive(Deserialize)]
pub struct DecideBody {
    #[serde(default)]
    pub decision: String, // "allowed" | "denied"
}

fn decision_allowed(d: &str) -> Result<bool, ApiError> {
    match d {
        "allowed" => Ok(true),
        "denied" => Ok(false),
        _ => Err(ApiError::bad_request("decision must be allowed or denied")),
    }
}

/// Maps `Interceptor::decide` errors like the Go handler: already decided is a
/// 409, an empty target pin a 422 (the request stays open), the rest a 500.
fn decide_error(e: &apex_intercept::DecideError) -> ApiError {
    use apex_intercept::{DbError, DecideError};
    match e {
        DecideError::AlreadyDecided => ApiError::conflict(e.to_string()),
        DecideError::Db(DbError::TargetPinEmpty(_)) => {
            ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, e.to_string())
        }
        _ => ApiError::internal(e.to_string()),
    }
}

fn sandbox_required(srv: &Server) -> bool {
    srv.sandbox_mode == "required"
}

pub async fn intercept_decide(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    headers: HeaderMap,
    Path(id): Path<i64>,
    Json(body): Json<DecideBody>,
) -> ApiResult<Json<Value>> {
    let allowed = decision_allowed(&body.decision)?;
    // On a target request "allowed" pins the addresses the request displayed.
    // Every human decision records who took it and from where.
    let addr = client_ip(&headers, None, &srv.trusted_proxies);

    let mut effective_approver = claims.sub.clone();
    let mut approval_mode = "single";
    let mut risk_level = "low".to_string();

    if allowed {
        if let Ok(Some(item)) = srv.db().get_intercept_pending(id).await {
            let input = serde_json::to_vec(&item.tool_input).unwrap_or_default();
            let (mut level, _score, _reasons) =
                crate::chatbridge_approvals::score_risk_report(&item.tool_name, &input);
            if !apex_intercept::detect_host_escape(&item.tool_name, &input).is_empty() {
                level = "critical";
            }
            risk_level = level.to_string();

            let active_approvers = srv.db().count_active_approvers().await.unwrap_or(1);
            if requires_two_person_approval(level, active_approvers) {
                approval_mode = "two_person";
                let rec = srv
                    .db()
                    .record_two_person_approval(id, &claims.sub, &addr, "two_person")
                    .await
                    .map_err(|e| match e {
                        apex_db::DbError::Conflict(msg) => ApiError::forbidden(msg),
                        other => ApiError::from(other),
                    })?;

                if rec.second_approver.is_none() {
                    crate::handlers::security::record_governance_audit(
                        &srv,
                        &claims.sub,
                        "intercept.two_person.first_approval",
                        &item.tool_name,
                        "first_approve",
                        level,
                        &format!(
                            "first approval recorded by {} for pending intercept #{id}; awaiting distinct second approver",
                            claims.sub
                        ),
                        item.task_id.as_deref().and_then(|s| s.parse::<i64>().ok()),
                        json!({
                            "intercept_id": id,
                            "first_approver": rec.first_approver,
                            "risk_level": level,
                            "approval_mode": "two_person",
                        }),
                    )
                    .await;
                    return ok_json(json!({
                        "ok": true,
                        "status": "awaiting_second_approver",
                        "approval_mode": "two_person",
                        "first_approver": rec.first_approver,
                        "risk_level": level,
                    }));
                }

                effective_approver = format!("{}+{}", rec.first_approver, claims.sub);
            }
        }
    }

    srv.interceptor
        .decide(id, allowed, &effective_approver, &addr)
        .await
        .map_err(|e| decide_error(&e))?;

    crate::handlers::security::record_governance_audit(
        &srv,
        &claims.sub,
        if approval_mode == "two_person" {
            "intercept.two_person.completed"
        } else {
            "intercept.decided"
        },
        "intercept",
        if allowed { "allow" } else { "deny" },
        &risk_level,
        &format!(
            "pending intercept #{id} {} by {} (mode={approval_mode})",
            if allowed { "allowed" } else { "denied" },
            effective_approver
        ),
        None,
        json!({
            "intercept_id": id,
            "decision": body.decision,
            "approver": effective_approver,
            "approval_mode": approval_mode,
        }),
    )
    .await;

    let mut resp = json!({
        "ok": true,
        "approval_mode": approval_mode,
    });
    if allowed && sandbox_required(&srv) {
        resp["sandbox_egress_note"] = json!(SANDBOX_GATE_APPROVAL_NOTE);
    }
    ok_json(resp)
}

#[derive(Deserialize)]
pub struct BatchDecideBody {
    #[serde(default)]
    pub ids: Vec<i64>,
    #[serde(default)]
    pub decision: String,
}

/// Applies one human decision to several pending requests. Each id goes through
/// the same `Interceptor::decide` as the single route; one id failing is
/// reported for that id and does not stop the others.
pub async fn intercept_batch_decide(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    headers: HeaderMap,
    Json(body): Json<BatchDecideBody>,
) -> ApiResult<Json<Value>> {
    let allowed = decision_allowed(&body.decision)?;
    if body.ids.is_empty() || body.ids.len() > MAX_BATCH_DECIDE {
        return Err(ApiError::bad_request(format!(
            "ids must list between 1 and {MAX_BATCH_DECIDE} pending ids"
        )));
    }
    let mut seen = std::collections::HashSet::new();
    let mut ids = Vec::with_capacity(body.ids.len());
    for id in &body.ids {
        if *id <= 0 {
            return Err(ApiError::bad_request(format!("bad pending id {id}")));
        }
        if seen.insert(*id) {
            ids.push(*id);
        }
    }
    let addr = client_ip(&headers, None, &srv.trusted_proxies);
    let mut results = Vec::with_capacity(ids.len());
    let mut decided = 0usize;
    for id in &ids {
        match srv.interceptor.decide(*id, allowed, &claims.sub, &addr).await {
            Ok(()) => {
                decided += 1;
                results.push(json!({ "id": id, "ok": true }));
            }
            Err(e) => results.push(json!({ "id": id, "ok": false, "error": e.to_string() })),
        }
    }
    let mut resp = json!({ "decided": decided, "failed": ids.len() - decided, "results": results });
    if allowed && decided > 0 && sandbox_required(&srv) {
        resp["sandbox_egress_note"] = json!(SANDBOX_GATE_APPROVAL_NOTE);
    }
    ok_json(resp)
}

/// Places "always allow" rules below every default and manual rule, so any deny
/// or ask rule that matches the same call wins.
const ALWAYS_ALLOW_PRIORITY: i32 = -1000;

/// Creates an argv allow rule from a pending Bash request. The request body is
/// never read: the command comes from the stored row, so a caller cannot choose
/// what gets allowed. The request itself stays pending.
pub async fn intercept_always_allow(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let item = srv
        .db()
        .get_intercept_pending(id)
        .await?
        .ok_or_else(|| ApiError::not_found("not found"))?;
    if item.status != "pending" {
        return Err(ApiError::conflict("the request is no longer pending"));
    }
    let input = serde_json::to_vec(&item.tool_input).unwrap_or_default();
    let prefix = apex_intercept::always_allow_prefix(&item.tool_name, &input)
        .map_err(ApiError::bad_request)?;
    // The crate's own argv pattern syntax, so the rule compiles when it is loaded.
    let pattern = apex_intercept::argv::format_argv_pattern(&prefix);
    for rule in srv.db().list_intercept_rules().await? {
        if rule.match_type != "argv"
            || rule.action != "allow"
            || !rule.enabled
            || rule.match_target != "tool_input"
        {
            continue;
        }
        if apex_intercept::argv::parse_argv_pattern(&rule.pattern).is_ok_and(|t| t == prefix) {
            return ok_json(json!({ "rule": rule, "created": false }));
        }
    }
    // Timeout fields take the rule form's defaults.
    let rule = srv
        .db()
        .create_intercept_rule(
            &format!("always-allow: {}", prefix.join(" ")),
            "tool_input",
            "argv",
            &pattern,
            "allow",
            "",
            ALWAYS_ALLOW_PRIORITY,
            true,
            true,
            60,
            "deny",
        )
        .await?;
    srv.interceptor.invalidate();
    ok_json(json!({ "rule": rule, "created": true }))
}

pub async fn intercept_history(
    State(srv): State<Arc<Server>>,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Json<Value>> {
    let filter = apex_db::intercept::InterceptApprovalFilter::default();
    let (items, total) = srv
        .db()
        .list_all_intercepts_page(q.page.unwrap_or(1), q.size.unwrap_or(50), &filter)
        .await?;
    ok_json(json!({ "items": items, "total": total }))
}

pub async fn intercept_detail(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let detail = srv
        .db()
        .get_intercept_detail(id)
        .await?
        .ok_or_else(|| ApiError::not_found("intercept detail not found"))?;
    ok_json(detail)
}

pub async fn intercept_execution(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let exec = srv
        .db()
        .get_intercept_execution(id)
        .await?
        .ok_or_else(|| ApiError::not_found("intercept execution not found"))?;
    ok_json(exec)
}

pub async fn intercept_list_task_items(
    State(srv): State<Arc<Server>>,
    Path(task_id): Path<String>,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Json<Value>> {
    let filter = apex_db::intercept::InterceptApprovalFilter::default();
    let (items, total) = srv
        .db()
        .list_task_intercepts_page(&task_id, q.page.unwrap_or(1), q.size.unwrap_or(50), &filter)
        .await?;
    ok_json(json!({ "items": items, "total": total }))
}

pub async fn intercept_task_pending_summary(
    State(srv): State<Arc<Server>>,
    Path(task_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let summary = srv.db().task_intercept_pending_summary(&task_id).await?;
    ok_json(summary)
}

pub async fn intercept_get_tool_config(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let tools = srv
        .interceptor
        .get_enabled_tools()
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "enabled_tools": tools }))
}

#[derive(Deserialize)]
pub struct ToolConfigBody {
    #[serde(default)]
    pub enabled_tools: Vec<String>,
}

pub async fn intercept_set_tool_config(
    State(srv): State<Arc<Server>>,
    Json(body): Json<ToolConfigBody>,
) -> ApiResult<Json<Value>> {
    srv.interceptor
        .set_enabled_tools(&body.enabled_tools)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "ok": true }))
}

pub async fn task_list_target_pins(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let pins = srv
        .db()
        .list_target_pins(apex_db::target_pins::TargetScopeRef {
            task_id: id,
            conversation_id: 0,
        })
        .await?;
    ok_json(pins)
}

pub async fn task_revoke_target_pin(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path((id, pid)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    let _ = &claims.sub;
    srv.db()
        .revoke_target_pin(
            apex_db::target_pins::TargetScopeRef {
                task_id: id,
                conversation_id: 0,
            },
            pid,
        )
        .await?;
    ok_json(json!({ "ok": true, "pin_id": pid }))
}

pub async fn conv_list_target_pins(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let pins = srv
        .db()
        .list_target_pins(apex_db::target_pins::TargetScopeRef {
            task_id: 0,
            conversation_id: id,
        })
        .await?;
    ok_json(pins)
}

pub async fn conv_revoke_target_pin(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path((id, pid)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    let _ = &claims.sub;
    srv.db()
        .revoke_target_pin(
            apex_db::target_pins::TargetScopeRef {
                task_id: 0,
                conversation_id: id,
            },
            pid,
        )
        .await?;
    ok_json(json!({ "ok": true, "pin_id": pid }))
}

pub async fn target_gate_get_exemptions(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let (items, updated_by) = srv.db().target_exemptions().await?;
    ok_json(json!({ "exemptions": items, "updated_by": updated_by }))
}

#[derive(Deserialize)]
pub struct SetExemptionsBody {
    pub exemptions: Vec<apex_db::target_pins::TargetExemption>,
}

pub async fn target_gate_set_exemptions(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Json(body): Json<SetExemptionsBody>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .replace_target_exemptions(&body.exemptions, &claims.sub, "")
        .await?;
    let (items, updated_by) = srv.db().target_exemptions().await?;
    ok_json(json!({ "exemptions": items, "updated_by": updated_by }))
}

pub async fn target_gate_exemption_history(
    State(srv): State<Arc<Server>>,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Json<Value>> {
    let logs = srv
        .db()
        .list_target_exemption_log(q.limit.unwrap_or(50))
        .await?;
    ok_json(logs)
}

pub async fn target_gate_posture(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let posture = srv.db().get_target_gate_posture().await?;
    ok_json(posture)
}

pub async fn intercept_get_judge_config(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(srv.interceptor.get_judge_config().await)
}

pub async fn intercept_set_judge_config(
    State(srv): State<Arc<Server>>,
    Json(req): Json<apex_intercept::JudgeConfig>,
) -> ApiResult<Json<Value>> {
    if !matches!(req.fail_action.as_str(), "allow" | "ask" | "deny") {
        return Err(ApiError::bad_request("fail_action must be allow, ask or deny"));
    }
    if !matches!(req.mode.as_str(), "" | "closed" | "freeform") {
        return Err(ApiError::bad_request("mode must be closed or freeform"));
    }
    if !matches!(req.ask_timeout_action.as_str(), "allow" | "deny") {
        return Err(ApiError::bad_request("ask_timeout_action must be allow or deny"));
    }
    srv.interceptor
        .set_judge_config(&req)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "ok": true }))
}

#[derive(Deserialize, Default, Debug, Clone)]
pub struct JudgeUsageQuery {
    #[serde(default)]
    pub days: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
}

pub fn resolve_judge_usage_days(q: &JudgeUsageQuery) -> i32 {
    let raw = q
        .days
        .filter(|&d| d > 0)
        .or_else(|| q.limit.filter(|&l| l > 0))
        .unwrap_or(30);
    raw.min(i32::MAX as i64) as i32
}

pub async fn intercept_judge_usage(
    State(srv): State<Arc<Server>>,
    Query(q): Query<JudgeUsageQuery>,
) -> ApiResult<Json<Value>> {
    let days = resolve_judge_usage_days(&q);
    let stats = srv.db().judge_usage_stats(days).await?;
    ok_json(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_db::asset_intercept::AssetInterceptRule;
    use apex_db::intercept::InterceptRule;
    use chrono::Utc;

    #[test]
    fn judge_usage_query_prefers_days_falls_back_to_limit_and_default_30() {
        let by_days: JudgeUsageQuery = serde_json::from_value(json!({ "days": 7 })).unwrap();
        assert_eq!(resolve_judge_usage_days(&by_days), 7);

        let both: JudgeUsageQuery =
            serde_json::from_value(json!({ "days": 14, "limit": 90 })).unwrap();
        assert_eq!(resolve_judge_usage_days(&both), 14);

        let by_limit: JudgeUsageQuery = serde_json::from_value(json!({ "limit": 60 })).unwrap();
        assert_eq!(resolve_judge_usage_days(&by_limit), 60);

        let invalid_days: JudgeUsageQuery =
            serde_json::from_value(json!({ "days": 0, "limit": 45 })).unwrap();
        assert_eq!(resolve_judge_usage_days(&invalid_days), 45);

        let empty: JudgeUsageQuery = serde_json::from_value(json!({})).unwrap();
        assert_eq!(resolve_judge_usage_days(&empty), 30);

        let negative: JudgeUsageQuery =
            serde_json::from_value(json!({ "days": -3, "limit": -1 })).unwrap();
        assert_eq!(resolve_judge_usage_days(&negative), 30);
    }

    #[test]
    fn rules_list_responses_wrap_under_rules_key() {
        let now = Utc::now();
        let intercept_rule = InterceptRule {
            id: 1,
            name: "Block rm -rf".into(),
            enabled: true,
            priority: 10,
            match_target: "tool_input".into(),
            match_type: "string".into(),
            pattern: "rm -rf".into(),
            action: "deny".into(),
            message: "destructive command".into(),
            timeout_enabled: false,
            timeout_seconds: 0,
            timeout_action: String::new(),
            expires_at: None,
            created_at: now,
            updated_at: now,
        };
        let wrapped = format_rules_response(vec![intercept_rule]);
        assert_eq!(wrapped["rules"].as_array().unwrap().len(), 1);
        assert_eq!(wrapped["rules"][0]["id"], json!(1));
        assert_eq!(wrapped["rules"][0]["name"], json!("Block rm -rf"));

        let asset_rule = AssetInterceptRule {
            id: 2,
            enabled: true,
            kind: "cidr".into(),
            pattern: "169.254.0.0/16".into(),
            note: "metadata range".into(),
            builtin: true,
            action: String::new(),
            expires_at: None,
            created_at: now,
            updated_at: now,
        };
        let wrapped_assets = format_rules_response(vec![asset_rule]);
        assert_eq!(wrapped_assets["rules"].as_array().unwrap().len(), 1);
        assert_eq!(wrapped_assets["rules"][0]["id"], json!(2));
        assert_eq!(wrapped_assets["rules"][0]["pattern"], json!("169.254.0.0/16"));
    }

    #[test]
    fn resolve_rule_expiry_handles_ttl_explicit_and_validation() {
        let now = Utc::now();
        assert_eq!(resolve_rule_expiry(None, None, now).unwrap(), None);
        let ttl_exp = resolve_rule_expiry(None, Some(600), now).unwrap().unwrap();
        assert_eq!((ttl_exp - now).num_seconds(), 600);
        let future = now + Duration::hours(2);
        assert_eq!(resolve_rule_expiry(Some(future), None, now).unwrap(), Some(future));
        // Past timestamp rejected
        assert!(resolve_rule_expiry(Some(now - Duration::seconds(5)), None, now).is_err());
        // Zero / negative TTL rejected
        assert!(resolve_rule_expiry(None, Some(0), now).is_err());
        assert!(resolve_rule_expiry(None, Some(-60), now).is_err());
        // Providing both rejected
        assert!(resolve_rule_expiry(Some(future), Some(60), now).is_err());
    }

    #[test]
    fn two_person_approval_threshold_avoids_single_admin_deadlock() {
        assert!(!requires_two_person_approval("high", 1));
        assert!(!requires_two_person_approval("critical", 1));
        assert!(!requires_two_person_approval("low", 3));
        assert!(!requires_two_person_approval("medium", 3));
        assert!(requires_two_person_approval("high", 2));
        assert!(requires_two_person_approval("critical", 2));
    }
}
