use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Extension;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::auth::SessionClaims;
use crate::error::{created_json, ok_json, ApiError, ApiResult};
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

pub async fn intercept_list_rules(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let rules = srv.db().list_intercept_rules().await?;
    ok_json(rules)
}

pub async fn intercept_create_rule(
    State(srv): State<Arc<Server>>,
    Json(rule): Json<apex_db::intercept::InterceptRule>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let created = srv
        .db()
        .create_intercept_rule(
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
        )
        .await?;
    created_json(created)
}

pub async fn intercept_update_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(rule): Json<apex_db::intercept::InterceptRule>,
) -> ApiResult<Json<Value>> {
    let updated = srv
        .db()
        .update_intercept_rule(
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
        )
        .await?;
    ok_json(updated)
}

pub async fn intercept_delete_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.db().delete_intercept_rule(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn intercept_toggle_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<ToggleBody>,
) -> ApiResult<Json<Value>> {
    srv.db().toggle_intercept_rule(id, body.enabled).await?;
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
    let created = srv
        .db()
        .assets()
        .create_task_intercept_rule(id, &inp.action, &inp.kind, &inp.pattern, &inp.note, inp.enabled)
        .await?;
    created_json(created)
}

pub async fn task_intercept_update_rule(
    State(srv): State<Arc<Server>>,
    Path((id, rid)): Path<(i64, i64)>,
    Json(inp): Json<apex_db::task_intercept::TaskInterceptRuleInput>,
) -> ApiResult<Json<Value>> {
    let updated = srv
        .db()
        .assets()
        .update_task_intercept_rule(id, rid, &inp.action, &inp.kind, &inp.pattern, &inp.note, inp.enabled)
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
    ok_json(rules)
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

pub async fn intercept_list_pending(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let items = srv.db().list_pending_intercepts().await?;
    ok_json(items)
}

pub async fn intercept_get_one(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let item = srv
        .db()
        .get_intercept_pending(id)
        .await?
        .ok_or_else(|| ApiError::not_found("intercept request not found"))?;
    ok_json(item)
}

#[derive(Deserialize)]
pub struct DecideBody {
    pub action: String,
    #[serde(default)]
    pub reason: String,
}

pub async fn intercept_decide(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<i64>,
    Json(body): Json<DecideBody>,
) -> ApiResult<Json<Value>> {
    let status = if body.action == "allow" {
        "approved"
    } else {
        "denied"
    };
    srv.db()
        .resolve_intercept_by(id, status, &body.action, &body.reason, "human", &claims.sub, "")
        .await?;
    ok_json(json!({ "ok": true, "id": id, "action": body.action }))
}

#[derive(Deserialize)]
pub struct BatchDecideBody {
    pub ids: Vec<i64>,
    pub action: String,
    #[serde(default)]
    pub reason: String,
}

pub async fn intercept_batch_decide(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Json(body): Json<BatchDecideBody>,
) -> ApiResult<Json<Value>> {
    let status = if body.action == "allow" {
        "approved"
    } else {
        "denied"
    };
    let mut count = 0usize;
    for id in &body.ids {
        if srv
            .db()
            .resolve_intercept_by(*id, status, &body.action, &body.reason, "human", &claims.sub, "")
            .await
            .is_ok()
        {
            count += 1;
        }
    }
    ok_json(json!({ "ok": true, "decided": count }))
}

pub async fn intercept_always_allow(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let item = srv
        .db()
        .get_intercept_pending(id)
        .await?
        .ok_or_else(|| ApiError::not_found("intercept request not found"))?;
    let created = srv
        .db()
        .create_intercept_rule(
            &format!("always-allow-{}", item.tool_name),
            "tool",
            "exact",
            &item.tool_name,
            "allow",
            "always allow from operator UI",
            100,
            true,
            false,
            0,
            "deny",
        )
        .await?;
    ok_json(created)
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
    let raw = srv
        .db()
        .get_setting("intercept.tool_config")
        .await?
        .unwrap_or_else(|| "{}".to_string());
    let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    ok_json(val)
}

pub async fn intercept_set_tool_config(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .set_setting("intercept.tool_config", &body.to_string())
        .await?;
    ok_json(body)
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
    let raw = srv
        .db()
        .get_setting("intercept.judge_config")
        .await?
        .unwrap_or_else(|| "{}".to_string());
    let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    ok_json(val)
}

pub async fn intercept_set_judge_config(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .set_setting("intercept.judge_config", &body.to_string())
        .await?;
    ok_json(body)
}

pub async fn intercept_judge_usage(
    State(srv): State<Arc<Server>>,
    Query(q): Query<LimitQuery>,
) -> ApiResult<Json<Value>> {
    let stats = srv
        .db()
        .judge_usage_stats(q.limit.unwrap_or(30) as i32)
        .await?;
    ok_json(stats)
}
