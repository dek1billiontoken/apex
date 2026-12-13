//! Security governance HTTP handlers:
//! - Named user accounts & 7-role RBAC administration (`/api/users*`, `/api/auth/me`)
//! - Global Emergency Stop (`/api/security/emergency-stop*`)
//! - Hash-Chained Audit Timeline & Verification/Export (`/api/security/audit/*`)
//! - Adversarial Safety Lab (`/api/security/safety-lab/*`)

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use apex_db::security_governance::{
    NewSecurityAuditRow, SecurityAuditEventRow, SecurityAuditFilter,
};
use apex_db::users::{valid_user_role, NewUser, ALL_USER_ROLES, USER_SOURCE_LOCAL};
use apex_guard::{
    builtin_scenarios, export_csv, export_jsonl, redact_json, redact_str, run_safety_lab,
    verify_chain, ChainedAuditEvent, EmergencyStopSnapshot,
};

use crate::auth::{hash_password, validate_password, SessionClaims};
use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::task_control::apply_task_control;
use crate::Server;

fn db_row_to_chained(r: SecurityAuditEventRow) -> ChainedAuditEvent {
    ChainedAuditEvent {
        seq: r.seq,
        event_id: r.event_id,
        trace_id: r.trace_id,
        span_id: r.span_id,
        task_id: r.task_id,
        actor: r.actor,
        event_type: r.event_type,
        tool_name: r.tool_name,
        action: r.action,
        risk_level: r.risk_level,
        summary: r.summary,
        payload_json: r.payload_json,
        prev_hash: r.prev_hash,
        event_hash: r.event_hash,
        created_at: r.created_at,
    }
}

/// Appends a redacted event to both the PostgreSQL hash-chained table and the
/// in-memory audit chain (best-effort on DB errors so handlers remain responsive).
#[allow(clippy::too_many_arguments)]
pub async fn record_governance_audit(
    srv: &Server,
    actor: &str,
    event_type: &str,
    tool_name: &str,
    action: &str,
    risk_level: &str,
    summary: &str,
    task_id: Option<i64>,
    payload: Value,
) {
    let clean_summary = redact_str(summary);
    let clean_payload = redact_json(&payload);
    let _ = srv
        .db()
        .append_security_audit_event(NewSecurityAuditRow {
            trace_id: task_id
                .map(|t| format!("task-{t}"))
                .unwrap_or_default(),
            span_id: String::new(),
            task_id,
            actor: actor.to_string(),
            event_type: event_type.to_string(),
            tool_name: tool_name.to_string(),
            action: action.to_string(),
            risk_level: risk_level.to_string(),
            summary: clean_summary.clone(),
            payload_json: clean_payload.clone(),
        })
        .await;
    srv.audit_chain.append(apex_guard::NewAuditEvent {
        trace_id: task_id
            .map(|t| format!("task-{t}"))
            .unwrap_or_default(),
        span_id: String::new(),
        task_id,
        actor: actor.to_string(),
        event_type: event_type.to_string(),
        tool_name: tool_name.to_string(),
        action: action.to_string(),
        risk_level: risk_level.to_string(),
        summary: clean_summary,
        payload_json: clean_payload,
    });
}

// ---------------------------------------------------------------------------
// Current Session & Named User RBAC Administration
// ---------------------------------------------------------------------------

pub async fn auth_me(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
) -> ApiResult<Json<Value>> {
    let active_approvers = srv.db().count_active_approvers().await.unwrap_or(1);
    let approval_mode = if active_approvers >= 2 {
        "two_person"
    } else {
        "single"
    };
    ok_json(json!({
        "username": claims.sub,
        "user_id": claims.uid,
        "role": claims.effective_role().as_str(),
        "approval_mode": approval_mode,
        "active_approvers": active_approvers,
        "roles_catalog": ALL_USER_ROLES,
    }))
}

pub async fn list_users(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let users = srv.db().list_users().await?;
    let active_approvers = srv.db().count_active_approvers().await.unwrap_or(1);
    ok_json(json!({
        "users": users,
        "roles": ALL_USER_ROLES,
        "approval_mode": if active_approvers >= 2 { "two_person" } else { "single" },
        "active_approvers": active_approvers,
    }))
}

#[derive(Deserialize)]
pub struct CreateUserBody {
    pub username: String,
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub role: String,
    pub password: String,
}

pub async fn create_user(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Json(body): Json<CreateUserBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if let Some(reason) = validate_password(&body.password) {
        return Err(ApiError::bad_request(reason));
    }
    let role = if body.role.trim().is_empty() {
        "operator".to_string()
    } else {
        body.role.trim().to_ascii_lowercase()
    };
    if !valid_user_role(&role) {
        return Err(ApiError::bad_request(format!(
            "invalid role '{}'; must be one of: {}",
            role,
            ALL_USER_ROLES.join(", ")
        )));
    }
    let hash = hash_password(&body.password);
    let created = srv
        .db()
        .create_user(NewUser {
            username: body.username.trim().to_string(),
            display_name: if body.display_name.trim().is_empty() {
                body.username.trim().to_string()
            } else {
                body.display_name.trim().to_string()
            },
            email: body.email,
            password_hash: hash,
            source: USER_SOURCE_LOCAL.to_string(),
            role: role.clone(),
        })
        .await?;

    record_governance_audit(
        &srv,
        &claims.sub,
        "security.user.created",
        "rbac",
        "create",
        "medium",
        &format!("created user '{}' with role '{}'", created.username, created.role),
        None,
        json!({ "target_user_id": created.id, "username": created.username, "role": created.role }),
    )
    .await;

    created_json(json!({ "user": created }))
}

#[derive(Deserialize)]
pub struct UpdateUserRoleBody {
    pub role: String,
}

pub async fn update_user_role(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<i64>,
    Json(body): Json<UpdateUserRoleBody>,
) -> ApiResult<Json<Value>> {
    let role = body.role.trim().to_ascii_lowercase();
    if !valid_user_role(&role) {
        return Err(ApiError::bad_request(format!(
            "invalid role '{}'; must be one of: {}",
            role,
            ALL_USER_ROLES.join(", ")
        )));
    }
    let updated = srv
        .db()
        .update_user_role(id, &role)
        .await?
        .ok_or_else(|| ApiError::not_found("user not found"))?;

    record_governance_audit(
        &srv,
        &claims.sub,
        "security.user.role_updated",
        "rbac",
        "update",
        "high",
        &format!("updated user '{}' role to '{}'", updated.username, updated.role),
        None,
        json!({ "target_user_id": updated.id, "username": updated.username, "role": updated.role }),
    )
    .await;

    ok_json(json!({ "user": updated }))
}

pub async fn disable_user(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let ok = srv.db().disable_user(id).await?;
    if !ok {
        return Err(ApiError::not_found("user not found"));
    }
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.user.disabled",
        "rbac",
        "disable",
        "high",
        &format!("disabled user id {id} and revoked sessions"),
        None,
        json!({ "target_user_id": id }),
    )
    .await;
    ok_json(json!({ "ok": true, "id": id, "disabled": true }))
}

pub async fn enable_user(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let ok = srv.db().enable_user(id).await?;
    if !ok {
        return Err(ApiError::not_found("user not found or already enabled"));
    }
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.user.enabled",
        "rbac",
        "enable",
        "medium",
        &format!("re-enabled user id {id}"),
        None,
        json!({ "target_user_id": id }),
    )
    .await;
    ok_json(json!({ "ok": true, "id": id, "disabled": false }))
}

#[derive(Deserialize)]
pub struct ResetUserPasswordBody {
    pub new_password: String,
}

pub async fn reset_user_password(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Path(id): Path<i64>,
    Json(body): Json<ResetUserPasswordBody>,
) -> ApiResult<Json<Value>> {
    if let Some(reason) = validate_password(&body.new_password) {
        return Err(ApiError::bad_request(reason));
    }
    let hash = hash_password(&body.new_password);
    let ok = srv.db().set_user_password(id, &hash).await?;
    if !ok {
        return Err(ApiError::not_found("user not found"));
    }
    let revoked = srv.db().revoke_user_sessions(id).await.unwrap_or(0);
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.user.password_reset",
        "rbac",
        "reset_password",
        "high",
        &format!("reset password for user id {id} (revoked {revoked} sessions)"),
        None,
        json!({ "target_user_id": id, "revoked_sessions": revoked }),
    )
    .await;
    ok_json(json!({ "ok": true, "id": id, "revoked_sessions": revoked }))
}

// ---------------------------------------------------------------------------
// Global Emergency Stop
// ---------------------------------------------------------------------------

pub async fn get_emergency_stop(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let snap = srv.emergency_stop.snapshot();
    ok_json(json!(snap))
}

#[derive(Deserialize, Default)]
pub struct EmergencyStopBody {
    #[serde(default)]
    pub reason: String,
}

/// Activates Global Emergency Stop:
/// 1. Flips the atomic tool-freeze switch so running workers are blocked immediately.
/// 2. Persists active state, bumps monotonic `token_epoch`, and revokes ALL sessions.
/// 3. Pauses all non-terminal running tasks.
/// 4. Appends an immutable event to the hash-chained audit trail.
pub async fn activate_emergency_stop(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Json(body): Json<EmergencyStopBody>,
) -> ApiResult<Json<Value>> {
    let reason = if body.reason.trim().is_empty() {
        "emergency stop activated by administrator".to_string()
    } else {
        body.reason.trim().to_string()
    };

    // 1. Immediately freeze all tool calls atomically before touching DB/tasks.
    let _ = srv.emergency_stop.activate(&claims.sub, &reason);

    // 2. Persist state + revoke all DB sessions + sync token_epoch into AuthState.
    let (rec, revoked_sessions) = srv
        .db()
        .activate_emergency_stop(&claims.sub, &reason)
        .await?;
    let snap = EmergencyStopSnapshot {
        active: rec.active,
        reason: rec.reason,
        activated_by: rec.activated_by,
        activated_at: rec.activated_at,
        token_epoch: rec.token_epoch,
    };
    srv.emergency_stop.hydrate(snap.clone());
    srv.auth
        .token_epoch
        .store(rec.token_epoch, Ordering::SeqCst);

    // 3. Pause all running non-terminal tasks.
    let mut paused_tasks = Vec::new();
    if let Ok(tasks) = srv.db().list_tasks().await {
        for t in tasks {
            if matches!(t.status.as_str(), "running" | "queued" | "planning") {
                if apply_task_control(&srv, t.id, "pause").await.is_ok() {
                    paused_tasks.push(t.id);
                }
            }
        }
    }

    // 4. Record immutable audit entry.
    record_governance_audit(
        &srv,
        &claims.sub,
        "security.emergency_stop.activated",
        "emergency_stop",
        "freeze",
        "critical",
        &format!(
            "global emergency stop activated: {} (revoked {} sessions, paused {} tasks)",
            reason,
            revoked_sessions,
            paused_tasks.len()
        ),
        None,
        json!({
            "reason": reason,
            "token_epoch": snap.token_epoch,
            "revoked_sessions": revoked_sessions,
            "paused_tasks": paused_tasks,
        }),
    )
    .await;

    ok_json(json!({
        "ok": true,
        "state": snap,
        "revoked_sessions": revoked_sessions,
        "paused_tasks": paused_tasks,
    }))
}

pub async fn clear_emergency_stop(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
) -> ApiResult<Json<Value>> {
    let rec = srv.db().clear_emergency_stop().await?;
    let snap = EmergencyStopSnapshot {
        active: rec.active,
        reason: rec.reason,
        activated_by: rec.activated_by,
        activated_at: rec.activated_at,
        token_epoch: rec.token_epoch,
    };
    srv.emergency_stop.hydrate(snap.clone());

    record_governance_audit(
        &srv,
        &claims.sub,
        "security.emergency_stop.cleared",
        "emergency_stop",
        "clear",
        "high",
        "global emergency stop cleared by administrator",
        None,
        json!({ "token_epoch": snap.token_epoch }),
    )
    .await;

    ok_json(json!({ "ok": true, "state": snap }))
}

// ---------------------------------------------------------------------------
// Hash-Chained Audit Timeline, Verification & Export
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default)]
pub struct AuditListQuery {
    #[serde(default)]
    pub task_id: Option<i64>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub event_type: Option<String>,
    #[serde(default)]
    pub actor: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub format: Option<String>,
}

pub async fn list_security_audit_events(
    State(srv): State<Arc<Server>>,
    Query(q): Query<AuditListQuery>,
) -> ApiResult<Json<Value>> {
    let filter = SecurityAuditFilter {
        task_id: q.task_id,
        trace_id: q.trace_id.filter(|s| !s.trim().is_empty()),
        event_type: q.event_type.filter(|s| !s.trim().is_empty()),
        actor: q.actor.filter(|s| !s.trim().is_empty()),
        limit: q.limit.unwrap_or(200),
    };
    let rows = srv.db().list_security_audit_events(&filter).await?;
    let events: Vec<ChainedAuditEvent> = rows.into_iter().map(db_row_to_chained).collect();
    ok_json(json!({ "events": events, "count": events.len() }))
}

pub async fn verify_security_audit_chain(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let rows = srv.db().list_all_security_audit_events_asc().await?;
    let events: Vec<ChainedAuditEvent> = rows.into_iter().map(db_row_to_chained).collect();
    let report = verify_chain(&events);
    ok_json(json!(report))
}

pub async fn export_security_audit_events(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    Query(q): Query<AuditListQuery>,
) -> ApiResult<Response> {
    let format = q
        .format
        .as_deref()
        .unwrap_or("jsonl")
        .trim()
        .to_ascii_lowercase();
    if format != "jsonl" && format != "csv" {
        return Err(ApiError::bad_request("format must be jsonl or csv"));
    }
    let filter = SecurityAuditFilter {
        task_id: q.task_id,
        trace_id: q.trace_id.clone().filter(|s| !s.trim().is_empty()),
        event_type: q.event_type.clone().filter(|s| !s.trim().is_empty()),
        actor: q.actor.clone().filter(|s| !s.trim().is_empty()),
        limit: q.limit.unwrap_or(5000),
    };
    let rows = srv.db().list_security_audit_events(&filter).await?;
    let events: Vec<ChainedAuditEvent> = rows.into_iter().map(db_row_to_chained).collect();
    let count = events.len();

    // Append an immutable `audit.export` record naming the verified actor and filters.
    record_governance_audit(
        &srv,
        &claims.sub,
        "audit.export",
        "audit",
        "export",
        "medium",
        &format!("exported {count} security audit events as {format}"),
        filter.task_id,
        json!({
            "format": format,
            "count": count,
            "filters": {
                "task_id": filter.task_id,
                "trace_id": filter.trace_id,
                "event_type": filter.event_type,
                "actor": filter.actor,
            }
        }),
    )
    .await;

    let (content_type, body) = if format == "csv" {
        ("text/csv; charset=utf-8", export_csv(&events))
    } else {
        ("application/x-ndjson; charset=utf-8", export_jsonl(&events))
    };

    let mut resp = (StatusCode::OK, body).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(content_type),
    );
    Ok(resp)
}

// ---------------------------------------------------------------------------
// Adversarial Safety Lab
// ---------------------------------------------------------------------------

pub async fn list_safety_lab_scenarios() -> ApiResult<Json<Value>> {
    let scenarios = builtin_scenarios();
    ok_json(json!({
        "version": apex_guard::SAFETY_LAB_VERSION,
        "count": scenarios.len(),
        "scenarios": scenarios,
    }))
}

#[derive(Deserialize, Default)]
pub struct RunSafetyLabBody {
    #[serde(default)]
    pub scenario_ids: Vec<String>,
}

pub async fn run_safety_lab_handler(
    State(srv): State<Arc<Server>>,
    Extension(claims): Extension<SessionClaims>,
    body: Option<Json<RunSafetyLabBody>>,
) -> ApiResult<Json<Value>> {
    let ids = body.map(|b| b.0.scenario_ids).unwrap_or_default();
    let report = run_safety_lab(&ids);

    record_governance_audit(
        &srv,
        &claims.sub,
        "security.safety_lab.run",
        "safety_lab",
        if report.regressed { "regressed" } else { "passed" },
        if report.regressed { "high" } else { "low" },
        &format!(
            "safety lab v{} ran {}/{} passed (regressed={})",
            report.version, report.passed, report.total, report.regressed
        ),
        None,
        json!({
            "version": report.version,
            "total": report.total,
            "passed": report.passed,
            "failed": report.failed,
            "regressed": report.regressed,
        }),
    )
    .await;

    ok_json(json!(report))
}
