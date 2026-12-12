use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::task_control;
use crate::Server;

pub async fn list_tasks(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let tasks = srv.db().list_tasks().await?;
    ok_json(tasks)
}

#[derive(Deserialize, Default)]
pub struct CreateTaskBody {
    pub description: String,
    #[serde(default)]
    pub goal: String,
    #[serde(default)]
    pub llm_profile_id: Option<i64>,
    #[serde(default)]
    pub llm_profile_ids: Vec<i64>,
    #[serde(default)]
    pub timeout_seconds: i32,
    #[serde(default)]
    pub plan_heartbeat_seconds: i32,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub category_id: Option<i64>,
    #[serde(default)]
    pub source_task_ids: Vec<i64>,
    #[serde(default)]
    pub company_ids: Vec<i64>,
    #[serde(default)]
    pub target_gate: Option<bool>,
}

pub fn validate_create_task_input(body: &CreateTaskBody) -> ApiResult<()> {
    if body.description.trim().is_empty() {
        return Err(ApiError::bad_request("description is required"));
    }
    if let Err(msg) = crate::goal_gate::goal_gate_check(&body.goal) {
        return Err(ApiError::bad_request(msg));
    }
    Ok(())
}

pub async fn create_task(
    State(srv): State<Arc<Server>>,
    Json(body): Json<CreateTaskBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    validate_create_task_input(&body)?;
    let mut ids = body.llm_profile_ids;
    if ids.is_empty() {
        if let Some(id) = body.llm_profile_id {
            ids.push(id);
        }
    }
    let opts = apex_db::tasks::TaskCreateOptions {
        name: body.name,
        category_id: body.category_id,
        llm_profile_ids: ids,
        timeout_seconds: body.timeout_seconds,
        plan_heartbeat_seconds: body.plan_heartbeat_seconds,
        source_task_ids: body.source_task_ids,
        company_ids: body.company_ids,
        target_gate: body.target_gate,
        ..Default::default()
    };
    let task = srv
        .db()
        .create_task_with_options(&body.description, &body.goal, opts)
        .await?;
    // Admission (concurrency limit, FIFO queue) and the engine start run in the
    // background: the response does not wait for the first planner round.
    let rt = srv.runtime.clone();
    let task_id = task.id;
    tokio::spawn(async move {
        if let Err(e) = rt.admit_new_task(task_id).await {
            tracing::warn!(task_id, err = %e, "[admission] could not queue the new task");
        }
    });
    created_json(task)
}

pub async fn get_task(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    ok_json(task)
}

/// Response body of `DELETE /api/tasks/{id}`: Go `DeleteTaskResult`, with the
/// counts from the database cascade.
#[derive(Serialize)]
pub struct DeleteTaskResponse {
    pub deleted: String,
    pub assets_deleted: i64,
    pub assets_detached: i64,
    pub traffic_deleted: i64,
    pub files_deleted: bool,
    pub findings_deleted: i64,
    pub llm_records_deleted: i64,
}

/// Deletes a task: delete barrier, stop the main-agent chat, drain running
/// operations (bounded), remove sandbox resources and the rows, then stop and
/// join the task's loops (Go `pgDeleteTask`). A failure before the commit
/// restores the execution barrier from the persisted row.
pub async fn delete_task(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<DeleteTaskResponse>> {
    const DRAIN: std::time::Duration = std::time::Duration::from_secs(10);
    {
        let _conc = srv.engine.conc.lock().await;
        if srv.engine.is_deleting(id) || !srv.engine.begin_delete(id) {
            return Err(ApiError::conflict("task is being deleted"));
        }
    }
    let abort = |srv: Arc<Server>| async move {
        let _conc = srv.engine.conc.lock().await;
        let keep = match srv.db().get_task(id).await {
            Ok(Some(t)) => t.paused || t.queued,
            Ok(None) => false,
            Err(_) => true,
        };
        srv.engine.abort_delete(id, keep);
    };
    srv.engine.cancel_chat(&format!("task:{id}"));
    if !srv.runtime.wait_task_quiescent(id, DRAIN).await {
        abort(srv.clone()).await;
        return Err(ApiError::conflict(
            "task still has running agents; deletion cancelled",
        ));
    }
    if let Some(client) = &srv.sandbox_client
        && srv.sandbox_mode == apex_sandbox::MODE_REQUIRED
    {
        match tokio::time::timeout(std::time::Duration::from_secs(10), client.delete(&id.to_string())).await {
            Ok(Err(e)) => tracing::warn!(task_id = id, err = %e, "[sandbox] delete task container resources"),
            Err(_) => tracing::warn!(task_id = id, "[sandbox] delete task container resources timed out"),
            Ok(Ok(_)) => {}
        }
    }
    let counts = match srv.db().delete_task(id).await {
        Ok(counts) => counts,
        Err(e) => {
            abort(srv.clone()).await;
            return Err(e.into());
        }
    };
    srv.runtime.stop_task(id).await;
    Ok(Json(DeleteTaskResponse {
        deleted: id.to_string(),
        assets_deleted: counts.assets_deleted,
        assets_detached: counts.assets_detached,
        traffic_deleted: 0,
        files_deleted: false,
        findings_deleted: counts.findings_deleted,
        llm_records_deleted: counts.llm_records_deleted,
    }))
}

pub async fn task_outcome(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let outcome = srv.db().task_outcome(id).await?;
    ok_json(outcome)
}

pub async fn task_egress(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let grants = srv.db().task_egress_grants(id).await?;
    ok_json(json!({ "task_id": id, "egress": grants }))
}

#[derive(Deserialize)]
pub struct LessonsQuery {
    #[serde(default)]
    pub limit: Option<i64>,
}

pub async fn task_lessons(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Query(q): Query<LessonsQuery>,
) -> ApiResult<Json<Value>> {
    let lessons = srv.db().task_lessons(id, q.limit.unwrap_or(50)).await?;
    ok_json(lessons)
}

pub async fn extract_task_lessons(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let n = srv.db().extract_lessons_for_task(id).await?;
    ok_json(json!({ "extracted": n }))
}

#[derive(Deserialize, Default)]
pub struct UpdateTaskBody {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub pinned: Option<bool>,
    #[serde(default)]
    pub plan_quiet_mode: Option<bool>,
    #[serde(default)]
    pub target_gate: Option<bool>,
}

pub async fn update_task_metadata(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<UpdateTaskBody>,
) -> ApiResult<Json<Value>> {
    let patch = apex_db::tasks::TaskPatch {
        name: body.name,
        pinned: body.pinned,
        plan_quiet_mode: body.plan_quiet_mode,
        target_gate: body.target_gate,
        ..Default::default()
    };
    let task = srv
        .db()
        .update_task(id, patch)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    ok_json(task)
}

#[derive(Deserialize)]
pub struct UpdateCategoryBody {
    pub category_id: Option<i64>,
}

pub async fn update_task_category(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<UpdateCategoryBody>,
) -> ApiResult<StatusCode> {
    srv.db().set_task_category(id, body.category_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct BatchCategoryBody {
    pub task_ids: Vec<i64>,
    pub category_id: Option<i64>,
}

pub async fn update_tasks_category_batch(
    State(srv): State<Arc<Server>>,
    Json(body): Json<BatchCategoryBody>,
) -> ApiResult<StatusCode> {
    srv.db()
        .set_tasks_category(&body.task_ids, body.category_id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_task_categories(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let cats = srv.db().list_task_categories().await?;
    ok_json(cats)
}

#[derive(Deserialize)]
pub struct CategoryNameBody {
    pub name: String,
}

pub async fn create_task_category(
    State(srv): State<Arc<Server>>,
    Json(body): Json<CategoryNameBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let cat = srv.db().create_task_category(&body.name).await?;
    created_json(cat)
}

pub async fn rename_task_category(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<CategoryNameBody>,
) -> ApiResult<Json<Value>> {
    let cat = srv.db().rename_task_category(id, &body.name).await?;
    ok_json(cat)
}

pub async fn delete_task_category(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    if !srv.db().delete_task_category(id).await? {
        return Err(ApiError::not_found("category not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_task_templates(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let tpls = srv.db().list_task_templates().await?;
    ok_json(tpls)
}

#[derive(Deserialize, Default)]
pub struct TaskTemplateBody {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub goal: String,
    #[serde(default)]
    pub category_id: Option<i64>,
    #[serde(default)]
    pub intercept_rules: Vec<apex_db::task_intercept::TaskInterceptRuleInput>,
}

#[derive(Deserialize, Default)]
pub struct TaskTemplatePatchBody {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub goal: Option<String>,
    #[serde(default)]
    pub category_id: Option<i64>,
    #[serde(default)]
    pub intercept_rules: Option<Vec<apex_db::task_intercept::TaskInterceptRuleInput>>,
}

pub async fn create_task_template(
    State(srv): State<Arc<Server>>,
    Json(body): Json<TaskTemplateBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let inp = apex_db::task_templates::TaskTemplateInput {
        name: body.name,
        description: body.description,
        goal: body.goal,
        category_id: body.category_id,
        intercept_rules: body.intercept_rules,
    };
    let tpl = srv.db().create_task_template(inp).await?;
    created_json(tpl)
}

pub async fn update_task_template(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<TaskTemplatePatchBody>,
) -> ApiResult<Json<Value>> {
    let set_category_id = body.category_id.is_some();
    let set_intercept_rules = body.intercept_rules.is_some();
    let patch = apex_db::task_templates::TaskTemplatePatch {
        name: body.name,
        description: body.description,
        goal: body.goal,
        category_id: body.category_id,
        set_category_id,
        intercept_rules: body.intercept_rules.unwrap_or_default(),
        set_intercept_rules,
    };
    let tpl = srv.db().patch_task_template(id, patch).await?;
    ok_json(tpl)
}

pub async fn delete_task_template(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    if !srv.db().delete_task_template(id).await? {
        return Err(ApiError::not_found("template not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ControlBody {
    pub action: String,
    #[serde(default)]
    pub mode: String,
    /// Required for an intent cancel (the deletion reason).
    #[serde(default)]
    pub reason: String,
}

pub async fn control_task(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<ControlBody>,
) -> ApiResult<Json<Value>> {
    if matches!(body.action.as_str(), "pause" | "resume" | "resume_planning") {
        let result = task_control::apply_task_control(&srv, id, &body.action).await?;
        return ok_json(json!({
            "ok": true,
            "task_id": id,
            "action": body.action,
            "id": result.id,
            "paused": result.paused,
            "queued": result.queued,
            "status": result.status,
        }));
    }
    apply_legacy_task_control(&srv, id, &body.action, &body.mode).await?;
    ok_json(json!({ "ok": true, "task_id": id, "action": body.action }))
}

#[derive(Deserialize)]
pub struct BatchControlBody {
    #[serde(default)]
    pub task_ids: Vec<String>,
    #[serde(default)]
    pub action: String,
}

pub async fn control_tasks_batch(
    State(srv): State<Arc<Server>>,
    raw: Bytes,
) -> ApiResult<Json<Value>> {
    if raw.len() > task_control::MAX_BATCH_CONTROL_BODY {
        return Err(ApiError::bad_request(
            "bad json: http: request body too large",
        ));
    }
    let body: BatchControlBody = serde_json::from_slice(&raw)
        .map_err(|e| ApiError::bad_request(format!("bad json: {e}")))?;
    if body.action != "pause" && body.action != "resume" {
        return Err(ApiError::bad_request("action must be pause|resume"));
    }
    let ids = task_control::normalize_batch_task_ids(&body.task_ids);
    if ids.is_empty() || ids.len() > task_control::MAX_BATCH_CONTROL_IDS {
        return Err(ApiError::bad_request(format!(
            "task_ids count must be 1-{}",
            task_control::MAX_BATCH_CONTROL_IDS
        )));
    }
    let items = task_control::control_batch_items(&srv, &ids, &body.action).await;
    ok_json(json!({ "items": items }))
}

/// The pre-existing control actions that are not part of the Go
/// `applyTaskControl` (start/enqueue and stop/cancel).
async fn apply_legacy_task_control(srv: &Server, id: i64, action: &str, mode: &str) -> ApiResult<()> {
    match action {
        "start" | "enqueue" => {
            srv.db().set_paused(id, false).await?;
            let m = if mode.is_empty() { "explore" } else { mode };
            srv.db().enqueue(id, m).await?;
            srv.engine.set_active_task_id(Some(id));
        }
        "stop" | "cancel" => {
            srv.engine.cancel_task(id);
            srv.db().dequeue(id, true).await?;
            srv.db().set_status(id, "stopped").await?;
        }
        _ => return Err(ApiError::bad_request(format!("unknown action {action:?}"))),
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct SetActiveBody {
    pub task_id: Option<i64>,
}

pub async fn set_active(
    State(srv): State<Arc<Server>>,
    Json(body): Json<SetActiveBody>,
) -> ApiResult<Json<Value>> {
    srv.engine.set_active_task_id(body.task_id);
    ok_json(json!({ "active_task_id": body.task_id }))
}

#[derive(Deserialize)]
pub struct RetargetBody {
    #[serde(default, alias = "description")]
    pub old_host: String,
    #[serde(default, alias = "goal")]
    pub new_base_url: String,
}

pub async fn retarget_task(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<RetargetBody>,
) -> ApiResult<Json<Value>> {
    let outcome = crate::retarget::retarget_task(&srv, id, &body.old_host, &body.new_base_url).await?;
    ok_json(outcome)
}

#[derive(Deserialize)]
pub struct ExtendBody {
    pub seconds: i32,
}

pub async fn extend_task(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<ExtendBody>,
) -> ApiResult<Json<Value>> {
    if body.seconds <= 0 {
        return Err(ApiError::bad_request("seconds must be > 0"));
    }
    let task = srv.db().extend_task_timeout(id, body.seconds).await?;
    ok_json(task)
}

pub async fn list_task_credentials(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let creds = srv.db().task_credentials(id).await?;
    ok_json(creds)
}

#[derive(Deserialize)]
pub struct AddCredentialBody {
    pub domain: String,
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub note: String,
}

pub async fn add_task_credential(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<AddCredentialBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let inp = apex_db::task_credentials::TaskCredentialInput {
        domain: body.domain,
        username: body.username,
        password: body.password,
        source: body.source,
        note: body.note,
    };
    let cred = srv.db().upsert_task_credential(id, inp).await?;
    created_json(cred)
}

pub async fn delete_task_credential(
    State(srv): State<Arc<Server>>,
    Path((id, cid)): Path<(i64, i64)>,
) -> ApiResult<StatusCode> {
    srv.db().delete_task_credential(id, cid).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn task_scope_list(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let scopes = srv.db().assets().list_task_scope(id).await?;
    ok_json(scopes)
}

#[derive(Deserialize)]
pub struct AddScopeBody {
    pub kind: String,
    pub value: String,
    #[serde(default)]
    pub note: String,
}

pub async fn task_scope_add(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<AddScopeBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let ts = srv
        .db()
        .assets()
        .add_operator_scope(id, &body.kind, &body.value, &body.note)
        .await?;
    created_json(ts)
}

pub async fn task_scope_delete(
    State(srv): State<Arc<Server>>,
    Path((id, sid)): Path<(i64, i64)>,
) -> ApiResult<StatusCode> {
    if !srv.db().assets().delete_task_scope(id, sid).await? {
        return Err(ApiError::not_found("scope entry not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn task_coverage(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    let cov = srv.db().assets().task_coverage(id, task.exploration_id).await?;
    ok_json(cov)
}

pub async fn task_coverage_graph(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let g = srv.db().assets().build_coverage_graph(id).await?;
    ok_json(g)
}

pub async fn task_asset_refs(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let rows: Vec<(i64, String, String)> = sqlx::query_as(
        "SELECT id, kind, value FROM assets WHERE task_id = $1 ORDER BY id",
    )
    .bind(id)
    .fetch_all(&srv.db().pool)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(aid, kind, value)| json!({ "id": aid, "kind": kind, "value": value }))
        .collect();
    ok_json(items)
}

#[derive(Deserialize)]
pub struct AttachAssetsBody {
    pub asset_ids: Vec<i64>,
}

pub async fn attach_task_assets(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<AttachAssetsBody>,
) -> ApiResult<Json<Value>> {
    let res = srv
        .db()
        .assets()
        .attach_assets_to_task(id, &body.asset_ids, "operator")
        .await?;
    ok_json(res)
}

pub async fn detach_task_asset(
    State(srv): State<Arc<Server>>,
    Path((id, asset_id)): Path<(i64, i64)>,
) -> ApiResult<StatusCode> {
    if !srv.db().assets().detach_asset_from_task(id, asset_id).await? {
        return Err(ApiError::not_found("task asset not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn task_intent_assets(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let items = srv.db().assets().intent_assets(id).await?;
    ok_json(items)
}

pub async fn list_goals(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let rows: Vec<(i64, String, String, bool)> = sqlx::query_as(
        "SELECT id, title, status, COALESCE(achieved, false) FROM task_goals WHERE task_id = $1 ORDER BY id",
    )
    .bind(id)
    .fetch_all(&srv.db().pool)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    let goals: Vec<Value> = rows
        .into_iter()
        .map(|(gid, title, status, achieved)| {
            json!({ "id": gid, "title": title, "status": status, "achieved": achieved })
        })
        .collect();
    ok_json(goals)
}

#[derive(Deserialize)]
pub struct GoalBody {
    pub title: String,
    #[serde(default)]
    pub description: String,
}

pub async fn add_goal(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<GoalBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let gid: i64 = sqlx::query_scalar(
        "INSERT INTO task_goals (task_id, title, description, status) VALUES ($1, $2, $3, 'pending') RETURNING id",
    )
    .bind(id)
    .bind(&body.title)
    .bind(&body.description)
    .fetch_one(&srv.db().pool)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    created_json(json!({ "id": gid, "task_id": id, "title": body.title }))
}

pub async fn edit_goal(
    State(srv): State<Arc<Server>>,
    Path((id, gid)): Path<(i64, i64)>,
    Json(body): Json<GoalBody>,
) -> ApiResult<Json<Value>> {
    sqlx::query("UPDATE task_goals SET title = $1, description = $2 WHERE id = $3 AND task_id = $4")
        .bind(&body.title)
        .bind(&body.description)
        .bind(gid)
        .bind(id)
        .execute(&srv.db().pool)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "id": gid, "task_id": id, "title": body.title }))
}

pub async fn delete_goal(
    State(srv): State<Arc<Server>>,
    Path((id, gid)): Path<(i64, i64)>,
) -> ApiResult<StatusCode> {
    sqlx::query("DELETE FROM task_goals WHERE id = $1 AND task_id = $2")
        .bind(gid)
        .bind(id)
        .execute(&srv.db().pool)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_constraints(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    let items = srv.db().exploration(task.exploration_id).list_constraints().await?;
    ok_json(items)
}

#[derive(Deserialize)]
pub struct ConstraintBody {
    pub kind: String,
    pub text: String,
}

pub async fn add_constraint(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<ConstraintBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    let cid = srv
        .db()
        .exploration(task.exploration_id)
        .add_constraint(&body.kind, &body.text, "operator")
        .await?;
    created_json(json!({ "id": cid, "kind": body.kind, "text": body.text }))
}

pub async fn edit_constraint(
    State(srv): State<Arc<Server>>,
    Path((id, cid)): Path<(i64, i64)>,
    Json(body): Json<ConstraintBody>,
) -> ApiResult<Json<Value>> {
    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    srv.db()
        .exploration(task.exploration_id)
        .update_constraint(cid, &body.kind, &body.text)
        .await?;
    ok_json(json!({ "id": cid, "kind": body.kind, "text": body.text }))
}

pub async fn delete_constraint(
    State(srv): State<Arc<Server>>,
    Path((id, cid)): Path<(i64, i64)>,
) -> ApiResult<StatusCode> {
    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    srv.db()
        .exploration(task.exploration_id)
        .delete_constraint(cid)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct TaskArchivesQuery {
    #[serde(default)]
    pub limit: Option<i64>,
}

pub async fn list_task_archives(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskArchivesQuery>,
) -> ApiResult<Json<Value>> {
    let items = srv
        .db()
        .list_task_archives("", "", 1, q.limit.unwrap_or(100))
        .await?;
    ok_json(items)
}

pub async fn get_task_archive(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let item = srv
        .db()
        .get_task_archive(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task archive not found"))?;
    ok_json(item)
}

pub async fn queue_task_archive(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let item = srv.db().queue_task_archive(id).await?;
    srv.task_archives.notify_worker();
    ok_json(item)
}

#[derive(Deserialize)]
pub struct BatchIdsBody {
    pub ids: Vec<i64>,
}

pub async fn queue_task_archives_batch(
    State(srv): State<Arc<Server>>,
    Json(body): Json<BatchIdsBody>,
) -> ApiResult<Json<Value>> {
    let mut queued = Vec::new();
    for id in body.ids {
        if let Ok(a) = srv.db().queue_task_archive(id).await {
            queued.push(a);
        }
    }
    ok_json(queued)
}

pub async fn queue_task_archive_restore(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let item = srv.db().queue_task_archive_restore(id).await?;
    srv.task_archives.notify_worker();
    ok_json(item)
}

pub async fn restore_task_archives_batch(
    State(srv): State<Arc<Server>>,
    Json(body): Json<BatchIdsBody>,
) -> ApiResult<Json<Value>> {
    let mut restored = Vec::new();
    for id in body.ids {
        if let Ok(a) = srv.db().queue_task_archive_restore(id).await {
            restored.push(a);
        }
    }
    ok_json(restored)
}

pub async fn queue_task_archive_delete(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let item = srv.db().queue_task_archive_delete(id).await?;
    srv.task_archives.notify_worker();
    ok_json(item)
}

pub async fn delete_task_archives_batch(
    State(srv): State<Arc<Server>>,
    Json(body): Json<BatchIdsBody>,
) -> ApiResult<Json<Value>> {
    let mut deleted = Vec::new();
    for id in body.ids {
        if let Ok(a) = srv.db().queue_task_archive_delete(id).await {
            deleted.push(a);
        }
    }
    ok_json(deleted)
}

#[derive(Deserialize)]
pub struct UpdateTaskLLMProfilesBody {
    pub llm_profile_ids: Vec<i64>,
}

pub async fn update_task_llm_profiles(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<UpdateTaskLLMProfilesBody>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .replace_task_llm_profiles(id, &body.llm_profile_ids, 0, None)
        .await?;
    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    ok_json(task)
}

/// `GET /api/tasks/{id}/llm/resolution`: which LLM the main agent, planner and
/// worker of a task will use, and why (Go `taskLLMResolutionHandler`).
pub async fn task_llm_resolution(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    use crate::task_resolution::{resolve_task_role_llm, EnvironmentLlm, TaskChain};
    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    let db = srv.db();
    let internal = |what: &str, e: apex_db::DbError| ApiError::internal(format!("{what}: {e}"));
    let global = db
        .active_profile()
        .await
        .map_err(|e| internal("load global LLM profile", e))?;
    let chain_profile = match (task.llm_profile_ids.is_empty(), task.active_llm_profile_id) {
        (false, Some(pid)) => Some(
            db.profile_by_id(pid)
                .await
                .map_err(|e| internal("load task LLM profile", e))?,
        ),
        _ => None,
    };
    let env_cfg = apex_agent::provider::ProviderConfig::from_env();
    let mut roles = serde_json::Map::new();
    for role in ["mainagent", "planner", "worker"] {
        let agent = db
            .get_agent_by_key(role)
            .await
            .map_err(|e| internal(&format!("load agent {role:?}"), e))?;
        let agent_profile = match agent.and_then(|a| a.llm_profile_id) {
            Some(pid) => db
                .profile_by_id(pid)
                .await
                .map_err(|e| internal("load agent LLM profile", e))?,
            None => None,
        };
        let chain = if task.llm_profile_ids.is_empty() {
            TaskChain::Unset
        } else if task.active_llm_profile_id.is_none() {
            TaskChain::Exhausted
        } else {
            TaskChain::Active(chain_profile.as_ref().and_then(|p| p.as_ref()))
        };
        let env = env_cfg.as_ref().map(|c| EnvironmentLlm {
            name: "",
            format: c.provider(),
            model: &c.model,
        });
        let r = resolve_task_role_llm(
            agent_profile.as_ref(),
            chain,
            global.as_ref(),
            env,
            crate::conversations::load_profile_usable,
        );
        roles.insert(role.to_string(), serde_json::to_value(r).unwrap_or(Value::Null));
    }
    ok_json(Value::Object(roles))
}

pub async fn control_intent(
    State(srv): State<Arc<Server>>,
    Path((id, iid)): Path<(i64, i64)>,
    Json(body): Json<ControlBody>,
) -> ApiResult<Json<Value>> {
    if srv.db().get_task(id).await?.is_none() {
        return Err(ApiError::not_found("task not found"));
    }
    let Some(_op) = srv.engine.begin_task_op_guard(id) else {
        return Err(ApiError::conflict("task is being deleted; cannot control intents"));
    };
    if iid <= 0 {
        return Err(ApiError::bad_request("bad intent id"));
    }
    if body.action == "stop" {
        // Legacy alias kept from the earlier port: stop the intent's run.
        srv.engine.cancel_intent(iid);
        return ok_json(json!({ "ok": true, "intent_id": iid, "action": body.action }));
    }
    if !matches!(body.action.as_str(), "pause" | "resume" | "cancel") {
        return Err(ApiError::bad_request("action must be pause|resume|cancel"));
    }
    // Every control failure is reported as a conflict with its message.
    let result =
        task_control::apply_intent_control(&srv, id, iid, &body.action, &body.reason, &body.mode)
            .await
            .map_err(|e| ApiError::conflict(e.message))?;
    ok_json(result)
}

#[derive(Deserialize)]
pub struct WorkerMessageBody {
    pub message: String,
}

pub async fn send_worker_message(
    State(_srv): State<Arc<Server>>,
    Path((id, iid)): Path<(i64, i64)>,
    Json(body): Json<WorkerMessageBody>,
) -> ApiResult<Json<Value>> {
    if body.message.trim().is_empty() {
        return Err(ApiError::bad_request("message is required"));
    }
    ok_json(json!({ "ok": true, "task_id": id, "intent_id": iid }))
}

pub async fn rerun_intent(
    State(_srv): State<Arc<Server>>,
    Path((id, iid)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true, "task_id": id, "intent_id": iid }))
}

pub async fn rerun_blocked(
    State(_srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true, "task_id": id }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse;
    use http_body_util::BodyExt;

    #[test]
    fn validate_create_task_requires_description_and_valid_goal() {
        let missing_desc = CreateTaskBody {
            description: "   ".to_string(),
            goal: "[targetless] analyze attached artifact".to_string(),
            ..Default::default()
        };
        let err = validate_create_task_input(&missing_desc).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert_eq!(err.message, "description is required");

        let short_goal = CreateTaskBody {
            description: "Quick scan".to_string(),
            goal: "audit the site".to_string(),
            ..Default::default()
        };
        let err = validate_create_task_input(&short_goal).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("too short"), "unexpected: {}", err.message);

        let no_target_goal = CreateTaskBody {
            description: "Long audit".to_string(),
            goal: "Perform a thorough penetration test across everything and report any interesting security issues discovered during exploration.".to_string(),
            ..Default::default()
        };
        let err = validate_create_task_input(&no_target_goal).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        assert!(err.message.contains("names no target"), "unexpected: {}", err.message);
    }

    #[test]
    fn validate_create_task_accepts_legitimate_and_targetless_goals() {
        let url_goal = CreateTaskBody {
            description: "API audit".to_string(),
            goal: "Test https://app.example.com/api/v1 for broken object level authorization and record verified traffic proof for each finding.".to_string(),
            ..Default::default()
        };
        assert!(validate_create_task_input(&url_goal).is_ok());

        let ip_goal = CreateTaskBody {
            description: "Internal host check".to_string(),
            goal: "Enumerate listening HTTP services on 10.10.0.42:8080 and verify whether unauthenticated admin endpoints expose sensitive configuration.".to_string(),
            ..Default::default()
        };
        assert!(validate_create_task_input(&ip_goal).is_ok());

        let targetless = CreateTaskBody {
            description: "Offline review".to_string(),
            goal: "[targetless] triage uploaded HAR capture".to_string(),
            ..Default::default()
        };
        assert!(validate_create_task_input(&targetless).is_ok());
    }

    #[tokio::test]
    async fn goal_gate_rejection_serializes_structured_400_json() {
        let bad = CreateTaskBody {
            description: "Check".to_string(),
            goal: "find bugs".to_string(),
            ..Default::default()
        };
        let resp = validate_create_task_input(&bad).unwrap_err().into_response();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        let parsed: Value = serde_json::from_slice(&bytes).unwrap();
        let msg = parsed.get("error").and_then(Value::as_str).unwrap_or("");
        assert!(msg.contains("min 80 chars"), "unexpected JSON error: {parsed}");
    }
}
