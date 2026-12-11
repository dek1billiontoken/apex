use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::task_control;
use crate::Server;

pub async fn list_tasks(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let tasks = srv.db().list_tasks().await?;
    ok_json(tasks)
}

#[derive(Deserialize)]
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

pub async fn create_task(
    State(srv): State<Arc<Server>>,
    Json(body): Json<CreateTaskBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if body.description.trim().is_empty() {
        return Err(ApiError::bad_request("description is required"));
    }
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

pub async fn delete_task(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.engine.cancel_task(id);
    srv.db().delete_task(id).await?;
    Ok(StatusCode::NO_CONTENT)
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

pub async fn task_llm_resolution(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    ok_json(json!({
        "task_id": id,
        "llm_profile_ids": task.llm_profile_ids,
        "active_llm_profile_id": task.active_llm_profile_id,
        "llm_failover_state": task.llm_failover_state,
        "llm_failover_reason": task.llm_failover_reason,
    }))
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
