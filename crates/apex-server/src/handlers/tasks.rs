use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path as FsPath, PathBuf};
use std::sync::Arc;

use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::task_control;
use crate::Server;

const EGRESS_AUDIT_TAIL_MAX_BYTES: u64 = 256 * 1024;
const EGRESS_AUDIT_MAX_ENTRIES: usize = 100;

#[derive(Deserialize, Default, Debug)]
pub struct ListTasksQuery {
    #[serde(default)]
    pub company: Option<String>,
    #[serde(default)]
    pub company_id: Option<String>,
}

pub fn parse_company_filter(q: &ListTasksQuery) -> ApiResult<Option<i64>> {
    let raw = q
        .company
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| q.company_id.as_deref().map(str::trim).filter(|s| !s.is_empty()));
    match raw {
        None | Some("all") | Some("0") => Ok(None),
        Some(s) => match s.parse::<i64>() {
            Ok(id) if id > 0 => Ok(Some(id)),
            _ => Err(ApiError::bad_request("invalid company id")),
        },
    }
}

pub fn filter_tasks_by_company(
    mut tasks: Vec<apex_db::tasks::Task>,
    company_id: Option<i64>,
) -> Vec<apex_db::tasks::Task> {
    if let Some(cid) = company_id {
        tasks.retain(|t| t.company_ids.contains(&cid));
    }
    tasks
}

pub fn task_list_payload(tasks: &[apex_db::tasks::Task], active: Option<i64>) -> Value {
    json!({
        "tasks": tasks,
        "active": active.map(|id| id.to_string()).unwrap_or_default(),
    })
}

pub async fn list_tasks(
    State(srv): State<Arc<Server>>,
    Query(q): Query<ListTasksQuery>,
) -> ApiResult<Json<Value>> {
    let company_id = parse_company_filter(&q)?;
    let tasks = filter_tasks_by_company(srv.db().list_tasks().await?, company_id);
    ok_json(task_list_payload(&tasks, srv.engine.active_task_id()))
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

#[derive(Debug, Default)]
pub struct EgressAuditTail {
    pub audit_written: bool,
    pub audit_size: u64,
    pub audit_mtime: String,
    pub entries: Vec<apex_sandbox::policy::EgressLogEntry>,
    pub entries_truncated: bool,
}

fn egress_audit_candidates(data_dir: &FsPath, task_id: i64) -> Vec<PathBuf> {
    let tid = task_id.to_string();
    vec![
        data_dir.join("egress-audit").join(&tid).join("egress.jsonl"),
        data_dir.join("tasks").join(&tid).join("egress.jsonl"),
        PathBuf::from("/app/data")
            .join("egress-audit")
            .join(&tid)
            .join("egress.jsonl"),
    ]
}

pub fn read_egress_audit_file(
    path: &FsPath,
    max_bytes: u64,
    max_entries: usize,
) -> std::io::Result<EgressAuditTail> {
    let mut file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    let audit_size = meta.len();
    let audit_mtime = meta
        .modified()
        .ok()
        .map(|t| DateTime::<Utc>::from(t).to_rfc3339())
        .unwrap_or_default();

    let mut truncated = false;
    let mut buf = Vec::new();
    if audit_size > max_bytes {
        truncated = true;
        file.seek(SeekFrom::Start(audit_size - max_bytes))?;
        file.read_to_end(&mut buf)?;
        // Drop the partial leading line after seeking mid-file.
        if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            buf.drain(..=pos);
        } else {
            buf.clear();
        }
    } else {
        file.read_to_end(&mut buf)?;
    }

    let text = String::from_utf8_lossy(&buf);
    let mut parsed: Vec<apex_sandbox::policy::EgressLogEntry> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<apex_sandbox::policy::EgressLogEntry>(trimmed) {
            parsed.push(entry);
        }
    }
    if parsed.len() > max_entries {
        truncated = true;
        let drain_count = parsed.len() - max_entries;
        parsed.drain(..drain_count);
    }

    Ok(EgressAuditTail {
        audit_written: true,
        audit_size,
        audit_mtime,
        entries: parsed,
        entries_truncated: truncated,
    })
}

pub fn read_egress_audit_tail(data_dir: &FsPath, task_id: i64) -> EgressAuditTail {
    for path in egress_audit_candidates(data_dir, task_id) {
        if path.is_file() {
            if let Ok(tail) =
                read_egress_audit_file(&path, EGRESS_AUDIT_TAIL_MAX_BYTES, EGRESS_AUDIT_MAX_ENTRIES)
            {
                return tail;
            }
        }
    }
    EgressAuditTail::default()
}

#[allow(clippy::too_many_arguments)]
pub fn build_task_egress_view(
    task_id: i64,
    sandbox_mode: &str,
    domains: &[String],
    cidrs: &[String],
    allow_rule_count: i64,
    scope_error: &str,
    audit: &EgressAuditTail,
    grants: &[apex_db::task_scope_egress::ScopeEgress],
) -> Value {
    json!({
        "task_id": task_id,
        "sandbox_mode": sandbox_mode,
        "domains": domains,
        "cidrs": cidrs,
        "allow_rule_count": allow_rule_count.max(0),
        "scope_error": scope_error,
        "audit_written": audit.audit_written,
        "audit_size": audit.audit_size,
        "audit_mtime": audit.audit_mtime,
        "entries": audit.entries,
        "entries_truncated": audit.entries_truncated,
        "egress": grants,
    })
}

pub async fn task_egress(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;

    let (domains, cidrs, scope_error) = match crate::finding_retest_sandbox::task_sandbox_run_info_checked(
        srv.db(),
        &srv.data_dir,
        &id.to_string(),
    )
    .await
    {
        Ok(info) => (info.scope_domains, info.scope_cidrs, String::new()),
        Err(e) => (Vec::new(), Vec::new(), e.to_string()),
    };

    let allow_rule_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM task_intercept_rules
         WHERE task_id = $1 AND enabled = true AND action = 'allow'",
    )
    .bind(id)
    .fetch_one(&srv.db().pool)
    .await
    .unwrap_or(0);

    let grants = srv.db().task_egress_grants(id).await.unwrap_or_default();
    let audit = read_egress_audit_tail(&srv.data_dir, id);

    ok_json(build_task_egress_view(
        id,
        &srv.sandbox_mode,
        &domains,
        &cidrs,
        allow_rule_count,
        &scope_error,
        &audit,
        &grants,
    ))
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

#[derive(Deserialize, Default, Debug)]
pub struct AssetRefsQuery {
    #[serde(default)]
    pub asset_id: Option<i64>,
}

fn asset_ref_to_json(r: &apex_db::exploration::AssetRef) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("id".into(), json!(r.id));
    obj.insert("kind".into(), json!(r.kind));
    obj.insert("state".into(), json!(r.state));
    obj.insert("summary".into(), json!(r.summary));
    if r.source_task_id > 0 {
        obj.insert("source_task_id".into(), json!(r.source_task_id.to_string()));
    }
    if r.inherited {
        obj.insert("inherited".into(), json!(true));
    }
    Value::Object(obj)
}

pub fn partition_asset_refs(refs: &[apex_db::exploration::AssetRef]) -> Value {
    let mut intents = Vec::new();
    let mut facts = Vec::new();
    let mut findings = Vec::new();
    for r in refs {
        let item = asset_ref_to_json(r);
        match r.kind.as_str() {
            "intent" => intents.push(item),
            "fact" => facts.push(item),
            "finding" => findings.push(item),
            _ => {}
        }
    }
    json!({
        "intents": intents,
        "facts": facts,
        "findings": findings,
    })
}

pub async fn task_asset_refs(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Query(q): Query<AssetRefsQuery>,
) -> ApiResult<Json<Value>> {
    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    let Some(asset_id) = q.asset_id.filter(|&aid| aid > 0) else {
        return ok_json(partition_asset_refs(&[]));
    };
    let refs = srv
        .db()
        .exploration(task.exploration_id)
        .asset_refs_with_sources(asset_id)
        .await?;
    ok_json(partition_asset_refs(&refs))
}

#[derive(Deserialize, Default, Debug)]
pub struct AttachAssetsBody {
    #[serde(default)]
    pub asset_ids: Vec<i64>,
    #[serde(default)]
    pub source_summary: String,
    #[serde(default)]
    pub scope: Vec<apex_db::company_scope::ScopeInput>,
}

pub fn validate_attach_assets_body(body: &AttachAssetsBody) -> ApiResult<()> {
    if body.asset_ids.is_empty() && body.scope.is_empty() {
        return Err(ApiError::bad_request("asset_ids or scope is required"));
    }
    Ok(())
}

pub async fn attach_task_assets(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<AttachAssetsBody>,
) -> ApiResult<Json<Value>> {
    validate_attach_assets_body(&body)?;
    let summary = if body.source_summary.trim().is_empty() {
        "operator"
    } else {
        body.source_summary.trim()
    };
    match (body.asset_ids.is_empty(), body.scope.is_empty()) {
        (true, false) => {
            let res = srv
                .db()
                .assets()
                .register_task_asset_scopes(id, &body.scope)
                .await?;
            ok_json(res)
        }
        (false, true) => {
            let res = srv
                .db()
                .assets()
                .attach_assets_to_task(id, &body.asset_ids, summary)
                .await?;
            ok_json(res)
        }
        (false, false) => {
            let attached = srv
                .db()
                .assets()
                .attach_assets_to_task(id, &body.asset_ids, summary)
                .await?;
            let scoped = srv
                .db()
                .assets()
                .register_task_asset_scopes(id, &body.scope)
                .await?;
            ok_json(json!({
                "requested": attached.requested + scoped.requested,
                "attached": attached.attached,
                "existing": attached.existing,
                "assets_linked": scoped.assets_linked,
                "assets_existing": scoped.assets_existing,
                "scopes_added": scoped.scopes_added,
                "scopes_existing": scoped.scopes_existing,
            }))
        }
        (true, true) => Err(ApiError::bad_request("asset_ids or scope is required")),
    }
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

#[derive(Deserialize, Default, Debug)]
pub struct TaskArchivesQuery {
    #[serde(default)]
    pub page: Option<i64>,
    #[serde(default)]
    pub size: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
}

pub fn resolve_task_archives_query(q: &TaskArchivesQuery) -> (String, String, i64, i64) {
    let search = q.q.as_deref().unwrap_or("").trim().to_string();
    let state = match q.state.as_deref().map(str::trim) {
        None | Some("") | Some("all") => String::new(),
        Some(s) => s.to_string(),
    };
    let page = q.page.filter(|&v| v > 0).unwrap_or(1);
    let size = q
        .size
        .or(q.limit)
        .filter(|&v| v > 0)
        .unwrap_or(20)
        .clamp(1, 100);
    (search, state, page, size)
}

pub async fn list_task_archives(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskArchivesQuery>,
) -> ApiResult<Json<Value>> {
    let (search, state, page, size) = resolve_task_archives_query(&q);
    let archive_page = srv
        .db()
        .list_task_archives(&search, &state, page, size)
        .await?;
    ok_json(archive_page)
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

#[derive(Deserialize, Default, Debug)]
pub struct UpdateTaskLLMProfilesBody {
    #[serde(default)]
    pub llm_profile_ids: Vec<i64>,
    #[serde(default)]
    pub active_llm_profile_id: Option<i64>,
    #[serde(default)]
    pub llm_rotate: Option<bool>,
}

pub fn task_llm_update_payload(
    task: &apex_db::tasks::Task,
    reopened_intents: i64,
    switch_event: Option<&apex_db::exploration::Activity>,
) -> Value {
    let mut val = serde_json::to_value(task).unwrap_or_else(|_| json!({}));
    if let Some(obj) = val.as_object_mut() {
        obj.insert("reopened_intents".into(), json!(reopened_intents));
        if let Some(ev) = switch_event {
            let mut ev_val = serde_json::to_value(ev).unwrap_or(Value::Null);
            if let Some(ev_obj) = ev_val.as_object_mut() {
                ev_obj.insert("seq".into(), json!(ev.id));
                ev_obj.insert("ts".into(), json!(ev.created_at.to_rfc3339()));
            }
            obj.insert("switch_event".into(), ev_val);
        }
    }
    val
}

async fn wake_or_revive_task(srv: &Server, task: &apex_db::tasks::Task) {
    if apex_db::tasks::is_terminal(&task.status) {
        let _ = srv.db().clear_run_end_reason(task.id).await;
        let _ = srv.db().set_paused(task.id, false).await;
        let _ = srv.db().set_status(task.id, "running").await;
        let _ = srv.db().enqueue(task.id, "resume").await;
        srv.engine.resume(task.id);
        let rt = srv.runtime.clone();
        tokio::spawn(async move {
            rt.reconcile_concurrency().await;
        });
    }
    srv.runtime.handle(task.id).notify();
}

pub async fn update_task_llm_profiles(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<UpdateTaskLLMProfilesBody>,
) -> ApiResult<Json<Value>> {
    let previous = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    let previous_active = previous.active_llm_profile_id;
    let was_exhausted = previous.llm_failover_state == "chain_exhausted";

    srv.db()
        .replace_task_llm_profiles(
            id,
            &body.llm_profile_ids,
            body.active_llm_profile_id.unwrap_or(0),
            body.llm_rotate,
        )
        .await?;

    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;

    let switched = !crate::task_llm::same_optional_id(previous_active, task.active_llm_profile_id);
    let switch_event = if switched {
        let ev = crate::task_llm::emit_manual_task_llm_switch(
            srv.db(),
            id,
            previous_active,
            task.active_llm_profile_id,
        )
        .await;
        if let Some(ref activity) = ev {
            srv.broadcaster.publish_activity(
                "activity",
                json!({
                    "task_id": id,
                    "activity": activity,
                }),
            );
        }
        ev
    } else {
        None
    };

    let mut reopened_intents = 0i64;
    if was_exhausted && task.llm_failover_state != "chain_exhausted" && task.exploration_id > 0 {
        reopened_intents = srv
            .db()
            .exploration(task.exploration_id)
            .reopen_blocked_intents()
            .await
            .unwrap_or(0);
        if reopened_intents > 0 {
            wake_or_revive_task(&srv, &task).await;
        } else {
            srv.runtime.handle(id).notify();
        }
    } else if switched {
        srv.runtime.handle(id).notify();
    }

    ok_json(task_llm_update_payload(
        &task,
        reopened_intents,
        switch_event.as_ref(),
    ))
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

#[derive(Deserialize, Default, Debug)]
pub struct WorkerMessageBody {
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub request_id: String,
}

pub fn resolve_worker_request_id(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        uuid::Uuid::new_v4().to_string()
    } else {
        trimmed.to_string()
    }
}

pub fn worker_message_response_payload(task_id: i64, intent_id: i64, request_id: &str) -> Value {
    json!({
        "ok": true,
        "task_id": task_id,
        "intent_id": intent_id,
        "id": intent_id,
        "state": "running",
        "accepted": true,
        "request_id": request_id,
    })
}

pub fn rerun_intent_payload(task_id: i64, intent_id: i64, reopened: i64) -> Value {
    json!({
        "ok": true,
        "id": task_id.to_string(),
        "task_id": task_id,
        "intent_id": intent_id,
        "reopened": reopened,
    })
}

pub fn rerun_blocked_payload(task_id: i64, reopened: i64) -> Value {
    json!({
        "ok": true,
        "id": task_id.to_string(),
        "task_id": task_id,
        "reopened": reopened,
    })
}

pub async fn send_worker_message(
    State(srv): State<Arc<Server>>,
    Path((id, iid)): Path<(i64, i64)>,
    Json(body): Json<WorkerMessageBody>,
) -> ApiResult<Json<Value>> {
    let msg = body.message.trim();
    if msg.is_empty() {
        return Err(ApiError::bad_request("message is required"));
    }
    if iid <= 0 {
        return Err(ApiError::bad_request("bad intent id"));
    }
    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    let Some(_op) = srv.engine.begin_task_op_guard(id) else {
        return Err(ApiError::conflict(
            "task is being deleted; cannot message worker",
        ));
    };
    let store = srv.db().exploration(task.exploration_id);
    let node = match store.get_node(iid).await? {
        Some(n) => n,
        None => {
            if let Ok(Some(inherited)) = store.get_node_with_sources(iid).await
                && inherited.inherited
            {
                return Err(ApiError::conflict(
                    "inherited intents are read-only and cannot receive messages",
                ));
            }
            return Err(ApiError::not_found("intent not found"));
        }
    };
    if node.kind != apex_db::constants::KIND_INTENT {
        return Err(ApiError::bad_request("node is not an intent"));
    }
    if node.state != "running" {
        return Err(ApiError::conflict(
            "only running intents can receive worker messages",
        ));
    }

    srv.runtime
        .steer_work(iid, msg)
        .map_err(ApiError::conflict)?;

    let request_id = resolve_worker_request_id(&body.request_id);
    let _ = srv
        .runtime
        .emit_activity(
            &task,
            apex_db::exploration::Activity {
                node_id: Some(iid),
                worker: "operator".into(),
                kind: "user".into(),
                summary: msg.to_string(),
                detail: msg.to_string(),
                metadata: json!({ "request_id": request_id }),
                ..Default::default()
            },
        )
        .await;

    ok_json(worker_message_response_payload(id, iid, &request_id))
}

pub async fn rerun_intent(
    State(srv): State<Arc<Server>>,
    Path((id, iid)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    if iid <= 0 {
        return Err(ApiError::bad_request("bad intent id"));
    }
    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    let Some(_op) = srv.engine.begin_task_op_guard(id) else {
        return Err(ApiError::conflict(
            "task is being deleted; cannot rerun intent",
        ));
    };
    let store = srv.db().exploration(task.exploration_id);
    let node = match store.get_node(iid).await? {
        Some(n) => n,
        None => {
            if let Ok(Some(inherited)) = store.get_node_with_sources(iid).await
                && inherited.inherited
            {
                return Err(ApiError::conflict(
                    "inherited intents are read-only and cannot be reopened",
                ));
            }
            return Err(ApiError::not_found("intent not found"));
        }
    };
    if node.kind != apex_db::constants::KIND_INTENT {
        return Err(ApiError::bad_request("node is not an intent"));
    }
    let reopened = store.reopen_intent(iid).await?;
    if !reopened {
        return Err(ApiError::conflict(
            "only blocked, exhausted, or stopped intents can be reopened",
        ));
    }
    wake_or_revive_task(&srv, &task).await;
    ok_json(rerun_intent_payload(id, iid, 1))
}

pub async fn rerun_blocked(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    let Some(_op) = srv.engine.begin_task_op_guard(id) else {
        return Err(ApiError::conflict(
            "task is being deleted; cannot rerun blocked intents",
        ));
    };
    let reopened = srv
        .db()
        .exploration(task.exploration_id)
        .reopen_blocked_intents()
        .await?;
    if reopened > 0 {
        wake_or_revive_task(&srv, &task).await;
    }
    ok_json(rerun_blocked_payload(id, reopened))
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_db::exploration::{Activity, AssetRef};
    use apex_db::task_scope_egress::ScopeEgress;
    use apex_db::tasks::Task;
    use apex_sandbox::policy::EgressLogEntry;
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

    #[test]
    fn list_tasks_query_filters_company_and_wraps_active() {
        let q_all: ListTasksQuery = serde_json::from_value(json!({ "company": "all" })).unwrap();
        assert_eq!(parse_company_filter(&q_all).unwrap(), None);

        let q_num: ListTasksQuery = serde_json::from_value(json!({ "company": "7" })).unwrap();
        assert_eq!(parse_company_filter(&q_num).unwrap(), Some(7));

        let q_alias: ListTasksQuery = serde_json::from_value(json!({ "company_id": "12" })).unwrap();
        assert_eq!(parse_company_filter(&q_alias).unwrap(), Some(12));

        let q_bad: ListTasksQuery = serde_json::from_value(json!({ "company": "abc" })).unwrap();
        assert_eq!(
            parse_company_filter(&q_bad).unwrap_err().status,
            StatusCode::BAD_REQUEST
        );

        let t1 = Task {
            id: 1,
            company_ids: vec![7, 9],
            ..Default::default()
        };
        let t2 = Task {
            id: 2,
            company_ids: vec![9],
            ..Default::default()
        };
        let filtered = filter_tasks_by_company(vec![t1, t2], Some(7));
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].id, 1);

        let payload = task_list_payload(&filtered, Some(1));
        assert_eq!(payload["active"], json!("1"));
        assert_eq!(payload["tasks"].as_array().unwrap().len(), 1);

        let empty_active = task_list_payload(&[], None);
        assert_eq!(empty_active["active"], json!(""));
        assert_eq!(empty_active["tasks"], json!([]));
    }

    #[test]
    fn task_archives_query_parses_pagination_search_and_state() {
        let q: TaskArchivesQuery = serde_json::from_value(json!({
            "page": 3,
            "size": 25,
            "q": "  acme  ",
            "state": "archived"
        }))
        .unwrap();
        assert_eq!(
            resolve_task_archives_query(&q),
            ("acme".to_string(), "archived".to_string(), 3, 25)
        );

        let fallback: TaskArchivesQuery = serde_json::from_value(json!({
            "limit": 150,
            "state": "all"
        }))
        .unwrap();
        assert_eq!(
            resolve_task_archives_query(&fallback),
            (String::new(), String::new(), 1, 100)
        );

        let defaults = TaskArchivesQuery::default();
        assert_eq!(
            resolve_task_archives_query(&defaults),
            (String::new(), String::new(), 1, 20)
        );
    }

    #[test]
    fn task_egress_view_and_audit_tail_reader_handle_truncation() {
        let tmp = tempfile::tempdir().unwrap();
        let audit_dir = tmp.path().join("egress-audit").join("42");
        std::fs::create_dir_all(&audit_dir).unwrap();
        let audit_file = audit_dir.join("egress.jsonl");

        let mut lines = String::new();
        for i in 0..105 {
            let entry = EgressLogEntry {
                task_id: "42".into(),
                ts: format!("2026-12-12T00:00:{:02}Z", i % 60),
                host: format!("h{i}.example.com"),
                port: 443,
                resolved_ip: "203.0.113.10".into(),
                protocol: "https".into(),
                decision: if i % 2 == 0 { "allow" } else { "deny" }.into(),
                bytes: i as i64 * 10,
            };
            lines.push_str(&serde_json::to_string(&entry).unwrap());
            lines.push('\n');
        }
        lines.push_str("not-valid-json\n");
        std::fs::write(&audit_file, &lines).unwrap();

        let tail = read_egress_audit_tail(tmp.path(), 42);
        assert!(tail.audit_written);
        assert!(tail.audit_size > 0);
        assert!(!tail.audit_mtime.is_empty());
        assert!(tail.entries_truncated);
        assert_eq!(tail.entries.len(), EGRESS_AUDIT_MAX_ENTRIES);
        assert_eq!(tail.entries.first().unwrap().host, "h5.example.com");
        assert_eq!(tail.entries.last().unwrap().host, "h104.example.com");

        let grants = vec![ScopeEgress {
            kind: "domain".into(),
            value: "example.com".into(),
        }];
        let view = build_task_egress_view(
            42,
            "required",
            &["example.com".into()],
            &["203.0.113.0/24".into()],
            2,
            "",
            &tail,
            &grants,
        );
        assert_eq!(view["task_id"], json!(42));
        assert_eq!(view["sandbox_mode"], json!("required"));
        assert_eq!(view["domains"], json!(["example.com"]));
        assert_eq!(view["cidrs"], json!(["203.0.113.0/24"]));
        assert_eq!(view["allow_rule_count"], json!(2));
        assert_eq!(view["audit_written"], json!(true));
        assert_eq!(view["entries_truncated"], json!(true));
        assert_eq!(view["entries"].as_array().unwrap().len(), 100);
        assert_eq!(view["egress"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn partition_asset_refs_groups_intents_facts_and_findings() {
        let refs = vec![
            AssetRef {
                id: 11,
                kind: "intent".into(),
                state: "done".into(),
                summary: "Test login".into(),
                source_task_id: 3,
                inherited: true,
            },
            AssetRef {
                id: 12,
                kind: "fact".into(),
                state: "active".into(),
                summary: "Uses JWT".into(),
                source_task_id: 0,
                inherited: false,
            },
            AssetRef {
                id: 13,
                kind: "finding".into(),
                state: "confirmed".into(),
                summary: "IDOR on /orders".into(),
                source_task_id: 0,
                inherited: false,
            },
        ];
        let grouped = partition_asset_refs(&refs);
        assert_eq!(grouped["intents"].as_array().unwrap().len(), 1);
        assert_eq!(grouped["intents"][0]["source_task_id"], json!("3"));
        assert_eq!(grouped["intents"][0]["inherited"], json!(true));
        assert_eq!(grouped["facts"].as_array().unwrap().len(), 1);
        assert_eq!(grouped["findings"].as_array().unwrap().len(), 1);
        assert!(grouped["facts"][0].get("source_task_id").is_none());
    }

    #[test]
    fn attach_assets_body_accepts_scope_asset_ids_or_both() {
        let scope_only: AttachAssetsBody = serde_json::from_value(json!({
            "scope": [
                { "kind": "domain", "value": "app.example.com" },
                { "kind": "cidr", "value": "10.0.0.0/24" }
            ]
        }))
        .unwrap();
        assert!(scope_only.asset_ids.is_empty());
        assert_eq!(scope_only.scope.len(), 2);
        assert!(validate_attach_assets_body(&scope_only).is_ok());

        let ids_only: AttachAssetsBody = serde_json::from_value(json!({
            "asset_ids": [1, 2],
            "source_summary": "manual attach"
        }))
        .unwrap();
        assert_eq!(ids_only.asset_ids, vec![1, 2]);
        assert!(validate_attach_assets_body(&ids_only).is_ok());

        let empty: AttachAssetsBody = serde_json::from_value(json!({})).unwrap();
        let err = validate_attach_assets_body(&empty).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn update_task_llm_profiles_body_and_payload_include_transition_fields() {
        let body: UpdateTaskLLMProfilesBody = serde_json::from_value(json!({
            "llm_profile_ids": [5, 6],
            "active_llm_profile_id": 6,
            "llm_rotate": true
        }))
        .unwrap();
        assert_eq!(body.llm_profile_ids, vec![5, 6]);
        assert_eq!(body.active_llm_profile_id, Some(6));
        assert_eq!(body.llm_rotate, Some(true));

        let task = Task {
            id: 9,
            llm_profile_ids: vec![5, 6],
            active_llm_profile_id: Some(6),
            llm_rotate: true,
            llm_failover_state: "ready".into(),
            ..Default::default()
        };
        let ev = Activity {
            id: 77,
            worker: "system".into(),
            kind: "llm_switch".into(),
            summary: "user manually switched the task LLM".into(),
            ..Default::default()
        };
        let payload = task_llm_update_payload(&task, 2, Some(&ev));
        assert_eq!(payload["id"], json!(9));
        assert_eq!(payload["active_llm_profile_id"], json!(6));
        assert_eq!(payload["llm_rotate"], json!(true));
        assert_eq!(payload["reopened_intents"], json!(2));
        assert_eq!(payload["switch_event"]["seq"], json!(77));
        assert_eq!(payload["switch_event"]["kind"], json!("llm_switch"));
    }

    #[test]
    fn worker_message_and_rerun_payloads_match_frontend_contracts() {
        let msg: WorkerMessageBody = serde_json::from_value(json!({
            "message": "focus on auth headers",
            "request_id": "req-123"
        }))
        .unwrap();
        assert_eq!(resolve_worker_request_id(&msg.request_id), "req-123");
        assert!(!resolve_worker_request_id("  ").is_empty());

        let msg_resp = worker_message_response_payload(10, 44, "req-123");
        assert_eq!(msg_resp["ok"], json!(true));
        assert_eq!(msg_resp["accepted"], json!(true));
        assert_eq!(msg_resp["state"], json!("running"));
        assert_eq!(msg_resp["id"], json!(44));
        assert_eq!(msg_resp["request_id"], json!("req-123"));

        let rerun_one = rerun_intent_payload(10, 44, 1);
        assert_eq!(rerun_one["ok"], json!(true));
        assert_eq!(rerun_one["id"], json!("10"));
        assert_eq!(rerun_one["reopened"], json!(1));

        let rerun_all = rerun_blocked_payload(10, 3);
        assert_eq!(rerun_all["ok"], json!(true));
        assert_eq!(rerun_all["id"], json!("10"));
        assert_eq!(rerun_all["reopened"], json!(3));
    }
}
