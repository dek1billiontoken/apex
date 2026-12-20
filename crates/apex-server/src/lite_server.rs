//! Embedded Lite Mode HTTP server (`APEX_MODE=lite` / `apex --lite`).
//!
//! Serves core task, scope, finding, live SSE event stream, Red↔Blue ingest,
//! and multi-format export APIs directly over [`apex_db::sqlite::SqliteDB`]
//! without requiring an external PostgreSQL server.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::stream::{self, Stream, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::{broadcast, Mutex};

use apex_agent::reddog_ingest::{build_import_plan, parse_reddog_input, ReddogImportOptions};
use apex_db::sqlite::{LiteFinding, SqliteDB};
use apex_support::db::DBFinding;

use crate::error::{ok_json, ApiError, ApiResult};
use crate::handlers::bridge::{ReddogImportQuery, MAX_REDDOG_IMPORT_BYTES};

const ALLOWED_LITE_STATUSES: &[&str] = &[
    "pending",
    "running",
    "done",
    "completed",
    "failed",
    "stopped",
    "cancelled",
];

#[derive(Clone)]
pub struct LiteServerState {
    pub db: SqliteDB,
    pub sqlite_path: String,
    pub sandbox_backend: String,
    pub events: broadcast::Sender<Value>,
    pub active_runs: Arc<Mutex<HashSet<i64>>>,
    pub queued_reddog_targets: Arc<Mutex<HashMap<i64, Vec<String>>>>,
}

impl LiteServerState {
    pub fn new(db: SqliteDB, sqlite_path: impl Into<String>, sandbox_backend: impl Into<String>) -> Self {
        let (events, _) = broadcast::channel(256);
        Self {
            db,
            sqlite_path: sqlite_path.into(),
            sandbox_backend: sandbox_backend.into(),
            events,
            active_runs: Arc::new(Mutex::new(HashSet::new())),
            queued_reddog_targets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub(crate) fn publish(&self, event: Value) {
        let _ = self.events.send(event);
    }
}

/// Builds the Embedded Lite Mode Axum router backed solely by SQLite.
pub fn build_router(state: Arc<LiteServerState>) -> Router {
    Router::new()
        .route("/api/ready", get(lite_ready))
        .route("/api/health", get(lite_ready))
        .route("/api/tasks", get(list_tasks).post(create_task))
        .route("/api/tasks/{id}", get(get_task))
        .route("/api/tasks/{id}/status", post(update_task_status))
        .route("/api/tasks/{id}/run", post(start_lite_run))
        .route("/api/tasks/{id}/scope", get(list_scopes).post(add_scope))
        .route("/api/tasks/{id}/findings", get(list_task_findings).post(create_finding))
        .route("/api/tasks/{id}/events", get(stream_task_events))
        .route("/api/tasks/{id}/import/reddog", post(import_reddog))
        .route("/api/exploration/findings", get(list_all_findings))
        .route("/api/exploration/findings/export", get(export_findings))
        .with_state(state)
}

async fn lite_ready(State(st): State<Arc<LiteServerState>>) -> Response {
    match st.db.health_check() {
        Ok(true) => (
            StatusCode::OK,
            Json(json!({
                "ok": true,
                "mode": "lite",
                "db": "sqlite",
                "sqlite_path": st.sqlite_path,
                "sandbox_backend": st.sandbox_backend,
            })),
        )
            .into_response(),
        Ok(false) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ok": false,
                "mode": "lite",
                "db": "sqlite",
                "error": "sqlite health probe returned false",
            })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({
                "ok": false,
                "mode": "lite",
                "db": "sqlite",
                "error": e.to_string(),
            })),
        )
            .into_response(),
    }
}

async fn list_tasks(State(st): State<Arc<LiteServerState>>) -> ApiResult<Json<Value>> {
    let tasks = st
        .db
        .list_tasks()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "tasks": tasks }))
}

#[derive(Debug, Default, Deserialize)]
struct CreateTaskRequest {
    #[serde(default)]
    name: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    goal: String,
}

async fn create_task(
    State(st): State<Arc<LiteServerState>>,
    Json(req): Json<CreateTaskRequest>,
) -> ApiResult<Json<Value>> {
    let name = if !req.name.trim().is_empty() {
        req.name.trim().to_string()
    } else if !req.description.trim().is_empty() {
        req.description.trim().to_string()
    } else {
        "Lite Task".to_string()
    };
    let goal = if !req.goal.trim().is_empty() {
        req.goal.trim().to_string()
    } else {
        req.description.trim().to_string()
    };
    let task = st
        .db
        .create_task(&name, &goal)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    st.publish(json!({
        "type": "status",
        "task_id": task.id,
        "state": task.status,
        "ts": chrono::Utc::now().to_rfc3339(),
    }));
    ok_json(json!({
        "id": task.id,
        "status": task.status,
        "task": task,
    }))
}

async fn get_task(
    State(st): State<Arc<LiteServerState>>,
    Path(task_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if task_id <= 0 {
        return Err(ApiError::bad_request("invalid task id"));
    }
    let Some(task) = st
        .db
        .get_task(task_id)
        .map_err(|e| ApiError::internal(e.to_string()))?
    else {
        return Err(ApiError::not_found(format!("task {task_id} not found")));
    };
    ok_json(json!({
        "id": task.id,
        "name": task.name,
        "goal": task.goal,
        "status": task.status,
        "task": task,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct UpdateStatusRequest {
    #[serde(default)]
    status: String,
    #[serde(default)]
    detail: Option<String>,
}

async fn update_task_status(
    State(st): State<Arc<LiteServerState>>,
    Path(task_id): Path<i64>,
    Json(req): Json<UpdateStatusRequest>,
) -> ApiResult<Json<Value>> {
    if task_id <= 0 {
        return Err(ApiError::bad_request("invalid task id"));
    }
    let status = req.status.trim().to_ascii_lowercase();
    if !ALLOWED_LITE_STATUSES.contains(&status.as_str()) {
        return Err(ApiError::bad_request(format!(
            "unsupported status {:?}; expected one of: {}",
            status,
            ALLOWED_LITE_STATUSES.join(", ")
        )));
    }
    let updated = st
        .db
        .update_task_status(task_id, &status)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if !updated {
        return Err(ApiError::not_found(format!("task {task_id} not found")));
    }
    st.publish(json!({
        "type": "status",
        "task_id": task_id,
        "state": status,
        "detail": req.detail,
        "ts": chrono::Utc::now().to_rfc3339(),
    }));
    ok_json(json!({
        "id": task_id,
        "status": status,
    }))
}


async fn start_lite_run(
    State(st): State<Arc<LiteServerState>>,
    Path(task_id): Path<i64>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if task_id <= 0 {
        return Err(ApiError::bad_request("invalid task id"));
    }
    let exists = st
        .db
        .get_task(task_id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .is_some();
    if !exists {
        return Err(ApiError::not_found(format!("task {task_id} not found")));
    }
    let inserted = st.active_runs.lock().await.insert(task_id);
    if !inserted {
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "task_id": task_id,
                "state": "running",
                "started": false,
                "detail": "lite runner already active for this task",
            })),
        ));
    }
    let runner_st = st.clone();
    tokio::spawn(async move {
        crate::lite_runner::run_lite_task(runner_st.clone(), task_id).await;
        runner_st.active_runs.lock().await.remove(&task_id);
    });
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "task_id": task_id,
            "state": "running",
            "started": true,
        })),
    ))
}

async fn list_scopes(
    State(st): State<Arc<LiteServerState>>,
    Path(task_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if task_id <= 0 {
        return Err(ApiError::bad_request("invalid task id"));
    }
    let scopes = st
        .db
        .list_scopes(task_id)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({
        "task_id": task_id,
        "scopes": scopes,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct AddScopeRequest {
    #[serde(default)]
    kind: String,
    #[serde(default)]
    value: String,
    #[serde(default)]
    note: String,
}

async fn add_scope(
    State(st): State<Arc<LiteServerState>>,
    Path(task_id): Path<i64>,
    Json(req): Json<AddScopeRequest>,
) -> ApiResult<Json<Value>> {
    if task_id <= 0 {
        return Err(ApiError::bad_request("invalid task id"));
    }
    let value = req.value.trim();
    if value.is_empty() {
        return Err(ApiError::bad_request("scope value is required"));
    }
    if st
        .db
        .get_task(task_id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .is_none()
    {
        return Err(ApiError::not_found(format!("task {task_id} not found")));
    }
    let kind = if req.kind.trim().is_empty() {
        "url".to_string()
    } else {
        req.kind.trim().to_string()
    };
    let id = st
        .db
        .add_scope(task_id, &kind, value, req.note.trim())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    st.publish(json!({
        "type": "scope_added",
        "task_id": task_id,
        "scope_id": id,
        "kind": kind,
        "value": value,
        "ts": chrono::Utc::now().to_rfc3339(),
    }));
    ok_json(json!({
        "id": id,
        "task_id": task_id,
        "kind": kind,
        "value": value,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct CreateFindingRequest {
    #[serde(default)]
    name: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    verification_status: String,
    #[serde(default)]
    summary: String,
}

async fn list_task_findings(
    State(st): State<Arc<LiteServerState>>,
    Path(task_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if task_id <= 0 {
        return Err(ApiError::bad_request("invalid task id"));
    }
    let findings = st
        .db
        .list_findings(task_id)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({
        "task_id": task_id,
        "findings": findings,
    }))
}

async fn create_finding(
    State(st): State<Arc<LiteServerState>>,
    Path(task_id): Path<i64>,
    Json(req): Json<CreateFindingRequest>,
) -> ApiResult<Json<Value>> {
    if task_id <= 0 {
        return Err(ApiError::bad_request("invalid task id"));
    }
    let name = req.name.trim();
    if name.is_empty() {
        return Err(ApiError::bad_request("finding name is required"));
    }
    if st
        .db
        .get_task(task_id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .is_none()
    {
        return Err(ApiError::not_found(format!("task {task_id} not found")));
    }
    let severity = if req.severity.trim().is_empty() {
        "info".to_string()
    } else {
        req.severity.trim().to_ascii_lowercase()
    };
    let verification_status = if req.verification_status.trim().is_empty() {
        "unverified".to_string()
    } else {
        req.verification_status.trim().to_ascii_lowercase()
    };
    let finding = st
        .db
        .insert_finding(task_id, name, &severity, &verification_status, req.summary.trim())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    st.publish(json!({
        "type": "finding",
        "task_id": task_id,
        "id": finding.id,
        "name": finding.name,
        "severity": finding.severity,
        "verification_status": finding.verification_status,
        "ts": chrono::Utc::now().to_rfc3339(),
    }));
    ok_json(json!({ "finding": finding }))
}

async fn stream_task_events(
    State(st): State<Arc<LiteServerState>>,
    Path(task_id): Path<i64>,
) -> ApiResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    if task_id <= 0 {
        return Err(ApiError::bad_request("invalid task id"));
    }
    let Some(task) = st
        .db
        .get_task(task_id)
        .map_err(|e| ApiError::internal(e.to_string()))?
    else {
        return Err(ApiError::not_found(format!("task {task_id} not found")));
    };
    let findings_count = st
        .db
        .list_findings(task_id)
        .map(|f| f.len())
        .unwrap_or(0);
    let snapshot_json = serde_json::to_string(&json!({
        "type": "snapshot",
        "task_id": task.id,
        "state": task.status,
        "findings_count": findings_count,
        "ts": chrono::Utc::now().to_rfc3339(),
    }))
    .unwrap_or_else(|_| "{}".to_string());

    let rx = st.events.subscribe();
    let initial = stream::once(async move {
        Ok::<Event, Infallible>(Event::default().event("snapshot").data(snapshot_json))
    });
    let live = stream::unfold(rx, move |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(ev) => {
                    if ev.get("task_id").and_then(Value::as_i64) == Some(task_id) {
                        let kind = ev
                            .get("type")
                            .and_then(Value::as_str)
                            .unwrap_or("event")
                            .to_string();
                        let data = serde_json::to_string(&ev).unwrap_or_else(|_| "{}".to_string());
                        return Some((
                            Ok::<Event, Infallible>(Event::default().event(kind).data(data)),
                            rx,
                        ));
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    Ok(Sse::new(initial.chain(live)).keep_alive(KeepAlive::default()))
}

#[derive(Debug, Default, Deserialize)]
struct FindingsQuery {
    #[serde(default)]
    task_id: Option<i64>,
    #[serde(default)]
    task: Option<i64>,
}

impl FindingsQuery {
    fn resolved_task_id(&self) -> Option<i64> {
        self.task_id.or(self.task).filter(|&id| id > 0)
    }
}

async fn list_all_findings(
    State(st): State<Arc<LiteServerState>>,
    Query(q): Query<FindingsQuery>,
) -> ApiResult<Json<Value>> {
    let findings = match q.resolved_task_id() {
        Some(tid) => st.db.list_findings(tid),
        None => st.db.list_all_findings(),
    }
    .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "findings": findings }))
}

async fn import_reddog(
    State(st): State<Arc<LiteServerState>>,
    Path(task_id): Path<i64>,
    Query(q): Query<ReddogImportQuery>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    if task_id <= 0 {
        return Err(ApiError::bad_request("invalid task id"));
    }
    if body.is_empty() {
        return Err(ApiError::bad_request("empty reddog report body"));
    }
    if body.len() > MAX_REDDOG_IMPORT_BYTES {
        return Err(ApiError::bad_request(format!(
            "reddog report exceeds {} bytes limit",
            MAX_REDDOG_IMPORT_BYTES
        )));
    }
    let raw = std::str::from_utf8(&body)
        .map_err(|_| ApiError::bad_request("reddog report must be valid UTF-8"))?;

    let findings = parse_reddog_input(raw).map_err(ApiError::bad_request)?;
    let opts = ReddogImportOptions {
        include_suppressed: q.include_suppressed,
        include_baseline: q.include_baseline,
        create_intents: q.create_intents.unwrap_or(true),
        min_severity: q.min_severity.unwrap_or_else(|| "low".to_string()),
    };
    let plan = build_import_plan(&findings, &opts);
    let mut persisted_findings = 0usize;
    let mut queued_urls = Vec::new();
    for target in &plan.targets {
        let cve_suffix = if target.cve.is_empty() {
            String::new()
        } else {
            format!(" [{}]", target.cve.join(", "))
        };
        let summary = format!(
            "Imported from reddog ({}): {} ({}){}",
            target.scanner, target.normalized_location, target.location_kind, cve_suffix
        );
        if st
            .db
            .insert_finding(
                task_id,
                &target.title,
                &target.severity,
                "unverified",
                &summary,
            )
            .is_ok()
        {
            persisted_findings += 1;
        }
        if target.location_kind == "network" && !target.normalized_location.is_empty() {
            queued_urls.push(target.normalized_location.clone());
        }
    }
    if !queued_urls.is_empty() {
        st.queued_reddog_targets
            .lock()
            .await
            .entry(task_id)
            .or_default()
            .extend(queued_urls.clone());
    }
    st.publish(json!({
        "type": "reddog_imported",
        "task_id": task_id,
        "findings_imported": findings.len(),
        "persisted_findings": persisted_findings,
        "queued_network_targets": queued_urls.len(),
        "ts": chrono::Utc::now().to_rfc3339(),
    }));

    ok_json(json!({
        "task_id": task_id,
        "persisted_findings": persisted_findings,
        "queued_network_targets": queued_urls.len(),
        "plan": plan,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct ExportQuery {
    #[serde(default)]
    format: String,
    #[serde(default)]
    task_id: Option<i64>,
    #[serde(default)]
    task: Option<i64>,
}

impl ExportQuery {
    fn resolved_task_id(&self) -> Option<i64> {
        self.task_id.or(self.task).filter(|&id| id > 0)
    }
}

fn lite_to_db_finding(f: &LiteFinding, now: chrono::DateTime<chrono::Utc>) -> DBFinding {
    DBFinding {
        id: f.id,
        name: f.name.clone(),
        vuln_class: String::new(),
        severity: f.severity.clone(),
        status: "open".to_string(),
        report_state: "ready".to_string(),
        task_description: format!("Lite task #{}", f.task_id),
        summary: f.name.clone(),
        evidence: String::new(),
        report: String::new(),
        poe_level: if f.verification_status == "verified" { 3 } else { 1 },
        verification_status: f.verification_status.clone(),
        verification_note: String::new(),
        confidence_rationale: String::new(),
        counterevidence: String::new(),
        traffic_count: 0,
        evidence_version: 1,
        report_evidence_version: 1,
        traffic_bindings: Vec::new(),
        created_at: now,
    }
}

fn download_response(content_type: &str, filename: &str, body: Vec<u8>) -> ApiResult<Response> {
    let mut res = Response::new(axum::body::Body::from(body));
    let headers = res.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type).map_err(|e| ApiError::internal(e.to_string()))?,
    );
    headers.insert(
        header::CONTENT_DISPOSITION,
        HeaderValue::from_str(&format!("attachment; filename=\"{filename}\""))
            .map_err(|e| ApiError::internal(e.to_string()))?,
    );
    Ok(res)
}

async fn export_findings(
    State(st): State<Arc<LiteServerState>>,
    Query(q): Query<ExportQuery>,
) -> ApiResult<Response> {
    let lite_rows = match q.resolved_task_id() {
        Some(tid) => st.db.list_findings(tid),
        None => st.db.list_all_findings(),
    }
    .map_err(|e| ApiError::internal(e.to_string()))?;

    let now = chrono::Utc::now();
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    let rows: Vec<DBFinding> = lite_rows
        .iter()
        .map(|f| lite_to_db_finding(f, now))
        .collect();

    let fmt = q.format.trim().to_ascii_lowercase();
    let format = if fmt.is_empty() { "json" } else { fmt.as_str() };

    match format {
        "json" => {
            let mut body = serde_json::to_vec_pretty(&json!({ "findings": lite_rows }))
                .map_err(|e| ApiError::internal(e.to_string()))?;
            body.push(b'\n');
            download_response(
                "application/json; charset=utf-8",
                &format!("findings-{stamp}.json"),
                body,
            )
        }
        "md-single" => download_response(
            "text/markdown; charset=utf-8",
            &format!("findings-{stamp}.md"),
            apex_report::findings_markdown(&rows, now).into_bytes(),
        ),
        "csv" => download_response(
            "text/csv; charset=utf-8",
            &format!("findings-{stamp}.csv"),
            apex_report::findings_csv(&rows),
        ),
        "sarif" => download_response(
            "application/sarif+json; charset=utf-8",
            &format!("findings-{stamp}.sarif.json"),
            apex_report::findings_sarif(&rows, now),
        ),
        "sarif-evidence" => download_response(
            "application/sarif+json; charset=utf-8",
            &format!("findings-evidence-{stamp}.sarif.json"),
            apex_report::evidence_sarif::findings_sarif_auto_evidence(&rows, now),
        ),
        "redguard-json" => {
            let report = apex_report::redguard_bundle::build_redguard_report(
                &rows,
                &HashMap::new(),
                now,
            );
            let bytes = apex_report::redguard_bundle::encode_redguard_report(&report)
                .map_err(|e| ApiError::internal(e.to_string()))?;
            download_response(
                "application/json; charset=utf-8",
                &format!("redguard-findings-{stamp}.json"),
                bytes,
            )
        }
        "defectdojo" => {
            let items = apex_report::defectdojo::build_defectdojo_findings(&rows);
            let mut body = serde_json::to_vec_pretty(&json!({ "findings": items }))
                .map_err(|e| ApiError::internal(e.to_string()))?;
            body.push(b'\n');
            download_response(
                "application/json; charset=utf-8",
                &format!("defectdojo-findings-{stamp}.json"),
                body,
            )
        }
        "jira" => {
            let cfg = apex_report::jira::JiraExportConfig::default();
            let issues: Vec<Value> = rows
                .iter()
                .map(|f| apex_report::jira::build_jira_issue_payload(f, &cfg, &[]))
                .collect();
            let mut body = serde_json::to_vec_pretty(&issues)
                .map_err(|e| ApiError::internal(e.to_string()))?;
            body.push(b'\n');
            download_response(
                "application/json; charset=utf-8",
                &format!("jira-issues-{stamp}.json"),
                body,
            )
        }
        other => Err(ApiError::bad_request(format!(
            "unsupported export format: {other}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    fn test_app() -> (Router, Arc<LiteServerState>) {
        let db = SqliteDB::open_in_memory().expect("in-memory sqlite");
        let state = Arc::new(LiteServerState::new(db, ":memory:", "bwrap"));
        (build_router(state.clone()), state)
    }

    async fn json_body(res: Response) -> Value {
        let bytes = res.into_body().collect().await.expect("collect").to_bytes();
        serde_json::from_slice(&bytes).expect("valid json")
    }

    #[tokio::test]
    async fn lite_ready_returns_sqlite_mode() {
        let (app, _) = test_app();
        let res = app
            .oneshot(Request::builder().uri("/api/ready").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        assert_eq!(body["ok"], true);
        assert_eq!(body["mode"], "lite");
        assert_eq!(body["db"], "sqlite");
        assert_eq!(body["sandbox_backend"], "bwrap");
    }

    #[tokio::test]
    async fn lite_tasks_scope_status_findings_and_exports_roundtrip() {
        let (app, _) = test_app();

        // 1. Create task
        let create_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tasks")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"Lite Audit","goal":"Verify auth"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(create_res.status(), StatusCode::OK);
        let created = json_body(create_res).await;
        let task_id = created["id"].as_i64().unwrap();
        assert!(task_id > 0);

        // 2. Add and list scope
        let scope_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/tasks/{task_id}/scope"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"kind":"url","value":"http://127.0.0.1:8080"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(scope_res.status(), StatusCode::OK);

        let list_scope_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/tasks/{task_id}/scope"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(list_scope_res.status(), StatusCode::OK);
        let scopes_body = json_body(list_scope_res).await;
        assert_eq!(scopes_body["scopes"].as_array().unwrap().len(), 1);

        // 3. Insert finding
        let finding_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/tasks/{task_id}/findings"))
                    .header("content-type", "application/json")
                    .body(Body::from(
                        r#"{"name":"SQL Injection in /api/login","severity":"high","verification_status":"verified"}"#,
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(finding_res.status(), StatusCode::OK);

        // 4. Query findings using ?task= (apex run compatibility)
        let query_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/exploration/findings?task={task_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(query_res.status(), StatusCode::OK);
        let qbody = json_body(query_res).await;
        assert_eq!(qbody["findings"].as_array().unwrap().len(), 1);

        // 5. Update status and verify top-level status in GET /api/tasks/{id}
        let st_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/tasks/{task_id}/status"))
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"status":"completed"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(st_res.status(), StatusCode::OK);

        let get_res = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/api/tasks/{task_id}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(get_res.status(), StatusCode::OK);
        let task_body = json_body(get_res).await;
        assert_eq!(task_body["status"], "completed");
        assert_eq!(task_body["task"]["status"], "completed");

        // 6. Export sarif-evidence, defectdojo, jira, redguard-json
        for fmt in ["sarif-evidence", "defectdojo", "jira", "redguard-json", "csv", "json"] {
            let exp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/exploration/findings/export?format={fmt}&task={task_id}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(exp.status(), StatusCode::OK, "export format {fmt} failed");
        }
    }

    #[tokio::test]
    async fn lite_sse_events_emits_initial_snapshot() {
        let (app, st) = test_app();
        let task = st.db.create_task("SSE Task", "Stream live events").unwrap();

        let res = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/tasks/{}/events", task.id))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let ct = res
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.starts_with("text/event-stream"), "unexpected content-type: {ct}");

        let mut body = res.into_body();
        let first_frame = body
            .frame()
            .await
            .expect("first sse frame")
            .expect("frame ok")
            .into_data()
            .expect("data frame");
        let text = String::from_utf8_lossy(&first_frame);
        assert!(text.contains("event: snapshot"), "missing snapshot event: {text}");
        assert!(text.contains("\"findings_count\":0"), "missing findings_count: {text}");
    }

    #[tokio::test]
    async fn lite_import_reddog_returns_prioritized_plan() {
        let (app, _) = test_app();
        let payload = r#"{
            "findings": [
                {
                    "rule_id": "RD-SQLI-001",
                    "title": "SQL Injection in login",
                    "severity": "critical",
                    "file": "src/auth.rs",
                    "line": 42,
                    "message": "Unsanitized user input in query"
                }
            ]
        }"#;
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tasks/1/import/reddog")
                    .header("content-type", "application/json")
                    .body(Body::from(payload))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let body = json_body(res).await;
        assert_eq!(body["task_id"], 1);
        assert!(body["plan"].is_object());
    }

    #[tokio::test]
    async fn lite_run_endpoint_starts_runner_and_returns_202() {
        let (app, _) = test_app();
        let res = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/tasks")
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"name":"lite-run-test","goal":"audit"}"#))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let created = json_body(res).await;
        let task_id = created["id"].as_i64().unwrap();

        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/api/tasks/{task_id}/run"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let body = json_body(res).await;
        assert_eq!(body["task_id"], task_id);
        assert_eq!(body["started"], true);
    }
}
