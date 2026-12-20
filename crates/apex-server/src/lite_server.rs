//! Embedded Lite Mode HTTP server (`APEX_MODE=lite` / `apex --lite`).
//!
//! Serves core task, scope, finding, Red↔Blue ingest, and multi-format export
//! APIs directly over [`apex_db::sqlite::SqliteDB`] without requiring an
//! external PostgreSQL server.

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

use apex_agent::reddog_ingest::{build_import_plan, parse_reddog_input, ReddogImportOptions};
use apex_db::sqlite::{LiteFinding, SqliteDB};
use apex_support::db::DBFinding;

use crate::error::{ok_json, ApiError, ApiResult};
use crate::handlers::bridge::{ReddogImportQuery, MAX_REDDOG_IMPORT_BYTES};

#[derive(Clone)]
pub struct LiteServerState {
    pub db: SqliteDB,
    pub sqlite_path: String,
    pub sandbox_backend: String,
}

impl LiteServerState {
    pub fn new(db: SqliteDB, sqlite_path: impl Into<String>, sandbox_backend: impl Into<String>) -> Self {
        Self {
            db,
            sqlite_path: sqlite_path.into(),
            sandbox_backend: sandbox_backend.into(),
        }
    }
}

/// Builds the Embedded Lite Mode Axum router backed solely by SQLite.
pub fn build_router(state: Arc<LiteServerState>) -> Router {
    Router::new()
        .route("/api/ready", get(lite_ready))
        .route("/api/health", get(lite_ready))
        .route("/api/tasks", get(list_tasks).post(create_task))
        .route("/api/tasks/{id}", get(get_task))
        .route("/api/tasks/{id}/scope", post(add_scope))
        .route("/api/tasks/{id}/findings", get(list_task_findings).post(create_finding))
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
    ok_json(json!({
        "id": task.id,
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
    ok_json(json!({ "task": task }))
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
    ok_json(json!({ "finding": finding }))
}

#[derive(Debug, Default, Deserialize)]
struct FindingsQuery {
    #[serde(default)]
    task_id: Option<i64>,
}

async fn list_all_findings(
    State(st): State<Arc<LiteServerState>>,
    Query(q): Query<FindingsQuery>,
) -> ApiResult<Json<Value>> {
    let findings = match q.task_id {
        Some(tid) if tid > 0 => st.db.list_findings(tid),
        _ => st.db.list_all_findings(),
    }
    .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "findings": findings }))
}

async fn import_reddog(
    State(_st): State<Arc<LiteServerState>>,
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

    ok_json(json!({
        "task_id": task_id,
        "plan": plan,
    }))
}

#[derive(Debug, Default, Deserialize)]
struct ExportQuery {
    #[serde(default)]
    format: String,
    #[serde(default)]
    task_id: Option<i64>,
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
    let lite_rows = match q.task_id {
        Some(tid) if tid > 0 => st.db.list_findings(tid),
        _ => st.db.list_all_findings(),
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

    fn test_app() -> Router {
        let db = SqliteDB::open_in_memory().expect("in-memory sqlite");
        let state = Arc::new(LiteServerState::new(db, ":memory:", "bwrap"));
        build_router(state)
    }

    async fn json_body(res: Response) -> Value {
        let bytes = res.into_body().collect().await.expect("collect").to_bytes();
        serde_json::from_slice(&bytes).expect("valid json")
    }

    #[tokio::test]
    async fn lite_ready_returns_sqlite_mode() {
        let app = test_app();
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
    async fn lite_tasks_scope_findings_and_exports_roundtrip() {
        let app = test_app();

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

        // 2. Add scope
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

        // 4. Export sarif-evidence, defectdojo, jira, redguard-json
        for fmt in ["sarif-evidence", "defectdojo", "jira", "redguard-json", "csv", "json"] {
            let exp = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(format!("/api/exploration/findings/export?format={fmt}&task_id={task_id}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(exp.status(), StatusCode::OK, "export format {fmt} failed");
        }
    }

    #[tokio::test]
    async fn lite_import_reddog_returns_prioritized_plan() {
        let app = test_app();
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
}
