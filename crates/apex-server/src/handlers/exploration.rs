use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::Response;
use axum::Json;
use futures::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::Arc;

use crate::broadcast::sse_broadcast_stream;
use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::Server;

#[derive(Deserialize, Default)]
pub struct TaskQuery {
    #[serde(default)]
    pub task: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
    #[serde(default)]
    pub page: Option<i64>,
    #[serde(default)]
    pub page_size: Option<i64>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub company: Option<String>,
    #[serde(default)]
    pub days: Option<i32>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub before_id: Option<i64>,
}

impl TaskQuery {
    fn to_finding_filter(&self) -> apex_db::findings::FindingFilter {
        let mut f = apex_db::findings::FindingFilter::default();
        f.severity = self.severity.clone().unwrap_or_default();
        f.status = self.status.clone().unwrap_or_default();
        f.company = self.company.clone().unwrap_or_default();
        f.task_id = self.task.map(|t| t.to_string()).unwrap_or_default();
        f.query = self.q.clone().unwrap_or_default();
        f
    }
}

async fn resolve_exp_id(srv: &Server, task_id: Option<i64>) -> ApiResult<i64> {
    let tid = task_id.or_else(|| srv.engine.active_task_id());
    if let Some(tid) = tid {
        let task = srv
            .db()
            .get_task(tid)
            .await?
            .ok_or_else(|| ApiError::not_found("task not found"))?;
        return Ok(task.exploration_id);
    }
    let tasks = srv.db().list_tasks().await?;
    Ok(tasks.first().map(|t| t.exploration_id).unwrap_or(0))
}

pub async fn frontier(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return ok_json(json!([]));
    }
    let nodes = srv
        .db()
        .exploration(exp_id)
        .frontier(q.limit.unwrap_or(100))
        .await?;
    ok_json(nodes)
}

pub async fn findings(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let list = srv
        .db()
        .list_findings_filtered(q.to_finding_filter(), q.limit.unwrap_or(200))
        .await?;
    ok_json(list)
}

pub async fn finding_groups(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let (groups, total, page_size) = srv
        .db()
        .list_finding_groups(
            q.to_finding_filter(),
            q.page.unwrap_or(1),
            q.page_size.unwrap_or(20),
        )
        .await?;
    ok_json(json!({ "groups": groups, "total": total, "page_size": page_size }))
}

pub async fn finding_asset_tree(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let list = srv
        .db()
        .list_findings_filtered(q.to_finding_filter(), 500)
        .await?;
    ok_json(json!({ "items": list }))
}

pub async fn finding_stats(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let stats = if let Some(c) = q.company.as_deref().filter(|s| !s.is_empty()) {
        srv.db().finding_stats_for_company(c).await?
    } else {
        srv.db().finding_stats().await?
    };
    ok_json(stats)
}

pub async fn findings_export(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Response> {
    let rows = srv
        .db()
        .list_findings_for_export(q.to_finding_filter(), &[])
        .await?;
    let fmt = q.format.as_deref().unwrap_or("markdown");
    let export_rows: Vec<apex_support::db::DBFinding> = rows
        .iter()
        .map(|f| apex_support::db::DBFinding {
            id: f.id,
            vuln_class: f.vuln_class.clone(),
            name: f.name.clone(),
            severity: f.severity.clone(),
            summary: f.summary.clone(),
            evidence: f.evidence.clone(),
            status: f.status.clone(),
            report_state: f.report_state.clone(),
            report: f.report.clone(),
            created_at: f.created_at,
            task_description: f.task_description.clone(),
            ..Default::default()
        })
        .collect();
    if fmt.eq_ignore_ascii_case("csv") {
        let csv = apex_report::findings_csv(&export_rows);
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/csv; charset=utf-8")
            .header(
                header::CONTENT_DISPOSITION,
                "attachment; filename=\"findings.csv\"",
            )
            .body(axum::body::Body::from(csv))
            .unwrap());
    }
    let md = apex_report::findings_markdown(&export_rows, chrono::Utc::now());
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "text/markdown; charset=utf-8")
        .header(
            header::CONTENT_DISPOSITION,
            "attachment; filename=\"findings.md\"",
        )
        .body(axum::body::Body::from(md))
        .unwrap())
}

pub async fn get_finding(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let f = srv
        .db()
        .get_finding(id)
        .await?
        .ok_or_else(|| ApiError::not_found("finding not found"))?;
    ok_json(f)
}

pub async fn finding_lineage(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let f = srv
        .db()
        .get_finding(id)
        .await?
        .ok_or_else(|| ApiError::not_found("finding not found"))?;
    let exp_id = match f.task_id {
        Some(tid) => srv
            .db()
            .get_task(tid)
            .await?
            .map(|t| t.exploration_id)
            .unwrap_or(0),
        None => 0,
    };
    let node_id = f.node_id.unwrap_or(0);
    if exp_id == 0 || node_id == 0 {
        return ok_json(json!({ "nodes": [], "edges": [] }));
    }
    let (nodes, edges) = srv
        .db()
        .exploration(exp_id)
        .finding_lineage(node_id)
        .await?;
    ok_json(json!({ "nodes": nodes, "edges": edges }))
}

#[derive(Deserialize)]
pub struct DeepenBody {
    #[serde(default)]
    pub goal: String,
}

pub async fn deepen_finding(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<DeepenBody>,
) -> ApiResult<Json<Value>> {
    let f = srv
        .db()
        .get_finding(id)
        .await?
        .ok_or_else(|| ApiError::not_found("finding not found"))?;
    let goal = if body.goal.trim().is_empty() {
        format!("Deepen and verify finding #{}: {}", f.id, f.name)
    } else {
        body.goal
    };
    let task_id = f.task_id.ok_or_else(|| ApiError::bad_request("finding has no task"))?;
    let node_id = f.node_id.ok_or_else(|| ApiError::bad_request("finding has no node"))?;
    let task = srv
        .db()
        .get_task(task_id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    let (intent_id, _) = srv
        .db()
        .exploration(task.exploration_id)
        .add_finding_follow_up_intent(f.id, node_id, &goal, Default::default())
        .await?;
    ok_json(json!({ "ok": true, "intent_id": intent_id }))
}

pub async fn list_finding_retests(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let list = srv.db().list_finding_retests(id).await?;
    ok_json(list)
}

pub async fn list_active_finding_retests(
    State(srv): State<Arc<Server>>,
) -> ApiResult<Json<Value>> {
    let list = srv.db().list_active_finding_retests().await?;
    ok_json(list)
}

#[derive(Deserialize, Default)]
pub struct StartRetestBody {
    #[serde(default)]
    pub note: String,
}

pub async fn start_finding_retest(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<StartRetestBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (retest, conv, reused) = srv.db().create_finding_retest(id, &body.note).await?;
    created_json(json!({ "retest": retest, "conversation": conv, "reused": reused }))
}

#[derive(Deserialize)]
pub struct PatchFindingBody {
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub vuln_class: Option<String>,
    #[serde(default)]
    pub report_state: Option<String>,
}

pub async fn patch_finding(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<PatchFindingBody>,
) -> ApiResult<Json<Value>> {
    if let Some(s) = body.status.as_deref() {
        srv.db().set_finding_status(id, s).await?;
    }
    if let Some(sev) = body.severity.as_deref() {
        srv.db().set_finding_severity(id, sev).await?;
    }
    if let Some(name) = body.name.as_deref() {
        srv.db().set_finding_name(id, name).await?;
    }
    if let Some(vc) = body.vuln_class.as_deref() {
        srv.db().set_finding_vuln_class(id, vc).await?;
    }
    if let Some(rs) = body.report_state.as_deref() {
        srv.db().set_finding_report_state(id, rs).await?;
    }
    let f = srv
        .db()
        .get_finding(id)
        .await?
        .ok_or_else(|| ApiError::not_found("finding not found"))?;
    ok_json(f)
}

#[derive(Deserialize)]
pub struct BulkFindingStatusBody {
    pub ids: Vec<i64>,
    pub status: String,
}

pub async fn bulk_patch_finding_status(
    State(srv): State<Arc<Server>>,
    Json(body): Json<BulkFindingStatusBody>,
) -> ApiResult<Json<Value>> {
    let mut updated = 0u64;
    for id in &body.ids {
        updated += srv.db().set_finding_status(*id, &body.status).await?;
    }
    ok_json(json!({ "updated": updated }))
}

#[derive(Deserialize)]
pub struct BulkFindingReportStateBody {
    pub ids: Vec<i64>,
    pub report_state: String,
}

pub async fn bulk_patch_finding_report_state(
    State(srv): State<Arc<Server>>,
    Json(body): Json<BulkFindingReportStateBody>,
) -> ApiResult<Json<Value>> {
    let updated = srv
        .db()
        .set_finding_report_states(&body.ids, &body.report_state)
        .await?;
    ok_json(json!({ "updated": updated }))
}

pub async fn delete_finding(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    if srv.db().delete_finding(id).await? == 0 {
        return Err(ApiError::not_found("finding not found"));
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn get_finding_traffic(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let ft = srv.db().get_finding_traffic(id).await?;
    ok_json(ft)
}

pub async fn bind_finding_traffic(
    State(_srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(_body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true, "finding_id": id }))
}

pub async fn edit_finding_traffic(
    State(srv): State<Arc<Server>>,
    Path((id, _binding_id)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    let ft = srv.db().get_finding_traffic(id).await?;
    ok_json(ft)
}

pub async fn reorder_finding_traffic(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let ft = srv.db().get_finding_traffic(id).await?;
    ok_json(ft)
}

pub async fn get_finding_traffic_detail(
    State(srv): State<Arc<Server>>,
    Path((id, binding_id)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    let ft = srv.db().get_finding_traffic(id).await?;
    let item = ft
        .bindings
        .into_iter()
        .find(|b| b.id == binding_id)
        .ok_or_else(|| ApiError::not_found("finding traffic binding not found"))?;
    ok_json(item)
}

pub async fn get_finding_traffic_body(
    State(_srv): State<Arc<Server>>,
    Path((_id, _binding_id)): Path<(i64, i64)>,
) -> ApiResult<Response> {
    Ok(Response::builder()
        .status(StatusCode::NOT_FOUND)
        .body(axum::body::Body::from("traffic body not available"))
        .unwrap())
}

pub async fn intents(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return ok_json(json!([]));
    }
    let items = srv
        .db()
        .exploration(exp_id)
        .list_by_kind("intent", q.limit.unwrap_or(200))
        .await?;
    ok_json(items)
}

pub async fn exploration_graph(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return ok_json(json!({ "nodes": [], "edges": [] }));
    }
    let exp = srv.db().exploration(exp_id);
    let nodes = exp.nodes(q.limit.unwrap_or(500)).await?;
    let edges = exp.edges(q.limit.unwrap_or(1000)).await?;
    ok_json(json!({ "nodes": nodes, "edges": edges }))
}

pub async fn exploration_nodes(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return ok_json(json!([]));
    }
    let nodes = srv
        .db()
        .exploration(exp_id)
        .nodes(q.limit.unwrap_or(200))
        .await?;
    ok_json(nodes)
}

pub async fn activity(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return ok_json(json!([]));
    }
    let (list, _max_id) = srv
        .db()
        .exploration(exp_id)
        .activity_list(None, 0, q.limit.unwrap_or(100))
        .await?;
    ok_json(list)
}

pub async fn activity_history(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return ok_json(json!([]));
    }
    let (list, _has_more) = srv
        .db()
        .exploration(exp_id)
        .activity_page(&Default::default(), q.before_id.unwrap_or(0), q.limit.unwrap_or(100))
        .await?;
    ok_json(list)
}

pub async fn stream_activity(
    State(srv): State<Arc<Server>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    Sse::new(sse_broadcast_stream(srv.broadcaster.subscribe_activity()))
        .keep_alive(KeepAlive::default())
}

pub async fn activity_detail(
    State(srv): State<Arc<Server>>,
    Path(seq): Path<i64>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    let detail = srv.db().exploration(exp_id).activity_detail(seq).await?;
    ok_json(json!({ "seq": seq, "detail": detail }))
}

pub async fn main_sessions(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return ok_json(json!([]));
    }
    let sessions = srv.db().exploration(exp_id).list_main_sessions().await?;
    ok_json(sessions)
}

pub async fn new_main_session(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return Err(ApiError::bad_request("no active task"));
    }
    let session = srv.db().exploration(exp_id).new_main_session().await?;
    created_json(session)
}

pub async fn token_stats(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return ok_json(json!({ "total": {}, "by_worker": [] }));
    }
    let exp = srv.db().exploration(exp_id);
    let total = exp.token_total().await?;
    let by_worker = exp.token_stats_by_worker().await?;
    ok_json(json!({ "total": total, "by_worker": by_worker }))
}

pub async fn token_daily_stats(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let rows = srv.db().token_daily_all(q.days.unwrap_or(30)).await?;
    ok_json(rows)
}

pub async fn conversation_tokens(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return ok_json(json!([]));
    }
    let rows = srv
        .db()
        .exploration(exp_id)
        .token_stats_by_session()
        .await?;
    ok_json(rows)
}

pub async fn pg_usage_stats(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let by_profile = srv.db().usage_by_profile().await?;
    let daily = srv.db().usage_daily(q.days.unwrap_or(30)).await?;
    ok_json(json!({ "by_profile": by_profile, "daily": daily }))
}

pub async fn get_audit(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(json!([]))
}

pub async fn gc(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let expired = srv.db().delete_expired_sessions().await?;
    ok_json(json!({ "expired_sessions_deleted": expired }))
}

pub async fn get_report(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Response> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    let input = apex_report::Input {
        title: format!("Exploration #{exp_id}"),
        generated_at: chrono::Utc::now(),
        ..Default::default()
    };
    let md = apex_report::markdown(&input);
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/markdown; charset=utf-8"),
        )
        .body(axum::body::Body::from(md))
        .unwrap())
}
