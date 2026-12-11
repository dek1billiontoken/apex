use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::Response;
use axum::Json;
use futures::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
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

#[derive(Deserialize, Default)]
pub struct FindingsExportQuery {
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub ids: Option<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub severity: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub report_state: Option<String>,
    #[serde(default)]
    pub verification_status: Option<String>,
    #[serde(default)]
    pub vulnclass: Option<String>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub asset_scope: Option<String>,
    #[serde(default)]
    pub company: Option<String>,
}

/// Go `normFilter`: the UI sends `all` for "no filter".
fn norm_filter(v: Option<&str>) -> String {
    match v {
        None | Some("all") => String::new(),
        Some(s) => s.to_string(),
    }
}

/// Go `findingFilterFromQuery`, the filter shared by the findings list and export.
fn finding_filter_from_export_query(q: &FindingsExportQuery) -> apex_db::findings::FindingFilter {
    let mut f = apex_db::findings::FindingFilter::default();
    f.severity = norm_filter(q.severity.as_deref());
    f.status = norm_filter(q.status.as_deref());
    f.report_state = norm_filter(q.report_state.as_deref());
    f.verification_status = norm_filter(q.verification_status.as_deref());
    f.vuln_class = norm_filter(q.vulnclass.as_deref());
    f.task_id = norm_filter(q.task_id.as_deref());
    f.query = q.q.clone().unwrap_or_default();
    f.sort = q.sort.clone().unwrap_or_default();
    f.asset_scope = q.asset_scope.as_deref().unwrap_or("").trim().to_string();
    f.company = q.company.as_deref().unwrap_or("").trim().to_string();
    f
}

/// Go `findingsExport` id list: comma-separated positive ids, at least one.
fn parse_export_ids(raw: &str) -> ApiResult<Vec<i64>> {
    let mut ids = Vec::new();
    for part in raw.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match part.parse::<i64>() {
            Ok(id) if id > 0 => ids.push(id),
            _ => return Err(ApiError::bad_request(format!("bad finding id: {part}"))),
        }
    }
    if ids.is_empty() {
        return Err(ApiError::bad_request("no findings selected"));
    }
    Ok(ids)
}

/// Go `setDownload`: an attachment response with the given type and name.
fn download_response(content_type: &str, filename: &str, body: Vec<u8>) -> ApiResult<Response> {
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, content_type)
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{filename}\""),
        )
        .body(axum::body::Body::from(body))
        .map_err(|e| ApiError::internal(e.to_string()))
}

/// The report helpers (`apex_report`) read the `apex_support` row type.
fn report_rows(fs: &[apex_db::findings::DBFinding]) -> Vec<apex_support::db::DBFinding> {
    fs.iter()
        .map(|f| apex_support::db::DBFinding {
            id: f.id,
            name: f.name.clone(),
            vuln_class: f.vuln_class.clone(),
            severity: f.severity.clone(),
            status: f.status.clone(),
            report_state: f.report_state.clone(),
            task_description: f.task_description.clone(),
            summary: f.summary.clone(),
            evidence: f.evidence.clone(),
            report: f.report.clone(),
            poe_level: f.poe_level,
            verification_status: f.verification_status.clone(),
            verification_note: f.verification_note.clone(),
            confidence_rationale: f.confidence_rationale.clone(),
            counterevidence: f.counterevidence.clone(),
            traffic_count: f.traffic_count as usize,
            evidence_version: f.evidence_version,
            report_evidence_version: f.report_evidence_version,
            traffic_bindings: f
                .traffic_bindings
                .iter()
                .map(|b| apex_support::db::TrafficBinding {
                    id: b.id,
                    role: b.role.clone(),
                    note: b.note.clone(),
                    snapshot: apex_support::db::TrafficSnapshot {
                        method: b.snapshot.method.clone(),
                        url: b.snapshot.url.clone(),
                        status: u16::try_from(b.snapshot.status).unwrap_or(0),
                    },
                })
                .collect(),
            created_at: f.created_at,
        })
        .collect()
}

/// Go `findingsExport`. Scope, ids, filters, staging, formats, headers and
/// status codes follow the Go handler; the access check is the route's
/// `Perm::Authenticated`, as in Go.
pub async fn findings_export(
    State(srv): State<Arc<Server>>,
    Query(q): Query<FindingsExportQuery>,
) -> ApiResult<Response> {
    let scope = q.scope.as_deref().unwrap_or("");
    let format = q.format.as_deref().unwrap_or("");
    let (ids, filter) = match scope {
        "selected" => (
            parse_export_ids(q.ids.as_deref().unwrap_or(""))?,
            Default::default(),
        ),
        // Empty filter = no conditions added.
        "all" => (Vec::new(), Default::default()),
        "filtered" | "" => (Vec::new(), finding_filter_from_export_query(&q)),
        other => return Err(ApiError::bad_request(format!("bad scope: {other}"))),
    };

    let rows = srv
        .db()
        .list_findings_for_export(filter, &ids)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let stage = tempfile::Builder::new()
        .prefix("apex-finding-export-")
        .tempdir()
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let fs = srv
        .evidence
        .stage_findings_export(rows, stage.path().to_path_buf(), format == "md-zip")
        .await
        .map_err(evidence_error)?;

    let now = chrono::Utc::now();
    let stamp = chrono::Local::now().format("%Y%m%d-%H%M%S").to_string();
    match format {
        "md-single" => download_response(
            "text/markdown; charset=utf-8",
            &format!("findings-{stamp}.md"),
            apex_report::findings_markdown(&report_rows(&fs), now).into_bytes(),
        ),
        "md-zip" => {
            let path = stage.path().join("findings.zip");
            let build_path = path.clone();
            let stage_dir = stage.path().to_path_buf();
            tokio::task::spawn_blocking(move || {
                crate::finding_traffic_export::build_findings_evidence_zip(
                    &build_path,
                    &fs,
                    &stage_dir,
                    now,
                )
            })
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            .map_err(|e| ApiError::internal(e.to_string()))?;
            let bytes = tokio::fs::read(&path)
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
            download_response(
                "application/zip",
                &format!("findings-{stamp}.zip"),
                bytes,
            )
        }
        "csv" => download_response(
            "text/csv; charset=utf-8",
            &format!("findings-{stamp}.csv"),
            apex_report::findings_csv(&report_rows(&fs)),
        ),
        "json" => {
            let mut asset_ids: Vec<i64> = fs.iter().flat_map(|f| f.asset_ids.iter().copied()).collect();
            asset_ids.retain(|id| *id > 0);
            asset_ids.sort_unstable();
            asset_ids.dedup();
            let assets: HashMap<i64, apex_db::assets::Asset> = match srv
                .db()
                .assets()
                .get_by_ids(&asset_ids)
                .await
            {
                Ok(list) => list.into_iter().map(|a| (a.id, a)).collect(),
                Err(e) => {
                    tracing::warn!(err = %e, "[findings] resolve assets");
                    HashMap::new()
                }
            };
            let mut out: Vec<Value> = Vec::with_capacity(fs.len());
            for mut f in fs {
                for b in &mut f.traffic_bindings {
                    b.snapshot.req_head.clear();
                    b.snapshot.resp_head.clear();
                }
                out.push(crate::finding_export::finding_export_dto(&f, &assets));
            }
            // Go's json.Encoder with SetIndent("", "  ") appends a newline.
            let mut body = serde_json::to_vec_pretty(&out)
                .map_err(|e| ApiError::internal(e.to_string()))?;
            body.push(b'\n');
            download_response("application/json; charset=utf-8", &format!("findings-{stamp}.json"), body)
        }
        other => Err(ApiError::bad_request(format!("bad format: {other}"))),
    }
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

/// Go `evidenceError`: 404 for a missing finding/binding, 409 for a stale
/// version or archive state, 422 for everything else.
fn evidence_error(err: apex_db::DbError) -> ApiError {
    use apex_db::DbError;
    let status = match &err {
        DbError::FindingNotFound | DbError::EvidenceNotFound => StatusCode::NOT_FOUND,
        DbError::EvidenceConflict | DbError::TaskArchiveState => StatusCode::CONFLICT,
        _ => StatusCode::UNPROCESSABLE_ENTITY,
    };
    ApiError::new(status, err.to_string())
}

#[derive(Deserialize, Default)]
pub struct FindingTrafficQuery {
    #[serde(default)]
    pub context_task: Option<String>,
    #[serde(default)]
    pub side: Option<String>,
    #[serde(default)]
    pub download: Option<String>,
    #[serde(default)]
    pub offset: Option<String>,
    #[serde(default)]
    pub length: Option<String>,
}

/// Go `findingTrafficAccess`: the finding must exist and, when a context task
/// is given, belong to it or (read-only) to one of its source tasks.
async fn finding_traffic_access(
    srv: &Server,
    id: i64,
    context_task: Option<&str>,
    write: bool,
) -> ApiResult<()> {
    if id <= 0 {
        return Err(ApiError::bad_request("invalid finding id"));
    }
    let finding = srv
        .db()
        .get_finding(id)
        .await?
        .ok_or_else(|| ApiError::not_found("finding not found"))?;
    let Some(raw) = context_task.filter(|t| !t.is_empty()) else {
        return Ok(());
    };
    // m.ResolveTask: "active" is the active task, anything else a task id.
    let task_id = if raw == "active" {
        srv.engine.active_task_id()
    } else {
        raw.parse::<i64>().ok()
    };
    let task = match task_id {
        Some(tid) => srv.db().get_task(tid).await?,
        None => None,
    };
    let Some(task) = task else {
        return Err(ApiError::not_found("context task not found"));
    };
    let (_, inherited, allowed) =
        crate::finding_workflow::finding_provenance_in_task(Some(&task), finding.task_id);
    if !allowed {
        return Err(ApiError::not_found("finding not available in task context"));
    }
    if write && inherited {
        return Err(ApiError::forbidden(
            "inherited findings are read-only; modify them in the source task",
        ));
    }
    Ok(())
}

fn traffic_summary_json(list: &apex_db::finding_traffic::FindingTraffic) -> ApiResult<Json<Value>> {
    ok_json(crate::finding_workflow::traffic_summary(list))
}

pub async fn get_finding_traffic(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Query(q): Query<FindingTrafficQuery>,
) -> ApiResult<Json<Value>> {
    finding_traffic_access(&srv, id, q.context_task.as_deref(), false).await?;
    let list = srv
        .db()
        .get_finding_traffic(id)
        .await
        .map_err(evidence_error)?;
    traffic_summary_json(&list)
}

pub async fn bind_finding_traffic(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Query(q): Query<FindingTrafficQuery>,
    body: axum::body::Bytes,
) -> ApiResult<Json<Value>> {
    finding_traffic_access(&srv, id, q.context_task.as_deref(), true).await?;
    #[derive(Deserialize)]
    struct Body {
        #[serde(default)]
        traffic_refs: Vec<apex_db::finding_traffic::TrafficRef>,
    }
    if body.len() > 1 << 20 {
        return Err(ApiError::bad_request("invalid body"));
    }
    let body: Body =
        serde_json::from_slice(&body).map_err(|_| ApiError::bad_request("invalid body"))?;
    if body.traffic_refs.is_empty() {
        return Err(ApiError::bad_request("no traffic selected"));
    }
    let list = srv
        .evidence
        .bind(id, body.traffic_refs)
        .await
        .map_err(evidence_error)?;
    traffic_summary_json(&list)
}

#[derive(Deserialize)]
struct EditFindingTrafficBody {
    version: Option<i64>,
    role: Option<String>,
    note: Option<String>,
    binding_ids: Option<Vec<String>>,
}

async fn edit_finding_traffic_inner(
    srv: &Server,
    id: i64,
    binding_id: i64,
    q: &FindingTrafficQuery,
    method: &axum::http::Method,
    body: &[u8],
) -> ApiResult<Json<Value>> {
    finding_traffic_access(srv, id, q.context_task.as_deref(), true).await?;
    let bad = || ApiError::bad_request("version and a valid request body are required");
    if body.len() > 1 << 20 {
        return Err(bad());
    }
    let body: EditFindingTrafficBody = serde_json::from_slice(body).map_err(|_| bad())?;
    let version = body.version.ok_or_else(bad)?;
    let mut order: Option<Vec<i64>> = None;
    let mut binding_id = binding_id;
    if method == axum::http::Method::PUT {
        let raw = body
            .binding_ids
            .as_ref()
            .ok_or_else(|| ApiError::bad_request("binding_ids is required"))?;
        let mut ids = Vec::with_capacity(raw.len());
        for r in raw {
            match r.parse::<i64>() {
                Ok(v) if v > 0 => ids.push(v),
                _ => return Err(ApiError::bad_request("invalid binding id")),
            }
        }
        order = Some(ids);
        binding_id = 0;
    } else if binding_id <= 0 {
        return Err(ApiError::bad_request("invalid binding id"));
    }
    srv.db()
        .edit_finding_traffic(
            id,
            binding_id,
            version,
            body.role.as_deref(),
            body.note.as_deref(),
            method == axum::http::Method::DELETE,
            order.as_deref(),
        )
        .await
        .map_err(evidence_error)?;
    let list = srv
        .db()
        .get_finding_traffic(id)
        .await
        .map_err(evidence_error)?;
    traffic_summary_json(&list)
}

pub async fn edit_finding_traffic(
    State(srv): State<Arc<Server>>,
    method: axum::http::Method,
    Path((id, binding_id)): Path<(i64, i64)>,
    Query(q): Query<FindingTrafficQuery>,
    body: axum::body::Bytes,
) -> ApiResult<Json<Value>> {
    edit_finding_traffic_inner(&srv, id, binding_id, &q, &method, &body).await
}

pub async fn reorder_finding_traffic(
    State(srv): State<Arc<Server>>,
    method: axum::http::Method,
    Path(id): Path<i64>,
    Query(q): Query<FindingTrafficQuery>,
    body: axum::body::Bytes,
) -> ApiResult<Json<Value>> {
    edit_finding_traffic_inner(&srv, id, 0, &q, &method, &body).await
}

pub async fn get_finding_traffic_detail(
    State(srv): State<Arc<Server>>,
    Path((id, binding_id)): Path<(i64, i64)>,
    Query(q): Query<FindingTrafficQuery>,
) -> ApiResult<Json<Value>> {
    use crate::evidence_store::read_evidence_preview;
    finding_traffic_access(&srv, id, q.context_task.as_deref(), false).await?;
    if binding_id <= 0 {
        return Err(ApiError::bad_request("invalid binding id"));
    }
    let dir = srv.evidence.dir.clone();
    let result = srv
        .evidence
        .with_binding(id, binding_id, |b| async move {
            let snapshot = b.snapshot.clone();
            let previews = tokio::task::spawn_blocking(move || {
                Ok::<_, apex_db::DbError>((
                    read_evidence_preview(&dir, &snapshot, "request", 0, 8192)?,
                    read_evidence_preview(&dir, &snapshot, "response", 0, 8192)?,
                ))
            })
            .await
            .map_err(|e| apex_db::DbError::Other(e.to_string()))??;
            Ok(json!({ "binding": b, "request": previews.0, "response": previews.1 }))
        })
        .await
        .map_err(evidence_error)?;
    ok_json(result)
}

pub async fn get_finding_traffic_body(
    State(srv): State<Arc<Server>>,
    Path((id, binding_id)): Path<(i64, i64)>,
    Query(q): Query<FindingTrafficQuery>,
) -> ApiResult<Response> {
    use crate::evidence_store::read_evidence_preview;
    finding_traffic_access(&srv, id, q.context_task.as_deref(), false).await?;
    if binding_id <= 0 {
        return Err(ApiError::bad_request("invalid binding id"));
    }
    let side = q.side.clone().unwrap_or_default();
    // Resolve the binding under the evidence lock, then read the blob without
    // it: both paths below are O(body size) and would otherwise stall every
    // evidence write for as long as the client takes to receive the data.
    let b = srv
        .evidence
        .binding(id, binding_id)
        .await
        .map_err(evidence_error)?;
    if q.download.as_deref() == Some("1") {
        let (file, length) = srv
            .evidence
            .open_body(&b.snapshot, &side)
            .map_err(evidence_error)?;
        let stream = tokio_util::io::ReaderStream::new(tokio::fs::File::from_std(file));
        return Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header("X-Content-Type-Options", "nosniff")
            .header(
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"evidence-{binding_id}-{side}.bin\""),
            )
            .header(header::CONTENT_LENGTH, length.to_string())
            .body(axum::body::Body::from_stream(stream))
            .map_err(|e| ApiError::internal(e.to_string()));
    }
    let parse = |raw: &Option<String>, def: i64| -> ApiResult<i64> {
        match raw.as_deref().filter(|r| !r.is_empty()) {
            None => Ok(def),
            Some(r) => r.parse::<i64>().map_err(|e| {
                ApiError::new(
                    StatusCode::UNPROCESSABLE_ENTITY,
                    format!("strconv.ParseInt: parsing {r:?}: {e}"),
                )
            }),
        }
    };
    let offset = parse(&q.offset, 0)?;
    let length = parse(&q.length, 8192)?;
    let dir = srv.evidence.dir.clone();
    let preview = tokio::task::spawn_blocking(move || {
        read_evidence_preview(&dir, &b.snapshot, &side, offset, length)
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(evidence_error)?;
    use axum::response::IntoResponse;
    Ok(ok_json(preview)?.into_response())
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
