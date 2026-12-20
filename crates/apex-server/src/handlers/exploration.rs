use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::Response;
use axum::Json;
use futures::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::Arc;

use crate::broadcast::sse_broadcast_stream;
use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::Server;

#[derive(Deserialize, Default, Debug, Clone)]
pub struct TaskQuery {
    #[serde(default)]
    pub task: Option<i64>,
    #[serde(default)]
    pub task_id: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub offset: Option<i64>,
    #[serde(default)]
    pub page: Option<i64>,
    #[serde(default)]
    pub page_size: Option<i64>,
    #[serde(default)]
    pub size: Option<i64>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub order: Option<String>,
    #[serde(default)]
    pub session: Option<String>,
    #[serde(default)]
    pub intent: Option<String>,
    #[serde(default)]
    pub since: Option<i64>,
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
    pub vuln_class: Option<String>,
    #[serde(default)]
    pub sort: Option<String>,
    #[serde(default)]
    pub asset_scope: Option<String>,
    #[serde(default)]
    pub company: Option<String>,
    #[serde(default)]
    pub days: Option<i32>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub before_id: Option<i64>,
    #[serde(default)]
    pub before: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedActivitySession {
    All,
    Planner,
    MainCurrent,
    MainSegment(i32),
    Intent(i64),
    Worker(String),
}

impl ParsedActivitySession {
    fn into_filter(self, current_main_seg: i32) -> apex_db::exploration::ActivitySessionFilter {
        use apex_db::exploration::ActivitySessionFilter;
        match self {
            ParsedActivitySession::All => ActivitySessionFilter::default(),
            ParsedActivitySession::Planner => ActivitySessionFilter {
                worker: "planner".into(),
                ..Default::default()
            },
            ParsedActivitySession::MainCurrent => ActivitySessionFilter {
                main: true,
                main_seg: Some(current_main_seg),
                ..Default::default()
            },
            ParsedActivitySession::MainSegment(seg) => ActivitySessionFilter {
                main: true,
                main_seg: Some(seg),
                ..Default::default()
            },
            ParsedActivitySession::Intent(id) => ActivitySessionFilter {
                node_id: Some(id),
                ..Default::default()
            },
            ParsedActivitySession::Worker(worker) => ActivitySessionFilter {
                worker,
                ..Default::default()
            },
        }
    }
}

fn parse_csv_tokens(raw: Option<&str>) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("all") {
            continue;
        }
        if !out.iter().any(|existing: &String| existing == trimmed) {
            out.push(trimmed.to_string());
        }
    }
    out
}

impl TaskQuery {
    fn to_finding_filter(&self) -> apex_db::findings::FindingFilter {
        let mut f = apex_db::findings::FindingFilter::default();
        f.severity = norm_filter(self.severity.as_deref());
        f.status = norm_filter(self.status.as_deref());
        f.report_state = norm_filter(self.report_state.as_deref());
        f.verification_status = norm_filter(self.verification_status.as_deref());
        f.vuln_class = norm_filter(
            self.vulnclass
                .as_deref()
                .filter(|s| !s.is_empty())
                .or(self.vuln_class.as_deref()),
        );
        let task_id_param = norm_filter(self.task_id.as_deref());
        f.task_id = if !task_id_param.is_empty() {
            task_id_param
        } else {
            self.task.map(|t| t.to_string()).unwrap_or_default()
        };
        f.query = self.q.clone().unwrap_or_default();
        f.sort = self.sort.clone().unwrap_or_default();
        f.asset_scope = self.asset_scope.as_deref().unwrap_or("").trim().to_string();
        f.company = self.company.as_deref().unwrap_or("").trim().to_string();
        f
    }

    fn findings_pagination(&self) -> (i64, i64) {
        let default_size = if self.page.is_some() { 20 } else { 200 };
        let page_size = self
            .page_size
            .or(self.size)
            .or(self.limit)
            .filter(|&v| v > 0)
            .unwrap_or(default_size);
        let page = if let Some(p) = self.page {
            p.max(1)
        } else if let Some(off) = self.offset {
            (off.max(0) / page_size) + 1
        } else {
            1
        };
        (page, page_size)
    }

    fn to_node_filter(&self) -> apex_db::exploration::NodeFilter {
        apex_db::exploration::NodeFilter {
            kinds: parse_csv_tokens(self.kind.as_deref()),
            states: parse_csv_tokens(self.state.as_deref()),
            query: self.q.as_deref().unwrap_or("").trim().to_string(),
            asc: self
                .order
                .as_deref()
                .map(|s| s.trim().eq_ignore_ascii_case("asc"))
                .unwrap_or(false),
        }
    }

    fn nodes_pagination(&self) -> (i64, i64) {
        let page = self.page.filter(|&v| v > 0).unwrap_or(1);
        let size = self
            .size
            .or(self.page_size)
            .or(self.limit)
            .filter(|&v| v > 0)
            .unwrap_or(20)
            .clamp(1, 200);
        (page, size)
    }

    fn activity_limit(&self, default_limit: i64) -> i64 {
        self.limit
            .or(self.page_size)
            .or(self.size)
            .filter(|&v| v > 0)
            .unwrap_or(default_limit)
            .clamp(1, 1000)
    }

    fn before_cursor(&self) -> i64 {
        self.before
            .filter(|&v| v > 0)
            .or_else(|| self.before_id.filter(|&v| v > 0))
            .unwrap_or(0)
    }

    fn intent_id(&self) -> ApiResult<Option<i64>> {
        let Some(raw) = self.intent.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            return Ok(None);
        };
        match raw.parse::<i64>() {
            Ok(id) if id > 0 => Ok(Some(id)),
            _ => Err(ApiError::bad_request(format!("bad intent id: {raw}"))),
        }
    }

    fn parse_activity_session(&self) -> ApiResult<ParsedActivitySession> {
        let raw = self.session.as_deref().unwrap_or("").trim();
        if raw.is_empty() || raw.eq_ignore_ascii_case("all") {
            return Ok(ParsedActivitySession::All);
        }
        if raw.eq_ignore_ascii_case("plan") || raw.eq_ignore_ascii_case("planner") {
            return Ok(ParsedActivitySession::Planner);
        }
        if raw.eq_ignore_ascii_case("main") || raw.eq_ignore_ascii_case("mainagent") {
            return Ok(ParsedActivitySession::MainCurrent);
        }
        if let Some(seg_str) = raw.strip_prefix("main:") {
            return match seg_str.trim().parse::<i32>() {
                Ok(seg) if seg >= 0 => Ok(ParsedActivitySession::MainSegment(seg)),
                _ => Err(ApiError::bad_request(format!(
                    "bad main session segment: {raw}"
                ))),
            };
        }
        if let Some(id_str) = raw.strip_prefix("intent:") {
            return match id_str.trim().parse::<i64>() {
                Ok(id) if id > 0 => Ok(ParsedActivitySession::Intent(id)),
                _ => Err(ApiError::bad_request(format!("bad intent session: {raw}"))),
            };
        }
        Ok(ParsedActivitySession::Worker(raw.to_string()))
    }
}

fn node_payload_string(payload: &Value) -> String {
    match payload {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

fn node_to_json(n: &apex_db::exploration::Node) -> Value {
    let mut obj = serde_json::Map::new();
    obj.insert("id".into(), json!(n.id.to_string()));
    obj.insert("type".into(), json!(n.kind));
    obj.insert("kind".into(), json!(n.kind));
    let payload_str = node_payload_string(&n.payload);
    if !payload_str.is_empty() {
        obj.insert("payload".into(), json!(payload_str));
    }
    obj.insert("priority".into(), json!(n.priority));
    obj.insert("state".into(), json!(n.state));
    obj.insert("origin".into(), json!(n.origin));
    if !n.owner.is_empty() {
        obj.insert("owner".into(), json!(n.owner));
    }
    if !n.blocked_reason.is_empty() {
        obj.insert("blocked_reason".into(), json!(n.blocked_reason));
    }
    if !n.delete_reason.is_empty() {
        obj.insert("delete_reason".into(), json!(n.delete_reason));
    }
    let ts = n.created_at.to_rfc3339();
    obj.insert("ts".into(), json!(ts));
    obj.insert("created_at".into(), json!(n.created_at.to_rfc3339()));
    if n.source_task_id > 0 {
        obj.insert("source_task_id".into(), json!(n.source_task_id.to_string()));
    }
    if n.inherited {
        obj.insert("inherited".into(), json!(true));
    }
    if n.finding_id > 0 {
        obj.insert("finding_id".into(), json!(n.finding_id));
    }
    if n.finding_node_id > 0 {
        obj.insert("finding_node_id".into(), json!(n.finding_node_id));
    }
    if n.traffic_count > 0 {
        obj.insert("traffic_count".into(), json!(n.traffic_count));
    }
    if !n.anchors.is_empty() {
        obj.insert("anchors".into(), json!(n.anchors));
    }
    Value::Object(obj)
}

fn edge_to_json(e: &apex_db::exploration::Edge) -> Value {
    json!({
        "src": e.from.to_string(),
        "dst": e.to.to_string(),
        "rel": e.rel,
        "from": e.from,
        "to": e.to,
    })
}

fn activity_to_json(a: &apex_db::exploration::Activity) -> Value {
    let mut v = serde_json::to_value(a).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        obj.insert("seq".into(), json!(a.id));
        obj.insert("ts".into(), json!(a.created_at.to_rfc3339()));
        if let Some(nid) = a.node_id {
            obj.insert("intent_id".into(), json!(nid.to_string()));
        }
        if a.source_task_id > 0 {
            obj.insert("source_task_id".into(), json!(a.source_task_id.to_string()));
        }
    }
    v
}

fn exploration_nodes_page_payload(
    items: &[apex_db::exploration::Node],
    total: i64,
    page: i64,
    size: i64,
    edges: &[apex_db::exploration::Edge],
    refs: &HashMap<String, Value>,
    assets: &HashMap<String, Vec<Value>>,
) -> Value {
    let item_vals: Vec<Value> = items.iter().map(node_to_json).collect();
    let edge_vals: Vec<Value> = edges.iter().map(edge_to_json).collect();
    json!({
        "items": item_vals,
        "total": total,
        "page": page,
        "size": size,
        "edges": edge_vals,
        "refs": refs,
        "assets": assets,
    })
}

fn activity_payload(items: &[apex_db::exploration::Activity], cursor: i64) -> Value {
    let item_vals: Vec<Value> = items.iter().map(activity_to_json).collect();
    let effective_cursor = items
        .iter()
        .map(|a| a.id)
        .max()
        .unwrap_or(0)
        .max(cursor);
    json!({
        "items": item_vals,
        "cursor": effective_cursor,
    })
}

fn activity_history_payload(
    items: &[apex_db::exploration::Activity],
    snapshot_cursor: i64,
    has_more: bool,
) -> Value {
    let item_vals: Vec<Value> = items.iter().map(activity_to_json).collect();
    let earliest_cursor = items.iter().map(|a| a.id).min().unwrap_or(0);
    let effective_snapshot = items
        .iter()
        .map(|a| a.id)
        .max()
        .unwrap_or(0)
        .max(snapshot_cursor);
    json!({
        "items": item_vals,
        "snapshot_cursor": effective_snapshot,
        "earliest_cursor": earliest_cursor,
        "has_more": has_more,
    })
}

fn intents_page_payload(
    items: &[apex_db::exploration::Node],
    has_more: bool,
    total: i64,
) -> Value {
    let item_vals: Vec<Value> = items.iter().map(node_to_json).collect();
    json!({
        "items": item_vals,
        "has_more": has_more,
        "total": total,
    })
}

fn main_sessions_payload(
    sessions: &[apex_db::exploration::MainSession],
    current: i32,
) -> Value {
    json!({
        "sessions": sessions,
        "current": current,
    })
}

fn activity_matches_filter(
    a: &apex_db::exploration::Activity,
    f: &apex_db::exploration::ActivitySessionFilter,
) -> bool {
    if let Some(nid) = f.node_id {
        return a.node_id == Some(nid);
    }
    if f.main {
        let seg = f.main_seg.unwrap_or(0);
        return a.worker == "mainagent" && a.main_seg.unwrap_or(0) == seg;
    }
    if !f.worker.is_empty() {
        return a.worker == f.worker;
    }
    true
}

fn finding_to_json(f: &apex_db::findings::DBFinding) -> Value {
    let mut v = serde_json::to_value(f).unwrap_or_else(|_| json!({}));
    if let Some(obj) = v.as_object_mut() {
        obj.insert("vulnclass".into(), json!(f.vuln_class));
    }
    v
}

fn findings_page_payload(
    list: &[apex_db::findings::DBFinding],
    total: i64,
    page: i64,
    page_size: i64,
) -> Value {
    let items: Vec<Value> = list.iter().map(finding_to_json).collect();
    json!({
        "items": items,
        "total": total,
        "page": page,
        "page_size": page_size,
    })
}

fn token_stats_payload(
    total: &apex_db::exploration::TokenUsage,
    by_worker: &[apex_db::exploration::TokenUsage],
    sessions: &[apex_db::exploration::SessionTokenUsage],
) -> Value {
    json!({
        "workers": by_worker,
        "sessions": sessions,
        "total": total,
        "by_worker": by_worker,
    })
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
    let items: Vec<Value> = nodes.iter().map(node_to_json).collect();
    ok_json(items)
}

pub async fn findings(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let (page, page_size) = q.findings_pagination();
    let (list, total) = srv
        .db()
        .list_findings_page(q.to_finding_filter(), page, page_size)
        .await?;
    ok_json(findings_page_payload(&list, total, page, page_size))
}

pub async fn finding_groups(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let page = q.page.filter(|&v| v > 0).unwrap_or(1);
    let page_size = q.page_size.or(q.limit).filter(|&v| v > 0).unwrap_or(20);
    let (groups, total, finding_total) = srv
        .db()
        .list_finding_groups(q.to_finding_filter(), page, page_size)
        .await?;
    ok_json(json!({
        "items": &groups,
        "groups": &groups,
        "total": total,
        "finding_total": finding_total,
        "page": page,
        "page_size": page_size,
    }))
}

pub async fn finding_asset_tree(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let list = srv
        .db()
        .list_findings_filtered(q.to_finding_filter(), 500)
        .await?;
    let items: Vec<Value> = list.iter().map(finding_to_json).collect();
    ok_json(json!({ "items": items }))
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
    pub vuln_class: Option<String>,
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
    match v.map(str::trim) {
        None | Some("") | Some("all") => String::new(),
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
    f.vuln_class = norm_filter(
        q.vulnclass
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(q.vuln_class.as_deref()),
    );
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
        "sarif" => download_response(
            "application/sarif+json; charset=utf-8",
            &format!("findings-{stamp}.sarif.json"),
            apex_report::findings_sarif(&report_rows(&fs), now),
        ),
        "sarif-evidence" => download_response(
            "application/sarif+json; charset=utf-8",
            &format!("findings-evidence-{stamp}.sarif.json"),
            apex_report::evidence_sarif::findings_sarif_auto_evidence(&report_rows(&fs), now),
        ),
        "redguard-json" => {
            let report = apex_report::redguard_bundle::build_redguard_report(
                &report_rows(&fs),
                &std::collections::HashMap::new(),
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
            let items = apex_report::defectdojo::build_defectdojo_findings(&report_rows(&fs));
            let mut body = serde_json::to_vec_pretty(&serde_json::json!({ "findings": items }))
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
            let rows = report_rows(&fs);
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
    ok_json(finding_to_json(&f))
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
    let node_vals: Vec<Value> = nodes.iter().map(node_to_json).collect();
    let edge_vals: Vec<Value> = edges.iter().map(edge_to_json).collect();
    ok_json(json!({ "nodes": node_vals, "edges": edge_vals }))
}

#[derive(Deserialize, Default, Debug)]
pub struct DeepenBody {
    #[serde(default)]
    pub goal: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
}

impl DeepenBody {
    fn resolved_goal(&self, finding_id: i64, finding_name: &str) -> String {
        let candidate = self
            .description
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| self.goal.as_deref().map(str::trim).filter(|s| !s.is_empty()));
        match candidate {
            Some(text) => text.to_string(),
            None => format!("Deepen and verify finding #{finding_id}: {finding_name}"),
        }
    }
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
    let goal = body.resolved_goal(f.id, &f.name);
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
    ok_json(json!({
        "ok": true,
        "intent_id": intent_id,
        "task_id": task_id,
        "state": "open",
        "queued": true,
    }))
}

pub async fn list_finding_retests(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let list = srv.db().list_finding_retests(id).await?;
    ok_json(json!({ "retests": list }))
}

pub async fn list_active_finding_retests(
    State(srv): State<Arc<Server>>,
) -> ApiResult<Json<Value>> {
    let list = srv.db().list_active_finding_retests().await?;
    ok_json(json!({ "retests": list }))
}

#[derive(Deserialize, Default, Debug)]
pub struct StartRetestBody {
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default)]
    pub notes: Option<String>,
}

impl StartRetestBody {
    fn resolved_notes(&self) -> &str {
        self.notes
            .as_deref()
            .filter(|s| !s.is_empty())
            .or(self.note.as_deref())
            .unwrap_or("")
    }
}

fn start_retest_payload(
    retest: &apex_db::finding_retests::FindingRetest,
    conversation: &Option<apex_db::conversation::Conversation>,
    created: bool,
) -> Value {
    json!({
        "retest": retest,
        "conversation": conversation,
        "created": created,
        "reused": !created,
    })
}

pub async fn start_finding_retest(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<StartRetestBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (retest, conv, created) = srv
        .db()
        .create_finding_retest(id, body.resolved_notes())
        .await?;
    created_json(start_retest_payload(&retest, &conv, created))
}

#[derive(Deserialize, Default, Debug)]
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
    pub vulnclass: Option<String>,
    #[serde(default)]
    pub report_state: Option<String>,
}

impl PatchFindingBody {
    fn resolved_vuln_class(&self) -> Option<&str> {
        self.vulnclass.as_deref().or(self.vuln_class.as_deref())
    }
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
    if let Some(vc) = body.resolved_vuln_class() {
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
    ok_json(finding_to_json(&f))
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
    let paged = q.page.is_some() || q.before.is_some() || q.before_id.is_some();
    if exp_id == 0 {
        return if paged {
            ok_json(intents_page_payload(&[], false, 0))
        } else {
            ok_json(json!([]))
        };
    }
    let exp = srv.db().exploration(exp_id);
    if paged {
        let before = q.before_cursor();
        let limit = q.activity_limit(300);
        let search = q.q.as_deref().unwrap_or("").trim();
        let (items, has_more, total) = exp
            .list_by_kind_page_with_sources("intent", before, limit, search)
            .await?;
        return ok_json(intents_page_payload(&items, has_more, total));
    }
    let items = exp.list_by_kind("intent", q.activity_limit(300)).await?;
    let vals: Vec<Value> = items.iter().map(node_to_json).collect();
    ok_json(vals)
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
    let node_vals: Vec<Value> = nodes.iter().map(node_to_json).collect();
    let edge_vals: Vec<Value> = edges.iter().map(edge_to_json).collect();
    ok_json(json!({ "nodes": node_vals, "edges": edge_vals }))
}

pub async fn exploration_nodes(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    let (page, size) = q.nodes_pagination();
    if exp_id == 0 {
        return ok_json(exploration_nodes_page_payload(
            &[],
            0,
            page,
            size,
            &[],
            &HashMap::new(),
            &HashMap::new(),
        ));
    }
    let exp = srv.db().exploration(exp_id);
    let filter = q.to_node_filter();
    let (items, total) = exp.nodes_page(&filter, page, size).await?;

    let page_ids: Vec<i64> = items.iter().map(|n| n.id).collect();
    let page_id_set: HashSet<i64> = page_ids.iter().copied().collect();
    let edges = exp.edges_touching(&page_ids).await?;

    let mut ref_ids: Vec<i64> = Vec::new();
    let mut seen_refs: HashSet<i64> = HashSet::new();
    for e in &edges {
        for nid in [e.from, e.to] {
            if !page_id_set.contains(&nid) && seen_refs.insert(nid) {
                ref_ids.push(nid);
            }
        }
    }
    let ref_nodes = exp.nodes_by_ids(&ref_ids).await?;
    let refs: HashMap<String, Value> = ref_nodes
        .iter()
        .map(|n| (n.id.to_string(), node_to_json(n)))
        .collect();

    let mut all_node_ids = page_ids;
    all_node_ids.extend_from_slice(&ref_ids);
    let node_asset_ids = exp.node_assets(&all_node_ids).await.unwrap_or_default();
    let mut unique_asset_ids: Vec<i64> = node_asset_ids
        .values()
        .flat_map(|ids| ids.iter().copied())
        .filter(|&aid| aid > 0)
        .collect();
    unique_asset_ids.sort_unstable();
    unique_asset_ids.dedup();
    let asset_map: HashMap<i64, apex_db::assets::Asset> = if unique_asset_ids.is_empty() {
        HashMap::new()
    } else {
        srv.db()
            .assets()
            .get_by_ids(&unique_asset_ids)
            .await
            .unwrap_or_default()
            .into_iter()
            .map(|a| (a.id, a))
            .collect()
    };
    let mut assets: HashMap<String, Vec<Value>> = HashMap::new();
    for (nid, aids) in node_asset_ids {
        let mut list = Vec::new();
        for aid in aids {
            if let Some(a) = asset_map.get(&aid) {
                list.push(json!({
                    "id": a.id.to_string(),
                    "type": a.r#type,
                    "label": crate::finding_export::asset_label(a),
                }));
            }
        }
        if !list.is_empty() {
            assets.insert(nid.to_string(), list);
        }
    }

    ok_json(exploration_nodes_page_payload(
        &items,
        total,
        page,
        size,
        &edges,
        &refs,
        &assets,
    ))
}

pub async fn activity(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return ok_json(activity_payload(&[], 0));
    }
    let exp = srv.db().exploration(exp_id);
    let intent_id = q.intent_id()?;
    let since = q.since.unwrap_or(0).max(0);
    let limit = q.activity_limit(200);
    let session = q.parse_activity_session()?;

    if let Some(iid) = intent_id {
        let (list, cursor) = exp.activity_list_with_sources(iid, since, limit).await?;
        return ok_json(activity_payload(&list, cursor));
    }

    if session != ParsedActivitySession::All {
        let main_seg = if session == ParsedActivitySession::MainCurrent {
            exp.current_main_seg().await?
        } else {
            0
        };
        let filter = session.into_filter(main_seg);
        if since == 0 {
            let (list, _) = exp.activity_page(&filter, 0, limit).await?;
            let cursor = list.iter().map(|a| a.id).max().unwrap_or(0);
            return ok_json(activity_payload(&list, cursor));
        }
        let (raw_list, cursor) = exp.activity_list(filter.node_id, since, limit).await?;
        let filtered: Vec<_> = raw_list
            .into_iter()
            .filter(|a| activity_matches_filter(a, &filter))
            .collect();
        return ok_json(activity_payload(&filtered, cursor));
    }

    let (list, cursor) = exp.activity_list(None, since, limit).await?;
    ok_json(activity_payload(&list, cursor))
}

pub async fn activity_history(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return ok_json(activity_history_payload(&[], 0, false));
    }
    let exp = srv.db().exploration(exp_id);
    let mut session = q.parse_activity_session()?;
    if session == ParsedActivitySession::All {
        if let Some(iid) = q.intent_id()? {
            session = ParsedActivitySession::Intent(iid);
        }
    }
    let main_seg = if session == ParsedActivitySession::MainCurrent {
        exp.current_main_seg().await?
    } else {
        0
    };
    let filter = session.into_filter(main_seg);
    let before = q.before_cursor();
    let limit = q.activity_limit(200);

    let snapshot_cursor = exp.activity_max_id().await?;
    let (list, has_more) = exp.activity_page(&filter, before, limit).await?;
    ok_json(activity_history_payload(&list, snapshot_cursor, has_more))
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
    let detail = srv
        .db()
        .exploration(exp_id)
        .activity_detail_with_sources(seq)
        .await?;
    ok_json(json!({ "seq": seq, "detail": detail }))
}

pub async fn main_sessions(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return ok_json(main_sessions_payload(&[], 0));
    }
    let exp = srv.db().exploration(exp_id);
    let sessions = exp.list_main_sessions().await?;
    let current = exp.current_main_seg().await?;
    ok_json(main_sessions_payload(&sessions, current))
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
    created_json(json!({
        "seq": session.seq,
        "created_at": session.created_at,
        "current": session.seq,
    }))
}

pub async fn token_stats(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TaskQuery>,
) -> ApiResult<Json<Value>> {
    let exp_id = resolve_exp_id(&srv, q.task).await?;
    if exp_id == 0 {
        return ok_json(token_stats_payload(
            &apex_db::exploration::TokenUsage::default(),
            &[],
            &[],
        ));
    }
    let exp = srv.db().exploration(exp_id);
    let total = exp.token_total().await?;
    let by_worker = exp.token_stats_by_worker().await?;
    let sessions = exp.token_stats_by_session().await?;
    ok_json(token_stats_payload(&total, &by_worker, &sessions))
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

pub async fn get_audit(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let rows = srv
        .db()
        .list_security_audit_events(&apex_db::security_governance::SecurityAuditFilter {
            limit: 200,
            ..Default::default()
        })
        .await?;
    ok_json(audit_events_payload(rows))
}

fn audit_events_payload(rows: Vec<apex_db::security_governance::SecurityAuditEventRow>) -> Value {
    json!(rows)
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

#[cfg(test)]
mod tests {
    use super::*;
    use apex_db::exploration::{Activity, Edge, MainSession, Node, SessionTokenUsage, TokenUsage};
    use apex_db::finding_retests::FindingRetest;
    use apex_db::findings::DBFinding;
    use chrono::Utc;

    #[test]
    fn audit_payload_contains_only_persisted_rows() {
        let row = apex_db::security_governance::SecurityAuditEventRow {
            seq: 7,
            event_id: "stored-event-7".into(),
            trace_id: "trace-7".into(),
            span_id: String::new(),
            task_id: Some(42),
            actor: "operator".into(),
            event_type: "task.started".into(),
            tool_name: "task".into(),
            action: "start".into(),
            risk_level: "low".into(),
            summary: "stored event".into(),
            payload_json: json!({"source": "database"}),
            prev_hash: "previous-hash".into(),
            event_hash: "event-hash".into(),
            created_at: Utc::now(),
        };

        let payload = audit_events_payload(vec![row]);
        assert_eq!(payload.as_array().unwrap().len(), 1);
        assert_eq!(payload[0]["seq"], json!(7));
        assert_eq!(payload[0]["event_id"], json!("stored-event-7"));
        assert_eq!(payload[0]["summary"], json!("stored event"));
        assert_eq!(audit_events_payload(Vec::new()), json!([]));
    }

    #[test]
    fn task_query_maps_all_finding_filters_and_pagination() {
        let q: TaskQuery = serde_json::from_value(json!({
            "task_id": "42",
            "report_state": "submitted",
            "verification_status": "verified",
            "vulnclass": "sqli",
            "sort": "severity",
            "asset_scope": " a:9 ",
            "severity": "all",
            "status": "confirmed",
            "company": " acme ",
            "q": "login",
            "page": 3,
            "page_size": 25
        }))
        .unwrap();

        let filter = q.to_finding_filter();
        assert_eq!(filter.task_id, "42");
        assert_eq!(filter.report_state, "submitted");
        assert_eq!(filter.verification_status, "verified");
        assert_eq!(filter.vuln_class, "sqli");
        assert_eq!(filter.sort, "severity");
        assert_eq!(filter.asset_scope, "a:9");
        assert_eq!(filter.severity, "");
        assert_eq!(filter.status, "confirmed");
        assert_eq!(filter.company, "acme");
        assert_eq!(filter.query, "login");
        assert_eq!(q.findings_pagination(), (3, 25));

        // Legacy vuln_class + task + limit/offset fallback.
        let legacy: TaskQuery = serde_json::from_value(json!({
            "task": 7,
            "vuln_class": "xss",
            "limit": 10,
            "offset": 20
        }))
        .unwrap();
        let legacy_filter = legacy.to_finding_filter();
        assert_eq!(legacy_filter.task_id, "7");
        assert_eq!(legacy_filter.vuln_class, "xss");
        assert_eq!(legacy.findings_pagination(), (3, 10));
    }

    #[test]
    fn exploration_nodes_query_parses_kinds_states_order_and_pagination() {
        let q: TaskQuery = serde_json::from_value(json!({
            "task": 4,
            "page": 2,
            "size": 50,
            "kind": "intent, fact, all, intent",
            "state": "open,running",
            "q": "  /api/v1  ",
            "order": "asc"
        }))
        .unwrap();
        let nf = q.to_node_filter();
        assert_eq!(nf.kinds, vec!["intent", "fact"]);
        assert_eq!(nf.states, vec!["open", "running"]);
        assert_eq!(nf.query, "/api/v1");
        assert!(nf.asc);
        assert_eq!(q.nodes_pagination(), (2, 50));

        // Falls back to page_size / limit and clamps size to [1, 200].
        let fallback: TaskQuery = serde_json::from_value(json!({
            "page_size": 500,
            "order": "desc"
        }))
        .unwrap();
        assert!(!fallback.to_node_filter().asc);
        assert_eq!(fallback.nodes_pagination(), (1, 200));
    }

    #[test]
    fn activity_session_and_cursor_parsing_supports_all_forms() {
        let plan: TaskQuery = serde_json::from_value(json!({
            "session": "plan",
            "before": 90,
            "limit": 50
        }))
        .unwrap();
        assert_eq!(
            plan.parse_activity_session().unwrap(),
            ParsedActivitySession::Planner
        );
        assert_eq!(plan.before_cursor(), 90);
        assert_eq!(plan.activity_limit(200), 50);

        let main_cur: TaskQuery = serde_json::from_value(json!({
            "session": "main",
            "before_id": 44,
            "page_size": 75
        }))
        .unwrap();
        assert_eq!(
            main_cur.parse_activity_session().unwrap(),
            ParsedActivitySession::MainCurrent
        );
        assert_eq!(main_cur.before_cursor(), 44);
        assert_eq!(main_cur.activity_limit(200), 75);
        let main_filter = main_cur.parse_activity_session().unwrap().into_filter(3);
        assert!(main_filter.main);
        assert_eq!(main_filter.main_seg, Some(3));

        let main_seg: TaskQuery = serde_json::from_value(json!({
            "session": "main:2"
        }))
        .unwrap();
        assert_eq!(
            main_seg.parse_activity_session().unwrap(),
            ParsedActivitySession::MainSegment(2)
        );

        let intent_sess: TaskQuery = serde_json::from_value(json!({
            "session": "intent:18",
            "intent": "18",
            "since": 120
        }))
        .unwrap();
        assert_eq!(
            intent_sess.parse_activity_session().unwrap(),
            ParsedActivitySession::Intent(18)
        );
        assert_eq!(intent_sess.intent_id().unwrap(), Some(18));
        assert_eq!(intent_sess.since, Some(120));

        let bad_main: TaskQuery = serde_json::from_value(json!({ "session": "main:abc" })).unwrap();
        assert_eq!(
            bad_main.parse_activity_session().unwrap_err().status,
            StatusCode::BAD_REQUEST
        );

        let bad_intent: TaskQuery =
            serde_json::from_value(json!({ "session": "intent:0" })).unwrap();
        assert_eq!(
            bad_intent.parse_activity_session().unwrap_err().status,
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn exploration_nodes_page_payload_formats_nodes_edges_refs_and_assets() {
        let now = Utc::now();
        let node = Node {
            id: 10,
            kind: "intent".into(),
            payload: json!({ "summary": "Test BOLA on /orders" }),
            priority: 8,
            state: "running".into(),
            origin: "planner".into(),
            created_at: now,
            source_task_id: 2,
            inherited: true,
            ..Default::default()
        };
        let edge = Edge {
            from: 10,
            rel: "yields".into(),
            to: 11,
        };
        let mut refs = HashMap::new();
        refs.insert(
            "11".into(),
            node_to_json(&Node {
                id: 11,
                kind: "fact".into(),
                payload: json!({ "summary": "Found JWT" }),
                state: "active".into(),
                created_at: now,
                ..Default::default()
            }),
        );
        let mut assets = HashMap::new();
        assets.insert(
            "10".into(),
            vec![json!({ "id": "5", "type": "endpoint", "label": "GET https://api.example.com/orders" })],
        );

        let payload = exploration_nodes_page_payload(&[node], 35, 2, 20, &[edge], &refs, &assets);
        assert_eq!(payload["total"], json!(35));
        assert_eq!(payload["page"], json!(2));
        assert_eq!(payload["size"], json!(20));
        assert_eq!(payload["items"][0]["id"], json!("10"));
        assert_eq!(payload["items"][0]["type"], json!("intent"));
        assert_eq!(payload["items"][0]["source_task_id"], json!("2"));
        assert_eq!(payload["items"][0]["inherited"], json!(true));
        // Payload is serialized as a JSON string for frontend broadcast/session parsers.
        assert!(payload["items"][0]["payload"].is_string());
        assert_eq!(payload["edges"][0]["src"], json!("10"));
        assert_eq!(payload["edges"][0]["dst"], json!("11"));
        assert_eq!(payload["edges"][0]["rel"], json!("yields"));
        assert_eq!(payload["refs"]["11"]["type"], json!("fact"));
        assert_eq!(payload["assets"]["10"][0]["id"], json!("5"));
    }

    #[test]
    fn activity_and_history_payloads_compute_cursors_and_wrap_fields() {
        let now = Utc::now();
        let a1 = Activity {
            id: 50,
            node_id: Some(7),
            worker: "work#7".into(),
            kind: "tool_call".into(),
            summary: "curl /api".into(),
            created_at: now,
            ..Default::default()
        };
        let a2 = Activity {
            id: 62,
            node_id: Some(7),
            worker: "work#7".into(),
            kind: "result".into(),
            summary: "200 OK".into(),
            created_at: now,
            ..Default::default()
        };

        let live = activity_payload(&[a1.clone(), a2.clone()], 60);
        assert_eq!(live["cursor"], json!(62));
        assert_eq!(live["items"].as_array().unwrap().len(), 2);
        assert_eq!(live["items"][0]["seq"], json!(50));
        assert_eq!(live["items"][0]["intent_id"], json!("7"));
        assert!(live["items"][0]["ts"].is_string());

        let history = activity_history_payload(&[a1, a2], 120, true);
        assert_eq!(history["snapshot_cursor"], json!(120));
        assert_eq!(history["earliest_cursor"], json!(50));
        assert_eq!(history["has_more"], json!(true));
        assert_eq!(history["items"].as_array().unwrap().len(), 2);

        let empty_history = activity_history_payload(&[], 0, false);
        assert_eq!(empty_history["snapshot_cursor"], json!(0));
        assert_eq!(empty_history["earliest_cursor"], json!(0));
        assert_eq!(empty_history["has_more"], json!(false));
        assert_eq!(empty_history["items"], json!([]));
    }

    #[test]
    fn intents_page_and_main_sessions_payloads_match_frontend_compat() {
        let now = Utc::now();
        let intent = Node {
            id: 21,
            kind: "intent".into(),
            payload: json!({ "summary": "Check CORS" }),
            state: "open".into(),
            created_at: now,
            ..Default::default()
        };
        let paged = intents_page_payload(&[intent], true, 14);
        assert_eq!(paged["has_more"], json!(true));
        assert_eq!(paged["total"], json!(14));
        assert_eq!(paged["items"][0]["id"], json!("21"));
        assert_eq!(paged["items"][0]["type"], json!("intent"));

        let sessions = vec![MainSession {
            seq: 2,
            created_at: now,
        }];
        let ms = main_sessions_payload(&sessions, 2);
        assert_eq!(ms["current"], json!(2));
        assert_eq!(ms["sessions"][0]["seq"], json!(2));
    }

    #[test]
    fn findings_page_includes_vulnclass_alongside_vuln_class() {
        let f = DBFinding {
            id: 101,
            vuln_class: "idor".into(),
            name: "Order IDOR".into(),
            severity: "high".into(),
            status: "pending".into(),
            report_state: "none".into(),
            ..Default::default()
        };
        let payload = findings_page_payload(&[f], 17, 2, 10);
        assert_eq!(payload["total"], json!(17));
        assert_eq!(payload["page"], json!(2));
        assert_eq!(payload["page_size"], json!(10));
        let item = &payload["items"][0];
        assert_eq!(item["vulnclass"], json!("idor"));
        assert_eq!(item["vuln_class"], json!("idor"));
    }

    #[test]
    fn patch_retest_and_deepen_accept_both_field_aliases() {
        let patch_a: PatchFindingBody =
            serde_json::from_value(json!({ "vulnclass": "ssrf" })).unwrap();
        assert_eq!(patch_a.resolved_vuln_class(), Some("ssrf"));
        let patch_b: PatchFindingBody =
            serde_json::from_value(json!({ "vuln_class": "rce" })).unwrap();
        assert_eq!(patch_b.resolved_vuln_class(), Some("rce"));

        let retest_a: StartRetestBody =
            serde_json::from_value(json!({ "notes": "check staging" })).unwrap();
        assert_eq!(retest_a.resolved_notes(), "check staging");
        let retest_b: StartRetestBody =
            serde_json::from_value(json!({ "note": "legacy note" })).unwrap();
        assert_eq!(retest_b.resolved_notes(), "legacy note");

        let retest = FindingRetest {
            id: 5,
            finding_id: 12,
            status: "pending".into(),
            ..Default::default()
        };
        let created_resp = start_retest_payload(&retest, &None, true);
        assert_eq!(created_resp["created"], json!(true));
        assert_eq!(created_resp["reused"], json!(false));
        let reused_resp = start_retest_payload(&retest, &None, false);
        assert_eq!(reused_resp["created"], json!(false));
        assert_eq!(reused_resp["reused"], json!(true));

        let deepen_a: DeepenBody =
            serde_json::from_value(json!({ "description": "chain to admin" })).unwrap();
        assert_eq!(deepen_a.resolved_goal(12, "IDOR"), "chain to admin");
        let deepen_b: DeepenBody =
            serde_json::from_value(json!({ "goal": "verify blind sqli" })).unwrap();
        assert_eq!(deepen_b.resolved_goal(12, "SQLi"), "verify blind sqli");
        let deepen_empty: DeepenBody = serde_json::from_value(json!({})).unwrap();
        assert_eq!(
            deepen_empty.resolved_goal(12, "SQLi"),
            "Deepen and verify finding #12: SQLi"
        );
    }

    #[test]
    fn token_stats_payload_returns_workers_sessions_total_and_by_worker() {
        let total = TokenUsage {
            worker: String::new(),
            input_tokens: 1000,
            output_tokens: 400,
            cache_read_tokens: 200,
            cache_write_tokens: 50,
        };
        let workers = vec![TokenUsage {
            worker: "worker".into(),
            input_tokens: 1000,
            output_tokens: 400,
            cache_read_tokens: 200,
            cache_write_tokens: 50,
        }];
        let sessions = vec![SessionTokenUsage {
            session: "intent:9".into(),
            input_tokens: 1000,
            output_tokens: 400,
            cache_read_tokens: 200,
            cache_write_tokens: 50,
        }];
        let payload = token_stats_payload(&total, &workers, &sessions);
        assert_eq!(payload["total"]["input_tokens"], json!(1000));
        assert_eq!(payload["workers"].as_array().unwrap().len(), 1);
        assert_eq!(payload["by_worker"].as_array().unwrap().len(), 1);
        assert_eq!(payload["sessions"][0]["session"], json!("intent:9"));
    }
}
