use axum::extract::{Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::Response;
use axum::Json;
use futures::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::Arc;

use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::Server;

#[derive(Deserialize, Default)]
pub struct TrafficQuery {
    #[serde(default)]
    pub host: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub status: Option<i32>,
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub hash: Option<String>,
}

pub async fn get_traffic(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TrafficQuery>,
) -> ApiResult<Json<Value>> {
    let Some(tr) = srv.mgr.traffic() else {
        return ok_json(json!({ "items": [], "total": 0 }));
    };
    let per_page = q.limit.unwrap_or(100).max(1) as usize;
    let page = (q.offset.unwrap_or(0).max(0) as usize / per_page) + 1;
    let opts = apex_traffic::FilterOptions {
        host: q.host.unwrap_or_default(),
        method: q.method.unwrap_or_default(),
        status: q.status.map(|v| v.to_string()).unwrap_or_default(),
        body_contains: q.search.unwrap_or_default(),
        page,
        per_page,
        ..Default::default()
    };
    let (items, total) = tr
        .filter(&opts)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "items": items, "total": total }))
}

pub async fn get_traffic_hosts(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let Some(tr) = srv.mgr.traffic() else {
        return ok_json(json!([]));
    };
    let hosts = tr.hosts().map_err(|e| ApiError::internal(e.to_string()))?;
    let out: Vec<Value> = hosts
        .into_iter()
        .map(|(host, count)| json!({ "host": host, "count": count }))
        .collect();
    ok_json(out)
}

#[derive(Deserialize, Default)]
pub struct DeleteTrafficBody {
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub hosts: Vec<String>,
}

pub async fn delete_traffic(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TrafficQuery>,
) -> ApiResult<Json<Value>> {
    let Some(tr) = srv.mgr.traffic() else {
        return ok_json(json!({ "deleted": 0 }));
    };
    let host = q.host.unwrap_or_default();
    let deleted = if !host.is_empty() {
        tr.delete_host(&host)
            .map_err(|e| ApiError::internal(e.to_string()))?
    } else {
        0
    };
    ok_json(json!({ "deleted": deleted }))
}

pub async fn delete_traffic_hosts(
    State(srv): State<Arc<Server>>,
    Json(body): Json<DeleteTrafficBody>,
) -> ApiResult<Json<Value>> {
    let Some(tr) = srv.mgr.traffic() else {
        return ok_json(json!({ "deleted": 0 }));
    };
    let mut deleted = 0usize;
    for h in &body.hosts {
        deleted += tr
            .delete_host(h)
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    ok_json(json!({ "deleted": deleted }))
}

pub async fn delete_all_traffic(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let Some(tr) = srv.mgr.traffic() else {
        return ok_json(json!({ "deleted": 0 }));
    };
    let hosts = tr.hosts().map_err(|e| ApiError::internal(e.to_string()))?;
    let mut deleted = 0usize;
    for (h, _) in hosts {
        deleted += tr
            .delete_host(&h)
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    ok_json(json!({ "deleted": deleted }))
}

pub async fn get_traffic_exchange(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TrafficQuery>,
) -> ApiResult<Json<Value>> {
    let Some(tr) = srv.mgr.traffic() else {
        return Err(ApiError::not_found("traffic store disabled"));
    };
    let id = q
        .id
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("id is required"))?;
    let detail = tr
        .detail(id)
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found("exchange not found"))?;
    ok_json(detail)
}

pub async fn get_traffic_stream(
    State(srv): State<Arc<Server>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let stream = crate::broadcast::sse_broadcast_stream(srv.broadcaster.subscribe_traffic());
    Sse::new(stream).keep_alive(KeepAlive::default())
}

pub async fn get_traffic_blob(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TrafficQuery>,
) -> ApiResult<Response> {
    let Some(tr) = srv.mgr.traffic() else {
        return Err(ApiError::not_found("traffic store disabled"));
    };
    let hash = q
        .hash
        .as_deref()
        .filter(|s| apex_traffic::store::is_valid_blob_hash(s))
        .ok_or_else(|| ApiError::bad_request("invalid blob hash"))?;
    let (bytes, _total) = tr
        .read_blob_range(hash, 0, 4 << 20)
        .map_err(|e| ApiError::not_found(e.to_string()))?;
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(axum::body::Body::from(bytes))
        .unwrap())
}

pub async fn ingest_traffic(
    State(_srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true, "accepted": body.is_object() || body.is_array() }))
}

pub async fn replay_traffic(
    State(_srv): State<Arc<Server>>,
    Json(_body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true }))
}

pub async fn import_traffic_har(
    State(_srv): State<Arc<Server>>,
    Json(_body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true, "imported": 0 }))
}

pub async fn export_traffic_har(
    State(srv): State<Arc<Server>>,
    Query(q): Query<TrafficQuery>,
) -> ApiResult<Json<Value>> {
    let Some(tr) = srv.mgr.traffic() else {
        return ok_json(json!({ "log": { "version": "1.2", "entries": [] } }));
    };
    let opts = apex_traffic::FilterOptions {
        host: q.host.unwrap_or_default(),
        page: 1,
        per_page: q.limit.unwrap_or(500).max(1) as usize,
        ..Default::default()
    };
    let (items, _) = tr
        .filter(&opts)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({
        "log": {
            "version": "1.2",
            "creator": { "name": "apex", "version": crate::buildinfo::build_version() },
            "entries": items,
        }
    }))
}

pub async fn rewrite_list_rules(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let rules = srv.db().list_traffic_rewrite_rules().await?;
    ok_json(rules)
}

pub async fn rewrite_create_rule(
    State(srv): State<Arc<Server>>,
    Json(rule): Json<apex_db::traffic_rewrite::TrafficRewriteRule>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let created = srv.db().create_traffic_rewrite_rule(rule).await?;
    created_json(created)
}

pub async fn rewrite_update_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(rule): Json<apex_db::traffic_rewrite::TrafficRewriteRule>,
) -> ApiResult<Json<Value>> {
    let updated = srv
        .db()
        .update_traffic_rewrite_rule(id, move |_| Ok(rule))
        .await?;
    ok_json(updated)
}

pub async fn rewrite_delete_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.db().delete_traffic_rewrite_rule(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct ToggleBody {
    pub enabled: bool,
}

pub async fn rewrite_toggle_rule(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<ToggleBody>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .toggle_traffic_rewrite_rule(id, body.enabled)
        .await?;
    ok_json(json!({ "ok": true, "id": id, "enabled": body.enabled }))
}

pub async fn proxy_pool_list(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let entries = srv.db().list_proxy_pool().await?;
    ok_json(entries)
}

#[derive(Deserialize)]
pub struct ProxyPoolCreateBody {
    #[serde(alias = "name")]
    pub label: String,
    pub address: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

pub async fn proxy_pool_create(
    State(srv): State<Arc<Server>>,
    Json(body): Json<ProxyPoolCreateBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let entry = srv
        .db()
        .create_proxy_pool_entry(&body.label, &body.address, body.enabled)
        .await?;
    created_json(entry)
}

#[derive(Deserialize)]
pub struct ProxyPoolUpdateBody {
    #[serde(default, alias = "name")]
    pub label: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
}

pub async fn proxy_pool_update(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<ProxyPoolUpdateBody>,
) -> ApiResult<Json<Value>> {
    let edit = apex_db::proxy_pool::ProxyPoolEdit {
        label: body.label,
        address: body.address,
        enabled: body.enabled,
    };
    let updated = srv.db().update_proxy_pool_entry(id, edit).await?;
    ok_json(updated)
}

pub async fn proxy_pool_delete(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.db().delete_proxy_pool_entry(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn proxy_pool_activate(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let entry = srv
        .db()
        .activate_proxy_pool_entry(id, |_addr| Ok(()))
        .await?;
    if let Some(tr) = srv.mgr.traffic() {
        tr.set_upstream_proxy(Some(entry.address.clone()));
    }
    ok_json(entry)
}

pub async fn tamper_list_hooks(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let hooks = srv.db().list_traffic_tamper_hooks().await?;
    ok_json(hooks)
}

pub async fn tamper_create_hook(
    State(srv): State<Arc<Server>>,
    Json(hook): Json<apex_db::traffic_tamper_hooks::TrafficTamperHook>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let created = srv.db().create_traffic_tamper_hook(hook).await?;
    created_json(created)
}

pub async fn tamper_update_hook(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(hook): Json<apex_db::traffic_tamper_hooks::TrafficTamperHook>,
) -> ApiResult<Json<Value>> {
    let updated = srv
        .db()
        .update_traffic_tamper_hook(id, move |_| Ok(hook))
        .await?;
    ok_json(updated)
}

pub async fn tamper_delete_hook(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.db().delete_traffic_tamper_hook(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn tamper_toggle_hook(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<ToggleBody>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .toggle_traffic_tamper_hook(id, body.enabled)
        .await?;
    ok_json(json!({ "ok": true, "id": id, "enabled": body.enabled }))
}

pub async fn tamper_list_hook_versions(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let versions = srv.db().list_traffic_tamper_hook_versions(id).await?;
    ok_json(versions)
}

#[derive(Deserialize)]
pub struct RollbackBody {
    pub version_id: i64,
}

pub async fn tamper_rollback_hook(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<RollbackBody>,
) -> ApiResult<Json<Value>> {
    let hook = srv
        .db()
        .rollback_traffic_tamper_hook(id, body.version_id as i32)
        .await?;
    ok_json(hook)
}

pub async fn tamper_dry_run_hook(
    State(_srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true, "input": body }))
}
