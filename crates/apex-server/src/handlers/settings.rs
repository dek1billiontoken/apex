use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::Json;
use futures::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::Arc;

use crate::buildinfo::{build_version, current_build_info, newer_version};
use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::logsink::global_log_sink;
use crate::middleware::extract_token;
use crate::Server;

pub async fn health(
    State(srv): State<Arc<Server>>,
    headers: HeaderMap,
) -> ApiResult<Json<Value>> {
    let authed = if let Some(tok) = extract_token(&headers) {
        srv.auth.session_ok(Some(srv.db()), tok).await.is_some()
    } else {
        false
    };
    if !authed {
        return ok_json(json!({ "ok": true }));
    }
    let ver = build_version();
    let mut out = json!({
        "ok": true,
        "service": "artex",
        "version": ver,
        "build": current_build_info(),
    });
    if !srv.isolation.mode.is_empty() {
        out["isolation"] = serde_json::to_value(&srv.isolation).unwrap_or(Value::Null);
    }
    let latest = newer_version(&ver).await;
    if !latest.is_empty() {
        out["latest_version"] = Value::String(latest);
    }
    ok_json(out)
}

pub async fn ready(State(srv): State<Arc<Server>>) -> (StatusCode, Json<Value>) {
    let is_ready = srv.ready_pg.check(Some(srv.db())).await;
    let status = if is_ready {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(json!({ "ready": is_ready })))
}

#[derive(Deserialize, Default)]
pub struct StatsQuery {
    #[serde(default)]
    pub task: Option<i64>,
}

pub async fn stats(
    State(srv): State<Arc<Server>>,
    Query(q): Query<StatsQuery>,
) -> ApiResult<Json<Value>> {
    let mut out = json!({
        "engine_mode": "idle",
        "llm_configured": srv.engine.ready(),
        "traffic_enabled": srv.mgr.traffic().is_some(),
        "active_task_id": q.task.or_else(|| srv.engine.active_task_id()),
    });
    if let Ok(counts) = srv.db().assets().counts_by_type().await {
        let total: i64 = counts.values().sum();
        out["assets"] = json!(total);
        out["asset_counts"] = json!(counts);
    }
    ok_json(out)
}

#[derive(Deserialize, Default)]
pub struct LogsQuery {
    #[serde(default)]
    pub since: Option<i64>,
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

pub async fn get_logs(
    State(_srv): State<Arc<Server>>,
    Query(q): Query<LogsQuery>,
) -> ApiResult<Json<Value>> {
    let entries = global_log_sink().list(
        q.since.unwrap_or(0),
        q.level.as_deref(),
        q.limit.unwrap_or(200),
    );
    ok_json(entries)
}

pub async fn get_logs_history(
    State(srv): State<Arc<Server>>,
    Query(q): Query<LogsQuery>,
) -> ApiResult<Json<Value>> {
    get_logs(State(srv), Query(q)).await
}

pub async fn stream_logs(
    State(_srv): State<Arc<Server>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = global_log_sink().subscribe();
    let stream = futures::stream::unfold(rx, |mut rx| async move {
        loop {
            match rx.recv().await {
                Ok(entry) => {
                    let data = serde_json::to_string(&entry).unwrap_or_default();
                    return Some((Ok(Event::default().event("log").data(data)), rx));
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
            }
        }
    });
    Sse::new(stream).keep_alive(KeepAlive::default())
}

pub async fn skill_gaps(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let gaps = srv.db().skill_gaps(100).await?;
    ok_json(gaps)
}

pub async fn get_settings(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let raw = srv
        .db()
        .get_setting("app.settings")
        .await?
        .unwrap_or_else(|| "{}".to_string());
    let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    ok_json(val)
}

pub async fn put_settings(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .set_setting("app.settings", &body.to_string())
        .await?;
    ok_json(body)
}

pub async fn noise_status(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let prof = apex_egress::profile_from_env();
    ok_json(json!({
        "profile": prof.name,
        "requests_per_second": prof.rps,
        "burst": prof.burst,
    }))
}

pub async fn test_web_search(
    State(_srv): State<Arc<Server>>,
    Json(_body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true }))
}

pub async fn test_global_proxy(
    State(_srv): State<Arc<Server>>,
    Json(_body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true }))
}

pub async fn notify_meta(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(json!({
        "kinds": apex_notify::kinds(),
    }))
}

pub async fn notify_list_channels(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let channels = srv.db().list_notification_channels().await?;
    ok_json(channels)
}

pub async fn notify_create_channel(
    State(srv): State<Arc<Server>>,
    Json(ch): Json<apex_db::notification::NotificationChannel>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let id = srv.db().save_notification_channel(&ch).await?;
    created_json(json!({ "id": id }))
}

pub async fn notify_update_channel(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(mut ch): Json<apex_db::notification::NotificationChannel>,
) -> ApiResult<Json<Value>> {
    ch.id = id;
    let saved_id = srv.db().save_notification_channel(&ch).await?;
    ok_json(json!({ "id": saved_id }))
}

pub async fn notify_delete_channel(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.db().delete_notification_channel(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn notify_test_channel(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let ch = srv.db().notification_channel_by_id(id).await?;
    ok_json(json!({ "ok": true, "channel_id": ch.id, "kind": ch.kind }))
}

pub async fn notify_list_deliveries(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let (items, total) = srv.db().list_notification_deliveries(&Default::default(), 1, 100).await?;
    ok_json(json!({ "items": items, "total": total }))
}

pub async fn notify_retry_delivery(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    srv.db().retry_notification_delivery(id).await?;
    ok_json(json!({ "ok": true, "id": id }))
}

pub async fn chat_bridge_list(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let mut out = Vec::new();
    for kind in apex_chatbridge::kinds() {
        if let Ok(b) = srv.db().chat_bridge_by_kind(kind).await {
            let mut val = serde_json::to_value(b).unwrap_or(Value::Null);
            if let Some(obj) = val.as_object_mut() {
                obj.insert(
                    "status".to_string(),
                    serde_json::to_value(srv.chatbridge.status(kind)).unwrap_or(Value::Null),
                );
            }
            out.push(val);
        }
    }
    ok_json(out)
}

pub async fn chat_bridge_save(
    State(srv): State<Arc<Server>>,
    Path(kind): Path<String>,
    Json(mut b): Json<apex_db::chat_bridges::ChatBridge>,
) -> ApiResult<Json<Value>> {
    b.kind = kind.clone();
    let saved = srv.db().save_chat_bridge(&b, false).await?;
    srv.chatbridge.reload(&kind);
    ok_json(saved)
}

pub async fn chat_bridge_test(
    State(_srv): State<Arc<Server>>,
    Path(kind): Path<String>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true, "kind": kind }))
}

pub async fn sync_ss_status(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(json!({ "configured": false }))
}

pub async fn sync_ss_datasource(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .set_setting("sync.scopesentry.datasource", &body.to_string())
        .await?;
    ok_json(json!({ "ok": true }))
}

pub async fn sync_ss_projects(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(json!([]))
}

pub async fn sync_ss_tasks(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(json!([]))
}

pub async fn sync_ss_run(
    State(_srv): State<Arc<Server>>,
    Json(_body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true }))
}

pub async fn browser_status(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    ok_json(json!({
        "enabled": srv.shared_browser,
        "running": false,
        "lock_timeout_secs": srv.shared_browser_lock_timeout.as_secs(),
    }))
}

pub async fn browser_stream(
    State(srv): State<Arc<Server>>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let stream = crate::broadcast::sse_broadcast_stream(srv.broadcaster.subscribe_browser());
    Sse::new(stream).keep_alive(KeepAlive::default())
}

pub async fn browser_start(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    if !srv.shared_browser {
        return Err(ApiError::bad_request("shared browser is disabled"));
    }
    ok_json(json!({ "ok": true, "running": true }))
}

pub async fn browser_control(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    if !srv.shared_browser {
        return Err(ApiError::bad_request("shared browser is disabled"));
    }
    srv.broadcaster.publish_browser("control", body.clone());
    ok_json(json!({ "ok": true }))
}

pub async fn browser_input(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    if !srv.shared_browser {
        return Err(ApiError::bad_request("shared browser is disabled"));
    }
    srv.broadcaster.publish_browser("input", body);
    ok_json(json!({ "ok": true }))
}
