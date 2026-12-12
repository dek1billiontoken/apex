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

#[derive(Deserialize, Default, Debug, Clone)]
pub struct LogsQuery {
    #[serde(default)]
    pub since: Option<i64>,
    #[serde(default, alias = "before_id")]
    pub before: Option<i64>,
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
}

pub fn resolve_logs_limit(limit: Option<usize>) -> usize {
    match limit {
        Some(n) if n > 0 => n.min(1000),
        _ => 200,
    }
}

fn log_entry_to_json(entry: &crate::logsink::LogEntry) -> Value {
    let mut obj = json!({
        "seq": entry.seq,
        "db_id": entry.seq,
        "ts": entry.ts,
        "level": entry.level.to_ascii_lowercase(),
        "tag": "",
        "text": entry.msg,
        "msg": entry.msg,
    });
    if !entry.raw.is_empty() {
        if let Some(map) = obj.as_object_mut() {
            map.insert("raw".into(), json!(entry.raw));
        }
    }
    obj
}

fn db_log_to_json(row: &apex_db::logs::DBLog) -> Value {
    json!({
        "seq": row.id,
        "db_id": row.id,
        "ts": row.created_at,
        "level": row.level.to_ascii_lowercase(),
        "tag": row.tag,
        "text": row.text,
        "msg": row.text,
    })
}

/// Paginates in-memory `LogEntry` items using reverse-cursor (`before`) and/or
/// forward-cursor (`since`) semantics, returning `{ items, has_more }` in
/// chronological (ascending `seq`) order.
pub fn paginate_log_entries(
    entries: &[crate::logsink::LogEntry],
    before: Option<i64>,
    since: Option<i64>,
    level: Option<&str>,
    limit: usize,
) -> Value {
    let limit = if limit == 0 { 200 } else { limit.min(1000) };
    let before_cursor = before.filter(|&b| b > 0);
    let since_cursor = since.filter(|&s| s > 0);
    let level_filter = level.map(str::trim).filter(|s| !s.is_empty());

    let mut filtered: Vec<&crate::logsink::LogEntry> = entries
        .iter()
        .filter(|e| before_cursor.is_none_or(|b| e.seq < b))
        .filter(|e| since_cursor.is_none_or(|s| e.seq > s))
        .filter(|e| level_filter.is_none_or(|lvl| e.level.eq_ignore_ascii_case(lvl)))
        .collect();

    let has_more = filtered.len() > limit;
    if has_more {
        let start = filtered.len() - limit;
        filtered = filtered.split_off(start);
    }
    let items: Vec<Value> = filtered.into_iter().map(log_entry_to_json).collect();
    json!({
        "items": items,
        "has_more": has_more,
    })
}

/// Paginates DB-backed `DBLog` rows (expected in ascending `id` order) using
/// reverse-cursor (`before`) and/or forward-cursor (`since`) semantics,
/// returning `{ items, has_more }`.
pub fn paginate_db_logs(
    rows: &[apex_db::logs::DBLog],
    before: Option<i64>,
    since: Option<i64>,
    level: Option<&str>,
    limit: usize,
) -> Value {
    let limit = if limit == 0 { 200 } else { limit.min(1000) };
    let before_cursor = before.filter(|&b| b > 0);
    let since_cursor = since.filter(|&s| s > 0);
    let level_filter = level.map(str::trim).filter(|s| !s.is_empty());

    let mut filtered: Vec<&apex_db::logs::DBLog> = rows
        .iter()
        .filter(|r| before_cursor.is_none_or(|b| r.id < b))
        .filter(|r| since_cursor.is_none_or(|s| r.id > s))
        .filter(|r| level_filter.is_none_or(|lvl| r.level.eq_ignore_ascii_case(lvl)))
        .collect();

    let has_more = filtered.len() > limit;
    if has_more {
        let start = filtered.len() - limit;
        filtered = filtered.split_off(start);
    }
    let items: Vec<Value> = filtered.into_iter().map(db_log_to_json).collect();
    json!({
        "items": items,
        "has_more": has_more,
    })
}

pub async fn get_logs(
    State(_srv): State<Arc<Server>>,
    Query(q): Query<LogsQuery>,
) -> ApiResult<Json<Value>> {
    let entries = global_log_sink().list(
        q.since.unwrap_or(0),
        q.level.as_deref(),
        resolve_logs_limit(q.limit),
    );
    ok_json(entries)
}

pub async fn get_logs_history(
    State(srv): State<Arc<Server>>,
    Query(q): Query<LogsQuery>,
) -> ApiResult<Json<Value>> {
    let limit = resolve_logs_limit(q.limit);
    let has_extra_filter = q.since.is_some_and(|s| s > 0)
        || q.level.as_deref().is_some_and(|s| !s.trim().is_empty());
    let fetch_limit = if has_extra_filter {
        ((limit as i64) * 4).clamp((limit as i64) + 1, 2000)
    } else {
        (limit as i64) + 1
    };

    let db_rows = if let Some(before) = q.before.filter(|&b| b > 0) {
        srv.db().list_logs_before(before, fetch_limit).await.ok()
    } else {
        srv.db().recent_logs(fetch_limit).await.ok()
    };

    if let Some(rows) = db_rows {
        let use_db = if !rows.is_empty() {
            true
        } else if q.before.is_some_and(|b| b > 0) {
            // Only fall back to the in-memory sink when `server_logs` has no rows at all.
            srv.db()
                .recent_logs(1)
                .await
                .ok()
                .is_some_and(|r| !r.is_empty())
        } else {
            false
        };
        if use_db {
            return ok_json(paginate_db_logs(
                &rows,
                q.before,
                q.since,
                q.level.as_deref(),
                limit,
            ));
        }
    }

    let entries = global_log_sink().list(0, q.level.as_deref(), 0);
    ok_json(paginate_log_entries(
        &entries,
        q.before,
        q.since,
        q.level.as_deref(),
        limit,
    ))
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

pub fn format_notify_channels_response(
    channels: Vec<apex_db::notification::NotificationChannel>,
) -> Value {
    json!({ "channels": channels })
}

pub async fn notify_list_channels(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let channels = srv.db().list_notification_channels().await?;
    ok_json(format_notify_channels_response(channels))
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

#[derive(Deserialize, Default, Debug, Clone)]
pub struct NotifyDeliveriesQuery {
    #[serde(default)]
    pub channel_id: Option<i64>,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub event_kind: Option<String>,
    #[serde(default)]
    pub page: Option<i64>,
    #[serde(default, alias = "size", alias = "limit")]
    pub page_size: Option<i64>,
}

pub fn resolve_notify_deliveries_query(
    q: &NotifyDeliveriesQuery,
) -> (
    apex_db::notification_delivery::NotificationDeliveryFilter,
    i64,
    i64,
) {
    let filter = apex_db::notification_delivery::NotificationDeliveryFilter {
        channel_id: q.channel_id.unwrap_or(0).max(0),
        state: q.state.as_deref().unwrap_or("").trim().to_string(),
        event_kind: q.event_kind.as_deref().unwrap_or("").trim().to_string(),
    };
    let page = q.page.unwrap_or(1).max(1);
    let page_size = match q.page_size {
        Some(n) if n > 0 => n.min(200),
        _ => 50,
    };
    (filter, page, page_size)
}

pub fn format_notify_deliveries_response(
    items: Vec<apex_db::notification_delivery::NotificationDelivery>,
    total: i64,
    page: i64,
    page_size: i64,
) -> Value {
    json!({
        "deliveries": &items,
        "items": &items,
        "total": total,
        "page": page,
        "page_size": page_size,
    })
}

pub async fn notify_list_deliveries(
    State(srv): State<Arc<Server>>,
    Query(q): Query<NotifyDeliveriesQuery>,
) -> ApiResult<Json<Value>> {
    let (filter, page, page_size) = resolve_notify_deliveries_query(&q);
    let (items, total) = srv
        .db()
        .list_notification_deliveries(&filter, page, page_size)
        .await?;
    ok_json(format_notify_deliveries_response(
        items, total, page, page_size,
    ))
}

pub async fn notify_retry_delivery(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    srv.db().retry_notification_delivery(id).await?;
    ok_json(json!({ "ok": true, "id": id }))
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


#[cfg(test)]
mod tests {
    use super::*;
    use apex_db::logs::DBLog;
    use apex_db::notification::NotificationChannel;
    use apex_db::notification_delivery::NotificationDelivery;
    use chrono::Utc;

    #[test]
    fn logs_history_reverse_cursor_and_since_pagination() {
        let now = Utc::now();
        let entries: Vec<crate::logsink::LogEntry> = (1..=6)
            .map(|seq| crate::logsink::LogEntry {
                seq,
                ts: now,
                level: if seq % 2 == 0 { "WARN" } else { "INFO" }.into(),
                msg: format!("line-{seq}"),
                raw: String::new(),
            })
            .collect();

        // Latest page (no `before`): returns last 2 entries (5, 6) with has_more=true.
        let p1 = paginate_log_entries(&entries, None, None, None, 2);
        assert_eq!(p1["has_more"], json!(true));
        let items1 = p1["items"].as_array().unwrap();
        assert_eq!(items1.len(), 2);
        assert_eq!(items1[0]["seq"], json!(5));
        assert_eq!(items1[0]["db_id"], json!(5));
        assert_eq!(items1[0]["text"], json!("line-5"));
        assert_eq!(items1[1]["seq"], json!(6));

        // Reverse cursor `before=5`: returns (3, 4) with has_more=true.
        let p2 = paginate_log_entries(&entries, Some(5), None, None, 2);
        assert_eq!(p2["has_more"], json!(true));
        let items2 = p2["items"].as_array().unwrap();
        assert_eq!(items2[0]["seq"], json!(3));
        assert_eq!(items2[1]["seq"], json!(4));

        // Reverse cursor `before=3`: returns (1, 2) with has_more=false.
        let p3 = paginate_log_entries(&entries, Some(3), None, None, 2);
        assert_eq!(p3["has_more"], json!(false));
        let items3 = p3["items"].as_array().unwrap();
        assert_eq!(items3[0]["seq"], json!(1));
        assert_eq!(items3[1]["seq"], json!(2));

        // Combined `since=2`, `before=6`, and `level=warn`: only seq 4 matches.
        let filtered = paginate_log_entries(&entries, Some(6), Some(2), Some("warn"), 10);
        assert_eq!(filtered["has_more"], json!(false));
        let f_items = filtered["items"].as_array().unwrap();
        assert_eq!(f_items.len(), 1);
        assert_eq!(f_items[0]["seq"], json!(4));
        assert_eq!(f_items[0]["level"], json!("warn"));

        // DBLog pagination mirrors the exact same contract.
        let db_rows: Vec<DBLog> = (10..=14)
            .map(|id| DBLog {
                id,
                created_at: now,
                level: "info".into(),
                tag: "planner".into(),
                text: format!("db-{id}"),
            })
            .collect();
        let db_page = paginate_db_logs(&db_rows, Some(14), None, None, 2);
        assert_eq!(db_page["has_more"], json!(true));
        let db_items = db_page["items"].as_array().unwrap();
        assert_eq!(db_items.len(), 2);
        assert_eq!(db_items[0]["db_id"], json!(12));
        assert_eq!(db_items[0]["tag"], json!("planner"));
        assert_eq!(db_items[1]["db_id"], json!(13));
    }

    #[test]
    fn notify_channels_and_deliveries_filters_and_shapes() {
        let ch = NotificationChannel {
            id: 3,
            name: "Ops Webhook".into(),
            kind: "webhook".into(),
            enabled: Some(true),
            ..Default::default()
        };
        let ch_resp = format_notify_channels_response(vec![ch]);
        assert_eq!(ch_resp["channels"].as_array().unwrap().len(), 1);
        assert_eq!(ch_resp["channels"][0]["id"], json!(3));

        let q: NotifyDeliveriesQuery = serde_json::from_value(json!({
            "channel_id": 7,
            "state": " failed ",
            "page": 2,
            "page_size": 25
        }))
        .unwrap();
        let (filter, page, page_size) = resolve_notify_deliveries_query(&q);
        assert_eq!(filter.channel_id, 7);
        assert_eq!(filter.state, "failed");
        assert_eq!(page, 2);
        assert_eq!(page_size, 25);

        // Defaults and bounds.
        let (def_filter, def_page, def_size) = resolve_notify_deliveries_query(
            &NotifyDeliveriesQuery {
                channel_id: Some(-2),
                page: Some(0),
                page_size: Some(999),
                ..Default::default()
            },
        );
        assert_eq!(def_filter.channel_id, 0);
        assert_eq!(def_page, 1);
        assert_eq!(def_size, 200);

        let delivery = NotificationDelivery {
            id: 99,
            channel_id: 7,
            state: "failed".into(),
            channel_name: "Ops Webhook".into(),
            channel_kind: "webhook".into(),
            ..Default::default()
        };
        let del_resp = format_notify_deliveries_response(vec![delivery], 42, 2, 25);
        assert_eq!(del_resp["deliveries"].as_array().unwrap().len(), 1);
        assert_eq!(del_resp["items"].as_array().unwrap().len(), 1);
        assert_eq!(del_resp["deliveries"][0]["id"], json!(99));
        assert_eq!(del_resp["total"], json!(42));
        assert_eq!(del_resp["page"], json!(2));
        assert_eq!(del_resp["page_size"], json!(25));
    }
}
