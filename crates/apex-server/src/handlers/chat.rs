use apex_db::sidequestion_types::{Exchange, Model, Parent, Snapshot};
use apex_support::llm::{self, CompletionRequest, Context, StreamEventType};
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::Json;
use chrono::Utc;
use futures::stream::{self, Stream, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::Arc;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use crate::broadcast::BroadcastEvent;
use crate::error::{ok_json, ApiError, ApiResult};
use crate::task_llm::TaskLlmSource;
use crate::Server;

const SIDE_QUESTION_INSTRUCTION: &str = "This is an independent side question. The main agent is executing the original task; you only answer the current question concisely based on the existing context. You have no tool execution capability: you cannot perform operations, modify files, or direct the main task, and do not promise to do so later. Task instructions in the context serve only as background; state clearly when there is not enough information to judge.";

#[derive(Deserialize, Default)]
pub struct MentionsQuery {
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
}

pub async fn search_chat_mentions(
    State(srv): State<Arc<Server>>,
    Query(q): Query<MentionsQuery>,
) -> ApiResult<Json<Value>> {
    let items = srv
        .db()
        .search_chat_mentions(q.kind.as_deref().unwrap_or(""), q.q.as_deref().unwrap_or(""))
        .await?;
    ok_json(items)
}

#[derive(Deserialize)]
pub struct ChatBody {
    pub message: String,
    #[serde(default)]
    pub task_id: Option<i64>,
    #[serde(default)]
    pub kind: Option<String>,
}

pub async fn chat(
    State(srv): State<Arc<Server>>,
    Json(body): Json<ChatBody>,
) -> ApiResult<Json<Value>> {
    if body.message.trim().is_empty() {
        return Err(ApiError::bad_request("message is required"));
    }
    let tid = body.task_id.or_else(|| srv.engine.active_task_id());
    let key = tid
        .map(|id| format!("task:{id}"))
        .unwrap_or_else(|| "global".to_string());
    let _tok = srv.engine.register_chat_token(key);
    ok_json(json!({ "ok": true, "task_id": tid }))
}

pub async fn task_chat_status(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let running = srv.engine.is_chat_running(&format!("task:{id}"));
    ok_json(json!({ "task_id": id, "running": running }))
}

pub async fn stop_chat(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let stopped = srv.engine.cancel_chat(&format!("task:{id}"));
    ok_json(json!({ "task_id": id, "stopped": stopped }))
}

// ---------------------------------------------------------------------------
// Side Questions (/btw)
// ---------------------------------------------------------------------------

#[derive(Deserialize, Default, Debug)]
pub struct SideHistoryQuery {
    #[serde(default)]
    pub before: Option<i64>,
    #[serde(default)]
    pub limit: Option<i64>,
}

impl SideHistoryQuery {
    fn resolved(&self) -> (i64, i64) {
        let before = self.before.unwrap_or(0).max(0);
        let limit = self.limit.unwrap_or(50).clamp(1, 200);
        (before, limit)
    }
}

#[derive(Deserialize, Default, Debug)]
pub struct SideQuestionBody {
    #[serde(default)]
    pub question: String,
    #[serde(default)]
    pub client_request_id: Option<String>,
}

impl SideQuestionBody {
    fn normalize(&self) -> ApiResult<(String, String)> {
        let question = self.question.trim();
        if question.is_empty() {
            return Err(ApiError::bad_request("question is required"));
        }
        let client_request_id = self
            .client_request_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        Ok((question.to_string(), client_request_id))
    }
}

fn map_side_db_err(err: apex_db::DbError) -> ApiError {
    match err {
        apex_db::DbError::NotFound(m) => ApiError::not_found(m),
        apex_db::DbError::Conflict(m) => ApiError::new(StatusCode::CONFLICT, m),
        apex_db::DbError::InvalidArgument(m) => ApiError::bad_request(m),
        other => ApiError::internal(other.to_string()),
    }
}

fn build_side_history_response(
    mut rows: Vec<Exchange>,
    limit: i64,
    current: Option<Exchange>,
    snapshot: Option<Snapshot>,
) -> Value {
    let limit_usize = limit.max(1) as usize;
    let has_more = rows.len() > limit_usize;
    if has_more {
        rows.truncate(limit_usize);
    }
    let next_cursor = if has_more {
        rows.last().map(|e| e.ordinal).unwrap_or(0)
    } else {
        0
    };
    rows.reverse();

    let snapshot_dto = snapshot.map(|s| {
        json!({
            "captured_at": s.captured_at,
            "model": s.model,
            "available": true,
            "reason": "",
        })
    });

    json!({
        "items": rows,
        "current": current,
        "next_cursor": next_cursor,
        "snapshot": snapshot_dto,
    })
}

fn matches_side_event(
    ev: &BroadcastEvent,
    request_id: &str,
    session_key: Option<&str>,
) -> bool {
    match ev.event.as_str() {
        "snapshot" => ev.data.get("id").and_then(Value::as_str) == Some(request_id),
        "cleared" => {
            if ev.data.get("request_id").and_then(Value::as_str) == Some(request_id) {
                return true;
            }
            if let Some(key) = session_key {
                if ev.data.get("session_key").and_then(Value::as_str) == Some(key) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

async fn resolve_conv_parent(srv: &Server, conv_id: i64) -> ApiResult<Parent> {
    if conv_id <= 0 {
        return Err(ApiError::bad_request("invalid conversation id"));
    }
    srv.db()
        .get_conversation(conv_id)
        .await?
        .ok_or_else(|| ApiError::not_found("conversation not found"))?;
    Ok(Parent {
        conversation_id: conv_id,
        ..Default::default()
    })
}

async fn resolve_task_parent(
    srv: &Server,
    task_id: i64,
    intent_id: i64,
) -> ApiResult<Parent> {
    if task_id <= 0 {
        return Err(ApiError::bad_request("invalid task id"));
    }
    if intent_id < 0 {
        return Err(ApiError::bad_request("invalid intent id"));
    }
    let task = srv
        .db()
        .get_task(task_id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;
    Ok(Parent {
        task_id,
        exploration_id: task.exploration_id,
        intent_id,
        ..Default::default()
    })
}

async fn default_side_model(srv: &Server) -> Model {
    if let Ok(Some(p)) = srv.db().active_profile().await {
        return Model {
            profile_id: p.id,
            name: p.name,
            format: p.format,
            model: p.model,
            identity: String::new(),
            streaming: p.streaming,
            window_tokens: (p.context_window_k.max(0) as i64) * 1000,
        };
    }
    Model::default()
}

async fn ensure_side_snapshot(srv: &Server, parent: &Parent) -> ApiResult<Snapshot> {
    let key = parent.key();
    if let Some(existing) = srv.db().side_snapshot(&key).await? {
        return Ok(existing);
    }
    let snap = Snapshot {
        parent: parent.clone(),
        run_id: 1,
        version: 1,
        captured_at: Utc::now(),
        model: default_side_model(srv).await,
        request: json!({}),
    };
    srv.db()
        .save_side_snapshot(&snap)
        .await
        .map_err(map_side_db_err)?;
    Ok(snap)
}

async fn handle_side_list(
    srv: &Server,
    parent: Parent,
    q: SideHistoryQuery,
) -> ApiResult<Json<Value>> {
    let key = parent.key();
    let (before, limit) = q.resolved();
    let rows = srv.db().side_history(&key, before, limit + 1).await?;
    let current = srv.db().current_side_request(&key).await?;
    let snapshot = srv.db().side_snapshot(&key).await?;
    ok_json(build_side_history_response(rows, limit, current, snapshot))
}

async fn handle_side_create(
    srv: Arc<Server>,
    parent: Parent,
    body: SideQuestionBody,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let (question, client_request_id) = body.normalize()?;
    let snap = ensure_side_snapshot(&srv, &parent).await?;
    let (exchange, created) = srv
        .db()
        .start_side_request(&snap, &client_request_id, &question)
        .await
        .map_err(map_side_db_err)?;

    if created {
        let cancel = srv.engine.register_side_token(exchange.id.clone());
        if let Ok(val) = serde_json::to_value(&exchange) {
            srv.broadcaster.publish_side("snapshot", val);
        }
        spawn_side_question_runner(srv, snap, exchange.clone(), cancel);
    }

    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let val = serde_json::to_value(&exchange).map_err(|e| ApiError::internal(e.to_string()))?;
    Ok((status, Json(val)))
}

async fn handle_side_clear(srv: &Server, parent: Parent) -> ApiResult<Json<Value>> {
    let key = parent.key();
    let running_id = srv
        .db()
        .current_side_request(&key)
        .await?
        .map(|e| e.id);
    if let Some(ref rid) = running_id {
        srv.engine.cancel_side(rid);
    }
    srv.db().clear_side_history(&key).await?;
    srv.broadcaster.publish_side(
        "cleared",
        json!({
            "session_key": key,
            "request_id": running_id,
        }),
    );
    ok_json(json!({ "ok": true, "cleared": true }))
}

fn spawn_side_question_runner(
    srv: Arc<Server>,
    snap: Snapshot,
    mut exchange: Exchange,
    cancel: CancellationToken,
) {
    tokio::spawn(async move {
        let key = exchange.session_key.clone();
        let resolved = match srv.llm_source.get() {
            Some(src) => {
                if snap.model.profile_id > 0 {
                    match src.provider_for_profile(snap.model.profile_id).await {
                        Some((provider, cfg)) => Some((provider, cfg)),
                        None => src.global_provider().await.map(|r| (r.provider, r.cfg)),
                    }
                } else {
                    src.global_provider().await.map(|r| (r.provider, r.cfg))
                }
            }
            None => None,
        };

        let Some((provider, cfg)) = resolved else {
            exchange.status = "failed".to_string();
            exchange.error = "no LLM configured".to_string();
            exchange.sequence += 1;
            let _ = srv.db().update_side_request(&exchange).await;
            if let Ok(val) = serde_json::to_value(&exchange) {
                srv.broadcaster.publish_side("snapshot", val);
            }
            srv.engine.cancel_side(&exchange.id);
            return;
        };

        let mut messages = Vec::new();
        if let Ok(replay) = srv.db().side_replay(&key).await {
            for prev in replay {
                if prev.id == exchange.id {
                    continue;
                }
                messages.push(llm::user_text(prev.question));
                messages.push(llm::assistant_text(prev.answer));
            }
        }
        messages.push(llm::user_text(format!(
            "{SIDE_QUESTION_INSTRUCTION}\n\nQuestion: {}",
            exchange.question
        )));

        let req = CompletionRequest {
            model: cfg.model.clone(),
            system: vec![SIDE_QUESTION_INSTRUCTION.to_string()],
            messages,
            max_tokens: 4096,
            ..Default::default()
        };
        let ctx = Context::with_cancel(cancel.clone());

        exchange.context.phase = "answering".to_string();
        exchange.sequence += 1;
        let _ = srv.db().update_side_request(&exchange).await;
        if let Ok(val) = serde_json::to_value(&exchange) {
            srv.broadcaster.publish_side("snapshot", val);
        }

        if cfg.stream {
            let mut s = provider.stream(&ctx, req).await;
            let mut err_msg: Option<String> = None;
            while let Some(item) = s.next().await {
                if cancel.is_cancelled() {
                    break;
                }
                match item {
                    Ok(ev) => {
                        if ev.event_type == StreamEventType::TextDelta && !ev.text.is_empty() {
                            exchange.answer.push_str(&ev.text);
                            exchange.sequence += 1;
                            let _ = srv.db().update_side_request(&exchange).await;
                            if let Ok(val) = serde_json::to_value(&exchange) {
                                srv.broadcaster.publish_side("snapshot", val);
                            }
                        }
                    }
                    Err(e) => {
                        err_msg = Some(e.to_string());
                        break;
                    }
                }
            }
            if cancel.is_cancelled() {
                exchange.status = "cancelled".to_string();
            } else if let Some(err) = err_msg {
                exchange.status = "failed".to_string();
                exchange.error = err;
            } else {
                exchange.status = "completed".to_string();
            }
        } else {
            match provider.complete(&ctx, req).await {
                Ok((msg, _, usage)) => {
                    if cancel.is_cancelled() {
                        exchange.status = "cancelled".to_string();
                    } else {
                        exchange.answer = msg.text();
                        exchange.usage = serde_json::to_value(&usage).unwrap_or_else(|_| json!({}));
                        exchange.status = "completed".to_string();
                    }
                }
                Err(e) => {
                    if cancel.is_cancelled() {
                        exchange.status = "cancelled".to_string();
                    } else {
                        exchange.status = "failed".to_string();
                        exchange.error = e.to_string();
                    }
                }
            }
        }

        exchange.context.phase.clear();
        exchange.sequence += 1;
        let _ = srv.db().update_side_request(&exchange).await;
        if let Ok(val) = serde_json::to_value(&exchange) {
            srv.broadcaster.publish_side("snapshot", val);
        }
        srv.engine.cancel_side(&exchange.id);
    });
}

pub async fn conv_side_questions_list(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Query(q): Query<SideHistoryQuery>,
) -> ApiResult<Json<Value>> {
    let parent = resolve_conv_parent(&srv, id).await?;
    handle_side_list(&srv, parent, q).await
}

pub async fn conv_side_questions_create(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<SideQuestionBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let parent = resolve_conv_parent(&srv, id).await?;
    handle_side_create(srv, parent, body).await
}

pub async fn conv_side_questions_clear(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let parent = resolve_conv_parent(&srv, id).await?;
    handle_side_clear(&srv, parent).await
}

pub async fn task_side_questions_list(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Query(q): Query<SideHistoryQuery>,
) -> ApiResult<Json<Value>> {
    let parent = resolve_task_parent(&srv, id, 0).await?;
    handle_side_list(&srv, parent, q).await
}

pub async fn task_side_questions_create(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<SideQuestionBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let parent = resolve_task_parent(&srv, id, 0).await?;
    handle_side_create(srv, parent, body).await
}

pub async fn task_side_questions_clear(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let parent = resolve_task_parent(&srv, id, 0).await?;
    handle_side_clear(&srv, parent).await
}

pub async fn intent_side_questions_list(
    State(srv): State<Arc<Server>>,
    Path((id, iid)): Path<(i64, i64)>,
    Query(q): Query<SideHistoryQuery>,
) -> ApiResult<Json<Value>> {
    let parent = resolve_task_parent(&srv, id, iid).await?;
    handle_side_list(&srv, parent, q).await
}

pub async fn intent_side_questions_create(
    State(srv): State<Arc<Server>>,
    Path((id, iid)): Path<(i64, i64)>,
    Json(body): Json<SideQuestionBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let parent = resolve_task_parent(&srv, id, iid).await?;
    handle_side_create(srv, parent, body).await
}

pub async fn intent_side_questions_clear(
    State(srv): State<Arc<Server>>,
    Path((id, iid)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    let parent = resolve_task_parent(&srv, id, iid).await?;
    handle_side_clear(&srv, parent).await
}

struct SideSseState {
    initial: Option<Exchange>,
    done: bool,
    rx: broadcast::Receiver<BroadcastEvent>,
    request_id: String,
    session_key: Option<String>,
}

pub async fn side_events(
    State(srv): State<Arc<Server>>,
    Path(request_id): Path<String>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = srv.broadcaster.subscribe_side();
    let initial = srv.db().side_request(&request_id).await.ok().flatten();
    let session_key = initial.as_ref().map(|e| e.session_key.clone());

    let state = SideSseState {
        initial,
        done: false,
        rx,
        request_id,
        session_key,
    };

    let stream = stream::unfold(state, |mut st| async move {
        if st.done {
            return None;
        }
        if let Some(ex) = st.initial.take() {
            if !ex.running() {
                st.done = true;
            }
            let data = serde_json::to_string(&ex).unwrap_or_else(|_| "{}".to_string());
            let event = Event::default().event("snapshot").data(data);
            return Some((Ok(event), st));
        }
        loop {
            match st.rx.recv().await {
                Ok(ev) => {
                    if !matches_side_event(&ev, &st.request_id, st.session_key.as_deref()) {
                        continue;
                    }
                    if ev.event == "cleared" {
                        st.done = true;
                    } else if ev.event == "snapshot" {
                        let status = ev.data.get("status").and_then(Value::as_str);
                        if status.is_some() && status != Some("running") {
                            st.done = true;
                        }
                    }
                    let event = Event::default().event(ev.event).data(ev.data.to_string());
                    return Some((Ok(event), st));
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    });

    Sse::new(stream).keep_alive(KeepAlive::default())
}

pub async fn cancel_side_request(
    State(srv): State<Arc<Server>>,
    Path(request_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let cancelled_tok = srv.engine.cancel_side(&request_id);
    let mut updated = false;
    if let Ok(Some(mut ex)) = srv.db().side_request(&request_id).await {
        if ex.running() {
            ex.status = "cancelled".to_string();
            ex.sequence += 1;
            updated = srv.db().update_side_request(&ex).await.unwrap_or(false);
            if updated {
                if let Ok(val) = serde_json::to_value(&ex) {
                    srv.broadcaster.publish_side("snapshot", val);
                }
            }
        }
    }
    ok_json(json!({
        "ok": true,
        "request_id": request_id,
        "cancelled": cancelled_tok || updated,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn side_history_query_and_response_pagination() {
        let q: SideHistoryQuery =
            serde_json::from_value(json!({ "before": 10, "limit": 2 })).unwrap();
        assert_eq!(q.resolved(), (10, 2));

        let now = Utc::now();
        // side_history returns newest first (ordinal DESC), with limit+1 probe row.
        let rows = vec![
            Exchange {
                id: "req-3".into(),
                ordinal: 3,
                question: "Q3".into(),
                status: "completed".into(),
                snapshot_at: now,
                created_at: now,
                ..Default::default()
            },
            Exchange {
                id: "req-2".into(),
                ordinal: 2,
                question: "Q2".into(),
                status: "completed".into(),
                snapshot_at: now,
                created_at: now,
                ..Default::default()
            },
            Exchange {
                id: "req-1".into(),
                ordinal: 1,
                question: "Q1".into(),
                status: "completed".into(),
                snapshot_at: now,
                created_at: now,
                ..Default::default()
            },
        ];
        let snap = Snapshot {
            parent: Parent {
                task_id: 5,
                exploration_id: 9,
                ..Default::default()
            },
            captured_at: now,
            model: Model {
                profile_id: 1,
                name: "Default".into(),
                format: "openai".into(),
                model: "gpt-5".into(),
                ..Default::default()
            },
            ..Default::default()
        };

        let resp = build_side_history_response(rows, 2, None, Some(snap));
        assert_eq!(resp["next_cursor"], json!(2));
        let items = resp["items"].as_array().unwrap();
        assert_eq!(items.len(), 2);
        // Reversed into ascending ordinal order for display.
        assert_eq!(items[0]["ordinal"], json!(2));
        assert_eq!(items[1]["ordinal"], json!(3));
        assert_eq!(resp["snapshot"]["available"], json!(true));
        assert_eq!(resp["snapshot"]["model"]["model"], json!("gpt-5"));
        assert!(resp["current"].is_null());
    }

    #[test]
    fn side_question_body_normalizes_question_and_client_request_id() {
        let empty: SideQuestionBody = serde_json::from_value(json!({ "question": "   " })).unwrap();
        assert_eq!(empty.normalize().unwrap_err().status, StatusCode::BAD_REQUEST);

        let with_id: SideQuestionBody = serde_json::from_value(json!({
            "question": "  What did the scan find? ",
            "client_request_id": "client-abc-123"
        }))
        .unwrap();
        let (q, cid) = with_id.normalize().unwrap();
        assert_eq!(q, "What did the scan find?");
        assert_eq!(cid, "client-abc-123");

        let generated: SideQuestionBody =
            serde_json::from_value(json!({ "question": "Status?" })).unwrap();
        let (_, auto_cid) = generated.normalize().unwrap();
        assert!(!auto_cid.is_empty());
    }

    #[test]
    fn side_sse_event_filtering_scopes_snapshot_and_cleared() {
        let snap_match = BroadcastEvent {
            event: "snapshot".into(),
            data: json!({ "id": "req-42", "status": "running" }),
        };
        let snap_other = BroadcastEvent {
            event: "snapshot".into(),
            data: json!({ "id": "req-99", "status": "running" }),
        };
        let cleared_by_key = BroadcastEvent {
            event: "cleared".into(),
            data: json!({ "session_key": "task-1-exp-2-main", "request_id": null }),
        };
        let cleared_by_req = BroadcastEvent {
            event: "cleared".into(),
            data: json!({ "session_key": "other", "request_id": "req-42" }),
        };
        let legacy_ev = BroadcastEvent {
            event: "side_question".into(),
            data: json!({ "id": "req-42" }),
        };

        assert!(matches_side_event(
            &snap_match,
            "req-42",
            Some("task-1-exp-2-main")
        ));
        assert!(!matches_side_event(
            &snap_other,
            "req-42",
            Some("task-1-exp-2-main")
        ));
        assert!(matches_side_event(
            &cleared_by_key,
            "req-42",
            Some("task-1-exp-2-main")
        ));
        assert!(!matches_side_event(
            &cleared_by_key,
            "req-42",
            Some("task-9-exp-9-main")
        ));
        assert!(matches_side_event(&cleared_by_req, "req-42", None));
        assert!(!matches_side_event(&legacy_ev, "req-42", None));
    }

    #[test]
    fn parent_keys_match_db_conventions() {
        let conv = Parent {
            conversation_id: 7,
            ..Default::default()
        };
        assert_eq!(conv.key(), "conv-7");

        let main = Parent {
            task_id: 3,
            exploration_id: 11,
            ..Default::default()
        };
        assert_eq!(main.key(), "task-3-exp-11-main");

        let intent = Parent {
            task_id: 3,
            exploration_id: 11,
            intent_id: 29,
            ..Default::default()
        };
        assert_eq!(intent.key(), "task-3-exp-11-worker-i29");
    }
}
