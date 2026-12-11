use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::Json;
use futures::stream::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::Arc;

use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::Server;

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
    let key = tid.map(|id| format!("task:{id}")).unwrap_or_else(|| "global".to_string());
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

pub async fn side_questions_list(
    State(srv): State<Arc<Server>>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let history = srv.db().side_history(&id, 0, 50).await?;
    ok_json(history)
}

#[derive(Deserialize)]
pub struct SideQuestionBody {
    pub question: String,
}

pub async fn side_questions_create(
    State(srv): State<Arc<Server>>,
    Path(id): Path<String>,
    Json(body): Json<SideQuestionBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if body.question.trim().is_empty() {
        return Err(ApiError::bad_request("question is required"));
    }
    let req_id = uuid::Uuid::new_v4().to_string();
    let _tok = srv.engine.register_side_token(req_id.clone());
    srv.broadcaster.publish_side(
        "side_question",
        json!({ "request_id": req_id, "key": id, "question": body.question }),
    );
    created_json(json!({ "request_id": req_id, "key": id, "status": "queued" }))
}

pub async fn side_events(
    State(srv): State<Arc<Server>>,
    Path(_request_id): Path<String>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let stream = crate::broadcast::sse_broadcast_stream(srv.broadcaster.subscribe_side());
    Sse::new(stream).keep_alive(KeepAlive::default())
}

pub async fn cancel_side_request(
    State(srv): State<Arc<Server>>,
    Path(request_id): Path<String>,
) -> ApiResult<Json<Value>> {
    let cancelled = srv.engine.cancel_side(&request_id);
    ok_json(json!({ "request_id": request_id, "cancelled": cancelled }))
}
