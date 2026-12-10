use axum::body::Bytes;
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

#[derive(Deserialize, Default)]
pub struct UploadQuery {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
}

pub async fn chat_upload(
    State(srv): State<Arc<Server>>,
    Query(q): Query<UploadQuery>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let raw_name = q.name.as_deref().unwrap_or("upload.bin");
    let safe_name = std::path::Path::new(raw_name)
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty() && *s != "." && *s != "..")
        .ok_or_else(|| ApiError::bad_request("invalid upload filename"))?;
    let dir = srv.mgr.data_dir().join("uploads");
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let dst = dir.join(safe_name);
    tokio::fs::write(&dst, &body)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "ok": true, "filename": safe_name, "bytes": body.len() }))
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

pub async fn list_conversations(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let list = srv.db().list_conversations().await?;
    ok_json(list)
}

#[derive(Deserialize, Default)]
pub struct CreateConvBody {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub llm_profile_id: Option<i64>,
}

pub async fn create_conversation(
    State(srv): State<Arc<Server>>,
    Json(body): Json<CreateConvBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let title = if body.title.trim().is_empty() {
        "New conversation"
    } else {
        body.title.trim()
    };
    let conv = srv
        .db()
        .create_conversation("", title, body.llm_profile_id)
        .await?;
    created_json(conv)
}

#[derive(Deserialize)]
pub struct BatchIdsBody {
    pub ids: Vec<i64>,
}

pub async fn delete_conversations_batch(
    State(srv): State<Arc<Server>>,
    Json(body): Json<BatchIdsBody>,
) -> ApiResult<Json<Value>> {
    let deleted = srv.db().delete_conversations(&body.ids).await?;
    ok_json(json!({ "deleted": deleted }))
}

#[derive(Deserialize)]
pub struct RenameConvBody {
    pub title: String,
}

pub async fn rename_conversation(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<RenameConvBody>,
) -> ApiResult<Json<Value>> {
    srv.db().rename_conversation(id, &body.title).await?;
    ok_json(json!({ "ok": true, "id": id, "title": body.title }))
}

#[derive(Deserialize)]
pub struct UpdateConvProfileBody {
    pub llm_profile_id: Option<i64>,
}

pub async fn update_conversation_profile(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<UpdateConvProfileBody>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .update_conversation_profile(id, body.llm_profile_id)
        .await?;
    ok_json(json!({ "ok": true, "id": id }))
}

pub async fn delete_conversation(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.engine.cancel_chat(&format!("conv:{id}"));
    srv.db().delete_conversation(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize, Default)]
pub struct MsgQuery {
    #[serde(default)]
    pub limit: Option<i64>,
    #[serde(default)]
    pub after_id: Option<i64>,
}

pub async fn conversation_messages(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Query(q): Query<MsgQuery>,
) -> ApiResult<Json<Value>> {
    let (msgs, _max_id) = srv
        .db()
        .conv_activity_list(id, q.after_id.unwrap_or(0), q.limit.unwrap_or(200))
        .await?;
    ok_json(msgs)
}

#[derive(Deserialize)]
pub struct SendConvMsgBody {
    pub message: String,
}

pub async fn send_conversation_message(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(body): Json<SendConvMsgBody>,
) -> ApiResult<Json<Value>> {
    if body.message.trim().is_empty() {
        return Err(ApiError::bad_request("message is required"));
    }
    let _tok = srv.engine.register_chat_token(format!("conv:{id}"));
    srv.db().touch_conversation(id).await?;
    ok_json(json!({ "ok": true, "conversation_id": id }))
}

pub async fn stop_conversation(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let stopped = srv.engine.cancel_chat(&format!("conv:{id}"));
    ok_json(json!({ "conversation_id": id, "stopped": stopped }))
}

pub async fn conversation_msg_detail(
    State(srv): State<Arc<Server>>,
    Path((id, seq)): Path<(i64, i64)>,
) -> ApiResult<Json<Value>> {
    let detail = srv.db().conv_activity_detail(id, seq).await?;
    ok_json(json!({ "seq": seq, "detail": detail }))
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
