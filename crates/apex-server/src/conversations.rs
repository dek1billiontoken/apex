//! Conversations (the chat page), ported from `server/conversations.go`.
//!
//! A conversation is a ChatGPT-style thread bound to an agent key, independent of
//! the pentest task graph. Turns run on a chat agent; steps persist to
//! `conversation_activities` and the browser polls `?since=cursor` for live
//! updates.
//!
//! The agent turn itself (`runConversationTurn`: retest sealing, target-gate scope,
//! `ChatAgent.Chat`) needs the agent runtime and is behind [`ConversationRunner`]:
//! the runtime registers one with [`set_conversation_runner`]. Without a runner
//! the chat is unavailable, like Go's `resolveChatAgent == nil` (HTTP 503).

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use axum::Json;
use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use futures::future::BoxFuture;
use http_body_util::{BodyExt, LengthLimitError, Limited};
use parking_lot::Mutex;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::Server;
use crate::chatupload::{ChatAttachment, compose_agent_message, user_activity_with_attachments};
use crate::error::{ApiError, ApiResult, ok_json};
use crate::scheduler::trunc_runes;

pub const MAX_CONVERSATION_REQUEST_BYTES: usize = 64 << 10;
pub const MAX_CONVERSATION_AGENT_KEY_RUNES: usize = 120;
pub const MAX_CONVERSATION_TITLE_RUNES: usize = 200;
pub const MAX_CONVERSATION_DELETE_BATCH: usize = 100;
/// `decodeMaxBytes`: the default JSON body cap of `decode`.
const DECODE_MAX_BYTES: usize = 32 << 20;

const PROFILE_UNUSABLE: &str = "The specified LLM profile does not exist or is not usable (no API key for the key-requiring formats)";

/// The transcript session id and busy key of a conversation: `conv-<id>`.
pub fn conv_busy_key(id: i64) -> String {
    format!("conv-{id}")
}

/// Clamps a page size. Missing or invalid values use `def`; the result is at most
/// `max_n` so a huge query cannot materialise the whole transcript.
pub fn conv_message_limit(raw: &str, max_n: i64, def: i64) -> i64 {
    let mut n = raw.parse::<i64>().unwrap_or(def);
    if n < 1 {
        n = def;
    }
    n.min(max_n)
}

/// A single-line, length-capped preview.
pub fn first_line(s: &str, max: usize) -> String {
    let mut s = s.trim();
    if let Some(i) = s.find(['\r', '\n']) {
        s = &s[..i];
    }
    if s.chars().count() > max {
        let head: String = s.chars().take(max).collect();
        return format!("{head}…");
    }
    s.to_string()
}

/// Reads a request body of at most `max` bytes. Too large is 413 with the Go
/// message, any other read failure 400.
pub(crate) async fn read_body(body: Body, max: usize) -> ApiResult<bytes::Bytes> {
    match Limited::new(body, max).collect().await {
        Ok(c) => Ok(c.to_bytes()),
        Err(e) if e.downcast_ref::<LengthLimitError>().is_some() => Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "Request body too large",
        )),
        Err(e) => Err(ApiError::bad_request(e.to_string())),
    }
}

/// `decodeConversationRequest`: a JSON body of at most 64 KiB.
pub async fn decode_conversation_request<T: DeserializeOwned>(body: Body) -> ApiResult<T> {
    decode_json(read_body(body, MAX_CONVERSATION_REQUEST_BYTES).await?)
}

fn decode_json<T: DeserializeOwned>(raw: bytes::Bytes) -> ApiResult<T> {
    serde_json::from_slice(&raw).map_err(|e| ApiError::bad_request(e.to_string()))
}

// ---------- activity DTO (server/dto.go) ----------

#[derive(Debug, Serialize)]
pub struct ActivityDto {
    pub seq: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub intent_id: String,
    pub worker: String,
    pub ts: String,
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tool: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tool_use_id: String,
    pub is_error: bool,
    pub summary: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub detail: String,
    #[serde(skip_serializing_if = "Value::is_null")]
    pub metadata: Value,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source_task_id: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub inherited: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub main_seg: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input_tokens: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_tokens: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_read_tokens: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cache_write_tokens: Option<i32>,
}

pub fn activity_dto(a: &apex_db::exploration::Activity) -> ActivityDto {
    ActivityDto {
        seq: a.id,
        intent_id: a.node_id.map(|n| n.to_string()).unwrap_or_default(),
        worker: a.worker.clone(),
        ts: a
            .created_at
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        kind: a.kind.clone(),
        tool: a.tool.clone(),
        tool_use_id: a.tool_use_id.clone(),
        is_error: a.is_error,
        summary: a.summary.clone(),
        detail: a.detail.clone(), // the list endpoints leave this empty (lazy)
        metadata: a.metadata.clone(),
        source_task_id: if a.source_task_id > 0 {
            a.source_task_id.to_string()
        } else {
            String::new()
        },
        inherited: a.inherited,
        main_seg: a.main_seg,
        input_tokens: a.input_tokens,
        output_tokens: a.output_tokens,
        cache_read_tokens: a.cache_read_tokens,
        cache_write_tokens: a.cache_write_tokens,
    }
}

pub fn activity_dtos(items: &[apex_db::exploration::Activity]) -> Vec<ActivityDto> {
    items.iter().map(activity_dto).collect()
}

// ---------- the agent runtime hook ----------

/// One agent turn of a conversation, handed to the [`ConversationRunner`].
pub struct ConversationRun {
    pub conversation: apex_db::conversation::Conversation,
    /// The message the agent receives (mentions expanded, attachment manifest appended).
    pub message: String,
    /// `conv-<id>`, also the transcript session id.
    pub busy_key: String,
    /// The human's own text, set only by the message handler. Scheduler and
    /// retest prompts must not be labelled as users.
    pub user_message: Option<String>,
    /// The tasks whose events fired a triggered turn; empty for a human turn.
    pub source_task_ids: Vec<i64>,
    /// Cancelled by stop and delete (cause: stopped by the user).
    pub cancel: CancellationToken,
}

/// The agent runtime's side of a conversation turn (`runConversationTurn`).
pub trait ConversationRunner: Send + Sync {
    /// Whether a turn can be run on `c` now (`resolveChatAgent(c) != nil`); the
    /// error is the reason shown with the 503.
    fn available(&self, c: &apex_db::conversation::Conversation) -> Result<(), String>;
    /// Runs one turn to its end.
    fn run(&self, run: ConversationRun) -> BoxFuture<'static, ()>;
}

static RUNNER: OnceLock<Arc<dyn ConversationRunner>> = OnceLock::new();

/// Registers the runtime that runs conversation turns. Returns false if one is
/// already registered.
pub fn set_conversation_runner(r: Arc<dyn ConversationRunner>) -> bool {
    RUNNER.set(r).is_ok()
}

fn runner() -> Option<&'static Arc<dyn ConversationRunner>> {
    RUNNER.get()
}

/// Starts the turn in the background and clears the busy marker when it ends.
/// The busy token is registered before returning so an immediate stop or delete
/// cannot miss a run that has not started yet.
fn spawn_turn(
    srv: &Arc<Server>,
    r: &Arc<dyn ConversationRunner>,
    c: apex_db::conversation::Conversation,
    msg: String,
    busy_key: String,
    user_message: Option<String>,
    source_task_ids: Vec<i64>,
) -> tokio::task::JoinHandle<()> {
    let cancel = srv.engine.register_chat_token(busy_key.clone());
    let fut = r.run(ConversationRun {
        conversation: c,
        message: msg,
        busy_key: busy_key.clone(),
        user_message,
        source_task_ids,
        cancel,
    });
    let srv = srv.clone();
    tokio::spawn(async move {
        fut.await;
        srv.engine.release_chat(&busy_key);
    })
}

pub(crate) fn load_profile_usable(profile: &apex_db::config::LLMProfile) -> bool {
    let cfg = apex_agent::provider::ProviderConfig::config_from(
        &profile.format,
        &profile.model,
        &profile.base_url,
        &profile.api_key,
        &profile.proxy,
    );
    !(cfg.api_key.is_empty() && cfg.needs_api_key())
}

/// `loadProfileConfig(id)` as a yes/no: the profile exists and has what its
/// format needs (an API key unless the format needs none).
async fn profile_usable(srv: &Server, id: i64) -> bool {
    match srv.db().profile_by_id(id).await {
        Ok(Some(p)) => load_profile_usable(&p),
        _ => false,
    }
}

/// `convByID`: resolves the `{id}` path value to a conversation (404 if absent).
async fn conv_by_id(srv: &Server, raw_id: &str) -> ApiResult<apex_db::conversation::Conversation> {
    let id: i64 = raw_id
        .parse()
        .map_err(|_| ApiError::bad_request("bad conversation id"))?;
    srv.db()
        .get_conversation(id)
        .await?
        .ok_or_else(|| ApiError::not_found("conversation not found"))
}

// ---------- handlers ----------

pub async fn list_conversations(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let cs = srv.db().list_conversations().await?;
    let items: Vec<Value> = cs
        .iter()
        .map(|c| {
            let mut v = serde_json::to_value(c).unwrap_or(Value::Null);
            if let Some(o) = v.as_object_mut() {
                o.insert(
                    "running".to_string(),
                    Value::Bool(srv.engine.is_chat_running(&conv_busy_key(c.id))),
                );
            }
            v
        })
        .collect();
    ok_json(json!({ "conversations": items }))
}

#[derive(Deserialize, Default)]
struct CreateConversationReq {
    #[serde(default)]
    agent_key: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    llm_profile_id: Option<i64>,
    /// Approval gate for asset targets, opt-in.
    #[serde(default)]
    target_gate: bool,
}

pub async fn create_conversation(
    State(srv): State<Arc<Server>>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let req: CreateConversationReq = decode_conversation_request(body).await?;
    let agent_key = req.agent_key.trim().to_string();
    if agent_key.is_empty() {
        return Err(ApiError::bad_request("agent_key cannot be empty"));
    }
    if agent_key.chars().count() > MAX_CONVERSATION_AGENT_KEY_RUNES {
        return Err(ApiError::bad_request(format!(
            "agent_key must be at most {MAX_CONVERSATION_AGENT_KEY_RUNES} characters"
        )));
    }
    if srv.db().get_agent_by_key(&agent_key).await?.is_none() {
        return Err(ApiError::not_found("agent not found"));
    }
    if let Some(pid) = req.llm_profile_id {
        if !profile_usable(&srv, pid).await {
            return Err(ApiError::bad_request(PROFILE_UNUSABLE));
        }
    }
    let title = match req.title.trim() {
        "" => "New conversation".to_string(),
        t => t.to_string(),
    };
    if title.chars().count() > MAX_CONVERSATION_TITLE_RUNES {
        return Err(ApiError::bad_request(format!(
            "Title must be at most {MAX_CONVERSATION_TITLE_RUNES} characters"
        )));
    }
    let c = srv
        .db()
        .create_conversation_gated(&agent_key, &title, req.llm_profile_id, req.target_gate)
        .await?;
    ok_json(c)
}

#[derive(Deserialize, Default)]
struct UpdateProfileReq {
    /// null clears the override
    #[serde(default)]
    llm_profile_id: Option<i64>,
}

/// `pgUpdateConversation`: `PATCH /api/conversations/{id}/profile`.
pub async fn update_conversation_profile(
    State(srv): State<Arc<Server>>,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let c = conv_by_id(&srv, &id).await?;
    let req: UpdateProfileReq = decode_conversation_request(body).await?;
    if let Some(pid) = req.llm_profile_id {
        if !profile_usable(&srv, pid).await {
            return Err(ApiError::bad_request(PROFILE_UNUSABLE));
        }
    }
    srv.db()
        .update_conversation_profile(c.id, req.llm_profile_id)
        .await?;
    ok_json(json!({ "ok": true }))
}

#[derive(Deserialize, Default)]
struct RenameReq {
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    pinned: Option<bool>,
    #[serde(default)]
    target_gate: Option<bool>,
}

/// `pgRenameConversation`: `PATCH /api/conversations/{id}` (title, pinned, target_gate).
pub async fn rename_conversation(
    State(srv): State<Arc<Server>>,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let c = conv_by_id(&srv, &id).await?;
    let req: RenameReq = decode_conversation_request(body).await?;
    if req.title.is_none() && req.pinned.is_none() && req.target_gate.is_none() {
        return Err(ApiError::bad_request(
            "Provide at least title, pinned or target_gate",
        ));
    }
    let title = match req.title {
        None => None,
        Some(t) => {
            let t = t.trim().to_string();
            if t.is_empty() {
                return Err(ApiError::bad_request("Title cannot be empty"));
            }
            if t.chars().count() > MAX_CONVERSATION_TITLE_RUNES {
                return Err(ApiError::bad_request(format!(
                    "Title must be at most {MAX_CONVERSATION_TITLE_RUNES} characters"
                )));
            }
            Some(t)
        }
    };
    let patch = apex_db::conversation::ConversationPatch {
        title,
        pinned: req.pinned,
        target_gate: req.target_gate,
    };
    match srv.db().update_conversation(c.id, &patch).await? {
        Some(updated) => ok_json(updated),
        None => Err(ApiError::not_found("conversation not found")),
    }
}

/// Removes the command-output spill directory of a deleted conversation's chat
/// session (`<data>/spill/sessions/conv-<id>`).
pub fn remove_conversation_spill(data_dir: &std::path::Path, id: i64) {
    let dir = PathBuf::from(apex_agent::spill::session_spill_dir(
        &data_dir.to_string_lossy(),
        &conv_busy_key(id),
    ));
    if let Err(e) = std::fs::remove_dir_all(&dir) {
        if e.kind() != std::io::ErrorKind::NotFound {
            warn!(
                "[conv {id}] remove the spill directory {}: {e}",
                dir.display()
            );
        }
    }
}

/// Aborts the in-flight run of a conversation (stopped by the user).
fn cancel_conversation(srv: &Server, id: i64) {
    srv.engine.cancel_chat(&conv_busy_key(id));
}

pub async fn delete_conversation(
    State(srv): State<Arc<Server>>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let c = conv_by_id(&srv, &id).await?;
    cancel_conversation(&srv, c.id);
    srv.db().delete_conversation(c.id).await?;
    remove_conversation_spill(srv.mgr.data_dir(), c.id);
    ok_json(json!({ "deleted": c.id }))
}

#[derive(Deserialize, Default)]
struct DeleteBatchReq {
    #[serde(default)]
    ids: Vec<i64>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct ConversationDeleteItem {
    pub id: i64,
    pub ok: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// Validates and de-duplicates the ids of a batch delete, keeping first-seen
/// order. At most 100 positive ids.
pub fn normalize_delete_ids(ids: &[i64]) -> Result<Vec<i64>, String> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::with_capacity(ids.len());
    for &id in ids {
        if id <= 0 {
            return Err("invalid conversation id".to_string());
        }
        if seen.insert(id) {
            out.push(id);
        }
    }
    if out.is_empty() || out.len() > MAX_CONVERSATION_DELETE_BATCH {
        return Err(format!(
            "ids must contain 1-{MAX_CONVERSATION_DELETE_BATCH} entries"
        ));
    }
    Ok(out)
}

/// Per-id result of a batch delete: missing ids are reported per item so a stale
/// list does not hide what was actually removed.
pub fn delete_items(ids: &[i64], deleted: &[i64]) -> Vec<ConversationDeleteItem> {
    let set: std::collections::HashSet<i64> = deleted.iter().copied().collect();
    ids.iter()
        .map(|&id| {
            let ok = set.contains(&id);
            ConversationDeleteItem {
                id,
                ok,
                error: if ok {
                    String::new()
                } else {
                    "conversation not found".to_string()
                },
            }
        })
        .collect()
}

/// `pgDeleteConversationsBatch`: deletes up to 100 selected conversations in one
/// database statement.
pub async fn delete_conversations_batch(
    State(srv): State<Arc<Server>>,
    body: Body,
) -> ApiResult<Json<Value>> {
    let req: DeleteBatchReq = decode_conversation_request(body).await?;
    let ids = normalize_delete_ids(&req.ids).map_err(ApiError::bad_request)?;
    for &id in &ids {
        cancel_conversation(&srv, id);
    }
    let deleted = srv.db().delete_conversations(&ids).await?;
    for &id in &deleted {
        remove_conversation_spill(srv.mgr.data_dir(), id);
    }
    ok_json(json!({ "items": delete_items(&ids, &deleted) }))
}

#[derive(Deserialize, Default)]
pub struct MessagesQuery {
    #[serde(default)]
    pub since: Option<String>,
    #[serde(default)]
    pub before: Option<String>,
    #[serde(default)]
    pub limit: Option<String>,
}

/// `pgConversationMessages`: the steps after `?since=cursor` (live poll), or a
/// history page (`?before=N`, newest page without it), plus whether a turn is
/// still running. Same item shape as the task activity stream.
pub async fn conversation_messages(
    State(srv): State<Arc<Server>>,
    Path(id): Path<String>,
    Query(q): Query<MessagesQuery>,
) -> ApiResult<Json<Value>> {
    let c = conv_by_id(&srv, &id).await?;
    let running = srv.engine.is_chat_running(&conv_busy_key(c.id));

    // Incremental tail, capped so a huge limit cannot materialise the whole transcript.
    if let Some(sv) = q.since.as_deref().filter(|s| !s.is_empty()) {
        let since = sv.parse::<i64>().unwrap_or(0);
        let (items, cursor) = srv.db().conv_activity_list(c.id, since, 1000).await?;
        return ok_json(json!({
            "items": activity_dtos(&items), "cursor": cursor, "running": running, "hasMore": false,
        }));
    }

    // History page (reverse pagination): the latest page, or the page of older
    // steps ending before id N. hasMore lets the client stop at the top of the thread.
    let before = q
        .before
        .as_deref()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);
    let limit = conv_message_limit(q.limit.as_deref().unwrap_or(""), 200, 200);
    let (items, has_more) = srv.db().conv_activity_page(c.id, before, limit).await?;
    let cursor = items.last().map(|a| a.id).unwrap_or(before);
    ok_json(json!({
        "items": activity_dtos(&items), "cursor": cursor, "running": running, "hasMore": has_more,
    }))
}

/// `pgConversationMsgDetail`: lazily returns one step's full detail blob.
pub async fn conversation_msg_detail(
    State(srv): State<Arc<Server>>,
    Path((id, seq)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let c = conv_by_id(&srv, &id).await?;
    let seq: i64 = seq.parse().map_err(|_| ApiError::bad_request("bad seq"))?;
    let detail = srv.db().conv_activity_detail(c.id, seq).await?;
    ok_json(json!({ "detail": detail }))
}

/// `pgStopConversation`: aborts the in-flight run of one conversation (the stop
/// button). Only this session's run is cancelled; the trigger queue is untouched,
/// so the agent's next queued fire still starts.
pub async fn stop_conversation(
    State(srv): State<Arc<Server>>,
    Path(id): Path<String>,
) -> ApiResult<Json<Value>> {
    let c = conv_by_id(&srv, &id).await?;
    if srv.engine.cancel_chat(&conv_busy_key(c.id)) {
        ok_json(json!({ "status": "stopping" }))
    } else {
        ok_json(json!({ "status": "idle" })) // nothing running
    }
}

#[derive(Deserialize, Default)]
struct SendMessageReq {
    #[serde(default)]
    message: String,
    /// Files uploaded via `/api/chat/upload` (paths relative to the conversation working dir).
    #[serde(default)]
    attachments: Vec<ChatAttachment>,
}

/// `@`-mention expansion is `chat_mentions.go`, which is ported separately.
fn prepare_chat_mention_message(msg: &str) -> ApiResult<String> {
    Ok(msg.to_string())
}

/// `pgSendConversationMessage`: persists the human turn, then runs the agent in
/// the background (steps stream to conversation_activities, polled by the client).
/// One in-flight turn per conversation.
pub async fn send_conversation_message(
    State(srv): State<Arc<Server>>,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let c = conv_by_id(&srv, &id).await?;
    let req: SendMessageReq = decode_json(read_body(body, DECODE_MAX_BYTES).await?)?;
    let msg = req.message.trim().to_string();
    if msg.is_empty() && req.attachments.is_empty() {
        return Err(ApiError::bad_request("Message cannot be empty"));
    }
    let agent_message = prepare_chat_mention_message(&msg)?;
    // Same resolution as the background runner: honour the agent binding / this
    // conversation's chosen profile before the global config.
    let r = runner().ok_or_else(|| {
        ApiError::service_unavailable(
            "The chat agent is not available: no conversation runner is registered",
        )
    })?;
    r.available(&c).map_err(ApiError::service_unavailable)?;

    let busy_key = conv_busy_key(c.id);
    if srv.engine.is_chat_running(&busy_key) {
        return Err(ApiError::conflict(
            "This conversation is still processing the previous message; please wait",
        ));
    }

    // Persist and float the human turn; auto-title the thread from the first
    // message. Worker is the agent key (not "user") so the transcript stays a
    // single lane; kind='user' already right-aligns it as a human bubble.
    let mut ua = user_activity_with_attachments(&c.agent_key, &msg, &req.attachments);
    ua.summary = first_line(&msg, 200);
    if ua.detail.is_empty() {
        ua.detail = msg.clone();
    }
    if let Err(e) = srv.db().append_conv_activity(c.id, &ua).await {
        warn!("[conv {}] append user msg failed: {e}", c.id);
    }
    if c.title.is_empty() || c.title == "New conversation" {
        let mut title = first_line(&msg, 40);
        if title.is_empty() {
            title = "Message with attachments".to_string();
        }
        let _ = srv.db().rename_conversation(c.id, &title).await;
    }
    let _ = srv.db().touch_conversation(c.id).await;

    // Absolute attachment paths so the chat agent opens them with its Read/Bash
    // tools: baseDir is the agent's per-session CWD (<data>/sessions/conv-<id>).
    let base_dir = srv.mgr.data_dir().join("sessions").join(&busy_key);
    let full = compose_agent_message(&agent_message, &req.attachments, &base_dir);
    let _ = spawn_turn(&srv, r, c, full, busy_key, Some(msg), Vec::new());
    Ok((StatusCode::ACCEPTED, Json(json!({ "status": "accepted" }))))
}

// ---------- P3 trigger queue ----------

/// One queued trigger fire.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TriggeredRun {
    pub agent_key: String,
    pub title: String,
    pub message: String,
    pub task_id: i64,
    pub task_desc: String,
    pub task_goal: String,
    pub mergeable: bool,
    pub source_task_ids: Vec<i64>,
    pub target_gate: bool,
}

/// An agent's cached P3 trigger post-processing policy (the agents table
/// `trigger_*` columns), read once per fire so the pump never touches the DB
/// while holding the queue lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TriggerBehavior {
    /// `serial` | `parallel`
    pub run_mode: String,
    /// `by_task` | `all` | `none` (used by serial; parallel ignores it)
    pub merge_mode: String,
    /// Per-agent concurrency cap used by parallel; <= 0 is unlimited.
    pub max_parallel: i32,
}

impl Default for TriggerBehavior {
    fn default() -> Self {
        Self {
            run_mode: "serial".into(),
            merge_mode: "all".into(),
            max_parallel: 5,
        }
    }
}

impl TriggerBehavior {
    /// Falls back to safe defaults (serial / all / 5) on an unknown enum value.
    pub fn from_agent(a: &apex_db::config::Agent) -> Self {
        let mut b = Self::default();
        if a.trigger_run_mode == "parallel" {
            b.run_mode = "parallel".into();
        }
        if matches!(a.trigger_merge_mode.as_str(), "by_task" | "all" | "none") {
            b.merge_mode = a.trigger_merge_mode.clone();
        }
        b.max_parallel = a.trigger_max_parallel;
        b
    }
}

/// Renders a task's description/goal once. Same-task fires share this block, so
/// the scheduler no longer repeats it per event. Empty for interval/none triggers
/// (no task context). desc/goal are truncated to keep even a single copy bounded.
pub fn task_context_header(task_id: i64, desc: &str, goal: &str) -> String {
    if desc.is_empty() && goal.is_empty() {
        return String::new();
    }
    if !goal.is_empty() {
        return format!(
            "[Task #{task_id} {} (goal: {})]",
            trunc_runes(desc, 200),
            trunc_runes(goal, 500)
        );
    }
    format!("[Task #{task_id} {}]", trunc_runes(desc, 200))
}

/// The message actually sent to the agent for a single (non-merged) fire: the
/// task-context header (written once) followed by the event body. Merged runs
/// embed their per-task headers inline and clear desc/goal, so theirs is unchanged.
pub fn final_trigger_message(item: &TriggeredRun) -> String {
    let h = task_context_header(item.task_id, &item.task_desc, &item.task_goal);
    if h.is_empty() {
        item.message.clone()
    } else {
        format!("{h}\n{}", item.message)
    }
}

/// The deduped, first-seen-ordered tasks whose events fired one (possibly merged) run.
pub fn trigger_source_tasks(items: &[TriggeredRun]) -> Vec<i64> {
    let mut out = Vec::new();
    for it in items {
        for &id in &it.source_task_ids {
            if id > 0 && !out.contains(&id) {
                out.push(id);
            }
        }
    }
    out
}

/// Whether any fire of a merged run came from a gated task.
pub fn any_trigger_gated(items: &[TriggeredRun]) -> bool {
    items.iter().any(|i| i.target_gate)
}

/// Folds several same-task event fires into one run: the shared task-context
/// header written ONCE, then each fire's event body.
pub fn merge_triggered_runs(items: Vec<TriggeredRun>) -> TriggeredRun {
    if items.len() == 1 {
        return items.into_iter().next().unwrap();
    }
    let first = &items[0];
    let mut b = format!(
        "[This conversation merges task #{}'s {} trigger events; handle them together]\n",
        first.task_id,
        items.len()
    );
    let h = task_context_header(first.task_id, &first.task_desc, &first.task_goal);
    if !h.is_empty() {
        b.push_str(&format!("{h}\n")); // same task: task context appears once
    }
    for (i, it) in items.iter().enumerate() {
        b.push_str(&format!("\n── trigger {} ──\n{}\n", i + 1, it.message));
    }
    TriggeredRun {
        agent_key: first.agent_key.clone(),
        title: format!(
            "Merged triggers · task#{} · {} items",
            first.task_id,
            items.len()
        ),
        message: b,
        task_id: first.task_id,
        mergeable: true,
        source_task_ids: trigger_source_tasks(&items),
        target_gate: any_trigger_gated(&items),
        // task_desc/task_goal left empty: header already embedded above.
        ..Default::default()
    }
}

/// Folds the ENTIRE queued burst into one run (merge_mode='all'), regardless of
/// type. Events are grouped by task (tasks in first-appearance order, events in
/// their original order within a task), so each task's context header is written
/// exactly ONCE even when fires from different tasks interleave in the queue.
pub fn merge_all_runs(items: Vec<TriggeredRun>) -> TriggeredRun {
    if items.len() == 1 {
        return items.into_iter().next().unwrap();
    }
    let mut order: Vec<i64> = Vec::new();
    let mut groups: HashMap<i64, Vec<&TriggeredRun>> = HashMap::new();
    for it in &items {
        if !groups.contains_key(&it.task_id) {
            order.push(it.task_id);
        }
        groups.entry(it.task_id).or_default().push(it);
    }
    let first = &items[0];
    let mut b = format!(
        "[This conversation merges {} queued trigger events across {} tasks; handle them together]\n",
        items.len(),
        order.len()
    );
    let mut seq = 0;
    for tid in &order {
        let g = &groups[tid];
        let h = task_context_header(*tid, &g[0].task_desc, &g[0].task_goal);
        if !h.is_empty() {
            b.push_str(&format!("\n{h}\n")); // same task: context appears once
        }
        for it in g {
            seq += 1;
            b.push_str(&format!(
                "\n── trigger {seq} (task#{tid}) ──\n{}\n",
                it.message
            ));
        }
    }
    TriggeredRun {
        agent_key: first.agent_key.clone(),
        title: format!("Merged triggers · all · {} items", items.len()),
        message: b,
        task_id: first.task_id,
        mergeable: true,
        source_task_ids: trigger_source_tasks(&items),
        target_gate: any_trigger_gated(&items),
        ..Default::default()
    }
}

#[derive(Default)]
struct AgentQueue {
    queue: Vec<TriggeredRun>,
    active: usize,
    cfg: TriggerBehavior,
}

/// The per-agent trigger queues: serial agents run one fire at a time
/// (optionally merging by task / all / none), parallel agents one conversation
/// per fire up to `trigger_max_parallel`. Distinct agents always run concurrently.
/// Pure state: [`TriggerQueue::enqueue`] and [`TriggerQueue::finish`] return the
/// runs to start.
#[derive(Default)]
pub struct TriggerQueue {
    agents: Mutex<HashMap<String, AgentQueue>>,
}

impl TriggerQueue {
    /// Pops the next run from the agent's queue per the merge mode:
    /// parallel / none: one head item, no merge; by_task: head + all queued
    /// same-task mergeable fires merged into one; all: the ENTIRE queue merged.
    fn next_trigger_run(q: &mut AgentQueue) -> TriggeredRun {
        let cfg = &q.cfg;
        if cfg.run_mode == "parallel" || cfg.merge_mode == "none" {
            return q.queue.remove(0);
        }
        if cfg.merge_mode == "all" {
            return merge_all_runs(std::mem::take(&mut q.queue));
        }
        // by_task: head + same-task mergeable fires.
        let mut items = std::mem::take(&mut q.queue).into_iter();
        let head = items.next().expect("non-empty queue");
        if !head.mergeable || head.task_id == 0 {
            q.queue = items.collect();
            return head;
        }
        let task_id = head.task_id;
        let mut group = vec![head];
        let mut rest = Vec::new();
        for it in items {
            if it.mergeable && it.task_id == task_id {
                group.push(it);
            } else {
                rest.push(it);
            }
        }
        q.queue = rest;
        merge_triggered_runs(group)
    }

    /// Launches queued fires for one agent up to its concurrency limit. Serial is
    /// limit 1; parallel is `max_parallel` (<= 0 is unlimited).
    fn pump(q: &mut AgentQueue) -> Vec<TriggeredRun> {
        let limit = if q.cfg.run_mode == "parallel" {
            if q.cfg.max_parallel <= 0 {
                usize::MAX
            } else {
                q.cfg.max_parallel as usize
            }
        } else {
            1
        };
        let mut out = Vec::new();
        while q.active < limit && !q.queue.is_empty() {
            out.push(Self::next_trigger_run(q));
            q.active += 1;
        }
        out
    }

    /// Queues a fire and returns the runs to start now.
    pub fn enqueue(&self, cfg: TriggerBehavior, item: TriggeredRun) -> Vec<TriggeredRun> {
        let mut guard = self.agents.lock();
        let q = guard.entry(item.agent_key.clone()).or_default();
        q.cfg = cfg;
        q.queue.push(item);
        Self::pump(q)
    }

    /// Records that a run of `agent_key` ended and returns the runs to start in
    /// the freed slot (cleaning up the agent's state when fully idle).
    pub fn finish(&self, agent_key: &str) -> Vec<TriggeredRun> {
        let mut guard = self.agents.lock();
        let Some(q) = guard.get_mut(agent_key) else {
            return Vec::new();
        };
        q.active = q.active.saturating_sub(1);
        if q.active == 0 && q.queue.is_empty() {
            guard.remove(agent_key);
            return Vec::new();
        }
        Self::pump(q)
    }

    /// Number of queued (not yet started) fires of an agent.
    pub fn queued(&self, agent_key: &str) -> usize {
        self.agents
            .lock()
            .get(agent_key)
            .map_or(0, |q| q.queue.len())
    }

    pub fn active(&self, agent_key: &str) -> usize {
        self.agents.lock().get(agent_key).map_or(0, |q| q.active)
    }
}

fn trigger_queue() -> &'static TriggerQueue {
    static Q: OnceLock<TriggerQueue> = OnceLock::new();
    Q.get_or_init(TriggerQueue::default)
}

/// `readTriggerBehavior`: an agent's policy, defaulting on any error.
async fn read_trigger_behavior(srv: &Server, agent_key: &str) -> TriggerBehavior {
    match srv.db().get_agent_by_key(agent_key).await {
        Ok(Some(a)) => TriggerBehavior::from_agent(&a),
        _ => TriggerBehavior::default(),
    }
}

/// `StartTriggeredRun`: enqueues a P3 trigger fire for `agent_key` and pumps the
/// queue. Does nothing without a conversation runner.
#[allow(clippy::too_many_arguments)]
pub async fn start_triggered_run(
    srv: &Arc<Server>,
    agent_key: &str,
    title: &str,
    message: &str,
    task_id: i64,
    mergeable: bool,
    task_desc: &str,
    task_goal: &str,
) {
    let Some(r) = runner() else {
        return;
    };
    let cfg = read_trigger_behavior(srv, agent_key).await; // DB read before the queue lock
    // A conversation triggered by a gated task is gated (the flag only, never pins).
    let gated = if task_id > 0 {
        matches!(srv.db().get_task(task_id).await, Ok(Some(t)) if t.target_gate)
    } else {
        false
    };
    let item = TriggeredRun {
        agent_key: agent_key.to_string(),
        title: title.to_string(),
        message: message.to_string(),
        task_id,
        task_desc: task_desc.to_string(),
        task_goal: task_goal.to_string(),
        mergeable,
        source_task_ids: if task_id > 0 {
            vec![task_id]
        } else {
            Vec::new()
        },
        target_gate: gated,
    };
    for run in trigger_queue().enqueue(cfg, item) {
        launch(srv.clone(), r.clone(), run);
    }
}

fn launch(srv: Arc<Server>, r: Arc<dyn ConversationRunner>, item: TriggeredRun) {
    tokio::spawn(async move {
        let agent_key = item.agent_key.clone();
        // A panic in the run must not wedge the agent's queue.
        let h = tokio::spawn(run_triggered_run(srv.clone(), r.clone(), item));
        if let Err(e) = h.await {
            warn!("[trigger] run for {agent_key} panicked: {e}");
        }
        for next in trigger_queue().finish(&agent_key) {
            launch(srv.clone(), r.clone(), next);
        }
    });
}

/// `runTriggeredRun`: creates the conversation for one queued fire, records the
/// human turn, and runs it (returns when the run ends).
async fn run_triggered_run(srv: Arc<Server>, r: Arc<dyn ConversationRunner>, item: TriggeredRun) {
    let c = match srv
        .db()
        .create_conversation_gated(
            &item.agent_key,
            &first_line(&item.title, 60),
            None,
            item.target_gate,
        )
        .await
    {
        Ok(c) => c,
        Err(e) => {
            warn!(
                "[trigger] create conversation for {} failed: {e}",
                item.agent_key
            );
            return;
        }
    };
    let msg = final_trigger_message(&item); // prepend the task-context header for single fires
    let act = apex_db::exploration::Activity {
        worker: item.agent_key.clone(),
        kind: "user".into(),
        summary: first_line(&msg, 200),
        detail: msg.clone(),
        ..Default::default()
    };
    if let Err(e) = srv.db().append_conv_activity(c.id, &act).await {
        warn!("[trigger] append msg failed: {e}");
    }
    info!("[trigger] conversation {} for {}", c.id, item.agent_key);
    let busy_key = conv_busy_key(c.id);
    let handle = spawn_turn(
        &srv,
        &r,
        c,
        msg,
        busy_key,
        None,
        item.source_task_ids.clone(),
    );
    let _ = handle.await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_limit() {
        assert_eq!(conv_message_limit("", 200, 200), 200, "default");
        assert_eq!(conv_message_limit("50", 200, 200), 50);
        assert_eq!(
            conv_message_limit("2147483646", 200, 200),
            200,
            "huge history"
        );
        assert_eq!(
            conv_message_limit("2147483646", 1000, 1000),
            1000,
            "huge since"
        );
        assert_eq!(conv_message_limit("-1", 200, 200), 200, "negative");
        assert_eq!(conv_message_limit("abc", 200, 200), 200, "garbage");
        assert_eq!(conv_message_limit("0", 200, 50), 50);
    }

    #[test]
    fn first_line_cases() {
        assert_eq!(first_line("  hello\r\nworld ", 200), "hello");
        assert_eq!(first_line("abcdef", 3), "abc…");
        assert_eq!(first_line("日本語テキスト", 3), "日本語…");
        assert_eq!(first_line("", 5), "");
        assert_eq!(first_line("\nfoo", 5), "foo");
    }

    #[test]
    fn busy_key_matches_session_id() {
        assert_eq!(conv_busy_key(42), "conv-42");
    }

    fn run(agent: &str, task: i64, msg: &str) -> TriggeredRun {
        TriggeredRun {
            agent_key: agent.into(),
            title: format!("t{task}"),
            message: msg.into(),
            task_id: task,
            task_desc: format!("desc{task}"),
            task_goal: String::new(),
            mergeable: true,
            source_task_ids: if task > 0 { vec![task] } else { vec![] },
            target_gate: false,
        }
    }

    #[test]
    fn context_header() {
        assert_eq!(task_context_header(1, "", ""), "");
        assert_eq!(task_context_header(7, "d", ""), "[Task #7 d]");
        assert_eq!(task_context_header(7, "d", "g"), "[Task #7 d (goal: g)]");
        let long = "x".repeat(300);
        let h = task_context_header(7, &long, "");
        assert!(h.contains("…(truncated, 300 chars in total)"), "{h}");
        let single = run("a", 3, "body");
        assert_eq!(final_trigger_message(&single), "[Task #3 desc3]\nbody");
        let mut none = run("a", 0, "body");
        none.task_desc.clear();
        assert_eq!(final_trigger_message(&none), "body");
    }

    #[test]
    fn merge_same_task() {
        let m = merge_triggered_runs(vec![run("a", 3, "one"), run("a", 3, "two")]);
        assert_eq!(
            m.message,
            "[This conversation merges task #3's 2 trigger events; handle them together]\n[Task #3 desc3]\n\n── trigger 1 ──\none\n\n── trigger 2 ──\ntwo\n"
        );
        assert_eq!(m.title, "Merged triggers · task#3 · 2 items");
        assert!(m.mergeable && m.task_desc.is_empty() && m.task_goal.is_empty());
        assert_eq!(m.source_task_ids, vec![3]);
        let single = merge_triggered_runs(vec![run("a", 3, "one")]);
        assert_eq!(single, run("a", 3, "one"));
    }

    #[test]
    fn merge_all_groups_by_task_in_first_seen_order() {
        let mut gated = run("a", 5, "e");
        gated.target_gate = true;
        let items = vec![
            run("a", 3, "a1"),
            run("a", 5, "b1"),
            run("a", 3, "a2"),
            gated,
        ];
        let m = merge_all_runs(items);
        assert_eq!(
            m.message,
            "[This conversation merges 4 queued trigger events across 2 tasks; handle them together]\n\n[Task #3 desc3]\n\n── trigger 1 (task#3) ──\na1\n\n── trigger 2 (task#3) ──\na2\n\n[Task #5 desc5]\n\n── trigger 3 (task#5) ──\nb1\n\n── trigger 4 (task#5) ──\ne\n"
        );
        assert_eq!(m.title, "Merged triggers · all · 4 items");
        assert_eq!(m.source_task_ids, vec![3, 5], "deduped, first-seen order");
        assert!(m.target_gate, "any gated fire gates the merged run");
        assert_eq!(m.task_id, 3);
    }

    #[test]
    fn source_tasks_skip_non_positive_and_duplicates() {
        let mut a = run("a", 3, "x");
        a.source_task_ids = vec![0, 3, 3, -1, 9];
        assert_eq!(trigger_source_tasks(&[a, run("a", 9, "y")]), vec![3, 9]);
        assert!(!any_trigger_gated(&[run("a", 1, "x")]));
    }

    fn cfg(run_mode: &str, merge: &str, max: i32) -> TriggerBehavior {
        TriggerBehavior {
            run_mode: run_mode.into(),
            merge_mode: merge.into(),
            max_parallel: max,
        }
    }

    #[test]
    fn serial_all_merges_the_burst_and_drains() {
        let q = TriggerQueue::default();
        let c = cfg("serial", "all", 5);
        let first = q.enqueue(c.clone(), run("a", 1, "one"));
        assert_eq!(first.len(), 1, "first fire starts at once");
        assert_eq!(first[0].message, "one");
        assert!(
            q.enqueue(c.clone(), run("a", 1, "two")).is_empty(),
            "serial: one at a time"
        );
        assert!(q.enqueue(c.clone(), run("a", 2, "three")).is_empty());
        assert_eq!(q.queued("a"), 2);
        let next = q.finish("a");
        assert_eq!(next.len(), 1);
        assert!(
            next[0].title.starts_with("Merged triggers · all · 2"),
            "{}",
            next[0].title
        );
        assert_eq!(q.queued("a"), 0);
        assert!(q.finish("a").is_empty());
        assert_eq!(q.active("a"), 0, "idle agent state is removed");
    }

    #[test]
    fn serial_by_task_merges_same_task_only() {
        let q = TriggerQueue::default();
        let c = cfg("serial", "by_task", 5);
        assert_eq!(q.enqueue(c.clone(), run("a", 1, "h")).len(), 1);
        q.enqueue(c.clone(), run("a", 2, "b1"));
        q.enqueue(c.clone(), run("a", 1, "c1"));
        q.enqueue(c.clone(), run("a", 2, "b2"));
        let next = q.finish("a");
        assert_eq!(next.len(), 1);
        assert!(
            next[0].title.contains("task#2 · 2 items"),
            "{}",
            next[0].title
        );
        assert_eq!(q.queued("a"), 1, "the task-1 fire keeps its place");
        let next = q.finish("a");
        assert_eq!(next[0].message, "c1");
        // A non-mergeable head runs alone.
        let mut solo = run("b", 1, "s1");
        solo.mergeable = false;
        q.enqueue(c.clone(), run("b", 1, "first"));
        q.enqueue(c.clone(), solo);
        q.enqueue(c.clone(), run("b", 1, "s2"));
        assert_eq!(q.finish("b")[0].message, "s1");
    }

    #[test]
    fn serial_none_keeps_every_fire() {
        let q = TriggerQueue::default();
        let c = cfg("serial", "none", 5);
        q.enqueue(c.clone(), run("a", 1, "1"));
        q.enqueue(c.clone(), run("a", 1, "2"));
        q.enqueue(c.clone(), run("a", 1, "3"));
        assert_eq!(q.finish("a")[0].message, "2");
        assert_eq!(q.finish("a")[0].message, "3");
        assert!(q.finish("a").is_empty());
    }

    #[test]
    fn parallel_respects_the_cap_and_agents_are_independent() {
        let q = TriggerQueue::default();
        let c = cfg("parallel", "all", 2);
        assert_eq!(q.enqueue(c.clone(), run("a", 1, "1")).len(), 1);
        assert_eq!(q.enqueue(c.clone(), run("a", 1, "2")).len(), 1);
        assert!(
            q.enqueue(c.clone(), run("a", 1, "3")).is_empty(),
            "cap of 2 reached"
        );
        assert_eq!(q.active("a"), 2);
        assert_eq!(
            q.enqueue(c.clone(), run("b", 1, "x")).len(),
            1,
            "another agent runs concurrently"
        );
        let next = q.finish("a");
        assert_eq!(
            (next.len(), next[0].message.as_str()),
            (1, "3"),
            "parallel never merges"
        );
        // max_parallel <= 0 is unlimited.
        let u = cfg("parallel", "all", 0);
        for i in 0..20 {
            assert_eq!(q.enqueue(u.clone(), run("u", 1, &format!("{i}"))).len(), 1);
        }
    }

    #[test]
    fn behavior_defaults_and_unknown_values() {
        let mut a = apex_db::config::Agent::default();
        assert_eq!(TriggerBehavior::from_agent(&a).run_mode, "serial");
        a.trigger_run_mode = "parallel".into();
        a.trigger_merge_mode = "bogus".into();
        a.trigger_max_parallel = 3;
        let b = TriggerBehavior::from_agent(&a);
        assert_eq!(
            (b.run_mode.as_str(), b.merge_mode.as_str(), b.max_parallel),
            ("parallel", "all", 3)
        );
        a.trigger_merge_mode = "by_task".into();
        assert_eq!(TriggerBehavior::from_agent(&a).merge_mode, "by_task");
    }

    #[test]
    fn delete_batch_validation() {
        assert_eq!(normalize_delete_ids(&[3, 1, 3, 2]).unwrap(), vec![3, 1, 2]);
        assert_eq!(
            normalize_delete_ids(&[1, 0]).unwrap_err(),
            "invalid conversation id"
        );
        assert_eq!(
            normalize_delete_ids(&[-5]).unwrap_err(),
            "invalid conversation id"
        );
        assert_eq!(
            normalize_delete_ids(&[]).unwrap_err(),
            "ids must contain 1-100 entries"
        );
        let many: Vec<i64> = (1..=101).collect();
        assert_eq!(
            normalize_delete_ids(&many).unwrap_err(),
            "ids must contain 1-100 entries"
        );
        assert_eq!(normalize_delete_ids(&many[..100]).unwrap().len(), 100);
        // 101 entries that collapse to 100 distinct ids are fine.
        let mut dup: Vec<i64> = (1..=100).collect();
        dup.push(1);
        assert_eq!(normalize_delete_ids(&dup).unwrap().len(), 100);
    }

    #[test]
    fn delete_items_report_missing_ids() {
        let items = delete_items(&[1, 2, 3], &[3, 1]);
        assert_eq!(
            items,
            vec![
                ConversationDeleteItem {
                    id: 1,
                    ok: true,
                    error: String::new()
                },
                ConversationDeleteItem {
                    id: 2,
                    ok: false,
                    error: "conversation not found".into()
                },
                ConversationDeleteItem {
                    id: 3,
                    ok: true,
                    error: String::new()
                },
            ]
        );
        let v = serde_json::to_value(&items).unwrap();
        assert_eq!(v[0], json!({ "id": 1, "ok": true }));
        assert_eq!(
            v[1],
            json!({ "id": 2, "ok": false, "error": "conversation not found" })
        );
    }

    #[test]
    fn activity_dto_shape() {
        let a = apex_db::exploration::Activity {
            id: 9,
            node_id: Some(4),
            worker: "w".into(),
            kind: "user".into(),
            summary: "s".into(),
            created_at: chrono::DateTime::parse_from_rfc3339("2026-01-02T03:04:05Z")
                .unwrap()
                .into(),
            source_task_id: 12,
            ..Default::default()
        };
        let v = serde_json::to_value(activity_dto(&a)).unwrap();
        assert_eq!(v["seq"], 9);
        assert_eq!(v["intent_id"], "4");
        assert_eq!(v["ts"], "2026-01-02T03:04:05Z");
        assert_eq!(v["source_task_id"], "12");
        assert_eq!(v["is_error"], false);
        assert!(
            v.get("detail").is_none() && v.get("tool").is_none() && v.get("inherited").is_none()
        );
    }

    #[test]
    fn spill_dir_is_removed_and_missing_is_fine() {
        let dir = tempfile::tempdir().unwrap();
        let spill = PathBuf::from(apex_agent::spill::session_spill_dir(
            &dir.path().to_string_lossy(),
            "conv-5",
        ));
        std::fs::create_dir_all(&spill).unwrap();
        std::fs::write(spill.join("out.txt"), "x").unwrap();
        remove_conversation_spill(dir.path(), 5);
        assert!(!spill.exists());
        remove_conversation_spill(dir.path(), 5); // already gone: no panic, no warning
    }

    #[tokio::test]
    async fn body_limits() {
        let ok = serde_json::to_vec(&json!({ "ids": [1] })).unwrap();
        let v: Value = decode_conversation_request(Body::from(ok)).await.unwrap();
        assert_eq!(v["ids"][0], 1);
        let big = vec![b' '; MAX_CONVERSATION_REQUEST_BYTES + 1];
        let e = decode_conversation_request::<Value>(Body::from(big))
            .await
            .unwrap_err();
        assert_eq!(
            (e.status, e.message.as_str()),
            (StatusCode::PAYLOAD_TOO_LARGE, "Request body too large")
        );
        let exact = format!(
            "{{\"a\":\"{}\"}}",
            "x".repeat(MAX_CONVERSATION_REQUEST_BYTES - 8)
        );
        assert_eq!(exact.len(), MAX_CONVERSATION_REQUEST_BYTES);
        assert!(
            decode_conversation_request::<Value>(Body::from(exact))
                .await
                .is_ok()
        );
        let e = decode_conversation_request::<Value>(Body::from("{nope"))
            .await
            .unwrap_err();
        assert_eq!(e.status, StatusCode::BAD_REQUEST);
    }
}
