//! Task and intent lifecycle controls (Go `server/task_control.go`): pause,
//! resume, resume_planning, intent pause/resume/cancel and the batch helpers.
//!
//! Pause and resume are serialized with admission and deletion through the
//! engine's lifecycle lock (Go `concMu`) and the per-task operation counter,
//! so a request that raced a delete never commits a contradictory state.

use apex_agent::cancelcause::{
    AbortCause, abort_operator_handoff, abort_paused_by_user, abort_work_cancelled_by_user,
    abort_work_paused_by_user,
};
use apex_db::DbError;
use apex_db::constants::{KIND_GOAL, KIND_INTENT, STATE_INTENT_DELETED};
use apex_db::exploration::{IntentCleanup, Node};
use apex_db::tasks::{Task, is_terminal};
use serde::Serialize;
use serde_json::Value;
use std::collections::HashSet;
use tracing::{info, warn};

use crate::Server;
use crate::engine::Engine;
use crate::error::{ApiError, ApiResult};

pub const MAX_BATCH_CONTROL_IDS: usize = 100;

/// The request body cap of the batch control endpoint.
pub const MAX_BATCH_CONTROL_BODY: usize = 256 << 10;

const DELETING_MSG: &str = "task is being deleted, control unavailable";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct TaskControlResult {
    pub id: String,
    pub paused: bool,
    pub queued: bool,
    pub status: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct IntentControlResult {
    pub id: i64,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted: Option<IntentCleanup>,
}

/// One requested batch id together with whether it parsed. Invalid ids are
/// kept rather than dropped so the response can name them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedTaskId {
    pub id: String,
    pub valid: bool,
}

/// The canonical decimal form of a positive task id.
pub fn canonical_task_id(raw: &str) -> Option<String> {
    match raw.parse::<i64>() {
        Ok(n) if n > 0 => Some(n.to_string()),
        _ => None,
    }
}

/// Trims, canonicalizes and de-duplicates the ids of one batch request while
/// preserving the caller's order. Shared by every batch endpoint so they agree
/// on what counts as a duplicate.
pub fn normalize_batch_task_ids(raw: &[String]) -> Vec<ParsedTaskId> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut seen_invalid: HashSet<String> = HashSet::new();
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let trimmed = item.trim().to_string();
        match canonical_task_id(&trimmed) {
            None => {
                if !seen_invalid.insert(trimmed.clone()) {
                    continue;
                }
                out.push(ParsedTaskId {
                    id: trimmed,
                    valid: false,
                });
            }
            Some(id) => {
                if !seen.insert(id.clone()) {
                    continue;
                }
                out.push(ParsedTaskId { id, valid: true });
            }
        }
    }
    out
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct BatchControlItem {
    pub id: String,
    pub ok: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub status: String,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub queued: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
}

/// Applies one batch action to every requested id (Go `controlTasksBatch`
/// after request validation). Per-id failures are reported in the item, never
/// abort the batch.
pub async fn control_batch_items(
    srv: &Server,
    ids: &[ParsedTaskId],
    action: &str,
) -> Vec<BatchControlItem> {
    let mut items = Vec::with_capacity(ids.len());
    for parsed in ids {
        let mut item = BatchControlItem {
            id: parsed.id.clone(),
            ..Default::default()
        };
        if !parsed.valid {
            item.error = "bad task id".into();
            items.push(item);
            continue;
        }
        let task_id: i64 = parsed.id.parse().unwrap_or(0);
        match srv.db().get_task(task_id).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                item.error = "task not found".into();
                items.push(item);
                continue;
            }
            Err(e) => {
                item.error = e.to_string();
                items.push(item);
                continue;
            }
        }
        match apply_task_control(srv, task_id, action).await {
            Ok(result) => {
                item.ok = true;
                item.status = result.status;
                item.queued = result.queued;
            }
            Err(e) => item.error = e.message,
        }
        items.push(item);
    }
    items
}

/// The admission mode a resumed task enters with: a task that never ran (no
/// first run stamped and no goal yet) re-bootstraps, anything else resumes.
pub async fn resume_admission_mode(srv: &Server, task: Option<&Task>) -> &'static str {
    let Some(task) = task else {
        return "resume";
    };
    if task.queue_mode == "bootstrap" {
        return "bootstrap";
    }
    if task.first_run_at.is_none()
        && task.exploration_id > 0
        && let Ok(goals) = srv
            .db()
            .exploration(task.exploration_id)
            .list_by_kind(KIND_GOAL, 1)
            .await
        && goals.is_empty()
    {
        return "bootstrap";
    }
    "resume"
}

async fn load_task(srv: &Server, task_id: i64) -> ApiResult<Task> {
    srv.db()
        .get_task(task_id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))
}

/// Shared by the single and batch endpoints. Task resume is deliberately
/// limited to paused tasks; reruns and finding follow-ups use admission
/// directly when they need to revive a terminal task.
pub async fn apply_task_control(
    srv: &Server,
    task_id: i64,
    action: &str,
) -> ApiResult<TaskControlResult> {
    apply_task_control_with_cause(srv, task_id, action, abort_paused_by_user()).await
}

pub async fn apply_task_control_with_cause(
    srv: &Server,
    task_id: i64,
    action: &str,
    pause_cause: AbortCause,
) -> ApiResult<TaskControlResult> {
    let mut out = TaskControlResult {
        id: task_id.to_string(),
        ..Default::default()
    };
    match action {
        "pause" => {
            let engine = &srv.engine;
            let _conc = engine.conc.lock().await;
            let task = load_task(srv, task_id).await?;
            if engine.is_deleting(task_id) {
                return Err(ApiError::conflict(DELETING_MSG));
            }
            let Some(_op) = engine.begin_task_op_guard(task_id) else {
                return Err(ApiError::conflict(DELETING_MSG));
            };
            if is_terminal(&task.status) {
                return Err(ApiError::conflict(
                    "cannot pause a task in a terminal state",
                ));
            }
            if task.paused {
                return Err(ApiError::conflict("task is already paused"));
            }
            let was_queued = task.queued;
            let was_engine_paused = engine.is_paused(task_id);
            let sandbox_unavailable = pause_cause.code == "sandbox_unavailable";
            engine.pause(task_id, pause_cause.clone());
            if let Err(e) = srv.db().set_paused(task_id, true).await {
                // A safety pause must remain fail-closed if persistence fails.
                // The operator can retry pause or explicitly resume after recovery.
                if !was_engine_paused && !was_queued && !sandbox_unavailable {
                    engine.resume(task_id);
                }
                if sandbox_unavailable {
                    engine.cancel_chat(&format!("task:{task_id}"));
                }
                return Err(e.into());
            }
            // The main agent is independently cancellable. Only cancel its
            // current turn after the persistent pause commits, so a failed
            // control request is fully compensated and does not lose an
            // otherwise valid conversation turn.
            engine.cancel_chat(&format!("task:{task_id}"));
            out.paused = true;
            out.status = "paused".into();
        }
        "resume" => {
            // Admission lifts the pause through the engine, or keeps it as the
            // queue barrier until the task is dequeued. Then the operator's
            // resume also clears the planner recovery state.
            let queued = admit_paused_task(srv, task_id).await?;
            if let Some(_op) = srv.engine.begin_task_op_guard(task_id) {
                resume_planning_state(srv, task_id).await;
            }
            out.queued = queued;
            out.status = if queued { "queued" } else { "running" }.into();
        }
        "resume_planning" => {
            // A paused task takes the full resume, which clears the planner
            // recovery state as well. Otherwise only planning is resumed.
            if load_task(srv, task_id).await?.paused {
                return Box::pin(apply_task_control_with_cause(
                    srv,
                    task_id,
                    "resume",
                    pause_cause,
                ))
                .await;
            }
            let engine = &srv.engine;
            let _conc = engine.conc.lock().await;
            let task = load_task(srv, task_id).await?;
            if engine.is_deleting(task_id) {
                return Err(ApiError::conflict(DELETING_MSG));
            }
            let Some(_op) = engine.begin_task_op_guard(task_id) else {
                return Err(ApiError::conflict(DELETING_MSG));
            };
            if is_terminal(&task.status) {
                return Err(ApiError::conflict("a terminal task cannot resume planning"));
            }
            if task.paused {
                return Err(ApiError::conflict(
                    "task was paused meanwhile, resume it instead",
                ));
            }
            // A queued task keeps its engine pause: it is the admission
            // barrier, lifted when the task is dequeued.
            if !task.queued {
                engine.resume(task_id);
            }
            resume_planning_state(srv, task_id).await;
            out.queued = task.queued;
            out.status = if task.queued { "queued" } else { "running" }.into();
        }
        _ => {
            return Err(ApiError::bad_request(
                "action must be pause|resume|resume_planning",
            ));
        }
    }
    info!(
        task_id,
        action = match action {
            "pause" => "paused",
            "resume" => "resumed",
            _ => "planning resumed",
        },
        "[task] task state changed"
    );
    Ok(out)
}

/// Resumes a paused task through admission (Go `admitPausedTask`: the
/// require-paused form of `admitTaskWhen`). Returns whether the task went to
/// the queue.
async fn admit_paused_task(srv: &Server, task_id: i64) -> ApiResult<bool> {
    let engine = &srv.engine;
    let _conc = engine.conc.lock().await;
    let task = load_task(srv, task_id).await?;
    if engine.is_deleting(task_id) {
        return Err(ApiError::conflict("task is being deleted"));
    }
    let Some(_op) = engine.begin_task_op_guard(task_id) else {
        return Err(ApiError::conflict("task is being deleted"));
    };
    if is_terminal(&task.status) {
        return Err(ApiError::conflict("a terminal task cannot be resumed"));
    }
    // Older sandbox failures (or a failed pause write) can leave only the
    // engine paused. Allow explicit recovery, but never treat the FIFO
    // admission barrier as an operator-resumable pause.
    if !task.paused && (!engine.is_paused(task_id) || task.queued) {
        return Err(ApiError::conflict("only a paused task can be resumed"));
    }
    let mut mode = resume_admission_mode(srv, Some(&task)).await;
    if engine.is_settling(task_id) {
        return Err(ApiError::conflict(format!(
            "task {task_id} is settling and cannot be admitted"
        )));
    }
    // Preserve the original first-run mode across repeated admissions. Legacy
    // queued rows have an empty queue_mode, so infer bootstrap from their graph.
    if task.queued && task.queue_mode == "bootstrap" {
        mode = "bootstrap";
    }
    srv.db().set_paused(task_id, false).await?;
    srv.db().enqueue(task_id, mode).await?;
    engine.resume(task_id);
    // Leaving a pause credits the paused interval onto deadline_at; the
    // cached deadline must follow or it still fires at the old one.
    engine.refresh_task_deadline(task_id).await;
    Ok(true)
}

/// Clears the planner recovery state and nudges a fresh planning round,
/// leaving the pause and admission state alone (Go `Engine.ResumePlanning`).
async fn resume_planning_state(srv: &Server, task_id: i64) {
    if srv.engine.is_deleting(task_id) {
        return;
    }
    let Ok(Some(task)) = srv.db().get_task(task_id).await else {
        return;
    };
    if task.exploration_id > 0
        && let Err(e) = srv
            .db()
            .exploration(task.exploration_id)
            .reset_planning_progress()
            .await
    {
        warn!(task_id, err = %e, "[planner] could not clear recovery state on resume");
    }
}

/// Extracts the summary from the intent payload so the deletion notification
/// has a record before the intent node disappears (hard delete).
pub fn intent_summary_of(node: Option<&Node>) -> String {
    let Some(node) = node else {
        return String::new();
    };
    match &node.payload {
        Value::Object(m) => m
            .get("summary")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        _ => String::new(),
    }
}

impl Engine {
    /// Whether a running work execution is registered for the intent.
    pub fn has_intent_work(&self, intent_id: i64) -> bool {
        self.intent_tokens.lock().contains_key(&intent_id)
    }

    /// The cause recorded by the last work control on the intent.
    pub fn work_control_cause(&self, intent_id: i64) -> Option<AbortCause> {
        self.work_causes
            .lock()
            .get(&intent_id)
            .map(|(_, c)| c.clone())
    }

    /// Requests a pause/cancel of the running work for an intent, with an
    /// optional explicit cause (e.g. the operator handoff).
    pub fn control_work_with_cause(
        &self,
        intent_id: i64,
        action: &str,
        custom_cause: Option<AbortCause>,
    ) -> Result<(), String> {
        if action != "pause" && action != "cancel" {
            return Err(format!("unsupported work action {action:?}"));
        }
        if !self.has_intent_work(intent_id) {
            return Err(format!(
                "intent {intent_id} currently has no running work (it may have finished or was never claimed)"
            ));
        }
        let cause = custom_cause.unwrap_or_else(|| {
            if action == "cancel" {
                abort_work_cancelled_by_user()
            } else {
                abort_work_paused_by_user()
            }
        });
        {
            let mut g = self.work_causes.lock();
            if let Some((running, _)) = g.get(&intent_id) {
                return Err(format!(
                    "intent {intent_id} is executing the {running} operation"
                ));
            }
            g.insert(intent_id, (action.to_string(), cause.clone()));
        }
        self.work_stops
            .lock()
            .insert(intent_id, (action.to_string(), cause));
        self.cancel_intent(intent_id);
        // The control reservation lasts only until the cancelled run settles.
        self.work_causes.lock().remove(&intent_id);
        Ok(())
    }

    pub fn control_work(&self, intent_id: i64, action: &str) -> Result<(), String> {
        self.control_work_with_cause(intent_id, action, None)
    }
}

/// Pause / resume / cancel one intent of a task. `mode` is "hard" to delete
/// the intent and its exclusive descendants, anything else soft-deletes.
pub async fn apply_intent_control(
    srv: &Server,
    task_id: i64,
    iid: i64,
    action: &str,
    reason: &str,
    mode: &str,
) -> ApiResult<IntentControlResult> {
    let mut out = IntentControlResult {
        id: iid,
        ..Default::default()
    };
    let task = load_task(srv, task_id).await?;
    let store = srv.db().exploration(task.exploration_id);
    let node = match store.get_node(iid).await? {
        Some(n) => n,
        None => {
            if let Ok(Some(inherited)) = store.get_node_with_sources(iid).await
                && inherited.inherited
            {
                return Err(ApiError::conflict(
                    "inherited intents are read-only and cannot be controlled",
                ));
            }
            return Err(ApiError::not_found("intent not found"));
        }
    };
    if node.kind != KIND_INTENT {
        return Err(ApiError::bad_request("node is not an intent"));
    }
    match action {
        "pause" | "pause_handoff" => {
            if node.state != "running" {
                return Err(ApiError::conflict("only running intents can be paused"));
            }
            let cause = (action == "pause_handoff").then(abort_operator_handoff);
            srv.engine
                .control_work_with_cause(iid, "pause", cause)
                .map_err(ApiError::conflict)?;
            // The run that would settle the intent into the paused state is the
            // worker loop; persist the state here so the pause is not lost.
            store
                .compare_and_set_intent_state(iid, "running", "paused")
                .await?;
            out.state = "paused".into();
        }
        "resume" => {
            if node.state != "paused" {
                return Err(ApiError::conflict("only paused intents can be resumed"));
            }
            if !store
                .compare_and_set_intent_state(iid, "paused", "open")
                .await?
            {
                return Err(DbError::IntentStateConflict(
                    "intent is no longer in the paused state".into(),
                )
                .into());
            }
            out.state = "open".into();
        }
        "cancel" => {
            // Deletion supports two modes:
            //   soft (default): the intent moves to state='deleted', the
            //     deletion reason goes into delete_reason; the intent node and
            //     all outputs/lineage are kept, and no extra fact is hung on
            //     the graph.
            //   hard: physically deletes the intent and the exclusive
            //     descendants "supported only by it" (cascading to leaves),
            //     avoiding orphaned data; shared nodes, goals, and the task
            //     root fact are kept.
            if !matches!(node.state.as_str(), "running" | "paused" | "open") {
                return Err(ApiError::conflict(
                    "only open/running/paused intents can be deleted",
                ));
            }
            let reason = reason.trim();
            if reason.is_empty() {
                return Err(ApiError::bad_request("a deletion reason is required"));
            }
            if node.state == "running" {
                srv.engine
                    .control_work(iid, "cancel")
                    .map_err(ApiError::conflict)?;
            }
            if mode == "hard" {
                let cleanup = store.cancel_intent(iid).await?;
                out.deleted = Some(cleanup);
                out.state = String::new(); // node deleted; the frontend removes it via `deleted`
            } else {
                store.soft_delete_intent(iid, reason).await?;
                out.state = STATE_INTENT_DELETED.into();
            }
        }
        _ => return Err(ApiError::bad_request("action must be pause|resume|cancel")),
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_agent::cancelcause::{
        abort_operator_handoff, abort_work_cancelled_by_user, abort_work_paused_by_user,
    };
    use serde_json::json;

    fn ids(raw: &[&str]) -> Vec<String> {
        raw.iter().map(|s| s.to_string()).collect()
    }

    fn parsed(id: &str, valid: bool) -> ParsedTaskId {
        ParsedTaskId {
            id: id.into(),
            valid,
        }
    }

    #[test]
    fn canonical_task_id_accepts_only_positive_integers() {
        assert_eq!(canonical_task_id("7").as_deref(), Some("7"));
        assert_eq!(canonical_task_id("007").as_deref(), Some("7"));
        assert_eq!(canonical_task_id("+5").as_deref(), Some("5"));
        for bad in ["", "0", "-1", "abc", "1.5", " 7", "9223372036854775808"] {
            assert!(canonical_task_id(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn normalize_batch_task_ids_trims_canonicalizes_and_dedupes_in_order() {
        let got = normalize_batch_task_ids(&ids(&[
            "3", " 1 ", "3", "007", "7", "x", "x", " x ", "0", "1",
        ]));
        assert_eq!(
            got,
            vec![
                parsed("3", true),
                parsed("1", true),
                parsed("7", true), // "007" canonicalizes to 7; the later "7" is a duplicate
                parsed("x", false),
                parsed("0", false),
            ]
        );
        assert!(normalize_batch_task_ids(&[]).is_empty());
    }

    #[test]
    fn invalid_ids_are_kept_so_the_response_can_name_them() {
        let got = normalize_batch_task_ids(&ids(&["", "-4", "", "2"]));
        assert_eq!(
            got,
            vec![parsed("", false), parsed("-4", false), parsed("2", true)]
        );
    }

    #[test]
    fn batch_item_omits_empty_fields() {
        let item = BatchControlItem {
            id: "4".into(),
            ok: true,
            status: "paused".into(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&item).unwrap(),
            json!({"id": "4", "ok": true, "status": "paused"})
        );
        let failed = BatchControlItem {
            id: "x".into(),
            error: "bad task id".into(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&failed).unwrap(),
            json!({"id": "x", "ok": false, "error": "bad task id"})
        );
        let queued = BatchControlItem {
            id: "5".into(),
            ok: true,
            status: "queued".into(),
            queued: true,
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&queued).unwrap(),
            json!({"id": "5", "ok": true, "status": "queued", "queued": true})
        );
    }

    #[test]
    fn control_results_serialize_like_the_api() {
        let r = TaskControlResult {
            id: "9".into(),
            paused: true,
            queued: false,
            status: "paused".into(),
        };
        assert_eq!(
            serde_json::to_value(&r).unwrap(),
            json!({"id": "9", "paused": true, "queued": false, "status": "paused"})
        );
        let soft = IntentControlResult {
            id: 3,
            state: "deleted".into(),
            deleted: None,
        };
        assert_eq!(
            serde_json::to_value(&soft).unwrap(),
            json!({"id": 3, "state": "deleted"})
        );
        let hard = IntentControlResult {
            id: 3,
            state: String::new(),
            deleted: Some(IntentCleanup::default()),
        };
        assert!(
            serde_json::to_value(&hard)
                .unwrap()
                .get("deleted")
                .is_some()
        );
    }

    fn node_with(payload: Value) -> Node {
        serde_json::from_value(json!({"id": 1, "kind": "intent", "payload": payload, "priority": 0, "state": "open", "created_at": "2024-01-01T00:00:00Z"}))
            .expect("node")
    }

    #[test]
    fn intent_summary_comes_from_the_payload() {
        assert_eq!(intent_summary_of(None), "");
        assert_eq!(
            intent_summary_of(Some(&node_with(json!({"summary": "probe the login form"})))),
            "probe the login form"
        );
        assert_eq!(
            intent_summary_of(Some(&node_with(json!({"summary": 5})))),
            ""
        );
        assert_eq!(
            intent_summary_of(Some(&node_with(json!({"other": "x"})))),
            ""
        );
        assert_eq!(
            intent_summary_of(Some(&node_with(json!("plain string")))),
            ""
        );
    }

    #[test]
    fn control_work_needs_running_work_and_a_known_action() {
        let e = Engine::detached();
        assert!(
            e.control_work(1, "stop")
                .unwrap_err()
                .contains("unsupported work action")
        );
        let err = e.control_work(1, "pause").unwrap_err();
        assert!(err.contains("currently has no running work"), "{err}");
    }

    #[test]
    fn control_work_cancels_the_run_with_the_matching_cause() {
        let e = Engine::detached();
        let tok = e.register_intent_token(7);
        assert!(e.has_intent_work(7));
        e.control_work(7, "pause").expect("pause");
        assert!(tok.is_cancelled());
        assert!(
            !e.has_intent_work(7),
            "the cancelled run is no longer running work"
        );
        // the reservation is released once the run has been cancelled
        assert!(e.work_control_cause(7).is_none());

        let tok = e.register_intent_token(8);
        e.control_work(8, "cancel").expect("cancel");
        assert!(tok.is_cancelled());
    }

    #[test]
    fn control_work_rejects_a_second_operation_on_the_same_run() {
        let e = Engine::detached();
        let _tok = e.register_intent_token(9);
        // Simulate an operation that is still holding the reservation.
        e.work_causes
            .lock()
            .insert(9, ("pause".into(), abort_work_paused_by_user()));
        let err = e.control_work(9, "cancel").unwrap_err();
        assert_eq!(err, "intent 9 is executing the pause operation");
        assert!(
            e.has_intent_work(9),
            "a refused request must not cancel the run"
        );
        assert_eq!(e.work_control_cause(9), Some(abort_work_paused_by_user()));
        assert_ne!(abort_work_paused_by_user(), abort_work_cancelled_by_user());
        assert_ne!(abort_operator_handoff(), abort_work_paused_by_user());
    }

    #[test]
    fn control_work_accepts_an_explicit_cause() {
        let e = Engine::detached();
        let tok = e.register_intent_token(11);
        e.control_work_with_cause(11, "pause", Some(abort_operator_handoff()))
            .expect("handoff pause");
        assert!(tok.is_cancelled());
    }

    #[test]
    fn engine_pause_and_resume_track_the_pause_flag_and_cause() {
        let e = Engine::detached();
        let tok = e.register_task_token(3);
        assert!(!e.is_paused(3));
        e.pause(3, abort_paused_by_user());
        assert!(e.is_paused(3));
        assert!(tok.is_cancelled());
        assert_eq!(e.exec_cancel_cause(3), Some(abort_paused_by_user()));
        e.resume(3);
        assert!(!e.is_paused(3));
    }
}
