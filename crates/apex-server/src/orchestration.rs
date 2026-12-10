use apex_agent::data_envelope::frame_trigger_data;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use tracing::info;

use crate::broadcast::Broadcaster;
use crate::engine::Engine;
use crate::error::ApiError;
use crate::manager::Manager;

/// Cross-task orchestration tool names exposed to orchestration agents
/// (1-to-1 with `ARTEX/server/orchestration.go`).
pub const ORCHESTRATION_TOOLS: &[&str] = &[
    "list_tasks",
    "list_llm_profiles",
    "spawn_task",
    "pause_task",
    "get_task_graph",
    "list_task_findings",
    "add_hint",
    "get_worker_trace",
    "list_worker_traces",
    "search_worker_traces",
    "get_task_node_detail",
    "update_finding_report",
    "get_finding_traffic",
    "bind_finding_traffic",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggeredRun {
    pub agent_key: String,
    pub title: String,
    pub message: String,
    pub task_id: i64,
    pub attach_task: bool,
    pub task_desc: String,
    pub task_goal: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct TaskSummaryRow {
    pub id: i64,
    pub description: String,
    pub goal: String,
    pub status: String,
    pub llm_profile: String,
}

/// Bridges `Engine`, `Manager`, `apex_agent`, and `apex_db` for task run
/// lifecycle, intent dispatch, and per-agent FIFO triggered runs.
pub struct Orchestrator {
    mgr: Arc<Manager>,
    engine: Arc<Engine>,
    broadcaster: Arc<Broadcaster>,
    trigger_queues: Mutex<HashMap<String, VecDeque<TriggeredRun>>>,
}

impl Orchestrator {
    pub fn new(
        mgr: Arc<Manager>,
        engine: Arc<Engine>,
        broadcaster: Arc<Broadcaster>,
    ) -> Arc<Self> {
        Arc::new(Self {
            mgr,
            engine,
            broadcaster,
            trigger_queues: Mutex::new(HashMap::new()),
        })
    }

    pub fn tool_names(&self) -> &'static [&'static str] {
        ORCHESTRATION_TOOLS
    }

    /// Enqueues a triggered run on the target agent's per-agent FIFO queue and
    /// publishes an activity notification.
    pub fn start_triggered_run(&self, run: TriggeredRun) -> usize {
        let mut queues = self.trigger_queues.lock();
        let q = queues.entry(run.agent_key.clone()).or_default();
        q.push_back(run.clone());
        let depth = q.len();
        drop(queues);

        self.broadcaster.publish_activity(
            "trigger_queued",
            json!({
                "agent_key": run.agent_key,
                "title": run.title,
                "task_id": run.task_id,
                "queue_depth": depth,
            }),
        );
        depth
    }

    /// Pops the next queued triggered run for an agent in FIFO order.
    pub fn pop_triggered_run(&self, agent_key: &str) -> Option<TriggeredRun> {
        self.trigger_queues
            .lock()
            .get_mut(agent_key)
            .and_then(VecDeque::pop_front)
    }

    pub fn queued_trigger_count(&self, agent_key: &str) -> usize {
        self.trigger_queues
            .lock()
            .get(agent_key)
            .map(VecDeque::len)
            .unwrap_or(0)
    }

    /// Transitions a task into `running` and registers its cancellation token.
    pub async fn resume_task_run(&self, task_id: i64) -> Result<CancellationToken, ApiError> {
        self.mgr.pg().set_status(task_id, "running").await?;
        let tok = self.engine.register_task_token(task_id);
        self.engine.set_active_task_id(Some(task_id));
        info!(task_id, "[orchestration] task run started/resumed");
        Ok(tok)
    }

    /// Pauses a running task and cancels its active engine token.
    pub async fn pause_task_run(&self, task_id: i64) -> Result<(), ApiError> {
        self.engine.cancel_task(task_id);
        self.mgr.pg().set_status(task_id, "paused").await?;
        info!(task_id, "[orchestration] task run paused");
        Ok(())
    }

    /// Registers an intent execution token and transitions the intent node to `running`.
    pub async fn dispatch_intent(
        &self,
        task_id: i64,
        intent_id: i64,
    ) -> Result<CancellationToken, ApiError> {
        let task = self
            .mgr
            .pg()
            .get_task(task_id)
            .await?
            .ok_or_else(|| ApiError::not_found("task not found"))?;
        let store = self.mgr.pg().exploration(task.exploration_id);
        store.set_node_state(intent_id, "running").await?;
        let tok = self.engine.register_intent_token(intent_id);
        Ok(tok)
    }

    /// Cancels an active intent token and marks it stopped in the exploration store.
    pub async fn cancel_intent_run(&self, task_id: i64, intent_id: i64) -> Result<(), ApiError> {
        self.engine.cancel_intent(intent_id);
        if let Some(task) = self.mgr.pg().get_task(task_id).await? {
            let store = self.mgr.pg().exploration(task.exploration_id);
            let _ = store.set_node_state(intent_id, "stopped").await;
        }
        Ok(())
    }

    /// Lists task summaries with resolved LLM profile labels (matching `toolListTasks`).
    pub async fn list_tasks_summary(&self) -> Result<Vec<TaskSummaryRow>, ApiError> {
        let db = self.mgr.pg();
        let profiles = db.list_profiles().await.unwrap_or_default();
        let prof_map: HashMap<i64, String> =
            profiles.into_iter().map(|p| (p.id, p.name)).collect();
        let tasks = db.list_tasks().await?;
        let mut out = Vec::with_capacity(tasks.len());
        for t in tasks {
            let llm_profile = match t.active_llm_profile_id {
                None => "(active profile)".to_string(),
                Some(pid) => prof_map
                    .get(&pid)
                    .cloned()
                    .unwrap_or_else(|| format!("#{pid}(deleted)")),
            };
            out.push(TaskSummaryRow {
                id: t.id,
                description: t.description,
                goal: t.goal,
                status: t.status,
                llm_profile,
            });
        }
        Ok(out)
    }

    /// Frames untrusted trigger payload data using `apex_agent`'s data envelope.
    pub fn frame_trigger_payload(content: &str) -> String {
        frame_trigger_data(content)
    }
}

/// Parses an LLM profile id from a JSON number (`5`) or numeric string (`"5"`),
/// returning `0` when absent or unparseable (1-to-1 with `parseProfileID`).
pub fn parse_profile_id(raw: Option<&Value>) -> i64 {
    match raw {
        Some(Value::Number(n)) => n.as_i64().unwrap_or(0),
        Some(Value::String(s)) => s.trim().parse::<i64>().unwrap_or(0),
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_profile_id_handles_numbers_and_strings() {
        assert_eq!(parse_profile_id(None), 0);
        assert_eq!(parse_profile_id(Some(&json!(42))), 42);
        assert_eq!(parse_profile_id(Some(&json!(" 7 "))), 7);
        assert_eq!(parse_profile_id(Some(&json!("abc"))), 0);
        assert_eq!(parse_profile_id(Some(&json!(null))), 0);
    }

    #[test]
    fn orchestration_tool_list_matches_artex_parity() {
        assert_eq!(ORCHESTRATION_TOOLS.len(), 14);
        assert!(ORCHESTRATION_TOOLS.contains(&"spawn_task"));
        assert!(ORCHESTRATION_TOOLS.contains(&"bind_finding_traffic"));
    }
}
