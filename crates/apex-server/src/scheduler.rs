use apex_agent::data_envelope::frame_trigger_data;
use apex_db::triggers::{AgentTrigger, TaskEvent};
use chrono::{DateTime, Utc};
use std::collections::HashSet;
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;
use tracing::warn;

use crate::orchestration::TriggeredRun;
use crate::Server;

pub const SCHED_KEY_LAST_FINDING: &str = "last_finding_id";
pub const SCHED_KEY_FIRED_GOALS: &str = "fired_goals";
pub const SCHED_KEY_FIRED_TIMEOUTS: &str = "fired_timeouts";
pub const SCHED_KEY_LAST_TOOL_CALL: &str = "last_toolcall_id";
pub const SCHED_KEY_LAST_TASK_CREATE: &str = "last_taskcreate_id";

pub const DEFAULT_SCHEDULER_TICK: Duration = Duration::from_secs(5);
pub const DEFAULT_MAX_CONCURRENT_TASKS: usize = 4;

#[derive(Debug, Clone)]
pub struct SchedulerConfig {
    pub tick: Duration,
    pub max_concurrent_tasks: usize,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            tick: DEFAULT_SCHEDULER_TICK,
            max_concurrent_tasks: DEFAULT_MAX_CONCURRENT_TASKS,
        }
    }
}

/// Background scheduler driving task concurrency/admission control, timeout
/// watchdog checks, and P3 interval/event triggers.
pub struct Scheduler {
    cfg: SchedulerConfig,
    cancel: CancellationToken,
}

impl Scheduler {
    pub fn new() -> Arc<Self> {
        Self::with_config(SchedulerConfig::default())
    }

    pub fn with_config(cfg: SchedulerConfig) -> Arc<Self> {
        Arc::new(Self {
            cfg,
            cancel: CancellationToken::new(),
        })
    }

    pub fn config(&self) -> &SchedulerConfig {
        &self.cfg
    }

    pub fn stop(&self) {
        self.cancel.cancel();
    }

    /// Spawns the background scheduler loop until `stop()` is called.
    pub fn start(self: &Arc<Self>, srv: Arc<Server>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            this.run(srv).await;
        })
    }

    pub async fn run(&self, srv: Arc<Server>) {
        self.init_watermarks(&srv).await;
        let mut ticker = tokio::time::interval(self.cfg.tick);
        loop {
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = ticker.tick() => {
                    self.reconcile_concurrency(&srv).await;
                    self.step(&srv).await;
                }
            }
        }
    }

    /// Seeds persisted watermarks on first run so pre-existing findings/goals do
    /// not all fire at once.
    pub async fn init_watermarks(&self, srv: &Server) {
        let db = srv.db();
        if self.must_state(srv, SCHED_KEY_LAST_FINDING).await.is_empty() {
            let max_id = db
                .new_findings_since(0)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|e| e.node_id)
                .max()
                .unwrap_or(0);
            let _ = db
                .set_sched_state(SCHED_KEY_LAST_FINDING, &max_id.to_string())
                .await;
        }
        if self.must_state(srv, SCHED_KEY_FIRED_GOALS).await.is_empty() {
            let set: HashSet<i64> = db
                .met_goals()
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|e| e.node_id)
                .collect();
            self.save_fired_set(srv, SCHED_KEY_FIRED_GOALS, &set).await;
        }
        if self.must_state(srv, SCHED_KEY_FIRED_TIMEOUTS).await.is_empty() {
            let set: HashSet<i64> = db
                .timed_out_tasks()
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|e| e.node_id)
                .collect();
            self.save_fired_set(srv, SCHED_KEY_FIRED_TIMEOUTS, &set)
                .await;
        }
        if self.must_state(srv, SCHED_KEY_LAST_TOOL_CALL).await.is_empty() {
            let max_id = db
                .new_tool_calls_since(0)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|e| e.node_id)
                .max()
                .unwrap_or(0);
            let _ = db
                .set_sched_state(SCHED_KEY_LAST_TOOL_CALL, &max_id.to_string())
                .await;
        }
        if self
            .must_state(srv, SCHED_KEY_LAST_TASK_CREATE)
            .await
            .is_empty()
        {
            let max_id = db
                .new_tasks_since(0)
                .await
                .unwrap_or_default()
                .into_iter()
                .map(|e| e.node_id)
                .max()
                .unwrap_or(0);
            let _ = db
                .set_sched_state(SCHED_KEY_LAST_TASK_CREATE, &max_id.to_string())
                .await;
        }
    }

    /// Reconciles running vs queued tasks against `max_concurrent_tasks` and
    /// promotes queued tasks as slots become available.
    pub async fn reconcile_concurrency(&self, srv: &Server) {
        let tasks = match srv.db().list_tasks().await {
            Ok(t) => t,
            Err(_) => return,
        };
        let running = tasks.iter().filter(|t| t.status == "running").count();
        let queued: Vec<i64> = tasks
            .iter()
            .filter(|t| t.status == "queued")
            .map(|t| t.id)
            .collect();
        let slots = compute_admission_slots(running, queued.len(), self.cfg.max_concurrent_tasks);
        for task_id in queued.into_iter().take(slots) {
            let _ = srv.orchestrator.resume_task_run(task_id).await;
        }
    }

    pub async fn step(&self, srv: &Server) {
        let triggers = match srv.db().list_enabled_triggers().await {
            Ok(list) if !list.is_empty() => list,
            _ => return,
        };
        self.fire_intervals(srv, &triggers, Utc::now()).await;
        self.fire_findings(srv, &triggers).await;
        self.fire_goals(srv, &triggers).await;
        self.fire_task_timeouts(srv, &triggers).await;
        self.fire_tool_calls(srv, &triggers).await;
        self.fire_task_creates(srv, &triggers).await;
    }

    async fn fire_intervals(&self, srv: &Server, triggers: &[AgentTrigger], now: DateTime<Utc>) {
        for tr in triggers {
            if !is_interval_due(tr.interval_sec, tr.last_fire, now) {
                continue;
            }
            let _ = srv.db().touch_trigger_fire(tr.id).await;
            let ctx = format!(
                "\n\n[This run was triggered by the schedule] {}",
                now.format("%Y-%m-%d %H:%M:%S UTC")
            );
            srv.orchestrator.start_triggered_run(TriggeredRun {
                agent_key: tr.agent_key.clone(),
                title: format!("Scheduled trigger · {}", now.format("%H:%M")),
                message: format!("{}{}", tr.interval_message, ctx),
                task_id: 0,
                attach_task: false,
                task_desc: String::new(),
                task_goal: String::new(),
            });
        }
    }

    async fn fire_findings(&self, srv: &Server, triggers: &[AgentTrigger]) {
        let want: Vec<&AgentTrigger> = triggers.iter().filter(|t| t.on_finding).collect();
        let last: i64 = self
            .must_state(srv, SCHED_KEY_LAST_FINDING)
            .await
            .parse()
            .unwrap_or(0);
        let events = match srv.db().new_findings_since(last).await {
            Ok(evs) if !evs.is_empty() => evs,
            _ => return,
        };
        let mut max_id = last;
        for e in &events {
            if e.node_id > max_id {
                max_id = e.node_id;
            }
            if want.is_empty() {
                continue;
            }
            let msg_ctx = finding_trigger_context(e);
            for tr in &want {
                srv.orchestrator.start_triggered_run(TriggeredRun {
                    agent_key: tr.agent_key.clone(),
                    title: format!("Finding trigger · task#{}", e.task_id),
                    message: format!("{}{}", tr.finding_message, msg_ctx),
                    task_id: e.task_id,
                    attach_task: true,
                    task_desc: e.task_description.clone(),
                    task_goal: e.task_goal.clone(),
                });
            }
        }
        let _ = srv
            .db()
            .set_sched_state(SCHED_KEY_LAST_FINDING, &max_id.to_string())
            .await;
    }

    async fn fire_goals(&self, srv: &Server, triggers: &[AgentTrigger]) {
        let want: Vec<&AgentTrigger> = triggers.iter().filter(|t| t.on_goal_met).collect();
        let events = match srv.db().met_goals().await {
            Ok(evs) if !evs.is_empty() => evs,
            _ => return,
        };
        let mut fired = self.fired_set(srv, SCHED_KEY_FIRED_GOALS).await;
        let mut changed = false;
        for e in &events {
            if !fired.insert(e.node_id) {
                continue;
            }
            changed = true;
            if want.is_empty() {
                continue;
            }
            let msg_ctx = goal_trigger_context(e);
            for tr in &want {
                srv.orchestrator.start_triggered_run(TriggeredRun {
                    agent_key: tr.agent_key.clone(),
                    title: format!("Goal trigger · task#{}", e.task_id),
                    message: format!("{}{}", tr.goal_message, msg_ctx),
                    task_id: e.task_id,
                    attach_task: true,
                    task_desc: e.task_description.clone(),
                    task_goal: e.task_goal.clone(),
                });
            }
        }
        if changed {
            self.save_fired_set(srv, SCHED_KEY_FIRED_GOALS, &fired).await;
        }
    }

    async fn fire_task_timeouts(&self, srv: &Server, triggers: &[AgentTrigger]) {
        let want: Vec<&AgentTrigger> = triggers.iter().filter(|t| t.on_task_timeout).collect();
        let events = match srv.db().timed_out_tasks().await {
            Ok(evs) => evs,
            Err(_) => return,
        };
        let fired = self.fired_set(srv, SCHED_KEY_FIRED_TIMEOUTS).await;
        let mut current = HashSet::with_capacity(events.len());
        let mut newly_timed_out = Vec::new();
        for e in events {
            current.insert(e.node_id);
            if !fired.contains(&e.node_id) {
                newly_timed_out.push(e);
            }
        }
        if !newly_timed_out.is_empty() || current.len() != fired.len() {
            self.save_fired_set(srv, SCHED_KEY_FIRED_TIMEOUTS, &current)
                .await;
        }
        if want.is_empty() {
            return;
        }
        for e in &newly_timed_out {
            let msg_ctx = "\n\n[This run was triggered by a task timeout]";
            for tr in &want {
                srv.orchestrator.start_triggered_run(TriggeredRun {
                    agent_key: tr.agent_key.clone(),
                    title: format!("Timeout trigger · task#{}", e.task_id),
                    message: format!("{}{}", tr.task_timeout_message, msg_ctx),
                    task_id: e.task_id,
                    attach_task: true,
                    task_desc: e.task_description.clone(),
                    task_goal: e.task_goal.clone(),
                });
            }
        }
    }

    async fn fire_task_creates(&self, srv: &Server, triggers: &[AgentTrigger]) {
        let want: Vec<&AgentTrigger> = triggers.iter().filter(|t| t.on_task_create).collect();
        let last: i64 = self
            .must_state(srv, SCHED_KEY_LAST_TASK_CREATE)
            .await
            .parse()
            .unwrap_or(0);
        let events = match srv.db().new_tasks_since(last).await {
            Ok(evs) if !evs.is_empty() => evs,
            _ => return,
        };
        let mut max_id = last;
        for e in &events {
            if e.node_id > max_id {
                max_id = e.node_id;
            }
            if want.is_empty() {
                continue;
            }
            let msg_ctx = "\n\n[This run was triggered by task creation]";
            for tr in &want {
                srv.orchestrator.start_triggered_run(TriggeredRun {
                    agent_key: tr.agent_key.clone(),
                    title: format!("Task-create trigger · task#{}", e.task_id),
                    message: format!("{}{}", tr.task_create_message, msg_ctx),
                    task_id: e.task_id,
                    attach_task: true,
                    task_desc: e.task_description.clone(),
                    task_goal: e.task_goal.clone(),
                });
            }
        }
        let _ = srv
            .db()
            .set_sched_state(SCHED_KEY_LAST_TASK_CREATE, &max_id.to_string())
            .await;
    }

    async fn fire_tool_calls(&self, srv: &Server, triggers: &[AgentTrigger]) {
        let want: Vec<&AgentTrigger> = triggers
            .iter()
            .filter(|t| t.on_tool_call && !t.tool_names.is_empty())
            .collect();
        let last: i64 = self
            .must_state(srv, SCHED_KEY_LAST_TOOL_CALL)
            .await
            .parse()
            .unwrap_or(0);
        let events = match srv.db().new_tool_calls_since(last).await {
            Ok(evs) if !evs.is_empty() => evs,
            _ => return,
        };
        let mut max_id = last;
        for e in &events {
            if e.node_id > max_id {
                max_id = e.node_id;
            }
            if want.is_empty() || (e.tool_is_err && e.tool == "report_finding") {
                continue;
            }
            let msg_ctx = tool_call_trigger_context(e);
            for tr in &want {
                if !contains_fold(&tr.tool_names, &e.tool) {
                    continue;
                }
                srv.orchestrator.start_triggered_run(TriggeredRun {
                    agent_key: tr.agent_key.clone(),
                    title: format!("Tool trigger · {} · task#{}", e.tool, e.task_id),
                    message: format!("{}{}", tr.tool_call_message, msg_ctx),
                    task_id: e.task_id,
                    attach_task: true,
                    task_desc: e.task_description.clone(),
                    task_goal: e.task_goal.clone(),
                });
            }
        }
        let _ = srv
            .db()
            .set_sched_state(SCHED_KEY_LAST_TOOL_CALL, &max_id.to_string())
            .await;
    }

    async fn must_state(&self, srv: &Server, key: &str) -> String {
        srv.db().get_sched_state(key).await.unwrap_or_default()
    }

    async fn fired_set(&self, srv: &Server, key: &str) -> HashSet<i64> {
        let raw = self.must_state(srv, key).await;
        if raw.is_empty() {
            return HashSet::new();
        }
        serde_json::from_str::<Vec<i64>>(&raw)
            .map(|v| v.into_iter().collect())
            .unwrap_or_default()
    }

    async fn save_fired_set(&self, srv: &Server, key: &str, set: &HashSet<i64>) {
        let ids: Vec<i64> = set.iter().copied().collect();
        if let Ok(raw) = serde_json::to_string(&ids) {
            if let Err(err) = srv.db().set_sched_state(key, &raw).await {
                warn!(key, err = %err, "[scheduler] failed to persist fired set");
            }
        }
    }
}

/// Computes how many queued tasks may be admitted given `running`, `queued`,
/// and `max_concurrent` (0 means unlimited).
pub fn compute_admission_slots(running: usize, queued: usize, max_concurrent: usize) -> usize {
    if queued == 0 {
        return 0;
    }
    if max_concurrent == 0 {
        return queued;
    }
    max_concurrent.saturating_sub(running).min(queued)
}

/// Reports whether an interval trigger is due to fire at `now`.
pub fn is_interval_due(
    interval_sec: i32,
    last_fire: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> bool {
    if interval_sec <= 0 {
        return false;
    }
    match last_fire {
        None => true,
        Some(prev) => (now - prev).num_seconds() >= i64::from(interval_sec),
    }
}

pub fn contains_fold(set: &[String], name: &str) -> bool {
    set.iter().any(|s| s.eq_ignore_ascii_case(name))
}

pub fn trunc_runes(s: &str, max: usize) -> String {
    let total = s.chars().count();
    if total <= max {
        return s.to_string();
    }
    let prefix: String = s.chars().take(max).collect();
    format!("{prefix}…(truncated, {total} chars in total)")
}

pub fn finding_trigger_context(e: &TaskEvent) -> String {
    format!(
        "\n\n[This run was triggered by a task finding]{}",
        frame_trigger_data(&format!(
            "Finding: [{}/{}] {}",
            e.vulnclass, e.severity, e.summary
        ))
    )
}

pub fn goal_trigger_context(e: &TaskEvent) -> String {
    format!(
        "\n\n[This run was triggered by a task goal completion]{}",
        frame_trigger_data(&format!("Goal met: {}", e.summary))
    )
}

pub fn tool_call_trigger_context(e: &TaskEvent) -> String {
    let err_tag = if e.tool_is_err { "[error] " } else { "" };
    format!(
        "\n\n[This run was triggered by a tool call]{}",
        frame_trigger_data(&format!(
            "Tool: {}\nInput: {}\nOutput: {}{}",
            e.tool,
            trunc_runes(&e.tool_input, 1500),
            err_tag,
            trunc_runes(&e.tool_output, 1500)
        ))
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as ChronoDuration;

    #[test]
    fn admission_slots_enforces_concurrency_cap() {
        assert_eq!(compute_admission_slots(2, 5, 4), 2);
        assert_eq!(compute_admission_slots(4, 5, 4), 0);
        assert_eq!(compute_admission_slots(6, 5, 4), 0);
        assert_eq!(compute_admission_slots(1, 2, 4), 2);
        assert_eq!(compute_admission_slots(3, 5, 0), 5);
        assert_eq!(compute_admission_slots(0, 0, 4), 0);
    }

    #[test]
    fn interval_due_handles_disabled_first_fire_and_elapsed() {
        let now = Utc::now();
        assert!(!is_interval_due(0, None, now));
        assert!(!is_interval_due(-10, None, now));
        assert!(is_interval_due(60, None, now));
        assert!(!is_interval_due(60, Some(now - ChronoDuration::seconds(59)), now));
        assert!(is_interval_due(60, Some(now - ChronoDuration::seconds(60)), now));
    }

    #[test]
    fn contains_fold_trunc_and_trigger_framing() {
        let tools = vec!["Nmap".to_string(), "http_request".to_string()];
        assert!(contains_fold(&tools, "nmap"));
        assert!(contains_fold(&tools, "HTTP_REQUEST"));
        assert!(!contains_fold(&tools, "sqlmap"));

        assert_eq!(trunc_runes("hello", 10), "hello");
        assert_eq!(
            trunc_runes("abcdef", 3),
            "abc…(truncated, 6 chars in total)"
        );

        let ev = TaskEvent {
            node_id: 1,
            task_id: 42,
            task_description: "demo".into(),
            task_goal: "test".into(),
            summary: "SQLi in /login".into(),
            vulnclass: "sqli".into(),
            severity: "high".into(),
            tool: "http_request".into(),
            tool_input: "GET /".into(),
            tool_output: "200 OK".into(),
            tool_is_err: false,
        };
        assert!(finding_trigger_context(&ev).contains("SQLi in /login"));
        assert!(goal_trigger_context(&ev).contains("Goal met: SQLi in /login"));
        assert!(tool_call_trigger_context(&ev).contains("Tool: http_request"));
    }
}
