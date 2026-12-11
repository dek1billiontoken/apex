//! The server-side task runtime (Go `server/engine.go`: `Run`, `plannerLoop`,
//! `claimSweepLoop`, `workerLoop`, `runIntent`, `emitActivity`).
//!
//! One [`TaskRuntime`] per server drives every started task: a planner loop
//! (edge / heartbeat / recovery rounds), a claim sweep, `workers` worker loops
//! and the deadline coordinator. All agent work (a planner round, one intent, a
//! main-agent turn) goes through [`AgentBackend`], so the lifecycle logic here
//! is testable with a fake backend and independent of how the agents are built.
//!
//! The lifecycle state itself (pause barrier, delete barrier, settling, in-flight
//! counter, deadline, budgets) lives in [`Engine`]; this module reads and
//! drives it exactly like the Go engine does.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use apex_agent::budget::IntentMeter;
use apex_agent::cancelcause::AbortCause;
use apex_agent::ctx::AgentContext;
use apex_agent::planner::ApexTriggerEvent;
use apex_db::DB;
use apex_db::DbError;
use apex_db::constants::KIND_INTENT;
use apex_db::exploration::{Activity, Node};
use apex_db::tasks::{Task, is_terminal};
use apex_support::llm::Context;
use async_trait::async_trait;
use parking_lot::{Mutex, RwLock};
use serde_json::json;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{info, warn};

use crate::broadcast::Broadcaster;
use crate::engine::Engine;
use crate::engine_timeout::sleep_ctx;
use crate::manager::Manager;

/// Extra reruns after a `model_error` finish, and the backoff before each.
pub const MODEL_ERROR_RETRIES: i64 = 2;
pub const MODEL_ERROR_RETRY_BACKOFF: Duration = Duration::from_secs(3);

/// Everything an agent run writes to the task's activity feed goes through one
/// of these; the runtime persists it in order and fans it out to live viewers.
pub type ActivitySink = Arc<dyn Fn(Activity) + Send + Sync>;

// ---------------------------------------------------------------------------
// the agent seam
// ---------------------------------------------------------------------------

/// How a worker run ended (`harness.TerminalReason` as the engine uses it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkEnd {
    Completed,
    MaxTurns,
    Timeout,
    ModelError,
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkErrorKind {
    /// Repeated identical read-only polls (`ErrPollLoopDetected`).
    PollLoop,
    /// A value sweep with a recorded gate_constant (`ErrSweepLoopDetected`).
    SweepLoop,
    /// The same tool call kept failing identically (`FailLoopError`).
    FailLoop {
        tool: String,
    },
    /// The task router already handled the error (failover persisted).
    TaskLlmRuntime,
    /// The task's profile chain is exhausted.
    ChainExhausted,
    /// A NOA budget refusal: deterministic, never reached the provider.
    NoaBudget,
    Other,
}

#[derive(Debug, Clone)]
pub struct WorkError {
    pub kind: WorkErrorKind,
    pub message: String,
}

impl WorkError {
    pub fn other(message: impl Into<String>) -> Self {
        Self {
            kind: WorkErrorKind::Other,
            message: message.into(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct WorkOutcome {
    pub end: WorkEnd,
    pub error: Option<WorkError>,
    /// What the run wrote back (for the log line).
    pub wrote: String,
}

impl WorkOutcome {
    pub fn completed() -> Self {
        Self {
            end: WorkEnd::Completed,
            error: None,
            wrote: String::new(),
        }
    }
}

/// A human message injected into a worker turn (`ExecuteWithMessage`).
#[derive(Debug, Clone)]
pub struct UserMessage {
    pub request_id: String,
    pub text: String,
}

pub struct PlanRequest {
    pub ctx: AgentContext,
    pub task: Task,
    pub triggers: Vec<ApexTriggerEvent>,
    pub emit: ActivitySink,
}

#[derive(Debug, Clone, Default)]
pub struct PlanOutcome {
    pub met: bool,
    pub reason: String,
}

pub struct WorkRequest {
    pub ctx: AgentContext,
    pub task: Task,
    pub worker: String,
    pub intent: Node,
    pub emit: ActivitySink,
    pub handle: Arc<TaskHandle>,
    pub message: Option<UserMessage>,
    /// Pops the oldest queued planner steering message of this intent; the
    /// agent delivers it before its next tool call.
    pub steer: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    pub meter: Option<Arc<IntentMeter>>,
}

pub struct ChatRequest {
    pub ctx: AgentContext,
    pub task: Task,
    pub message: String,
    pub emit: ActivitySink,
    pub handle: Arc<TaskHandle>,
}

/// One goal produced by the goal decomposer.
#[derive(Debug, Clone, Default)]
pub struct GoalSpec {
    pub text: String,
    pub vuln_class: String,
}

/// What the runtime needs from the agents (planner, worker, main agent).
#[async_trait]
pub trait AgentBackend: Send + Sync {
    /// Whether any LLM is configured at all (`Server.llmOn`).
    async fn ready(&self) -> bool;
    /// Whether the task can resolve a planner and a worker (`Engine.ReadyFor`).
    async fn ready_for(&self, task: &Task) -> bool;
    /// Runs one planner round.
    async fn plan(&self, req: PlanRequest) -> Result<PlanOutcome, String>;
    /// Runs one intent to its end.
    async fn work(&self, req: WorkRequest) -> WorkOutcome;
    /// Runs one main-agent turn and returns its answer.
    async fn chat(&self, req: ChatRequest) -> Result<String, String>;
    /// Decomposes the task goal. `Ok(None)`: no decomposer is available, the
    /// runtime seeds the raw goal as a single goal (Go's no-provider fallback).
    async fn decompose_goals(
        &self,
        _ctx: &AgentContext,
        _task: &Task,
        _emit: ActivitySink,
    ) -> Result<Option<Vec<GoalSpec>>, String> {
        Ok(None)
    }
    /// Drops cached per-task agents (an LLM setting changed).
    fn invalidate_task_agents(&self) {}
}

// ---------------------------------------------------------------------------
// the per-task live handle
// ---------------------------------------------------------------------------

/// The live handle of a started task: the planner wake-up signal and the
/// triggers that accumulate until the next round (Go `Task.Notify*`,
/// `drainTriggers`).
#[derive(Default)]
pub struct TaskHandle {
    pub id: i64,
    wake: Notify,
    triggers: Mutex<Vec<ApexTriggerEvent>>,
    plan_resets: AtomicU64,
    rotate_next: AtomicU64,
}

impl TaskHandle {
    pub fn new(id: i64) -> Arc<Self> {
        Arc::new(Self {
            id,
            ..Default::default()
        })
    }

    /// Wakes the planner loop; wake-ups coalesce.
    pub fn notify(&self) {
        self.wake.notify_one();
    }

    fn push(&self, ev: ApexTriggerEvent) {
        self.triggers.lock().push(ev);
        self.notify();
    }

    pub fn notify_done(&self, intent_id: i64) {
        if intent_id > 0 {
            self.triggers.lock().push(ApexTriggerEvent {
                kind: "done".into(),
                intent_id,
                ..Default::default()
            });
        }
        self.notify();
    }

    pub fn notify_finding(&self, intent_id: i64, summary: &str) {
        self.push(ApexTriggerEvent {
            kind: "finding".into(),
            intent_id,
            detail: summary.to_string(),
            ..Default::default()
        });
    }

    pub fn notify_goal(&self, texts: &[String]) {
        if texts.is_empty() {
            return;
        }
        self.push(ApexTriggerEvent {
            kind: "goal".into(),
            goals: texts.to_vec(),
            ..Default::default()
        });
    }

    pub fn notify_hint(&self, origin: &str, texts: &[String]) {
        if texts.is_empty() {
            return;
        }
        self.push(ApexTriggerEvent {
            kind: "hint".into(),
            hints: texts.to_vec(),
            hint_origin: origin.to_string(),
            ..Default::default()
        });
    }

    pub fn notify_cancelled(&self, intent_id: i64, summary: &str, reason: &str) {
        if intent_id > 0 {
            self.triggers.lock().push(ApexTriggerEvent {
                kind: "cancelled".into(),
                intent_id,
                summary: summary.to_string(),
                detail: reason.to_string(),
                ..Default::default()
            });
        }
        self.notify();
    }

    /// Returns and clears the triggers accumulated since the last round.
    pub fn drain_triggers(&self) -> Vec<ApexTriggerEvent> {
        std::mem::take(&mut *self.triggers.lock())
    }

    /// Strict round-robin over the task's profile chain (per-intent rotation):
    /// the chain head the next claimed worker intent should run on.
    pub fn next_rotated_profile(&self, rotate: bool, ids: &[i64]) -> Option<i64> {
        if !rotate || ids.is_empty() {
            return None;
        }
        let n = self.rotate_next.fetch_add(1, Ordering::SeqCst) as usize;
        Some(ids[n % ids.len()])
    }

    pub fn plan_resets(&self) -> u64 {
        self.plan_resets.load(Ordering::SeqCst)
    }

    /// Operator resume: clears planner recovery state at the next chance and
    /// wakes a fresh round (Go `Engine.ResumePlanning`).
    pub fn bump_plan_resets(&self) {
        self.plan_resets.fetch_add(1, Ordering::SeqCst);
    }
}

/// The goroutines of one started task.
struct Routines {
    token: CancellationToken,
    tracker: TaskTracker,
}

// ---------------------------------------------------------------------------
// the runtime
// ---------------------------------------------------------------------------

/// How the runtime reaches the container sandbox (Go `SetSandbox`).
#[derive(Clone, Default)]
pub struct SandboxGate {
    pub client: Option<Arc<apex_sandbox::Client>>,
    pub mode: String,
}

pub struct TaskRuntime {
    pub engine: Arc<Engine>,
    pub mgr: Arc<Manager>,
    pub broadcaster: Arc<Broadcaster>,
    backend: RwLock<Option<Arc<dyn AgentBackend>>>,
    sandbox: RwLock<SandboxGate>,
    /// The server root: cancelling it stops every loop (shutdown).
    root: CancellationToken,
    handles: Mutex<HashMap<i64, Arc<TaskHandle>>>,
    started: Mutex<HashSet<i64>>,
    routines: Mutex<HashMap<i64, Arc<Routines>>>,
    planner_round: Mutex<HashMap<i64, i64>>,
    goal_fp: Mutex<HashMap<i64, String>>,
    last_act: Mutex<HashMap<i64, i64>>,
    llm_calls: Mutex<HashMap<i64, i64>>,
    drop_cnt: Mutex<HashMap<i64, i64>>,
    steer_box: Mutex<HashMap<i64, VecDeque<String>>>,
    /// Tasks whose wrap-up round of the run budget already ran in this process.
    pub(crate) debounce: RwLock<Duration>,
    pub(crate) idle_poll: RwLock<Duration>,
    pub(crate) claim_poll: RwLock<Duration>,
    draining: AtomicBool,
    pub(crate) workers_override: AtomicI64,
}

impl TaskRuntime {
    pub fn new(engine: Arc<Engine>, mgr: Arc<Manager>, broadcaster: Arc<Broadcaster>) -> Arc<Self> {
        Arc::new(Self {
            engine,
            mgr,
            broadcaster,
            backend: RwLock::new(None),
            sandbox: RwLock::new(SandboxGate::default()),
            root: CancellationToken::new(),
            handles: Mutex::new(HashMap::new()),
            started: Mutex::new(HashSet::new()),
            routines: Mutex::new(HashMap::new()),
            planner_round: Mutex::new(HashMap::new()),
            goal_fp: Mutex::new(HashMap::new()),
            last_act: Mutex::new(HashMap::new()),
            llm_calls: Mutex::new(HashMap::new()),
            drop_cnt: Mutex::new(HashMap::new()),
            steer_box: Mutex::new(HashMap::new()),
            debounce: RwLock::new(Duration::from_millis(800)),
            idle_poll: RwLock::new(Duration::from_millis(1000)),
            claim_poll: RwLock::new(Duration::from_millis(800)),
            draining: AtomicBool::new(false),
            workers_override: AtomicI64::new(0),
        })
    }

    pub fn db(&self) -> &DB {
        self.mgr.pg()
    }

    pub fn set_backend(&self, backend: Arc<dyn AgentBackend>) {
        *self.backend.write() = Some(backend);
    }

    pub fn backend(&self) -> Option<Arc<dyn AgentBackend>> {
        self.backend.read().clone()
    }

    pub fn set_sandbox(&self, client: Option<Arc<apex_sandbox::Client>>, mode: &str) {
        *self.sandbox.write() = SandboxGate {
            client,
            mode: mode.to_string(),
        };
    }

    pub fn sandbox(&self) -> SandboxGate {
        self.sandbox.read().clone()
    }

    pub fn root_token(&self) -> CancellationToken {
        self.root.clone()
    }

    /// The server root as a runtime context (what the Go engine calls `s.ctx`).
    pub fn root_ctx(&self) -> Context {
        Context::with_cancel(self.root.clone())
    }

    /// The live handle of a task, created on first use.
    pub fn handle(&self, task_id: i64) -> Arc<TaskHandle> {
        self.handles
            .lock()
            .entry(task_id)
            .or_insert_with(|| TaskHandle::new(task_id))
            .clone()
    }

    pub fn is_started(&self, task_id: i64) -> bool {
        self.started.lock().contains(&task_id)
    }

    pub fn touch(&self, task_id: i64) {
        self.last_act
            .lock()
            .insert(task_id, crate::engine_timeout::now_unix());
    }

    /// Unix time of the last planner/worker activity (0 = none yet).
    pub fn last_activity(&self, task_id: i64) -> i64 {
        self.last_act.lock().get(&task_id).copied().unwrap_or(0)
    }

    /// Provider calls in flight, tracked apart from the task-operation counter:
    /// a task whose loops all wait for a trigger stays idle in the UI.
    pub fn begin_llm_call(&self, task_id: i64) {
        *self.llm_calls.lock().entry(task_id).or_insert(0) += 1;
    }

    pub fn end_llm_call(&self, task_id: i64) {
        let mut g = self.llm_calls.lock();
        let n = g.entry(task_id).or_insert(0);
        *n = (*n - 1).max(0);
    }

    pub fn active_llm_calls(&self, task_id: i64) -> i64 {
        self.llm_calls.lock().get(&task_id).copied().unwrap_or(0)
    }

    pub fn next_planner_round(&self, task_id: i64) -> i64 {
        let mut g = self.planner_round.lock();
        let n = g.entry(task_id).or_insert(0);
        *n += 1;
        *n
    }

    // ---- readiness ----

    pub async fn ready_for(&self, task: &Task) -> bool {
        match self.backend() {
            Some(b) => b.ready_for(task).await,
            None => false,
        }
    }

    // ---- activity ----

    /// Persists one captured step AND fans it out to live subscribers, from a
    /// single point so storage and the live stream never diverge (Go
    /// `emitActivity`). A write that keeps failing is queued in the outbox and
    /// published as an error copy so a viewer never sticks on "Running".
    pub async fn emit_activity(&self, task: &Task, mut a: Activity) -> Activity {
        let task_id = task.id;
        let exp = self.db().exploration(task.exploration_id);
        let mut last_err: Option<DbError> = None;
        for attempt in 1..=3u64 {
            match exp.append_activity(&a).await {
                Ok(id) => {
                    a.id = id;
                    if a.created_at.timestamp() == 0 {
                        a.created_at = chrono::Utc::now();
                    }
                    self.publish_activity(task_id, &a);
                    self.touch(task_id);
                    return a;
                }
                Err(e) => {
                    warn!(task_id, attempt, worker = %a.worker, kind = %a.kind, err = %e,
                        "[activity] write failed");
                    last_err = Some(e);
                    tokio::time::sleep(Duration::from_millis(25 * attempt)).await;
                }
            }
        }
        let err = last_err.map(|e| e.to_string()).unwrap_or_default();
        let n = {
            let mut g = self.drop_cnt.lock();
            let c = g.entry(task_id).or_insert(0);
            *c += 1;
            *c
        };
        warn!(task_id, dropped = n, worker = %a.worker, kind = %a.kind, summary = %preview(&a.summary, 80),
            err = %err, "[activity] dropping activity record");
        if let Err(qe) = exp.enqueue_activity(&a, &err).await {
            warn!(task_id, err = %qe, "[activity] outbox write failed");
        }
        let mut notice = a.clone();
        notice.is_error = true;
        if notice.summary.is_empty() {
            notice.summary = "activity was not stored".to_string();
        } else {
            notice.summary.push_str(" (not stored)");
        }
        self.publish_activity(task_id, &notice);
        self.touch(task_id);
        a
    }

    fn publish_activity(&self, task_id: i64, a: &Activity) {
        self.broadcaster.publish_activity(
            "activity",
            json!({
                "task_id": task_id,
                "activity": serde_json::to_value(a).unwrap_or_default(),
            }),
        );
    }

    /// An [`ActivitySink`] that persists in order on a background pump. The
    /// returned future must be awaited after the run so every record is stored
    /// before the run's final state writes (Go emits synchronously).
    pub fn activity_pump(
        self: &Arc<Self>,
        task: &Task,
        stamp: impl Fn(&mut Activity) + Send + Sync + 'static,
    ) -> (ActivitySink, tokio::task::JoinHandle<()>) {
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Activity>();
        let rt = self.clone();
        let task = task.clone();
        let join = tokio::spawn(async move {
            while let Some(a) = rx.recv().await {
                rt.emit_activity(&task, a).await;
            }
        });
        let sink: ActivitySink = Arc::new(move |mut a: Activity| {
            stamp(&mut a);
            let _ = tx.send(a);
        });
        (sink, join)
    }

    // ---- steering ----

    /// Queues a planner course-correction for a running work (Go `SteerWork`).
    pub fn steer_work(&self, intent_id: i64, msg: &str) -> Result<(), String> {
        if msg.trim().is_empty() {
            return Err("steering message must not be empty".into());
        }
        if !self.engine.has_intent_work(intent_id) {
            return Err(format!(
                "intent {intent_id} currently has no running work (it may have finished or was never claimed)"
            ));
        }
        self.steer_box
            .lock()
            .entry(intent_id)
            .or_default()
            .push_back(msg.to_string());
        Ok(())
    }

    fn drain_steer(&self, intent_id: i64) -> Option<String> {
        let mut g = self.steer_box.lock();
        let q = g.get_mut(&intent_id)?;
        let msg = q.pop_front();
        if q.is_empty() {
            g.remove(&intent_id);
        }
        msg
    }

    // ---- start ----

    fn worker_count(&self) -> usize {
        let o = self.workers_override.load(Ordering::SeqCst);
        if o > 0 {
            return o as usize;
        }
        self.mgr.workers().max(1)
    }

    /// Starts the planner loop, the claim sweep, N worker loops and the
    /// deadline coordinator of a task (Go `Engine.Run`). Idempotent: an
    /// already-started task only gets a planning nudge.
    pub async fn run_task(self: &Arc<Self>, task_id: i64) {
        let Ok(Some(task)) = self.db().get_task(task_id).await else {
            return;
        };
        let gate = self.sandbox();
        if gate.mode == apex_sandbox::MODE_REQUIRED {
            let healthy = match &gate.client {
                None => {
                    warn!(
                        task_id,
                        "[sandbox] refusing to start task: runner client unavailable"
                    );
                    false
                }
                Some(c) => match tokio::time::timeout(Duration::from_secs(5), c.health()).await {
                    Ok(Ok(h)) if h.ok && h.docker => true,
                    other => {
                        warn!(task_id, ok = ?other.as_ref().ok().map(|r| r.is_ok()),
                            "[sandbox] refusing to start task: runner unavailable");
                        false
                    }
                },
            };
            if !healthy {
                self.engine.pause(
                    task_id,
                    apex_agent::cancelcause::abort_sandbox_unavailable(),
                );
                if task.exploration_id > 0 {
                    self.emit_activity(
                        &task,
                        Activity {
                            kind: "system".into(),
                            is_error: true,
                            summary: "sandbox runner unavailable (APEX_SANDBOX=required): task paused, no local fallback".into(),
                            ..Default::default()
                        },
                    )
                    .await;
                }
                return;
            }
        } else if gate.mode == apex_sandbox::MODE_OFF && task.exploration_id > 0 {
            self.emit_activity(
                &task,
                Activity {
                    kind: "system".into(),
                    summary:
                        "sandbox=off: task running without container sandbox (APEX_SANDBOX=off)"
                            .into(),
                    ..Default::default()
                },
            )
            .await;
        }
        let workers = self.worker_count();
        let handle = self.handle(task_id);
        // The delete barrier and the started marker are checked under the
        // engine's gate lock so a delete cannot slip between them.
        let routines = {
            let g = self.engine.gate.lock();
            if g.deleting.contains(&task_id) || g.draining || self.draining.load(Ordering::SeqCst) {
                return;
            }
            let mut started = self.started.lock();
            if !started.insert(task_id) {
                drop(started);
                drop(g);
                handle.notify();
                return;
            }
            let r = Arc::new(Routines {
                token: self.root.child_token(),
                tracker: TaskTracker::new(),
            });
            self.routines.lock().insert(task_id, r.clone());
            r
        };
        self.touch(task_id);

        let rt = self.clone();
        let tok = routines.token.clone();
        routines
            .tracker
            .spawn(async move { rt.planner_loop(task_id, tok).await });
        let rt = self.clone();
        let tok = routines.token.clone();
        routines
            .tracker
            .spawn(async move { rt.claim_sweep_loop(task_id, tok).await });
        for i in 0..workers {
            let rt = self.clone();
            let tok = routines.token.clone();
            let name = format!("work#{}", i + 1);
            routines
                .tracker
                .spawn(async move { rt.worker_loop(task_id, name, tok).await });
        }
        routines.tracker.close();
        self.engine.start_deadline_coordinator(
            Context::with_cancel(routines.token.clone()),
            task_id,
            i64::from(task.timeout_seconds),
        );
        // Kick the first planning round only when no intent is runnable or
        // running; a seeded intent is picked up by a worker directly.
        let has = if task.exploration_id > 0 {
            self.db()
                .exploration(task.exploration_id)
                .has_runnable_or_running_intent()
                .await
                .unwrap_or(false)
        } else {
            false
        };
        if !has {
            handle.notify();
        }
    }

    /// Cancels every loop of a task and waits for them (Go `StopTask`, the
    /// goroutine part), then forgets all per-task state.
    pub async fn stop_task(&self, task_id: i64) {
        self.engine
            .cancel_exec(task_id, apex_agent::cancelcause::abort_task_deleted());
        let r = self.routines.lock().remove(&task_id);
        if let Some(r) = r {
            r.token.cancel();
            r.tracker.close();
            r.tracker.wait().await;
        }
        self.engine
            .forget_task_exec(task_id, apex_agent::cancelcause::abort_task_deleted());
        self.started.lock().remove(&task_id);
        self.handles.lock().remove(&task_id);
        self.last_act.lock().remove(&task_id);
        self.llm_calls.lock().remove(&task_id);
        self.drop_cnt.lock().remove(&task_id);
        self.planner_round.lock().remove(&task_id);
        self.goal_fp.lock().remove(&task_id);
        self.engine.finish_delete(task_id);
    }

    /// Waits until the task has no admitted operation left (Go
    /// `waitTaskQuiescent`), bounded by `timeout`.
    pub async fn wait_task_quiescent(&self, task_id: i64, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        while self.engine.inflight_count(task_id) > 0
            || self.engine.is_chat_running(&format!("task:{task_id}"))
        {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        true
    }

    /// Shutdown (Go `Engine.Wait`): refuses new work, cancels every loop with
    /// the shutdown cause (no terminal status is written; running claims stay
    /// `running` so the next start resets them to open) and waits for the
    /// loops and every admitted operation, bounded by `timeout`.
    pub async fn shutdown(&self, timeout: Duration) -> Result<(), String> {
        self.draining.store(true, Ordering::SeqCst);
        self.engine.set_draining(true);
        let all: Vec<Arc<Routines>> = self.routines.lock().values().cloned().collect();
        let ids: Vec<i64> = self.started.lock().iter().copied().collect();
        for id in ids {
            self.engine
                .cancel_exec(id, apex_agent::cancelcause::abort_shutdown());
        }
        self.root.cancel();
        let wait = async {
            for r in &all {
                r.tracker.close();
                r.tracker.wait().await;
            }
            while self.engine.inflight_total() > 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(timeout, wait)
            .await
            .map_err(|_| "task runtime did not drain in time".to_string())
    }

    // ---- scoped contexts ----

    /// The context of one run: the task's live exec token, additionally
    /// cancelled when the loop group stops. Pausing cancels the exec token;
    /// shutdown/delete cancels the loop token.
    fn exec_scope(&self, task_id: i64, loop_tok: &CancellationToken) -> CancellationToken {
        let exec = self.engine.exec_token_for(task_id);
        let linked = exec.child_token();
        let lt = loop_tok.clone();
        let lk = linked.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = lt.cancelled() => lk.cancel(),
                _ = lk.cancelled() => {}
            }
        });
        linked
    }

    /// Why a run's scope ended: the exec cancel cause when the task was
    /// paused / settled / completed, else shutdown or delete.
    fn scope_cause(&self, task_id: i64, loop_tok: &CancellationToken) -> Option<AbortCause> {
        if let Some(c) = self.engine.exec_cancel_cause(task_id) {
            return Some(c);
        }
        if loop_tok.is_cancelled() {
            return Some(if self.engine.is_deleting(task_id) {
                apex_agent::cancelcause::abort_task_deleted()
            } else {
                apex_agent::cancelcause::abort_shutdown()
            });
        }
        None
    }

    // ---- planner loop ----

    fn plan_heartbeat(task: &Task) -> Duration {
        let sec = task
            .plan_heartbeat_seconds
            .max(apex_db::tasks::MIN_PLAN_HEARTBEAT_SECONDS);
        Duration::from_secs(sec as u64)
    }

    async fn planner_loop(self: Arc<Self>, task_id: i64, tok: CancellationToken) {
        let handle = self.handle(task_id);
        let Ok(Some(task0)) = self.db().get_task(task_id).await else {
            return;
        };
        let interval = Self::plan_heartbeat(&task0);
        let mut heartbeat =
            tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        heartbeat.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_round_end: Option<tokio::time::Instant> = None;
        let mut recovery_at = self.recovery_deadline(task_id, &task0).await;
        loop {
            let recovery_sleep = async {
                match recovery_at {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending::<()>().await,
                }
            };
            let src = tokio::select! {
                _ = tok.cancelled() => return,
                _ = handle.wake.notified() => "edge",
                tick = heartbeat.tick() => {
                    // A tick held while a round ran must not start a second
                    // round at once (Go staleHeartbeat).
                    if matches!(last_round_end, Some(end) if tick < end) {
                        continue;
                    }
                    "heartbeat"
                }
                _ = recovery_sleep => "recovery",
            };
            if self.run_round(task_id, src, &tok, &handle).await {
                last_round_end = Some(tokio::time::Instant::now());
            }
            if let Ok(Some(t)) = self.db().get_task(task_id).await {
                recovery_at = self.recovery_deadline(task_id, &t).await;
            }
        }
    }

    async fn recovery_deadline(&self, task_id: i64, task: &Task) -> Option<tokio::time::Instant> {
        if self.engine.is_paused(task_id)
            || self.engine.is_deleting(task_id)
            || is_terminal(&task.status)
        {
            return None;
        }
        let p = self
            .db()
            .exploration(task.exploration_id)
            .planning_progress()
            .await
            .ok()?;
        let next = p.next_check?;
        let delay = (next - chrono::Utc::now())
            .to_std()
            .unwrap_or(Duration::ZERO);
        Some(tokio::time::Instant::now() + delay.max(Duration::from_secs(1)))
    }

    /// One planning round with debounce coalescing and every guard. Returns
    /// whether a real round ran.
    async fn run_round(
        self: &Arc<Self>,
        task_id: i64,
        src: &str,
        tok: &CancellationToken,
        handle: &Arc<TaskHandle>,
    ) -> bool {
        // debounce: coalesce a burst of changes into one planning round
        let sleep = tokio::time::sleep(*self.debounce.read());
        tokio::pin!(sleep);
        loop {
            tokio::select! {
                _ = tok.cancelled() => return false,
                _ = handle.wake.notified() => {}
                _ = &mut sleep => break,
            }
        }
        let Some(backend) = self.backend() else {
            return false;
        };
        let Ok(Some(task)) = self.db().get_task(task_id).await else {
            return false;
        };
        if !backend.ready_for(&task).await {
            return false; // idle until an LLM is configured
        }
        if self.engine.is_paused(task_id) || self.engine.is_deleting(task_id) {
            return false;
        }
        // A terminal task is over: a resume/nudge must not re-plan it.
        if is_terminal(&task.status) {
            return false;
        }
        // Settlement in progress: the final round is driven by the coordinator.
        if self.engine.is_settling(task_id) {
            return false;
        }
        let exp = self.db().exploration(task.exploration_id);
        // goalless branch: no open goal, the planner does not run.
        let mut open = exp.has_open_goal().await;
        if matches!(open, Ok(false)) {
            let mode = self
                .db()
                .assets()
                .task_coverage_config(task_id)
                .await
                .map(|c| c.0)
                .unwrap_or_default();
            match crate::handlers::coverage_frontier::coverage_frontier_open(
                self.db(),
                task_id,
                &mode,
            )
            .await
            {
                Ok(o) => open = Ok(o),
                Err(e) => {
                    warn!(task_id, err = %e, "[goalless] coverage frontier check failed, task stays open");
                    return false;
                }
            }
        }
        if let Ok(false) = open {
            handle.drain_triggers();
            if let Ok(false) = exp.has_active_intent().await {
                match self
                    .db()
                    .set_terminal_status_guarded(task_id, "done", "")
                    .await
                {
                    Ok(true) => {
                        self.emit_activity(
                            &task,
                            Activity {
                                worker: "system".into(),
                                kind: "text".into(),
                                summary: "All goals have been met, the direct-injected intents have finished executing, and the task is over".into(),
                                ..Default::default()
                            },
                        )
                        .await;
                        self.after_terminal(task_id);
                    }
                    Ok(false) => {}
                    Err(e) => warn!(task_id, err = %e, "[goalless] failed to settle into done"),
                }
            }
            return false;
        }
        // Run budget: nothing affordable any more -> the forced wrap-up.
        if self
            .engine
            .budget_stop(&Context::with_cancel(tok.clone()), task_id)
            .await
        {
            return false;
        }
        match exp.planning_allowed(chrono::Utc::now()).await {
            Ok(true) => {}
            Ok(false) => return false,
            Err(e) => {
                warn!(task_id, err = %e, "[planner] cannot validate recovery state");
                return false;
            }
        }
        // quiet mode: an edge round is redundant while work is in flight and
        // the open-goal set is unchanged since the last completed round.
        if src == "edge" && task.plan_quiet_mode && self.quiet_skip_edge(task_id, &exp).await {
            handle.drain_triggers();
            info!(
                task_id,
                "[planner] quiet: work in flight, goals unchanged, edge round skipped"
            );
            return false;
        }
        let Some(_op) = self.engine.begin_task_op_guard(task_id) else {
            return false;
        };
        self.engine
            .stamp_first_run(task_id, i64::from(task.timeout_seconds))
            .await;
        self.touch(task_id);
        let scope = self.exec_scope(task_id, tok);
        if scope.is_cancelled() || self.engine.is_deleting(task_id) {
            return false;
        }
        info!(task_id, trigger = src, "[planner] planning");
        let round = self.next_planner_round(task_id);
        self.emit_activity(
            &task,
            Activity {
                worker: "planner".into(),
                kind: "round".into(),
                summary: format!("Planning round {round}"),
                ..Default::default()
            },
        )
        .await;
        let mut triggers = handle.drain_triggers();
        if src == "recovery"
            && let Ok(p) = exp.planning_progress().await
            && p.state == "stalled"
        {
            triggers.push(ApexTriggerEvent {
                kind: "planning_recovery".into(),
                detail: p.reason,
                ..Default::default()
            });
        }
        let base = AgentContext::with_cancel(scope.clone());
        let clock = self
            .engine
            .clock_ctx(&base, task_id, i64::from(task.timeout_seconds), false)
            .await;
        let metered = self.engine.budget_round_ctx(&clock, task_id, false).await;
        let (sink, pump) = self.activity_pump(&task, |a| a.worker = "planner".into());
        let resets = handle.plan_resets();
        self.begin_llm_call(task_id);
        let res = metered
            .run(backend.plan(PlanRequest {
                ctx: metered.ctx.clone(),
                task: task.clone(),
                triggers,
                emit: sink,
            }))
            .await;
        self.end_llm_call(task_id);
        let _ = pump.await;
        // The operator's resume during the round wins over a failure the round
        // wrote back afterwards: clear the recovery state again and plan once more.
        if handle.plan_resets() != resets {
            if let Err(e) = exp.reset_planning_progress().await {
                warn!(task_id, err = %e, "[planner] could not clear recovery state after a resume");
            }
            handle.notify();
        }
        match res {
            Err(e) if !scope.is_cancelled() => {
                warn!(task_id, err = %e, "[planner] planning error");
            }
            Ok(out) if out.met => {
                info!(task_id, reason = %out.reason, "[planner] judged all goals met");
                if let Err(e) = self.db().set_status(task_id, "done").await {
                    warn!(task_id, err = %e, "[planner] failed to persist completion");
                }
                self.after_terminal(task_id);
                // The task is complete: whatever the running workers produce no
                // longer matters.
                self.engine
                    .cancel_exec(task_id, apex_agent::cancelcause::abort_goal_met());
            }
            _ => info!(task_id, "[planner] planning finished"),
        }
        if let Ok(fp) = exp.open_goal_fingerprint().await {
            self.goal_fp.lock().insert(task_id, fp);
        }
        if self.engine.budget_blocks_plan(task_id).await {
            handle.notify(); // this round crossed the budget: settle on the next round
        }
        self.touch(task_id);
        true
    }

    /// Hook after a task reached a terminal state: frees its concurrency slot.
    fn after_terminal(self: &Arc<Self>, _task_id: i64) {
        let rt = self.clone();
        tokio::spawn(async move { rt.reconcile_concurrency().await });
    }

    async fn quiet_skip_edge(
        &self,
        task_id: i64,
        exp: &apex_db::exploration::ExplorationStore<'_>,
    ) -> bool {
        let Ok(fp) = exp.open_goal_fingerprint().await else {
            return false;
        };
        if self.goal_fp.lock().get(&task_id) != Some(&fp) {
            return false;
        }
        matches!(exp.has_runnable_or_running_intent().await, Ok(true))
    }

    // ---- claim sweep ----

    async fn claim_sweep_loop(self: Arc<Self>, task_id: i64, tok: CancellationToken) {
        let mut ticker = tokio::time::interval_at(
            tokio::time::Instant::now() + apex_db::exploration::INTENT_CLAIM_HEARTBEAT_INTERVAL,
            apex_db::exploration::INTENT_CLAIM_HEARTBEAT_INTERVAL,
        );
        loop {
            tokio::select! {
                _ = tok.cancelled() => return,
                _ = ticker.tick() => {}
            }
            let Some(_op) = self.engine.begin_task_op_guard(task_id) else {
                return;
            };
            let Ok(Some(task)) = self.db().get_task(task_id).await else {
                continue;
            };
            match self
                .db()
                .exploration(task.exploration_id)
                .reset_running_intents()
                .await
            {
                Ok(n) if n > 0 => info!(
                    task_id,
                    n, "[engine] returned expired intent claims to open"
                ),
                Ok(_) => {}
                Err(e) => warn!(task_id, err = %e, "[engine] expired-claim sweep failed"),
            }
        }
    }

    // ---- worker loop ----

    async fn worker_loop(self: Arc<Self>, task_id: i64, name: String, tok: CancellationToken) {
        let ctx = Context::with_cancel(tok.clone());
        loop {
            if tok.is_cancelled() {
                return;
            }
            let Some(backend) = self.backend() else {
                if sleep_ctx(&ctx, Duration::from_millis(1500)).await {
                    return;
                }
                continue;
            };
            let Ok(Some(task)) = self.db().get_task(task_id).await else {
                if sleep_ctx(&ctx, Duration::from_millis(1500)).await {
                    return;
                }
                continue;
            };
            let idle = *self.idle_poll.read();
            if !backend.ready_for(&task).await {
                if sleep_ctx(
                    &ctx,
                    Duration::from_millis(1500).min(idle.max(Duration::from_millis(10)) * 2),
                )
                .await
                {
                    return;
                }
                continue;
            }
            if self.engine.is_paused(task_id) {
                if sleep_ctx(&ctx, idle).await {
                    return;
                }
                continue; // user-paused: don't claim/execute intents
            }
            if self.engine.is_deleting(task_id) {
                return;
            }
            if self.engine.is_settling(task_id)
                || self.engine.budget_blocks_claim(task_id).await
                || is_terminal(&task.status)
            {
                if sleep_ctx(&ctx, idle).await {
                    return;
                }
                continue;
            }
            let Some(_op) = self.engine.begin_task_op_guard(task_id) else {
                return;
            };
            let claimed = self.run_worker_step(&task, &name, &tok, &backend).await;
            drop(_op);
            let poll = *self.claim_poll.read();
            if !claimed && sleep_ctx(&ctx, poll).await {
                return;
            }
        }
    }

    /// Claims one intent from the ready frontier and fully settles it.
    async fn run_worker_step(
        self: &Arc<Self>,
        task: &Task,
        name: &str,
        tok: &CancellationToken,
        backend: &Arc<dyn AgentBackend>,
    ) -> bool {
        let exp = self.db().exploration(task.exploration_id);
        let frontier = exp.ready_frontier(20).await.unwrap_or_default();
        for in_ in frontier {
            if let Ok(token) = exp.claim_intent_token(in_.id, name).await
                && !token.is_empty()
            {
                info!(
                    task_id = task.id,
                    worker = name,
                    intent = in_.id,
                    "[worker] claimed intent"
                );
                self.run_intent(task, name, tok, backend, in_, token, None)
                    .await;
                return true;
            }
        }
        false
    }

    /// Executes and fully settles one already-claimed (state=running) intent
    /// (Go `runIntent`). The caller holds one task-operation admission for the
    /// whole sequence, so a delete cannot observe quiescence between the LLM
    /// return and the final DB writes. Every state write is fenced on `token`.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_intent(
        self: &Arc<Self>,
        task: &Task,
        name: &str,
        loop_tok: &CancellationToken,
        backend: &Arc<dyn AgentBackend>,
        intent: Node,
        token: String,
        message: Option<UserMessage>,
    ) {
        let task_id = task.id;
        let iid = intent.id;
        let exp = self.db().exploration(task.exploration_id);
        let handle = self.handle(task_id);
        self.engine
            .stamp_first_run(task_id, i64::from(task.timeout_seconds))
            .await;
        self.touch(task_id);

        let scope = self.exec_scope(task_id, loop_tok);
        if scope.is_cancelled() || self.engine.is_deleting(task_id) {
            // A rolled-back claim never advances the rotation counter.
            if let Err(e) = exp.settle_intent_claim(iid, &token, "open").await {
                warn!(task_id, intent = iid, err = %e, "[worker] claim rollback failed");
            }
            return;
        }
        let work_tok = scope.child_token();
        self.engine.install_intent_token(iid, work_tok.clone());

        // Claim heartbeat: a rejected heartbeat means another worker took the
        // intent over, so this run is cancelled with the claim-lost cause.
        let hb_stop = CancellationToken::new();
        let hb = {
            let rt = self.clone();
            let (stop, wt, token) = (hb_stop.clone(), work_tok.clone(), token.clone());
            let exp_id = task.exploration_id;
            let name = name.to_string();
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval_at(
                    tokio::time::Instant::now()
                        + apex_db::exploration::INTENT_CLAIM_HEARTBEAT_INTERVAL,
                    apex_db::exploration::INTENT_CLAIM_HEARTBEAT_INTERVAL,
                );
                loop {
                    tokio::select! {
                        _ = stop.cancelled() => return,
                        _ = ticker.tick() => {}
                    }
                    match rt
                        .db()
                        .exploration(exp_id)
                        .heartbeat_intent_claim(iid, &token)
                        .await
                    {
                        Err(DbError::IntentClaimLost(m)) => {
                            warn!(worker = %name, intent = iid, err = %m, "[worker] heartbeat rejected, cancelling this run");
                            rt.engine.work_stops.lock().insert(
                                iid,
                                (
                                    "claim_lost".into(),
                                    apex_agent::cancelcause::abort_work_claim_lost(),
                                ),
                            );
                            wt.cancel();
                            return;
                        }
                        Err(e) => {
                            warn!(worker = %name, intent = iid, err = %e, "[worker] heartbeat failed, retrying")
                        }
                        Ok(()) => {}
                    }
                }
            })
        };

        let worker_name = name.to_string();
        let (sink, pump) = self.activity_pump(task, move |a| {
            a.node_id = Some(iid);
            a.worker = worker_name.clone();
        });

        // Per-intent LLM rotation: each claimed worker intent runs on the next
        // chain head; the pin travels through the run context.
        let mut ctx = AgentContext::with_cancel(work_tok.clone());
        if let Some(head) = handle.next_rotated_profile(task.llm_rotate, &task.llm_profile_ids) {
            ctx = AgentContext::from(crate::task_llm::with_llm_profile_pin(&ctx.inner, head));
        }
        let ctx = self
            .engine
            .clock_ctx(&ctx, task_id, i64::from(task.timeout_seconds), false)
            .await;
        let (metered, meter) = self.engine.budget_intent(&ctx, task_id).await;

        let rt = self.clone();
        let steer: Arc<dyn Fn() -> Option<String> + Send + Sync> =
            Arc::new(move || rt.drain_steer(iid));
        let has_message = message.is_some();
        let (retries, backoff) = self.model_error_policy().await;

        let mut attempt = 0i64;
        let mut outcome;
        loop {
            self.begin_llm_call(task_id);
            outcome = metered
                .run(backend.work(WorkRequest {
                    ctx: metered.ctx.clone(),
                    task: task.clone(),
                    worker: name.to_string(),
                    intent: intent.clone(),
                    emit: sink.clone(),
                    handle: handle.clone(),
                    message: message.clone(),
                    steer: steer.clone(),
                    meter: meter.clone(),
                }))
                .await;
            self.end_llm_call(task_id);
            attempt += 1;
            let retry = attempt <= retries
                && retryable_worker_model_error(&outcome)
                && !work_tok.is_cancelled()
                && !scope.is_cancelled()
                && !self.engine.is_paused(task_id)
                && !self.engine.is_settling(task_id);
            if !retry {
                break;
            }
            info!(
                task_id,
                worker = name,
                intent = iid,
                attempt,
                retries,
                "[worker] finished with model_error, retrying"
            );
            if sleep_ctx(&Context::with_cancel(work_tok.clone()), backoff).await {
                break;
            }
        }
        hb_stop.cancel();
        let _ = hb.await;
        drop(sink);
        let _ = pump.await;
        if let Some(m) = &meter {
            m.finish(); // feeds the per-worker cost estimate
        }

        // Capture the kill state before detach cancels the work token: killed =
        // this work was cancelled (planner kill_work) while the TASK scope kept
        // running; a pause cancels the scope instead.
        let killed = work_tok.is_cancelled() && !scope.is_cancelled();
        let stop = self.engine.detach_intent(iid);
        self.steer_box.lock().remove(&iid);
        let _ = has_message;
        let scope_cause = self.scope_cause(task_id, loop_tok);
        self.settle_intent(
            task,
            &exp,
            name,
            iid,
            &token,
            &handle,
            &outcome,
            stop,
            killed,
            scope.is_cancelled(),
            scope_cause,
        )
        .await;
    }

    /// The terminal routing of a finished run (the tail of Go `runIntent`).
    #[allow(clippy::too_many_arguments)]
    async fn settle_intent(
        &self,
        task: &Task,
        exp: &apex_db::exploration::ExplorationStore<'_>,
        name: &str,
        iid: i64,
        token: &str,
        handle: &Arc<TaskHandle>,
        outcome: &WorkOutcome,
        stop: Option<(String, AbortCause)>,
        killed: bool,
        scope_cancelled: bool,
        scope_cause: Option<AbortCause>,
    ) {
        let task_id = task.id;
        let (action, stop_code) = match &stop {
            Some((a, c)) => (a.as_str(), c.code.as_str()),
            None => ("", ""),
        };
        // pause / cancel control: park the stopped run in paused. For cancel
        // the API handler then finishes the cleanup.
        if action == "pause" || action == "cancel" {
            match exp.settle_intent_claim(iid, token, "paused").await {
                Ok(()) => {
                    info!(
                        task_id,
                        worker = name,
                        intent = iid,
                        action,
                        "[worker] intent stopped by control"
                    );
                    self.touch(task_id);
                }
                Err(e) => {
                    warn!(task_id, intent = iid, err = %e, "[worker] failed to persist the control state")
                }
            }
            return;
        }
        // The claim expired and another worker took the intent over: the result
        // is void and the intent state is not ours to write.
        if stop_code == "work_claim_lost" {
            info!(
                task_id,
                worker = name,
                intent = iid,
                "[worker] claim lost to another worker, result discarded"
            );
            return;
        }
        if let Some(err) = &outcome.error {
            match &err.kind {
                WorkErrorKind::SweepLoop => {
                    let _ = self
                        .pause_with_handoff(task, exp, name, iid, token, Handoff::Sweep, true)
                        .await;
                    handle.notify();
                    return;
                }
                WorkErrorKind::PollLoop => {
                    let _ = self
                        .pause_with_handoff(task, exp, name, iid, token, Handoff::Poll, true)
                        .await;
                    return;
                }
                WorkErrorKind::FailLoop { tool } => {
                    // Settle before emitting: a lost claim leaves no phantom handoff.
                    let _ = self
                        .pause_with_handoff(
                            task,
                            exp,
                            name,
                            iid,
                            token,
                            Handoff::Fail(tool.clone()),
                            false,
                        )
                        .await;
                    return;
                }
                _ => {}
            }
        }
        // A pause cancelled this run mid-flight: return the intent to the
        // frontier so it is re-claimed on resume.
        if scope_cancelled
            && scope_cause
                .as_ref()
                .is_some_and(|c| task_execution_paused(&c.code))
        {
            if let Err(e) = exp.settle_intent_claim(iid, token, "open").await {
                warn!(task_id, intent = iid, err = %e, "[worker] task-pause rollback failed");
            }
            return;
        }
        // The hard cancel of timeout settlement: exhausted, not blocked.
        if scope_cancelled && self.engine.is_settling(task_id) {
            if let Err(e) = exp.settle_intent_claim(iid, token, "exhausted").await {
                warn!(task_id, intent = iid, err = %e, "[worker] failed to persist the timeout-settlement state");
            }
            info!(task_id, worker = name, intent = iid, wrote = %outcome.wrote, "[worker] ended by task-timeout settlement (exhausted)");
            self.touch(task_id);
            return;
        }
        // The task completed: the result is meaningless now; mark it stopped.
        let status = self
            .db()
            .get_task(task_id)
            .await
            .ok()
            .flatten()
            .map(|t| t.status)
            .unwrap_or_default();
        if scope_cancelled && is_terminal(&status) {
            if let Err(e) = exp.settle_intent_claim(iid, token, "stopped").await {
                warn!(task_id, intent = iid, err = %e, "[worker] failed to persist the terminal stop");
            }
            info!(
                task_id,
                worker = name,
                intent = iid,
                "[worker] cancelled because the task completed (stopped)"
            );
            self.touch(task_id);
            return;
        }
        // Process shutdown: leave the claim running; restart resets it to open.
        if scope_cancelled && scope_cause.as_ref().is_some_and(|c| c.code == "shutdown") {
            info!(
                task_id,
                worker = name,
                intent = iid,
                "[worker] shutdown: leaving the claim running"
            );
            return;
        }
        // Killed by the planner: stopped (no write-back, no auto-reclaim).
        if killed {
            if let Err(e) = exp.settle_intent_claim(iid, token, "stopped").await {
                warn!(task_id, intent = iid, err = %e, "[worker] failed to persist the planner stop");
            }
            info!(
                task_id,
                worker = name,
                intent = iid,
                "[worker] killed (stopped)"
            );
            self.touch(task_id);
            handle.notify();
            return;
        }
        if let Some(e) = &outcome.error {
            warn!(task_id, intent = iid, err = %e.message, "[worker] run error");
        }
        // Hitting the turn cap is not completion: max_turns -> exhausted so the
        // planner knows the direction was tried but not finished.
        let state = if outcome.error.is_some() {
            "blocked"
        } else {
            match outcome.end {
                WorkEnd::MaxTurns | WorkEnd::Timeout => "exhausted",
                _ => "done",
            }
        };
        let res = if state == "blocked"
            && outcome
                .error
                .as_ref()
                .is_some_and(|e| e.kind == WorkErrorKind::ChainExhausted)
        {
            exp.settle_intent_claim_blocked(
                iid,
                token,
                apex_db::task_context::INTENT_BLOCKED_LLM_QUOTA,
            )
            .await
        } else {
            exp.settle_intent_claim(iid, token, state).await
        };
        if let Err(e) = res {
            warn!(task_id, intent = iid, state, err = %e, "[worker] failed to persist terminal state");
            if matches!(e, DbError::IntentClaimLost(_)) {
                return; // taken over: its new claimer reports the result
            }
        }
        info!(task_id, worker = name, intent = iid, state, wrote = %outcome.wrote, "[worker] finished");
        self.touch(task_id);
        handle.notify_done(iid); // results changed the graph -> wake the planner
    }

    #[allow(clippy::too_many_arguments)]
    async fn pause_with_handoff(
        &self,
        task: &Task,
        exp: &apex_db::exploration::ExplorationStore<'_>,
        name: &str,
        iid: i64,
        token: &str,
        kind: Handoff,
        emit_after_settle_only: bool,
    ) -> bool {
        let (question, detail) = kind.texts();
        // The poll/sweep paths cancel with the handoff cause and emit first; the
        // fail-loop path settles first and emits only when the claim write held.
        let settled = exp.settle_intent_claim(iid, token, "paused").await;
        if let Err(e) = &settled {
            warn!(task_id = task.id, intent = iid, err = %e, "[worker] failed to pause after loop detection");
            if !emit_after_settle_only {
                // Go still reports sweep/poll loops even if the pause write failed.
            } else {
                return false;
            }
        }
        let text = format!(
            "OPERATOR INPUT REQUESTED: {question} (this intent is pausing; reply here to resume it with your answer)"
        );
        self.emit_activity(
            task,
            Activity {
                node_id: Some(iid),
                worker: name.to_string(),
                kind: "ask_operator".into(),
                summary: text.clone(),
                detail: text,
                ..Default::default()
            },
        )
        .await;
        let short = apex_agent::cancelcause::abort_operator_handoff();
        self.emit_activity(
            task,
            Activity {
                node_id: Some(iid),
                worker: name.to_string(),
                kind: "result".into(),
                summary: format!("(paused for operator input: {}; {detail})", short.short),
                detail: short.text,
                ..Default::default()
            },
        )
        .await;
        self.touch(task.id);
        true
    }

    /// The intent retry policy (`LLMRetryPolicy().Intent`) with the defaults.
    async fn model_error_policy(&self) -> (i64, Duration) {
        let mut retries = MODEL_ERROR_RETRIES;
        let mut backoff = MODEL_ERROR_RETRY_BACKOFF;
        let rule = self.db().llm_retry_policy().await.intent;
        if rule.attempts != 0 {
            retries = i64::from(rule.attempts.max(0));
        }
        let d = rule.interval();
        if !d.is_zero() {
            backoff = d;
        }
        (retries, backoff)
    }

    /// Runs one paused intent OUTSIDE the worker pool, in its own task (the
    /// human-message path). The intent goes paused -> running directly (never
    /// through `open`), so the pool, which only claims `open`, cannot race it.
    pub async fn run_detached_intent(
        self: &Arc<Self>,
        task_id: i64,
        intent_id: i64,
        request_id: &str,
        message: &str,
        agent_message: &str,
    ) -> Result<(), String> {
        let Some(op) = self.engine.begin_task_op_guard(task_id) else {
            return Err("task is not accepting work".into());
        };
        let backend = self
            .backend()
            .ok_or_else(|| "worker not ready yet".to_string())?;
        let task = self
            .db()
            .get_task(task_id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "task not found".to_string())?;
        if !backend.ready_for(&task).await {
            return Err("worker not ready yet".into());
        }
        let exp = self.db().exploration(task.exploration_id);
        let mut node = exp
            .get_node(intent_id)
            .await
            .map_err(|e| e.to_string())?
            .ok_or_else(|| "intent not found".to_string())?;
        if node.kind != KIND_INTENT {
            return Err("intent not found".into());
        }
        let token = exp
            .claim_paused_intent_token(intent_id)
            .await
            .map_err(|e| e.to_string())?;
        if token.is_empty() {
            return Err("intent is no longer in the paused state".into());
        }
        node.state = "running".into();
        node.owner = "chat".into();
        // The human turn is recorded before the run, so it is ordered ahead of
        // any worker step and never appears without the run happening.
        self.emit_activity(
            &task,
            Activity {
                node_id: Some(intent_id),
                worker: "user".into(),
                kind: "user".into(),
                summary: message.to_string(),
                detail: message.to_string(),
                ..Default::default()
            },
        )
        .await;
        let rt = self.clone();
        let request_id = request_id.to_string();
        let agent_message = agent_message.to_string();
        let root = self.root.clone();
        let tracker = self
            .routines
            .lock()
            .get(&task_id)
            .map(|r| r.tracker.clone());
        let fut = async move {
            let _op = op;
            rt.run_intent(
                &task,
                "chat",
                &root,
                &backend,
                node,
                token,
                Some(UserMessage {
                    request_id,
                    text: agent_message,
                }),
            )
            .await;
        };
        match tracker {
            Some(t) if !t.is_closed() => {
                t.spawn(fut);
            }
            _ => {
                tokio::spawn(fut);
            }
        }
        Ok(())
    }

    /// Whether a chat turn on the task's main agent can start now.
    pub async fn main_agent_ready(&self, task: &Task) -> bool {
        self.ready_for(task).await
    }
}

#[derive(Clone, Debug)]
enum Handoff {
    Poll,
    Sweep,
    Fail(String),
}

impl Handoff {
    fn texts(&self) -> (String, String) {
        match self {
            Handoff::Poll => (
                "Repeated identical read-only polls detected (target state appears unchanged or waiting for an external reset). Please reset/restart the instance and reply with the new base URL or instructions to continue.".into(),
                "waiting for operator reply".into(),
            ),
            Handoff::Sweep => (
                "Value sweep loop detected: repeated probes returned identical HTTP responses across different inputs and a gate_constant fact was recorded. Please verify target state or supply new credentials/instructions, or let the planner switch hypothesis class.".into(),
                "gate_constant recorded — awaiting planner/operator pivot".into(),
            ),
            Handoff::Fail(tool) => {
                let subject = if tool.is_empty() {
                    "a tool call".to_string()
                } else {
                    format!("the {tool:?} tool call")
                };
                (
                    format!("Repeated identical failure detected: {subject} kept returning the same error for the same input, so retrying it again cannot change the outcome. Please reply with guidance to continue (skip that call, change approach, or confirm the intent is complete)."),
                    format!("failure loop on {subject} — waiting for operator reply"),
                )
            }
        }
    }
}

/// A model_error finish that the engine may rerun: not an error the task router
/// already handled, and not a NOA budget refusal.
pub fn retryable_worker_model_error(o: &WorkOutcome) -> bool {
    o.end == WorkEnd::ModelError
        && !matches!(
            o.error.as_ref().map(|e| &e.kind),
            Some(
                WorkErrorKind::TaskLlmRuntime
                    | WorkErrorKind::ChainExhausted
                    | WorkErrorKind::NoaBudget
            )
        )
}

/// The abort causes under which a cancelled run goes back to the frontier.
pub fn task_execution_paused(code: &str) -> bool {
    matches!(
        code,
        "paused_by_user"
            | "paused_by_orchestrator"
            | "paused_on_reload"
            | "paused_race_guard"
            | "queued_for_admission"
            | "llm_unavailable_queued"
            | "sandbox_unavailable"
            | "task_deleted"
    )
}

/// Collapses newlines and trims to a short rune-safe snippet for one-line logs.
pub fn preview(s: &str, n: usize) -> String {
    let s = s.replace(['\r', '\n'], " ");
    let mut it = s.chars();
    let head: String = it.by_ref().take(n).collect();
    if it.next().is_some() {
        format!("{head}…")
    } else {
        head
    }
}

// ---- admission (Go admitTaskWhen / reconcileConcurrency / startAdmittedTask) ----

const SETTING_CONCURRENCY_ENABLED: &str = "task_concurrency_enabled";
const SETTING_CONCURRENCY_LIMIT: &str = "task_concurrency_limit";
const DEFAULT_CONCURRENCY_LIMIT: i64 = 5;

impl TaskRuntime {
    /// Concurrency limit from settings (`0` = unlimited).
    pub async fn concurrency_limit(&self) -> usize {
        if !self.db().get_bool(SETTING_CONCURRENCY_ENABLED, true).await {
            return 0;
        }
        let n = self
            .db()
            .get_setting(SETTING_CONCURRENCY_LIMIT)
            .await
            .ok()
            .flatten()
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(DEFAULT_CONCURRENCY_LIMIT);
        if n <= 0 { 0 } else { n as usize }
    }

    /// Whether a task occupies a concurrency slot: it is live and not waiting
    /// in the FIFO admission queue.
    fn occupies_slot(&self, t: &Task) -> bool {
        !t.queued && !t.paused && !is_terminal(&t.status) && !self.engine.is_deleting(t.id)
    }

    /// Admits queued tasks in FIFO order while slots are free (Go
    /// `reconcileConcurrency`). Serialized with pause/resume/delete by the
    /// engine's `conc` lock.
    pub async fn reconcile_concurrency(self: &Arc<Self>) {
        if self.draining.load(Ordering::SeqCst) {
            return;
        }
        let _conc = self.engine.conc.lock().await;
        let Ok(tasks) = self.db().list_tasks().await else {
            return;
        };
        let limit = self.concurrency_limit().await;
        let mut used = tasks.iter().filter(|t| self.occupies_slot(t)).count();
        let mut queued: Vec<&Task> = tasks
            .iter()
            .filter(|t| t.queued && !t.paused && !is_terminal(&t.status))
            .collect();
        queued.sort_by_key(|t| (t.queued_at, t.id));
        for t in queued {
            if limit > 0 && used >= limit {
                break;
            }
            if self.engine.is_deleting(t.id) {
                continue;
            }
            if self.dequeue_and_start(t).await {
                used += 1;
            }
        }
    }

    /// Releases the admission barrier of one task and starts its loops.
    async fn dequeue_and_start(self: &Arc<Self>, t: &Task) -> bool {
        let mode = t.queue_mode.clone();
        if let Err(e) = self.db().dequeue(t.id, true).await {
            warn!(task_id = t.id, err = %e, "[admission] dequeue failed");
            return false;
        }
        self.engine.resume(t.id);
        if mode == "bootstrap" {
            self.bootstrap_goals(t).await;
        }
        self.run_task(t.id).await;
        true
    }

    /// Seeds the initial goal of a task whose exploration has none (Go
    /// `startTaskEngine` bootstrap, raw-goal fallback: no LLM decomposition).
    pub async fn bootstrap_goals(&self, t: &Task) {
        if t.exploration_id <= 0 || t.goal.trim().is_empty() {
            return;
        }
        let exp = self.db().exploration(t.exploration_id);
        if exp.has_open_goal().await.unwrap_or(true) {
            return;
        }
        let nodes = exp.nodes(0).await.unwrap_or_default();
        if nodes
            .iter()
            .any(|n| n.kind == apex_db::constants::KIND_GOAL)
        {
            return; // goals exist already (resume): never re-seed
        }
        self.emit_activity(
            t,
            Activity {
                kind: "system".into(),
                summary: "round 0: seeding the task goal".into(),
                ..Default::default()
            },
        )
        .await;
        let goal = match exp
            .add_node(
                apex_db::constants::KIND_GOAL,
                &json!({"text": t.goal}),
                0,
                "open",
                "system",
                &[],
            )
            .await
        {
            Ok(id) => id,
            Err(e) => {
                warn!(task_id = t.id, err = %e, "[admission] goal seed failed");
                return;
            }
        };
        if let Some(origin) = nodes
            .iter()
            .find(|n| n.state == apex_db::constants::STATE_ORIGIN)
        {
            let _ = exp
                .link(origin.id, apex_db::constants::REL_SPAWNS, goal)
                .await;
        }
    }

    /// Queues a task behind the FIFO barrier and reconciles (Go
    /// `admitTaskWhen` for a new task).
    pub async fn admit_new_task(self: &Arc<Self>, task_id: i64) -> Result<(), DbError> {
        {
            let _conc = self.engine.conc.lock().await;
            self.db().enqueue(task_id, "bootstrap").await?;
        }
        self.reconcile_concurrency().await;
        Ok(())
    }

    /// Re-starts every persisted live task after a server restart (Go
    /// `reviveTask` on startup). Interrupted intents are returned to open.
    pub async fn revive_running(self: &Arc<Self>) {
        let Ok(tasks) = self.db().list_tasks().await else {
            return;
        };
        for t in tasks {
            if is_terminal(&t.status) || t.paused || t.queued || t.exploration_id <= 0 {
                continue;
            }
            let _ = self
                .db()
                .exploration(t.exploration_id)
                .reset_running_intents()
                .await;
            self.run_task(t.id).await;
        }
        self.reconcile_concurrency().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn outcome(end: WorkEnd, kind: Option<WorkErrorKind>) -> WorkOutcome {
        WorkOutcome {
            end,
            error: kind.map(|kind| WorkError {
                kind,
                message: "x".into(),
            }),
            wrote: String::new(),
        }
    }

    #[test]
    fn model_error_retry_predicate() {
        assert!(retryable_worker_model_error(&outcome(
            WorkEnd::ModelError,
            None
        )));
        assert!(retryable_worker_model_error(&outcome(
            WorkEnd::ModelError,
            Some(WorkErrorKind::Other)
        )));
        for k in [
            WorkErrorKind::TaskLlmRuntime,
            WorkErrorKind::ChainExhausted,
            WorkErrorKind::NoaBudget,
        ] {
            assert!(!retryable_worker_model_error(&outcome(
                WorkEnd::ModelError,
                Some(k)
            )));
        }
        assert!(!retryable_worker_model_error(&outcome(
            WorkEnd::Completed,
            None
        )));
    }

    #[test]
    fn pause_causes_send_work_back_to_the_frontier() {
        for c in [
            "paused_by_user",
            "paused_race_guard",
            "task_deleted",
            "sandbox_unavailable",
        ] {
            assert!(task_execution_paused(c), "{c}");
        }
        for c in ["shutdown", "goal_met", "work_claim_lost", ""] {
            assert!(!task_execution_paused(c), "{c}");
        }
    }

    #[test]
    fn handle_coalesces_triggers_and_drains_once() {
        let h = TaskHandle::new(7);
        h.notify_goal(&["g1".to_string()]);
        h.notify_done(3);
        let first = h.drain_triggers();
        assert!(!first.is_empty());
        assert!(h.drain_triggers().is_empty());
    }

    #[test]
    fn rotation_is_round_robin_only_when_enabled() {
        let h = TaskHandle::new(1);
        assert_eq!(h.next_rotated_profile(false, &[1, 2]), None);
        assert_eq!(h.next_rotated_profile(true, &[]), None);
        let a = h.next_rotated_profile(true, &[10, 20]).unwrap();
        let b = h.next_rotated_profile(true, &[10, 20]).unwrap();
        let c = h.next_rotated_profile(true, &[10, 20]).unwrap();
        assert_ne!(a, b);
        assert_eq!(a, c);
    }

    struct FakeBackend {
        plans: AtomicUsize,
        met: bool,
    }

    #[async_trait]
    impl AgentBackend for FakeBackend {
        async fn ready(&self) -> bool {
            true
        }
        async fn ready_for(&self, _task: &Task) -> bool {
            true
        }
        async fn plan(&self, _req: PlanRequest) -> Result<PlanOutcome, String> {
            self.plans.fetch_add(1, Ordering::SeqCst);
            Ok(PlanOutcome {
                met: self.met,
                reason: "fake".into(),
            })
        }
        async fn work(&self, _req: WorkRequest) -> WorkOutcome {
            WorkOutcome::completed()
        }
        async fn chat(&self, _req: ChatRequest) -> Result<String, String> {
            Ok("hi".into())
        }
    }

    async fn test_db() -> Option<Arc<DB>> {
        // Opening creates the database and migrates it: serialize across tests.
        static OPEN: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let dsn = std::env::var("APEX_TEST_DATABASE_URL").ok()?;
        let _g = OPEN.lock().await;
        Some(Arc::new(DB::open(&dsn).await.expect("open test database")))
    }

    fn runtime_on(db: Arc<DB>) -> Arc<TaskRuntime> {
        let mgr = Manager::from_db(db, std::env::temp_dir(), "");
        let engine = Engine::new(mgr.clone());
        let rt = TaskRuntime::new(engine, mgr, Arc::new(Broadcaster::new()));
        rt.set_sandbox(None, "");
        rt
    }

    /// Admission starts the task, the goal is seeded, and a planner round that
    /// judges the goal met completes the task.
    #[tokio::test]
    async fn planner_met_completes_task() {
        let Some(db) = test_db().await else {
            eprintln!("skipped: APEX_TEST_DATABASE_URL is not set");
            return;
        };
        let rt = runtime_on(db.clone());
        let backend = Arc::new(FakeBackend {
            plans: AtomicUsize::new(0),
            met: true,
        });
        rt.set_backend(backend.clone());
        let task = db
            .create_task_with_options("runtime test", "find the flag", Default::default())
            .await
            .expect("create task");
        rt.admit_new_task(task.id).await.expect("admit");
        let mut status = String::new();
        for _ in 0..200 {
            status = db.get_task(task.id).await.unwrap().unwrap().status;
            if status == "done" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let exp = db.exploration(task.exploration_id);
        let goals = exp.nodes(0).await.unwrap();
        assert!(goals.iter().any(|n| n.kind == "goal"), "goal was seeded");
        assert_eq!(status, "done");
        assert!(backend.plans.load(Ordering::SeqCst) >= 1);
        rt.stop_task(task.id).await;
        let _ = db.delete_task(task.id).await;
    }

    /// A ready intent is claimed by a worker, run by the backend and settled `done`.
    #[tokio::test]
    async fn worker_runs_ready_intent_to_done() {
        let Some(db) = test_db().await else {
            eprintln!("skipped: APEX_TEST_DATABASE_URL is not set");
            return;
        };
        let rt = runtime_on(db.clone());
        rt.set_backend(Arc::new(FakeBackend {
            plans: AtomicUsize::new(0),
            met: false,
        }));
        let task = db
            .create_task_with_options("runtime worker", "goal", Default::default())
            .await
            .expect("create task");
        let exp = db.exploration(task.exploration_id);
        let intent = exp
            .add_node(
                KIND_INTENT,
                &json!({"summary": "probe", "goal": "goal"}),
                0,
                "open",
                "planner",
                &[],
            )
            .await
            .expect("add intent");
        rt.run_task(task.id).await;
        let mut state = String::new();
        for _ in 0..200 {
            state = exp
                .get_node(intent)
                .await
                .unwrap()
                .map(|n| n.state)
                .unwrap_or_default();
            if state == "done" {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        assert_eq!(state, "done");
        rt.stop_task(task.id).await;
        let _ = db.delete_task(task.id).await;
    }

    /// A paused task never reaches the planner.
    #[tokio::test]
    async fn paused_task_is_not_planned() {
        let Some(db) = test_db().await else {
            eprintln!("skipped: APEX_TEST_DATABASE_URL is not set");
            return;
        };
        let rt = runtime_on(db.clone());
        let backend = Arc::new(FakeBackend {
            plans: AtomicUsize::new(0),
            met: true,
        });
        rt.set_backend(backend.clone());
        let task = db
            .create_task_with_options("runtime pause", "goal", Default::default())
            .await
            .expect("create task");
        db.set_paused(task.id, true).await.unwrap();
        rt.engine
            .pause(task.id, apex_agent::cancelcause::abort_paused_by_user());
        rt.run_task(task.id).await;
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert_eq!(backend.plans.load(Ordering::SeqCst), 0);
        rt.stop_task(task.id).await;
        let _ = db.delete_task(task.id).await;
    }
}
