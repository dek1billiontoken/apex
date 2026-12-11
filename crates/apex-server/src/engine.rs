use apex_agent::budget::{Budget, BudgetLedger};
use apex_agent::cancelcause::AbortCause;
use parking_lot::{Mutex, RwLock};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use crate::engine_timeout::SettleHost;
use crate::manager::Manager;

/// Where a task's run budget comes from (task budget, intent budget). The
/// default reads the environment (`budgets_from_env`); tests inject their own.
pub type BudgetSource = Arc<dyn Fn() -> (Budget, Budget) + Send + Sync>;

/// Admission barrier state shared by `begin_task_operation`, the delete
/// barrier and the shutdown drain. One lock covers all three so a check and
/// the in-flight increment that follows it cannot be separated.
#[derive(Default)]
pub(crate) struct AdmissionGate {
    pub(crate) deleting: HashSet<i64>,
    pub(crate) draining: bool,
}

pub struct Engine {
    pub(crate) mgr: Option<Arc<Manager>>,
    llm_ready: AtomicBool,
    active_task_id: Mutex<Option<i64>>,
    task_tokens: Mutex<HashMap<i64, CancellationToken>>,
    pub(crate) intent_tokens: Mutex<HashMap<i64, CancellationToken>>,
    chat_tokens: Mutex<HashMap<String, CancellationToken>>,
    side_tokens: Mutex<HashMap<String, CancellationToken>>,
    // ---- task lifecycle / timeout / budget state (engine_timeout.rs, engine_budget.rs, task_control.rs) ----
    pub(crate) gate: Mutex<AdmissionGate>,
    pub(crate) paused: Mutex<HashSet<i64>>,
    pub(crate) settling: Mutex<HashSet<i64>>,
    pub(crate) inflight: Mutex<HashMap<i64, Arc<AtomicI64>>>,
    pub(crate) deadline: Mutex<HashMap<i64, i64>>,
    pub(crate) stamped: Mutex<HashSet<i64>>,
    pub(crate) coord_started: Mutex<HashSet<i64>>,
    pub(crate) budgets: Mutex<HashMap<i64, Option<Arc<BudgetLedger>>>>,
    pub(crate) budget_source: RwLock<BudgetSource>,
    /// The cause the last `cancel_exec` / work control recorded per task or intent.
    pub(crate) exec_causes: Mutex<HashMap<i64, AbortCause>>,
    pub(crate) work_causes: Mutex<HashMap<i64, (String, AbortCause)>>,
    /// Why a running work was stopped from outside (pause / cancel control,
    /// planner kill): kept until the run settles and reads it
    /// (`take_work_stop`), since a token carries no cause.
    pub(crate) work_stops: Mutex<HashMap<i64, (String, AbortCause)>>,
    /// Serializes lifecycle transitions (pause, resume, admission, delete),
    /// the Go `Server.concMu`.
    pub(crate) conc: tokio::sync::Mutex<()>,
    pub(crate) settle_host: RwLock<Option<Arc<dyn SettleHost>>>,
}

impl Engine {
    pub fn new(mgr: Arc<Manager>) -> Arc<Self> {
        Arc::new(Self::build(Some(mgr)))
    }

    /// An engine with no manager (no database): every database-backed helper
    /// becomes a no-op. Used by tests and by callers that only need the
    /// in-memory lifecycle state.
    pub fn detached() -> Arc<Self> {
        Arc::new(Self::build(None))
    }

    fn build(mgr: Option<Arc<Manager>>) -> Self {
        Self {
            mgr,
            llm_ready: AtomicBool::new(false),
            active_task_id: Mutex::new(None),
            task_tokens: Mutex::new(HashMap::new()),
            intent_tokens: Mutex::new(HashMap::new()),
            chat_tokens: Mutex::new(HashMap::new()),
            side_tokens: Mutex::new(HashMap::new()),
            gate: Mutex::new(AdmissionGate::default()),
            paused: Mutex::new(HashSet::new()),
            settling: Mutex::new(HashSet::new()),
            inflight: Mutex::new(HashMap::new()),
            deadline: Mutex::new(HashMap::new()),
            stamped: Mutex::new(HashSet::new()),
            coord_started: Mutex::new(HashSet::new()),
            budgets: Mutex::new(HashMap::new()),
            budget_source: RwLock::new(Arc::new(apex_agent::budget::budgets_from_env)),
            exec_causes: Mutex::new(HashMap::new()),
            work_causes: Mutex::new(HashMap::new()),
            work_stops: Mutex::new(HashMap::new()),
            conc: tokio::sync::Mutex::new(()),
            settle_host: RwLock::new(None),
        }
    }

    pub fn ready(&self) -> bool {
        self.llm_ready.load(Ordering::SeqCst)
    }

    pub fn set_ready(&self, ready: bool) {
        self.llm_ready.store(ready, Ordering::SeqCst);
    }

    pub fn active_task_id(&self) -> Option<i64> {
        *self.active_task_id.lock()
    }

    pub fn set_active_task_id(&self, task_id: Option<i64>) {
        *self.active_task_id.lock() = task_id;
    }

    pub fn register_task_token(&self, task_id: i64) -> CancellationToken {
        let tok = CancellationToken::new();
        self.task_tokens.lock().insert(task_id, tok.clone());
        tok
    }

    /// The task's live exec token (Go `execContextFor`): the existing one while
    /// it is uncancelled, else a fresh one. While the task is paused it hands
    /// out an already-cancelled token, so a claim that raced the pause never
    /// starts work (`paused_race_guard`).
    pub fn exec_token_for(&self, task_id: i64) -> CancellationToken {
        let mut toks = self.task_tokens.lock();
        if self.is_paused(task_id) {
            let t = CancellationToken::new();
            t.cancel();
            self.exec_causes
                .lock()
                .insert(task_id, apex_agent::cancelcause::abort_paused_race_guard());
            return t;
        }
        if let Some(t) = toks.get(&task_id)
            && !t.is_cancelled()
        {
            return t.clone();
        }
        let t = CancellationToken::new();
        toks.insert(task_id, t.clone());
        self.exec_causes.lock().remove(&task_id);
        t
    }

    /// Drops every exec token and recorded cause of a task (Go `StopTask`
    /// bookkeeping), cancelling the token first.
    pub fn forget_task_exec(&self, task_id: i64, cause: AbortCause) {
        self.exec_causes.lock().insert(task_id, cause);
        if let Some(t) = self.task_tokens.lock().remove(&task_id) {
            t.cancel();
        }
        self.exec_causes.lock().remove(&task_id);
        self.paused.lock().remove(&task_id);
        self.settling.lock().remove(&task_id);
        self.deadline.lock().remove(&task_id);
        self.stamped.lock().remove(&task_id);
        self.inflight.lock().remove(&task_id);
        self.coord_started.lock().remove(&task_id);
        self.budgets.lock().remove(&task_id);
    }

    /// Registers the cancel token of the work running `intent_id`.
    pub fn install_intent_token(&self, intent_id: i64, tok: CancellationToken) {
        self.intent_tokens.lock().insert(intent_id, tok);
    }

    /// Removes the live control handle once the work has returned (Go
    /// `detachWork`): cancels the token (release) and returns the cause a
    /// pause/cancel control recorded for it.
    pub fn detach_intent(&self, intent_id: i64) -> Option<(String, AbortCause)> {
        if let Some(t) = self.intent_tokens.lock().remove(&intent_id) {
            t.cancel();
        }
        self.work_causes.lock().remove(&intent_id);
        self.work_stops.lock().remove(&intent_id)
    }

    /// The (action, cause) an outside stop recorded for a work (`pause`,
    /// `cancel` or `kill`), without consuming it.
    pub fn peek_work_stop(&self, intent_id: i64) -> Option<(String, AbortCause)> {
        self.work_stops.lock().get(&intent_id).cloned()
    }

    /// Cancels the work of one intent with `cause` (the planner's kill_work).
    pub fn kill_work(&self, intent_id: i64) -> Result<(), String> {
        if !self.intent_tokens.lock().contains_key(&intent_id) {
            return Err(format!(
                "intent {intent_id} currently has no running work (it may have finished or was never claimed)"
            ));
        }
        self.work_stops.lock().insert(
            intent_id,
            ("kill".to_string(), apex_agent::cancelcause::abort_killed_by_planner()),
        );
        self.cancel_intent(intent_id);
        Ok(())
    }

    pub fn cancel_task(&self, task_id: i64) {
        if let Some(tok) = self.task_tokens.lock().remove(&task_id) {
            tok.cancel();
        }
    }

    pub fn register_intent_token(&self, intent_id: i64) -> CancellationToken {
        let tok = CancellationToken::new();
        self.intent_tokens.lock().insert(intent_id, tok.clone());
        tok
    }

    pub fn cancel_intent(&self, intent_id: i64) {
        if let Some(tok) = self.intent_tokens.lock().remove(&intent_id) {
            tok.cancel();
        }
    }

    pub fn register_chat_token(&self, key: impl Into<String>) -> CancellationToken {
        let tok = CancellationToken::new();
        self.chat_tokens.lock().insert(key.into(), tok.clone());
        tok
    }

    pub fn cancel_chat(&self, key: &str) -> bool {
        if let Some(tok) = self.chat_tokens.lock().remove(key) {
            tok.cancel();
            true
        } else {
            false
        }
    }

    /// Forgets the token of a chat turn that ended on its own (no cancel).
    pub fn release_chat(&self, key: &str) {
        self.chat_tokens.lock().remove(key);
    }

    pub fn is_chat_running(&self, key: &str) -> bool {
        self.chat_tokens
            .lock()
            .get(key)
            .map(|t| !t.is_cancelled())
            .unwrap_or(false)
    }

    pub fn register_side_token(&self, request_id: impl Into<String>) -> CancellationToken {
        let tok = CancellationToken::new();
        self.side_tokens.lock().insert(request_id.into(), tok.clone());
        tok
    }

    pub fn cancel_side(&self, request_id: &str) -> bool {
        if let Some(tok) = self.side_tokens.lock().remove(request_id) {
            tok.cancel();
            true
        } else {
            false
        }
    }

    pub async fn wait(&self, _timeout: Duration) -> Result<(), String> {
        let toks: Vec<CancellationToken> = self
            .task_tokens
            .lock()
            .drain()
            .map(|(_, t)| t)
            .collect();
        for t in toks {
            t.cancel();
        }
        let itoks: Vec<CancellationToken> = self
            .intent_tokens
            .lock()
            .drain()
            .map(|(_, t)| t)
            .collect();
        for t in itoks {
            t.cancel();
        }
        Ok(())
    }

    pub async fn flush_llm_health(&self) {
        let _ = &self.mgr;
    }

    /// The manager, when the engine has one.
    pub fn manager(&self) -> Option<&Arc<Manager>> {
        self.mgr.as_ref()
    }

    /// Installs the planner-facing side of the settle sequence (final planner
    /// round, activity emission, terminal state). Without one the engine uses
    /// the database-backed `DbSettleHost` when it has a manager.
    pub fn set_settle_host(&self, host: Arc<dyn SettleHost>) {
        *self.settle_host.write() = Some(host);
    }

    /// Replaces where run budgets are read from (default: the environment).
    pub fn set_budget_source(&self, source: BudgetSource) {
        *self.budget_source.write() = source;
    }

    // ---- delete barrier / pause (Go BeginDelete, IsDeleting, Pause, Resume, IsPaused) ----

    /// Installs the delete barrier; false when it is already installed.
    pub fn begin_delete(&self, task_id: i64) -> bool {
        let mut g = self.gate.lock();
        if !g.deleting.insert(task_id) {
            return false;
        }
        self.paused.lock().insert(task_id);
        drop(g);
        self.cancel_exec(task_id, apex_agent::cancelcause::abort_task_deleted());
        true
    }

    /// Releases the delete barrier of a delete that did not commit (Go
    /// `AbortDelete`); the pause is kept when the persisted row is paused/queued.
    pub fn abort_delete(&self, task_id: i64, keep_paused: bool) {
        let mut g = self.gate.lock();
        g.deleting.remove(&task_id);
        if !keep_paused {
            self.paused.lock().remove(&task_id);
        }
    }

    /// Releases the delete barrier after a committed delete.
    pub fn finish_delete(&self, task_id: i64) {
        self.gate.lock().deleting.remove(&task_id);
    }

    pub fn is_deleting(&self, task_id: i64) -> bool {
        self.gate.lock().deleting.contains(&task_id)
    }

    /// Pauses a task's execution: marks it paused and cancels its exec token
    /// with `cause`.
    pub fn pause(&self, task_id: i64, cause: AbortCause) {
        self.paused.lock().insert(task_id);
        self.cancel_exec(task_id, cause);
    }

    /// Lifts the engine pause. The delete barrier owns the pause once deletion
    /// starts, so a concurrent resume never clears it.
    pub fn resume(&self, task_id: i64) {
        let g = self.gate.lock();
        if g.deleting.contains(&task_id) {
            return;
        }
        self.paused.lock().remove(&task_id);
        drop(g);
    }

    pub fn is_paused(&self, task_id: i64) -> bool {
        self.paused.lock().contains(&task_id)
    }

    /// Cancels the task's exec token and remembers why (Go `cancelExec`).
    pub fn cancel_exec(&self, task_id: i64, cause: AbortCause) {
        self.exec_causes.lock().insert(task_id, cause);
        self.cancel_task(task_id);
    }

    /// The cause recorded by the last `cancel_exec` for the task.
    pub fn exec_cancel_cause(&self, task_id: i64) -> Option<AbortCause> {
        self.exec_causes.lock().get(&task_id).cloned()
    }
}
