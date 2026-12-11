//! Task-level timeout coordinator (Go `server/engine_timeout.go`).
//!
//! Absolute wall clock: one timer task per task with a timeout; when it fires
//! it drives the ordered settle sequence:
//! (1) settling, (2) workers stop claiming new intents, (3) the planner drops
//! normal notifies, (4) wait for running workers to drain (bounded by the
//! grace period), (5) one final planner round, (6) set the terminal state
//! (guarded).
//!
//! Everything that needs a planner or a task runtime (the final round, the
//! activity feed) goes through [`SettleHost`]; [`DbSettleHost`] is the
//! database-backed default.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use apex_agent::cancelcause::abort_settle_drain_timeout;
use apex_agent::ctx::AgentContext;
use apex_agent::taskclock::{TaskClock, with_task_clock};
use apex_db::DB;
use apex_db::exploration::Activity;
use apex_db::tasks::is_terminal;
use apex_llmrec::{recorder::UsageSink, with_usage_sink};
use apex_support::llm::Context;
use async_trait::async_trait;
use tracing::{info, warn};

use crate::engine::Engine;

/// Upper bound for running workers to finish gracefully; beyond it, hard cancel.
pub const SETTLE_DRAIN_GRACE: Duration = Duration::from_secs(90);
/// Poll interval while the deadline is unstamped / the LLM is not ready.
pub const DEADLINE_POLL_INTERVAL: Duration = Duration::from_secs(2);
/// Longest single sleep (allows periodic terminal-state re-checks).
pub const DEADLINE_MAX_SLEEP: Duration = Duration::from_secs(30);

/// Sleeps for `d` unless `ctx` is cancelled first; returns true when the
/// context ended (Go `sleepCtx`).
pub async fn sleep_ctx(ctx: &Context, d: Duration) -> bool {
    if ctx.is_cancelled() {
        return true;
    }
    if d.is_zero() {
        return false;
    }
    tokio::select! {
        _ = ctx.cancel.cancelled() => true,
        _ = tokio::time::sleep(d) => false,
    }
}

pub(crate) fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The planner-facing and persistence-facing side of the settle sequence.
#[async_trait]
pub trait SettleHost: Send + Sync {
    /// The task's persisted status ("" when unknown).
    async fn task_status(&self, task_id: i64) -> String;
    /// User pause only (the lifecycle flag), not the engine's admission barriers.
    async fn user_paused(&self, task_id: i64) -> bool;
    /// The configured task timeout in seconds (0 = none).
    async fn timeout_seconds(&self, task_id: i64) -> i64;
    /// The live handle's `deadline_at` (unix; 0 = none).
    async fn live_deadline_at(&self, task_id: i64) -> i64;
    /// Records first_run_at + deadline_at on the first real run; returns the
    /// deadline (unix; 0 = none).
    async fn stamp_first_run(&self, task_id: i64, timeout_seconds: i64) -> Result<i64, String>;
    /// True once a planner is available for the task (the LLM is ready).
    async fn planner_available(&self, task_id: i64) -> bool;
    /// The number of the next planner round, for the activity label.
    async fn next_planner_round(&self, task_id: i64) -> i64;
    /// Runs one terminal planner round with `ctx` (task clock + budget words)
    /// and reports `(goal met, reason)`.
    async fn plan_final(&self, ctx: &AgentContext, task_id: i64) -> Result<(bool, String), String>;
    /// Appends an activity record to the task's feed.
    async fn emit_activity(&self, task_id: i64, activity: Activity);
    /// Sets the terminal state unless the task is already terminal; true when
    /// this call won.
    async fn set_task_status_guarded(
        &self,
        task_id: i64,
        status: &str,
        end_reason: &str,
    ) -> Result<bool, String>;
    /// Whether the task has an exploration store to write activity to.
    async fn has_store(&self, _task_id: i64) -> bool {
        true
    }
}

/// Database-backed [`SettleHost`]. It has no planner runtime: the final round
/// reports "goal not met" (so a timed-out task settles as `timeout`) until a
/// real host is installed with `Engine::set_settle_host`.
pub struct DbSettleHost {
    db: Arc<DB>,
}

impl DbSettleHost {
    pub fn new(db: Arc<DB>) -> Arc<Self> {
        Arc::new(Self { db })
    }
}

#[async_trait]
impl SettleHost for DbSettleHost {
    async fn task_status(&self, task_id: i64) -> String {
        match self.db.get_task(task_id).await {
            Ok(Some(t)) => t.status,
            _ => String::new(),
        }
    }

    async fn user_paused(&self, task_id: i64) -> bool {
        matches!(self.db.get_task(task_id).await, Ok(Some(t)) if t.paused)
    }

    async fn timeout_seconds(&self, task_id: i64) -> i64 {
        match self.db.get_task(task_id).await {
            Ok(Some(t)) => i64::from(t.timeout_seconds),
            _ => 0,
        }
    }

    async fn live_deadline_at(&self, task_id: i64) -> i64 {
        match self.db.get_task(task_id).await {
            Ok(Some(t)) => t.deadline_at.map(|d| d.timestamp()).unwrap_or(0),
            _ => 0,
        }
    }

    async fn stamp_first_run(&self, task_id: i64, timeout_seconds: i64) -> Result<i64, String> {
        let secs = i32::try_from(timeout_seconds).unwrap_or(i32::MAX);
        self.db
            .stamp_first_run(task_id, secs)
            .await
            .map(|d| d.map(|d| d.timestamp()).unwrap_or(0))
            .map_err(|e| e.to_string())
    }

    async fn planner_available(&self, _task_id: i64) -> bool {
        true
    }

    async fn next_planner_round(&self, _task_id: i64) -> i64 {
        0
    }

    async fn plan_final(
        &self,
        _ctx: &AgentContext,
        task_id: i64,
    ) -> Result<(bool, String), String> {
        warn!(
            task_id,
            "[deadline] no planner runtime is wired, final judgment skipped"
        );
        Ok((false, String::new()))
    }

    async fn emit_activity(&self, task_id: i64, activity: Activity) {
        let exp_id = match self.db.get_task(task_id).await {
            Ok(Some(t)) if t.exploration_id > 0 => t.exploration_id,
            _ => return,
        };
        if let Err(e) = self.db.exploration(exp_id).append_activity(&activity).await {
            warn!(task_id, err = %e, "[deadline] could not append activity");
        }
    }

    async fn set_task_status_guarded(
        &self,
        task_id: i64,
        status: &str,
        end_reason: &str,
    ) -> Result<bool, String> {
        self.db
            .set_terminal_status_guarded(task_id, status, end_reason)
            .await
            .map_err(|e| e.to_string())
    }

    async fn has_store(&self, task_id: i64) -> bool {
        matches!(self.db.get_task(task_id).await, Ok(Some(t)) if t.exploration_id > 0)
    }
}

/// Holds one admitted task operation; releases it on drop (Go
/// `beginTaskOperation` + `defer decInflight`).
pub struct TaskOpGuard {
    engine: Arc<Engine>,
    task_id: i64,
}

impl Drop for TaskOpGuard {
    fn drop(&mut self) {
        self.engine.dec_inflight(self.task_id);
    }
}

impl Engine {
    // ---------- settling state ----------

    pub fn is_settling(&self, task_id: i64) -> bool {
        self.settling.lock().contains(&task_id)
    }

    /// Flips settling on; true only for the first caller.
    pub fn mark_settling(&self, task_id: i64) -> bool {
        self.settling.lock().insert(task_id)
    }

    // ---------- in-flight count (worker run + planner round), used for drain ----------

    fn inflight_counter(&self, task_id: i64) -> Arc<AtomicI64> {
        self.inflight
            .lock()
            .entry(task_id)
            .or_insert_with(|| Arc::new(AtomicI64::new(0)))
            .clone()
    }

    /// Atomically registers a task-owned operation unless deletion has already
    /// installed its barrier, or the engine is draining for shutdown. The
    /// delete path and `wait` can therefore wait for in-flight == 0 without a
    /// check-then-start race admitting work that outlives the drain.
    pub fn begin_task_operation(&self, task_id: i64) -> bool {
        let g = self.gate.lock();
        if g.deleting.contains(&task_id) || g.draining {
            return false;
        }
        self.inflight_counter(task_id)
            .fetch_add(1, Ordering::SeqCst);
        true
    }

    /// `begin_task_operation` with an RAII release.
    pub fn begin_task_op_guard(self: &Arc<Self>, task_id: i64) -> Option<TaskOpGuard> {
        if self.begin_task_operation(task_id) {
            Some(TaskOpGuard {
                engine: self.clone(),
                task_id,
            })
        } else {
            None
        }
    }

    pub fn dec_inflight(&self, task_id: i64) {
        self.inflight_counter(task_id)
            .fetch_sub(1, Ordering::SeqCst);
    }

    pub fn inflight_count(&self, task_id: i64) -> i64 {
        self.inflight_counter(task_id).load(Ordering::SeqCst)
    }

    /// The sum of every task's admitted operations.
    pub fn inflight_total(&self) -> i64 {
        self.inflight
            .lock()
            .values()
            .map(|c| c.load(Ordering::SeqCst))
            .sum()
    }

    /// Stops admitting new operations (shutdown drain).
    pub fn set_draining(&self, draining: bool) {
        self.gate.lock().draining = draining;
    }

    // ---------- deadline ----------

    /// The task's absolute deadline (unix). Prefers the in-process map
    /// (stamped this session); falls back to the persisted value (restart),
    /// seeding the map. 0 = no timeout / not yet stamped.
    pub async fn task_deadline(&self, task_id: i64) -> i64 {
        if let Some(dl) = self.deadline.lock().get(&task_id) {
            return *dl;
        }
        let persisted = match self.settle_host_or_default() {
            Some(h) => h.live_deadline_at(task_id).await,
            None => 0,
        };
        if persisted > 0 {
            self.deadline.lock().insert(task_id, persisted);
            return persisted;
        }
        0
    }

    /// Clears only the per-run timeout state after the database has atomically
    /// committed timeout -> running and reset first_run_at/deadline_at. The
    /// configured timeout stays on the task, so the next real run stamps a
    /// fresh full budget. `coord_started` is reset because the coordinator
    /// that produced the timeout has already completed.
    pub async fn reset_timeout_revival(&self, task_id: i64) {
        self.reset_settled_run(task_id).await;
        self.deadline.lock().remove(&task_id);
        self.stamped.lock().remove(&task_id);
        self.coord_started.lock().remove(&task_id);
    }

    /// Clears the settle state of a finished run (settling and the budget
    /// ledger) so a revived task can plan and claim again. The next ledger is
    /// seeded from llm_usage, so the spend already recorded still counts. It
    /// also clears the persisted end_reason of the previous run (idempotent,
    /// and it never touches a task that is terminal again).
    pub async fn reset_settled_run(&self, task_id: i64) {
        self.settling.lock().remove(&task_id);
        self.budgets.lock().remove(&task_id);
        if let Some(mgr) = &self.mgr
            && let Err(e) = mgr.pg().clear_run_end_reason(task_id).await
        {
            warn!(task_id, err = %e, "[budget] failed to clear end_reason");
        }
    }

    /// Records first_run_at + deadline_at on the FIRST real run (LLM ready) of
    /// a timeout task, once per process. No-op when the task has no timeout.
    pub async fn stamp_first_run(&self, task_id: i64, timeout_seconds: i64) {
        if timeout_seconds <= 0 {
            return;
        }
        if !self.stamped.lock().insert(task_id) {
            return;
        }
        let Some(host) = self.settle_host_or_default() else {
            self.stamped.lock().remove(&task_id);
            return;
        };
        match host.stamp_first_run(task_id, timeout_seconds).await {
            Err(e) => {
                warn!(task_id, err = %e, "[deadline] failed to stamp first_run");
                self.stamped.lock().remove(&task_id); // allow the next attempt to retry
            }
            Ok(dl) if dl > 0 => {
                self.deadline.lock().insert(task_id, dl);
                info!(
                    task_id,
                    deadline_unix = dl,
                    "[deadline] first run, deadline stamped"
                );
            }
            Ok(_) => {}
        }
    }

    /// Layers the task's TaskClock (absolute deadline) onto a run's context so
    /// the worker/planner can clamp their wall-clock budget and pick per-run
    /// vs task-timeout wrap-up words. `final_round` marks the
    /// coordinator-driven terminal planner round.
    pub async fn clock_ctx(
        &self,
        base: &AgentContext,
        task_id: i64,
        timeout_seconds: i64,
        final_round: bool,
    ) -> AgentContext {
        let dl = self.task_deadline(task_id).await;
        if dl <= 0 && !final_round {
            return base.clone(); // no timeout -> unchanged behavior
        }
        with_task_clock(
            base,
            TaskClock {
                deadline_unix: dl,
                budget_seconds: timeout_seconds,
                final_round,
            },
        )
    }

    pub(crate) fn settle_host_or_default(&self) -> Option<Arc<dyn SettleHost>> {
        if let Some(h) = self.settle_host.read().clone() {
            return Some(h);
        }
        self.mgr
            .as_ref()
            .map(|m| DbSettleHost::new(m.db.clone()) as Arc<dyn SettleHost>)
    }

    // ---------- coordinator ----------

    /// Launches the per-task deadline timer once (idempotent). Called from the
    /// run path and from the restart reload path, so non-active timeout tasks
    /// still get settled after their deadline even without live loops.
    pub fn start_deadline_coordinator(
        self: &Arc<Self>,
        ctx: Context,
        task_id: i64,
        timeout_seconds: i64,
    ) {
        if timeout_seconds <= 0 {
            return;
        }
        {
            let g = self.gate.lock();
            if g.deleting.contains(&task_id) || g.draining {
                return;
            }
            if !self.coord_started.lock().insert(task_id) {
                return;
            }
        }
        let engine = self.clone();
        tokio::spawn(async move {
            engine.deadline_coordinator(&ctx, task_id).await;
        });
    }

    /// Waits until the task's absolute deadline, then runs the settle
    /// sequence. The budget counts running time only: it never settles while
    /// the task is user-paused, and resuming credits the paused interval back
    /// onto deadline_at, so the deadline is re-read once the pause ends.
    pub async fn deadline_coordinator(self: &Arc<Self>, ctx: &Context, task_id: i64) {
        let Some(host) = self.settle_host_or_default() else {
            return;
        };
        loop {
            if ctx.is_cancelled() {
                return;
            }
            if is_terminal(&host.task_status(task_id).await) {
                return; // already finished (goals met / failed) - nothing to time out
            }
            // User pause only: the engine pause also covers the queue-admission
            // and delete barriers, which do not freeze the budget.
            if host.user_paused(task_id).await {
                if sleep_ctx(ctx, DEADLINE_POLL_INTERVAL).await {
                    return;
                }
                continue;
            }
            let dl = self.task_deadline(task_id).await;
            if dl <= 0 {
                if sleep_ctx(ctx, DEADLINE_POLL_INTERVAL).await {
                    return; // not yet stamped (task hasn't really run)
                }
                continue;
            }
            let remaining = dl - now_unix();
            if remaining > 0 {
                let nap = Duration::from_secs(remaining as u64).min(DEADLINE_MAX_SLEEP);
                if sleep_ctx(ctx, nap).await {
                    return;
                }
                continue;
            }
            let live = host.live_deadline_at(task_id).await;
            if live > dl {
                // A resume credited the pause after this deadline was cached.
                self.deadline.lock().insert(task_id, live);
                continue;
            }
            self.settle_task(ctx, task_id, false).await;
            return;
        }
    }

    /// Runs the ordered settle sequence once (steps 1-6). `budget` = the task
    /// run budget is exhausted instead of the deadline: same sequence, the
    /// final round carries the budget wrap-up words.
    pub async fn settle_task(self: &Arc<Self>, ctx: &Context, task_id: i64, budget: bool) {
        if !self.mark_settling(task_id) {
            return;
        }
        if budget {
            info!(
                task_id,
                "[budget] task run budget exhausted, entering the settle sequence"
            );
        } else {
            info!(
                task_id,
                "[deadline] task reached the timeout limit, entering the settle sequence"
            );
        }

        let mut hard_budget = budget && self.budget_hard_exhausted(task_id).await;
        if hard_budget {
            // Lifetime spend already exceeded budget + wrap-up reserve: cancel
            // any in-flight planner/worker calls immediately instead of letting
            // them burn through the full drain grace window.
            self.cancel_exec(task_id, abort_settle_drain_timeout());
        }

        // (4) wait for running workers/planners to drain (running runs enter
        // wrap-up on their own via the clamped max duration); if not drained
        // within the grace period, hard-cancel the task's exec token.
        let hard_stop = tokio::time::Instant::now() + SETTLE_DRAIN_GRACE;
        while self.inflight_count(task_id) > 0 {
            if tokio::time::Instant::now() > hard_stop {
                warn!(task_id, grace = ?SETTLE_DRAIN_GRACE, "[deadline] drain timed out, hard-cancelling running runs");
                self.cancel_exec(task_id, abort_settle_drain_timeout());
                // give the worker branches a moment to persist/classify
                let _ = sleep_ctx(ctx, Duration::from_secs(3)).await;
                break;
            }
            if sleep_ctx(ctx, Duration::from_millis(500)).await {
                return; // whole engine shutting down
            }
        }

        // (5) one final planner round (task-timeout words, final goal judgment,
        // no new intents). Circuit breaker: once lifetime spend has already
        // exceeded the task budget plus its wrap-up reserve, skip the final
        // planner round so an over-budget task never burns extra LLM calls
        // while settling.
        let mut met = false;
        if hard_budget || (budget && self.budget_hard_exhausted(task_id).await) {
            hard_budget = true;
            info!(
                task_id,
                "[budget] lifetime spend exceeded hard ceiling, skipping final planner round"
            );
        } else {
            met = self.run_final_planner_round(ctx, task_id, budget).await;
        }
        let Some(_op) = self.begin_task_op_guard(task_id) else {
            return;
        };

        // (6) set the terminal state (guarded): met -> done (completed);
        // otherwise timeout. If the normal path already settled done first, the
        // guard rejects the overwrite, preserving the completed semantics. A
        // budget-exhausted run reuses the timeout state (a resource limit ended
        // it; no new task status), is marked by an activity record, and stores
        // end_reason=budget with the status (cleared when a revive starts a new run).
        let status = if met { "done" } else { "timeout" };
        let mut end_reason = "";
        let Some(host) = self.settle_host_or_default() else {
            return;
        };
        if budget {
            end_reason = apex_db::coverage_ledger::END_REASON_BUDGET;
            if host.has_store(task_id).await {
                let summary = if hard_budget {
                    format!(
                        "Task run budget exhausted beyond wrap-up reserve: skipped final planner round, task stopped (final state {status})"
                    )
                } else {
                    format!(
                        "Task run budget exhausted: forced wrap-up done, task stopped (final state {status})"
                    )
                };
                host.emit_activity(
                    task_id,
                    Activity {
                        worker: "system".into(),
                        kind: "text".into(),
                        summary,
                        ..Default::default()
                    },
                )
                .await;
            }
        }
        match host
            .set_task_status_guarded(task_id, status, end_reason)
            .await
        {
            Err(e) => warn!(task_id, err = %e, "[deadline] failed to settle the terminal state"),
            Ok(true) => info!(
                task_id,
                status, "[deadline] settle complete, terminal state set"
            ),
            Ok(false) => info!(
                task_id,
                "[deadline] task was already terminal when settling, keeping the original state"
            ),
        }
    }

    /// Drives exactly ONE terminal planner round with the task-timeout
    /// planner words (final goal judgment; no new intents). Waits for the LLM
    /// to be ready (bounded by `ctx`) so a completable task isn't mis-judged
    /// timeout.
    pub async fn run_final_planner_round(
        self: &Arc<Self>,
        ctx: &Context,
        task_id: i64,
        budget: bool,
    ) -> bool {
        if self.is_deleting(task_id) {
            return false;
        }
        let Some(host) = self.settle_host_or_default() else {
            return false;
        };
        while !host.planner_available(task_id).await {
            if sleep_ctx(ctx, DEADLINE_POLL_INTERVAL).await {
                return false;
            }
            if is_terminal(&host.task_status(task_id).await) {
                return false;
            }
            if self.is_deleting(task_id) {
                return false;
            }
        }
        // Independent context (not wired to the exec token, so a pause/hard
        // cancel cannot interrupt this final round), with `final_round`
        // injecting the task-timeout words.
        let timeout_seconds = host.timeout_seconds(task_id).await;
        let base = AgentContext::from(ctx);
        let mut fctx = self
            .clock_ctx(&base, task_id, timeout_seconds, !budget)
            .await;
        let mut sink: Option<UsageSink> = None;
        let label = if budget {
            "task budget settle"
        } else {
            "task timeout settle"
        };
        if budget {
            let (c, s) = self.budget_round_parts(&fctx, task_id, true).await;
            fctx = c;
            sink = s;
        }
        let Some(_op) = self.begin_task_op_guard(task_id) else {
            return false;
        };
        let round = host.next_planner_round(task_id).await;
        host.emit_activity(
            task_id,
            Activity {
                worker: "planner".into(),
                kind: "round".into(),
                summary: format!("{label} · final judgment (round {round})"),
                ..Default::default()
            },
        )
        .await;
        let planned = match sink {
            Some(s) => with_usage_sink(s, host.plan_final(&fctx, task_id)).await,
            None => host.plan_final(&fctx, task_id).await,
        };
        match planned {
            Err(e) => {
                warn!(task_id, err = %e, "[deadline] final planning error");
                false
            }
            Ok((met, reason)) => {
                if met {
                    info!(task_id, reason = %reason, "[deadline] final judgment: goal met");
                }
                met
            }
        }
    }

    /// Re-seeds the cached deadline from the live handle after an admission
    /// moved deadline_at (the paused interval credited back on resume).
    pub async fn refresh_task_deadline(&self, task_id: i64) {
        let Some(host) = self.settle_host_or_default() else {
            return;
        };
        let dl = host.live_deadline_at(task_id).await;
        if dl > 0 {
            self.deadline.lock().insert(task_id, dl);
        }
    }

    /// Updates the engine's cached deadline and ensures the deadline
    /// coordinator is running for this task.
    pub fn extend_task_deadline(
        self: &Arc<Self>,
        ctx: Context,
        task_id: i64,
        timeout_seconds: i64,
        deadline_at: i64,
    ) {
        if deadline_at > 0 {
            self.deadline.lock().insert(task_id, deadline_at);
        }
        self.start_deadline_coordinator(ctx, task_id, timeout_seconds);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_agent::taskclock::task_clock_from;
    use parking_lot::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    use tokio_util::sync::CancellationToken;

    /// A scriptable host for the deadline coordinator and settle sequence.
    struct FakeHost {
        status: Mutex<String>,
        paused: AtomicBool,
        deadline: AtomicI64,
        timeout_seconds: i64,
        stamp_result: Mutex<Result<i64, String>>,
        stamp_calls: AtomicUsize,
        met: AtomicBool,
        plan_calls: AtomicUsize,
        settled: Mutex<Vec<(String, String)>>,
        activities: Mutex<Vec<(String, String)>>,
        clocks: Mutex<Vec<TaskClock>>,
    }

    impl FakeHost {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                status: Mutex::new("running".into()),
                paused: AtomicBool::new(false),
                deadline: AtomicI64::new(0),
                timeout_seconds: 600,
                stamp_result: Mutex::new(Ok(0)),
                stamp_calls: AtomicUsize::new(0),
                met: AtomicBool::new(false),
                plan_calls: AtomicUsize::new(0),
                settled: Mutex::new(Vec::new()),
                activities: Mutex::new(Vec::new()),
                clocks: Mutex::new(Vec::new()),
            })
        }
    }

    #[async_trait]
    impl SettleHost for FakeHost {
        async fn task_status(&self, _t: i64) -> String {
            self.status.lock().clone()
        }
        async fn user_paused(&self, _t: i64) -> bool {
            self.paused.load(Ordering::SeqCst)
        }
        async fn timeout_seconds(&self, _t: i64) -> i64 {
            self.timeout_seconds
        }
        async fn live_deadline_at(&self, _t: i64) -> i64 {
            self.deadline.load(Ordering::SeqCst)
        }
        async fn stamp_first_run(&self, _t: i64, _s: i64) -> Result<i64, String> {
            self.stamp_calls.fetch_add(1, Ordering::SeqCst);
            self.stamp_result.lock().clone()
        }
        async fn planner_available(&self, _t: i64) -> bool {
            true
        }
        async fn next_planner_round(&self, _t: i64) -> i64 {
            4
        }
        async fn plan_final(&self, ctx: &AgentContext, _t: i64) -> Result<(bool, String), String> {
            self.plan_calls.fetch_add(1, Ordering::SeqCst);
            self.clocks.lock().push(task_clock_from(ctx));
            Ok((self.met.load(Ordering::SeqCst), "judged".into()))
        }
        async fn emit_activity(&self, _t: i64, a: Activity) {
            self.activities.lock().push((a.kind, a.summary));
        }
        async fn set_task_status_guarded(
            &self,
            _t: i64,
            status: &str,
            end_reason: &str,
        ) -> Result<bool, String> {
            self.settled.lock().push((status.into(), end_reason.into()));
            Ok(true)
        }
    }

    fn engine_with(host: &Arc<FakeHost>) -> Arc<Engine> {
        let e = Engine::detached();
        e.set_settle_host(host.clone());
        e
    }

    fn bg() -> Context {
        Context::background()
    }

    #[test]
    fn settling_flag_is_claimed_once() {
        let e = Engine::detached();
        assert!(!e.is_settling(1));
        assert!(e.mark_settling(1));
        assert!(
            !e.mark_settling(1),
            "only the first caller owns the settle sequence"
        );
        assert!(e.is_settling(1));
        assert!(!e.is_settling(2));
    }

    #[test]
    fn task_operations_respect_the_delete_barrier_and_the_drain() {
        let e = Engine::detached();
        assert!(e.begin_task_operation(1));
        assert!(e.begin_task_operation(1));
        assert!(e.begin_task_operation(2));
        assert_eq!(
            (e.inflight_count(1), e.inflight_count(2), e.inflight_total()),
            (2, 1, 3)
        );
        e.dec_inflight(1);
        assert_eq!(e.inflight_count(1), 1);

        // The delete barrier refuses new operations for that task only.
        assert!(e.begin_delete(1));
        assert!(!e.begin_delete(1), "the barrier installs once");
        assert!(e.is_deleting(1) && e.is_paused(1));
        assert!(!e.begin_task_operation(1));
        assert!(e.begin_task_operation(2));
        // A resume never lifts the barrier's pause.
        e.resume(1);
        assert!(e.is_paused(1));

        // Draining refuses everything.
        e.set_draining(true);
        assert!(!e.begin_task_operation(3));
        e.set_draining(false);
        assert!(e.begin_task_operation(3));
    }

    #[test]
    fn op_guard_releases_on_drop() {
        let e = Engine::detached();
        {
            let g = e.begin_task_op_guard(5).expect("admitted");
            assert_eq!(e.inflight_count(5), 1);
            drop(g);
        }
        assert_eq!(e.inflight_count(5), 0);
        e.begin_delete(5);
        assert!(e.begin_task_op_guard(5).is_none());
    }

    #[tokio::test]
    async fn sleep_ctx_reports_cancellation() {
        let token = CancellationToken::new();
        let c = Context::with_cancel(token.clone());
        assert!(!sleep_ctx(&c, Duration::from_millis(5)).await);
        assert!(!sleep_ctx(&c, Duration::ZERO).await);
        token.cancel();
        assert!(sleep_ctx(&c, Duration::from_secs(60)).await);
        assert!(sleep_ctx(&c, Duration::ZERO).await);
    }

    #[tokio::test]
    async fn task_deadline_prefers_the_cache_then_the_persisted_value() {
        let host = FakeHost::new();
        let e = engine_with(&host);
        assert_eq!(e.task_deadline(1).await, 0, "not stamped");
        host.deadline.store(1_000, Ordering::SeqCst);
        assert_eq!(
            e.task_deadline(1).await,
            1_000,
            "restart path seeds the cache"
        );
        host.deadline.store(2_000, Ordering::SeqCst);
        assert_eq!(e.task_deadline(1).await, 1_000, "cached value wins");
        e.refresh_task_deadline(1).await;
        assert_eq!(
            e.task_deadline(1).await,
            2_000,
            "refresh re-seeds from the live handle"
        );
        host.deadline.store(0, Ordering::SeqCst);
        e.refresh_task_deadline(1).await;
        assert_eq!(
            e.task_deadline(1).await,
            2_000,
            "a missing deadline never clears the cache"
        );
    }

    #[tokio::test]
    async fn stamp_first_run_runs_once_and_retries_after_failure() {
        let host = FakeHost::new();
        let e = engine_with(&host);
        // No timeout configured: nothing is stamped.
        e.stamp_first_run(1, 0).await;
        assert_eq!(host.stamp_calls.load(Ordering::SeqCst), 0);

        *host.stamp_result.lock() = Err("db down".into());
        e.stamp_first_run(1, 600).await;
        assert_eq!(host.stamp_calls.load(Ordering::SeqCst), 1);
        assert_eq!(e.task_deadline(1).await, 0);

        // The failed attempt is retried by the next caller.
        *host.stamp_result.lock() = Ok(5_000);
        e.stamp_first_run(1, 600).await;
        assert_eq!(host.stamp_calls.load(Ordering::SeqCst), 2);
        assert_eq!(e.task_deadline(1).await, 5_000);

        // Once per process.
        e.stamp_first_run(1, 600).await;
        assert_eq!(host.stamp_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn clock_ctx_layers_the_task_clock_only_when_needed() {
        let host = FakeHost::new();
        let e = engine_with(&host);
        let base = AgentContext::background();
        assert_eq!(
            task_clock_from(&e.clock_ctx(&base, 1, 600, false).await),
            TaskClock::default()
        );
        let fin = task_clock_from(&e.clock_ctx(&base, 1, 600, true).await);
        assert!(fin.final_round && fin.budget_seconds == 600 && fin.deadline_unix == 0);
        e.extend_task_deadline(bg(), 1, 0, 9_999);
        let live = task_clock_from(&e.clock_ctx(&base, 1, 600, false).await);
        assert_eq!(
            live,
            TaskClock {
                deadline_unix: 9_999,
                budget_seconds: 600,
                final_round: false
            }
        );
    }

    #[tokio::test]
    async fn reset_timeout_revival_clears_the_per_run_state() {
        let host = FakeHost::new();
        let e = engine_with(&host);
        e.deadline.lock().insert(3, 123);
        e.stamped.lock().insert(3);
        e.coord_started.lock().insert(3);
        e.settling.lock().insert(3);
        e.reset_timeout_revival(3).await;
        assert!(!e.is_settling(3));
        assert!(
            e.deadline.lock().is_empty()
                && e.stamped.lock().is_empty()
                && e.coord_started.lock().is_empty()
        );
    }

    #[tokio::test]
    async fn settle_sets_timeout_when_the_goal_is_not_met() {
        let host = FakeHost::new();
        let e = engine_with(&host);
        e.settle_task(&bg(), 1, false).await;
        assert_eq!(host.plan_calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            host.settled.lock().as_slice(),
            &[("timeout".to_string(), String::new())]
        );
        // The final round carries the task-timeout words.
        assert!(host.clocks.lock()[0].final_round);
        assert!(
            host.activities.lock()[0]
                .1
                .contains("task timeout settle · final judgment (round 4)")
        );
        // Settling runs once.
        e.settle_task(&bg(), 1, false).await;
        assert_eq!(host.settled.lock().len(), 1);
        assert_eq!(e.inflight_count(1), 0, "settle must release its operations");
    }

    #[tokio::test]
    async fn settle_sets_done_when_the_final_judgment_meets_the_goal() {
        let host = FakeHost::new();
        host.met.store(true, Ordering::SeqCst);
        let e = engine_with(&host);
        e.settle_task(&bg(), 2, false).await;
        assert_eq!(
            host.settled.lock().as_slice(),
            &[("done".to_string(), String::new())]
        );
    }

    #[tokio::test]
    async fn budget_settle_marks_the_end_reason_and_the_activity() {
        let host = FakeHost::new();
        let e = engine_with(&host);
        e.set_budget_source(Arc::new(|| {
            (
                apex_agent::budget::new_budget(100_000, 0),
                apex_agent::budget::new_budget(0, 0),
            )
        }));
        e.settle_task(&bg(), 3, true).await;
        assert_eq!(
            host.settled.lock().as_slice(),
            &[("timeout".to_string(), "budget".to_string())]
        );
        let acts = host.activities.lock();
        assert!(
            acts.iter()
                .any(|(k, s)| k == "text" && s.contains("forced wrap-up done")),
            "{acts:?}"
        );
        assert!(
            acts.iter().any(|(_, s)| s.contains("task budget settle")),
            "{acts:?}"
        );
        // The wrap-up round does not use the task-timeout words.
        assert!(!host.clocks.lock()[0].final_round);
    }

    #[tokio::test]
    async fn settle_does_not_run_a_round_for_a_deleting_task() {
        let host = FakeHost::new();
        let e = engine_with(&host);
        e.begin_delete(4);
        e.settle_task(&bg(), 4, false).await;
        assert_eq!(host.plan_calls.load(Ordering::SeqCst), 0);
        assert!(
            host.settled.lock().is_empty(),
            "a deleting task is not settled"
        );
    }

    #[tokio::test]
    async fn settle_waits_for_running_work_to_drain() {
        let host = FakeHost::new();
        let e = engine_with(&host);
        assert!(e.begin_task_operation(5));
        let e2 = e.clone();
        let h = tokio::spawn(async move { e2.settle_task(&Context::background(), 5, false).await });
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            host.plan_calls.load(Ordering::SeqCst),
            0,
            "the final round waits for the drain"
        );
        e.dec_inflight(5);
        tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .expect("settle finished")
            .unwrap();
        assert_eq!(host.settled.lock().len(), 1);
    }

    #[tokio::test]
    async fn settle_aborts_when_the_engine_shuts_down_during_the_drain() {
        let host = FakeHost::new();
        let e = engine_with(&host);
        assert!(e.begin_task_operation(6));
        let token = CancellationToken::new();
        let c = Context::with_cancel(token.clone());
        let e2 = e.clone();
        let h = tokio::spawn(async move { e2.settle_task(&c, 6, false).await });
        tokio::time::sleep(Duration::from_millis(100)).await;
        token.cancel();
        tokio::time::timeout(Duration::from_secs(5), h)
            .await
            .expect("settle returned")
            .unwrap();
        assert!(host.settled.lock().is_empty());
    }

    #[tokio::test]
    async fn coordinator_settles_a_task_past_its_deadline() {
        let host = FakeHost::new();
        host.deadline.store(now_unix() - 5, Ordering::SeqCst);
        let e = engine_with(&host);
        e.deadline_coordinator(&bg(), 1).await;
        assert_eq!(
            host.settled.lock().as_slice(),
            &[("timeout".to_string(), String::new())]
        );
    }

    #[tokio::test]
    async fn coordinator_leaves_terminal_tasks_alone() {
        let host = FakeHost::new();
        host.deadline.store(now_unix() - 5, Ordering::SeqCst);
        *host.status.lock() = "done".into();
        let e = engine_with(&host);
        e.deadline_coordinator(&bg(), 1).await;
        assert!(host.settled.lock().is_empty());
        assert_eq!(host.plan_calls.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn coordinator_never_settles_while_user_paused() {
        let host = FakeHost::new();
        host.deadline.store(now_unix() - 5, Ordering::SeqCst);
        host.paused.store(true, Ordering::SeqCst);
        let e = engine_with(&host);
        let token = CancellationToken::new();
        let c = Context::with_cancel(token.clone());
        let t2 = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            t2.cancel();
        });
        e.deadline_coordinator(&c, 1).await;
        assert!(
            host.settled.lock().is_empty(),
            "a paused task's budget is frozen"
        );
    }

    #[tokio::test]
    async fn coordinator_rereads_a_deadline_credited_by_a_resume() {
        let host = FakeHost::new();
        let e = engine_with(&host);
        // The cache holds an old (past) deadline while the live handle was
        // credited with the paused interval and now lies in the future.
        e.deadline.lock().insert(1, now_unix() - 5);
        host.deadline.store(now_unix() + 3600, Ordering::SeqCst);
        let token = CancellationToken::new();
        let c = Context::with_cancel(token.clone());
        let t2 = token.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            t2.cancel();
        });
        e.deadline_coordinator(&c, 1).await;
        assert!(host.settled.lock().is_empty());
        assert!(
            e.task_deadline(1).await > now_unix() + 3000,
            "the cache followed the live deadline"
        );
    }

    #[tokio::test]
    async fn start_coordinator_is_idempotent_and_respects_the_barriers() {
        let host = FakeHost::new();
        let e = engine_with(&host);
        e.start_deadline_coordinator(bg(), 1, 0); // no timeout configured
        assert!(e.coord_started.lock().is_empty());
        e.start_deadline_coordinator(bg(), 1, 60);
        e.start_deadline_coordinator(bg(), 1, 60);
        assert_eq!(e.coord_started.lock().len(), 1);
        e.begin_delete(2);
        e.start_deadline_coordinator(bg(), 2, 60);
        assert!(
            !e.coord_started.lock().contains(&2),
            "no coordinator for a deleting task"
        );
        e.set_draining(true);
        e.start_deadline_coordinator(bg(), 3, 60);
        assert!(
            !e.coord_started.lock().contains(&3),
            "no coordinator while draining"
        );
    }
}
