//! Hierarchical run budgets for the engine (Go `server/engine_budget.go`).
//!
//! The ledger itself lives in `apex_agent::budget`; it is off unless a budget
//! is configured (environment by default, see `Engine::set_budget_source`).
//! Every helper here is a no-op when `budget_for` returns `None`.

use std::sync::Arc;

use apex_agent::budget::{
    BudgetLedger, BudgetRound, IntentMeter, Spend, with_budget_round, with_intent_meter,
};
use apex_agent::ctx::AgentContext;
use apex_llmrec::recorder::UsageSink;
use apex_support::llm::Context;
use tracing::{info, warn};

use crate::engine::Engine;

/// A context carrying budget metering, together with the usage sink that
/// meters the LLM calls made under it. Rust has no context-carried sink, so
/// run the metered future through [`MeteredCtx::run`] (or `with_usage_sink`).
#[derive(Clone)]
pub struct MeteredCtx {
    pub ctx: AgentContext,
    pub sink: Option<UsageSink>,
}

impl MeteredCtx {
    /// Runs `fut` with this context's usage sink installed (a no-op when no
    /// budget is configured).
    pub async fn run<F, R>(&self, fut: F) -> R
    where
        F: std::future::Future<Output = R>,
    {
        match &self.sink {
            Some(s) => apex_llmrec::with_usage_sink(s.clone(), fut).await,
            None => fut.await,
        }
    }
}

impl Engine {
    /// The task's budget ledger, created on first use from the configured
    /// source; `None` when no budget is configured (passthrough).
    pub async fn budget_for(&self, task_id: i64) -> Option<Arc<BudgetLedger>> {
        if let Some(existing) = self.budgets.lock().get(&task_id) {
            return existing.clone();
        }
        let (task, intent) = (self.budget_source.read().clone())();
        let created = BudgetLedger::new(task, intent);
        if let Some(l) = &created {
            self.seed_budget(task_id, l).await;
        }
        let mut g = self.budgets.lock();
        // Another caller may have created the ledger while this one seeded.
        g.entry(task_id).or_insert(created).clone()
    }

    /// Rebuilds spent tokens and turns from llm_usage for every new ledger.
    /// `budget_for` calls it on first use, and again after `reset_settled_run`
    /// or a task stop deletes the ledger in this same process. The in-memory
    /// sink runs before the row is inserted, so a call that happens after this
    /// seed is counted once. A missing ledger means no budget is configured
    /// and nothing is read. The restore does not rebuild per-worker averages,
    /// so the next worker estimate starts from the defaults until a worker
    /// finishes against this ledger.
    pub async fn seed_budget(&self, task_id: i64, ledger: &Arc<BudgetLedger>) {
        let Some(mgr) = &self.mgr else {
            return;
        };
        if task_id == 0 {
            return;
        }
        let (tokens, turns) = match mgr.pg().task_llm_spend(&task_id.to_string()).await {
            Ok(v) => v,
            Err(e) => {
                warn!(task_id, err = %e, "[budget] cannot restore spend from llm_usage");
                return;
            }
        };
        if tokens == 0 && turns == 0 {
            return;
        }
        ledger.restore_spend(Spend { tokens, turns });
        info!(
            task_id,
            tokens, turns, "[budget] restored spend from llm_usage"
        );
    }

    /// The enforcement point of a planner round: it logs the remaining budget
    /// and, once no planner+worker cycle can be afforded any more, starts the
    /// forced wrap-up (exactly once: the settle sequence with the budget
    /// words) and reports that the normal round must not run. `ctx` is the
    /// planner loop's context.
    pub async fn budget_stop(self: &Arc<Self>, ctx: &Context, task_id: i64) -> bool {
        let Some(l) = self.budget_for(task_id).await else {
            return false;
        };
        let st = l.state();
        info!(task_id, "[budget] planner round: {}", st.line());
        if st.plan {
            return false;
        }
        if l.begin_wrapup() {
            info!(
                task_id,
                planner_tokens = st.planner_estimate.tokens,
                planner_turns = st.planner_estimate.turns,
                worker_tokens = st.estimate.tokens,
                worker_turns = st.estimate.turns,
                "[budget] cannot afford another planner+worker cycle, forced wrap-up"
            );
            self.settle_task(ctx, task_id, true).await;
        }
        true
    }

    /// Attaches a planner round's budget (the one-line remaining budget, the
    /// wrap-up flag, and its per-round meter) and meters the round's own
    /// calls into both the round meter and the task ledger.
    pub async fn budget_round_ctx(
        &self,
        ctx: &AgentContext,
        task_id: i64,
        wrapup: bool,
    ) -> MeteredCtx {
        let (ctx, sink) = self.budget_round_parts(ctx, task_id, wrapup).await;
        MeteredCtx { ctx, sink }
    }

    pub(crate) async fn budget_round_parts(
        &self,
        ctx: &AgentContext,
        task_id: i64,
        wrapup: bool,
    ) -> (AgentContext, Option<UsageSink>) {
        let Some(l) = self.budget_for(task_id).await else {
            return (ctx.clone(), None);
        };
        let m = l.start_planner_round(wrapup);
        let ctx = with_budget_round(
            ctx.clone(),
            BudgetRound {
                line: l.state().line(),
                wrap_up: wrapup,
                meter: Some(m.clone()),
            },
        );
        let sink: UsageSink = Arc::new(move |u| m.record(&u));
        (ctx, Some(sink))
    }

    /// Whether a worker must not claim a new intent: the remaining task budget
    /// is below one worker's cost estimate, or the wrap-up started.
    pub async fn budget_blocks_claim(&self, task_id: i64) -> bool {
        match self.budget_for(task_id).await {
            Some(l) => !l.state().dispatch,
            None => false,
        }
    }

    /// Whether a normal planner round (or terminal revival) must not start:
    /// the remaining task budget cannot cover a planner+worker cycle, or the
    /// wrap-up has already started.
    pub async fn budget_blocks_plan(&self, task_id: i64) -> bool {
        match self.budget_for(task_id).await {
            Some(l) => !l.state().plan,
            None => false,
        }
    }

    /// Whether lifetime task spend has exceeded the configured task budget
    /// plus its wrap-up reserve (circuit breaker).
    pub async fn budget_hard_exhausted(&self, task_id: i64) -> bool {
        match self.budget_for(task_id).await {
            Some(l) => l.state().hard_exhausted,
            None => false,
        }
    }

    /// Opens the meter of one worker run: the context meters its calls and
    /// clamps its turns; the returned meter feeds the tool hook. `None` = no
    /// budget.
    pub async fn budget_intent(
        &self,
        ctx: &AgentContext,
        task_id: i64,
    ) -> (MeteredCtx, Option<Arc<IntentMeter>>) {
        let Some(l) = self.budget_for(task_id).await else {
            return (
                MeteredCtx {
                    ctx: ctx.clone(),
                    sink: None,
                },
                None,
            );
        };
        let m = l.start_intent();
        let ctx = with_intent_meter(ctx.clone(), m.clone());
        let meter = m.clone();
        let sink: UsageSink = Arc::new(move |u| meter.record(&u));
        (
            MeteredCtx {
                ctx,
                sink: Some(sink),
            },
            Some(m),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine_timeout::SettleHost;
    use apex_agent::budget::{
        BudgetRound, DEFAULT_WORKER_ESTIMATE_TOKENS, DEFAULT_WORKER_ESTIMATE_TURNS,
        budget_wrapup_blocks, new_budget,
    };
    use apex_agent::cancelcause::abort_settle_drain_timeout;
    use apex_db::exploration::Activity;
    use apex_support::llm::Usage;
    use async_trait::async_trait;
    use parking_lot::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn source(
        task_tokens: i64,
        task_turns: i64,
        intent_tokens: i64,
        intent_turns: i64,
    ) -> crate::engine::BudgetSource {
        Arc::new(move || {
            (
                new_budget(task_tokens, task_turns),
                new_budget(intent_tokens, intent_turns),
            )
        })
    }

    fn input(n: i64) -> Usage {
        Usage {
            input_tokens: n,
            ..Default::default()
        }
    }

    /// A settle host with no planner: counts final rounds and records the
    /// terminal state it was asked to set.
    #[derive(Default)]
    struct RecordingHost {
        plan_calls: AtomicUsize,
        settled: Mutex<Vec<(i64, String, String)>>,
        activities: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl SettleHost for RecordingHost {
        async fn task_status(&self, _t: i64) -> String {
            "running".into()
        }
        async fn user_paused(&self, _t: i64) -> bool {
            false
        }
        async fn timeout_seconds(&self, _t: i64) -> i64 {
            0
        }
        async fn live_deadline_at(&self, _t: i64) -> i64 {
            0
        }
        async fn stamp_first_run(&self, _t: i64, _s: i64) -> Result<i64, String> {
            Ok(0)
        }
        async fn planner_available(&self, _t: i64) -> bool {
            true
        }
        async fn next_planner_round(&self, _t: i64) -> i64 {
            1
        }
        async fn plan_final(
            &self,
            _c: &apex_agent::ctx::AgentContext,
            _t: i64,
        ) -> Result<(bool, String), String> {
            self.plan_calls.fetch_add(1, Ordering::SeqCst);
            Ok((false, String::new()))
        }
        async fn emit_activity(&self, _t: i64, a: Activity) {
            self.activities.lock().push(a.summary);
        }
        async fn set_task_status_guarded(
            &self,
            t: i64,
            status: &str,
            end_reason: &str,
        ) -> Result<bool, String> {
            self.settled
                .lock()
                .push((t, status.into(), end_reason.into()));
            Ok(true)
        }
    }

    fn ctx() -> Context {
        Context::background()
    }

    // With no budget the engine decides exactly as before (no round stopped,
    // no claim blocked, contexts untouched); a task budget flips the same
    // decisions once the task cannot afford a worker.
    #[tokio::test]
    async fn passthrough_and_gate() {
        let e = Engine::detached();
        e.set_budget_source(source(0, 0, 0, 0));
        let base = AgentContext::background();
        let (m, meter) = e.budget_intent(&base, 7).await;
        assert!(
            m.sink.is_none() && meter.is_none(),
            "no budget: the worker context changed"
        );
        let round = e.budget_round_ctx(&base, 7, false).await;
        assert!(round.sink.is_none());
        assert!(
            !e.budget_stop(&ctx(), 7).await
                && !e.budget_blocks_claim(7).await
                && !e.budget_blocks_plan(7).await
                && !e.budget_hard_exhausted(7).await,
            "no budget: a decision changed"
        );
        assert!(e.budget_for(7).await.is_none());

        let e = Engine::detached();
        e.set_budget_source(source(100_000, 0, 0, 0));
        let (m, meter) = e.budget_intent(&base, 7).await;
        let meter = meter.expect("budget: intent meter");
        let sink = m.sink.clone().expect("budget: usage sink");
        sink(input(60_000)); // remaining 40k < default worker estimate 50k
        assert!(
            e.budget_blocks_claim(7).await,
            "budget: claim must be blocked"
        );
        assert!(
            !meter.exhausted(),
            "the running worker (above the reserve) must not be"
        );
        sink(Usage {
            output_tokens: 20_000,
            ..Default::default()
        }); // reaches the 20k reserve
        assert!(
            meter.exhausted(),
            "budget: exhausted run not sent to wrap-up"
        );
        assert!(budget_wrapup_blocks("Bash"));
        assert!(
            !budget_wrapup_blocks("record_fact"),
            "write-back tool refused during the wrap-up"
        );
    }

    // A finished run that settled with the budget wrap-up must not gate its
    // revive: after reset_settled_run the task plans and claims again, with a
    // fresh ledger.
    #[tokio::test]
    async fn reset_settled_run_restarts_budget() {
        let e = Engine::detached();
        e.set_budget_source(source(100_000, 0, 0, 0));
        e.settling.lock().insert(9);
        let l = e.budget_for(9).await.expect("ledger");
        l.record(&input(90_000));
        l.begin_wrapup();
        assert!(
            e.is_settling(9) && e.budget_stop(&ctx(), 9).await && e.budget_blocks_claim(9).await,
            "settled run: wrap-up must gate the planner and the workers before the revive"
        );
        e.reset_settled_run(9).await;
        assert!(
            !e.is_settling(9) && !e.budget_stop(&ctx(), 9).await && !e.budget_blocks_claim(9).await,
            "revived run: planner or workers still gated by the previous run"
        );
        let fresh = e.budget_for(9).await.expect("ledger");
        assert!(!Arc::ptr_eq(&l, &fresh), "revive reused the deleted ledger");
        assert_eq!(
            fresh.state().spent.tokens,
            0,
            "revived run: ledger not fresh"
        );
    }

    // Repro for #705: a task whose lifetime spend has already exceeded its
    // budget plus wrap-up reserve must cancel any in-flight exec and skip the
    // final planner round during settle (0 additional LLM calls).
    #[tokio::test]
    async fn hard_exhausted_budget_skips_final_planner_round() {
        let e = Engine::detached();
        e.set_budget_source(source(250_000, 0, 0, 0));
        let host = Arc::new(RecordingHost::default());
        e.set_settle_host(host.clone());
        let tok = e.register_task_token(705);
        let l = e.budget_for(705).await.expect("ledger");
        // Exact scale from #705: 347,003 tokens spent against a 250,000 token cap.
        l.restore_spend(apex_agent::budget::Spend {
            tokens: 347_003,
            turns: 12,
        });
        assert!(
            e.budget_stop(&ctx(), 705).await,
            "budget_stop did not stop a hard-exhausted task"
        );
        assert_eq!(
            host.plan_calls.load(Ordering::SeqCst),
            0,
            "hard-exhausted settle attempted a final planner round"
        );
        assert!(
            tok.is_cancelled(),
            "hard-exhausted settle did not cancel the in-flight exec token"
        );
        assert_eq!(e.exec_cancel_cause(705), Some(abort_settle_drain_timeout()));
        // The task still settles into the timeout state, marked by the budget.
        assert_eq!(
            host.settled.lock().as_slice(),
            &[(705, "timeout".to_string(), "budget".to_string())]
        );
        assert!(host.activities.lock()[0].contains("beyond wrap-up reserve"));
    }

    // budget_stop must account for the planner round's own estimated cost, not
    // just the next worker's estimate, so it stops before starting a planner
    // round whose cost would leave too little budget to dispatch any worker.
    #[tokio::test]
    async fn budget_stop_reserves_planner_round_cost() {
        let e = Engine::detached();
        e.set_budget_source(source(250_000, 150, 30_000, 10));
        let host = Arc::new(RecordingHost::default());
        e.set_settle_host(host.clone());
        let base = AgentContext::background();
        let round = e.budget_round_ctx(&base, 706, false).await;
        // A metered planner round of 40k tokens.
        let sink = round.sink.clone().expect("round sink");
        sink(input(39_959));
        sink(input(41));
        let br: BudgetRound = apex_agent::budget::budget_round_from(&round.ctx);
        assert!(!br.wrap_up && !br.line.is_empty());
        br.meter.expect("round meter").finish();

        // Add 155k worker/other spend -> 195k spent, 55k remaining: the worker
        // estimate (30k) still fits, but planner (40k) + worker (30k) = 70k > 55k.
        let l = e.budget_for(706).await.expect("ledger");
        l.record(&input(155_000));
        assert!(
            !e.budget_blocks_claim(706).await,
            "worker claim should still fit at 55k remaining"
        );
        assert!(
            e.budget_blocks_plan(706).await,
            "must stop a new planner round when planner+worker estimate exceeds remaining"
        );
        // budget_stop reaches the same decision from `plan` alone, without a
        // pre-marked wrap-up, and runs the settle sequence once.
        assert!(
            e.budget_stop(&ctx(), 706).await,
            "budget_stop did not stop the planner round"
        );
        assert_eq!(
            host.plan_calls.load(Ordering::SeqCst),
            1,
            "the final wrap-up round runs once"
        );
        assert!(e.is_settling(706));
        // A second stop does not start a second settle sequence.
        assert!(e.budget_stop(&ctx(), 706).await);
        assert_eq!(host.plan_calls.load(Ordering::SeqCst), 1);
        assert_eq!(host.settled.lock().len(), 1);
    }

    #[tokio::test]
    async fn restored_spend_state_matches_the_documented_defaults() {
        // The seeding path itself needs llm_usage rows (PostgreSQL); the part
        // that does not is that a restored ledger starts from the default
        // worker estimates and sits at the wrap-up margin.
        let e = Engine::detached();
        e.set_budget_source(source(100_000, 0, 0, 0));
        let l = e.budget_for(11).await.expect("ledger");
        l.restore_spend(apex_agent::budget::Spend {
            tokens: 80_000,
            turns: 1,
        });
        let st = l.state();
        assert_eq!((st.spent.tokens, st.spent.turns), (80_000, 1));
        assert_eq!(st.remaining.tokens, st.margin.tokens);
        assert!(st.at_margin && !st.dispatch);
        assert_eq!(st.estimate.tokens, DEFAULT_WORKER_ESTIMATE_TOKENS);
        assert_eq!(st.estimate.turns, DEFAULT_WORKER_ESTIMATE_TURNS);
    }
}
