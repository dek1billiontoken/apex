use std::env;
use std::sync::Mutex;


use crate::ctx::AgentContext;
use apex_support::harness::TerminalReason;
use apex_support::llm::Usage;

/// Hierarchical run budgets (off by default). Levels: task -> intent (one worker
/// run) -> planner round (counted inside the task).
pub const UNLIMITED: i64 = i64::MAX;

pub const BUDGET_MARGIN_PERCENT: i64 = 5;
pub const BUDGET_MARGIN_MIN_TOKENS: i64 = 20_000;
pub const BUDGET_MARGIN_MIN_TURNS: i64 = 2;
pub const DEFAULT_WORKER_ESTIMATE_TOKENS: i64 = 50_000;
pub const DEFAULT_WORKER_ESTIMATE_TURNS: i64 = 10;
pub const DEFAULT_PLANNER_ESTIMATE_TOKENS: i64 = 10_000;
pub const DEFAULT_PLANNER_ESTIMATE_TURNS: i64 = 2;
pub const BUDGET_WRAPUP_MAX_TURNS: i64 = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskBudgetExhaustedError;

impl std::fmt::Display for TaskBudgetExhaustedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "task run budget exhausted")
    }
}

impl std::error::Error for TaskBudgetExhaustedError {}

/// Budget caps tokens and turns; a dimension equal to `UNLIMITED` has no cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Budget {
    pub tokens: i64,
    pub turns: i64,
}

/// Spend is what a level has consumed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Spend {
    pub tokens: i64,
    pub turns: i64,
}

/// Builds a budget from configured values: `<= 0` means `UNLIMITED`.
pub fn new_budget(tokens: i64, turns: i64) -> Budget {
    Budget {
        tokens: budget_cap(tokens),
        turns: budget_cap(turns),
    }
}

fn budget_cap(n: i64) -> i64 {
    if n <= 0 {
        UNLIMITED
    } else {
        n
    }
}

/// Hierarchical calculator: per dimension, a child never gets more than its parent has left.
pub fn effective_budget(own: Budget, parent_remaining: Budget) -> Budget {
    Budget {
        tokens: own.tokens.min(parent_remaining.tokens),
        turns: own.turns.min(parent_remaining.turns),
    }
}

impl Budget {
    /// Budget left after `s` (never negative; `UNLIMITED` stays `UNLIMITED`).
    pub fn remaining(self, s: Spend) -> Budget {
        Budget {
            tokens: left(self.tokens, s.tokens),
            turns: left(self.turns, s.turns),
        }
    }
}

fn left(capacity: i64, spent: i64) -> i64 {
    if capacity == UNLIMITED {
        UNLIMITED
    } else {
        (capacity - spent).max(0)
    }
}

/// Reserve kept for the forced wrap-up (0 when unlimited).
pub fn wrapup_margin(task: Budget) -> Budget {
    let m = |capacity: i64, floor: i64| -> i64 {
        if capacity == UNLIMITED {
            0
        } else {
            (capacity * BUDGET_MARGIN_PERCENT / 100).max(floor)
        }
    };
    Budget {
        tokens: m(task.tokens, BUDGET_MARGIN_MIN_TOKENS),
        turns: m(task.turns, BUDGET_MARGIN_MIN_TURNS),
    }
}

fn add_usage(s: Spend, u: &Usage) -> Spend {
    Spend {
        tokens: s.tokens + (u.input_tokens + u.output_tokens) as i64,
        turns: s.turns + 1,
    }
}

/// Reads `APEX_TASK_BUDGET_{TOKENS,TURNS}` and `APEX_INTENT_BUDGET_{TOKENS,TURNS}`.
/// Unset, 0, or invalid = `UNLIMITED`.
pub fn budgets_from_env() -> (Budget, Budget) {
    let read_env = |apex_k: &str| -> i64 {
        env::var(apex_k)
            .ok()
            .as_deref()
            .unwrap_or("")
            .trim()
            .parse::<i64>()
            .unwrap_or(0)
    };
    (
        new_budget(
            read_env("APEX_TASK_BUDGET_TOKENS"),
            read_env("APEX_TASK_BUDGET_TURNS"),
        ),
        new_budget(
            read_env("APEX_INTENT_BUDGET_TOKENS"),
            read_env("APEX_INTENT_BUDGET_TURNS"),
        ),
    )
}

#[derive(Debug, Default)]
struct LedgerInner {
    spent: Spend,
    worker_runs: i64,
    worker_spent: Spend,
    planner_runs: i64,
    planner_spent: Spend,
    wrapup: bool,
}

/// Meters one task.
#[derive(Debug)]
pub struct BudgetLedger {
    task: Budget,
    intent: Budget,
    inner: Mutex<LedgerInner>,
}

/// One decision snapshot of the task level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudgetState {
    pub task: Budget,
    pub remaining: Budget,
    pub margin: Budget,
    pub spent: Spend,
    pub estimate: Spend,
    pub planner_estimate: Spend,
    pub at_margin: bool,
    pub dispatch: bool,
    pub plan: bool,
    pub hard_exhausted: bool,
}

impl BudgetLedger {
    /// Returns `None` when no budget is set.
    pub fn new(task: Budget, intent: Budget) -> Option<std::sync::Arc<Self>> {
        let unlimited = new_budget(0, 0);
        if task == unlimited && intent == unlimited {
            return None;
        }
        Some(std::sync::Arc::new(Self {
            task,
            intent,
            inner: Mutex::new(LedgerInner::default()),
        }))
    }

    pub fn restore_spend(&self, spent: Spend) {
        if spent.tokens == 0 && spent.turns == 0 {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        g.spent.tokens += spent.tokens;
        g.spent.turns += spent.turns;
    }

    pub fn record(&self, u: &Usage) {
        let mut g = self.inner.lock().unwrap();
        g.spent = add_usage(g.spent, u);
    }

    pub fn state(&self) -> BudgetState {
        let g = self.inner.lock().unwrap();
        let rem = self.task.remaining(g.spent);
        let m = wrapup_margin(self.task);
        let mut est = Spend {
            tokens: DEFAULT_WORKER_ESTIMATE_TOKENS,
            turns: DEFAULT_WORKER_ESTIMATE_TURNS,
        };
        if g.worker_runs > 0 {
            est = Spend {
                tokens: g.worker_spent.tokens / g.worker_runs,
                turns: g.worker_spent.turns / g.worker_runs,
            };
        }
        est = Spend {
            tokens: est.tokens.min(self.intent.tokens),
            turns: est.turns.min(self.intent.turns),
        };
        let mut p_est = Spend {
            tokens: DEFAULT_PLANNER_ESTIMATE_TOKENS,
            turns: DEFAULT_PLANNER_ESTIMATE_TURNS,
        };
        if g.planner_runs > 0 {
            p_est = Spend {
                tokens: g.planner_spent.tokens / g.planner_runs,
                turns: g.planner_spent.turns / g.planner_runs,
            };
        }
        let at = (rem.tokens != UNLIMITED && rem.tokens <= m.tokens)
            || (rem.turns != UNLIMITED && rem.turns <= m.turns);
        let dispatch = !g.wrapup && !at && rem.tokens >= est.tokens && rem.turns >= est.turns;
        let avail = Budget {
            tokens: left(rem.tokens, m.tokens),
            turns: left(rem.turns, m.turns),
        };
        let mut can_plan = dispatch && avail.tokens >= p_est.tokens && avail.turns >= p_est.turns;
        if can_plan && (g.planner_runs > 0 || g.spent.tokens > 0 || g.spent.turns > 0) {
            can_plan = (rem.tokens == UNLIMITED
                || (rem.tokens >= est.tokens && rem.tokens - est.tokens >= p_est.tokens))
                && (rem.turns == UNLIMITED
                    || (rem.turns >= est.turns && rem.turns - est.turns >= p_est.turns));
        }
        let hard_exhausted = (self.task.tokens != UNLIMITED
            && g.spent.tokens >= self.task.tokens
            && g.spent.tokens - self.task.tokens >= m.tokens)
            || (self.task.turns != UNLIMITED
                && g.spent.turns >= self.task.turns
                && g.spent.turns - self.task.turns >= m.turns);
        BudgetState {
            task: self.task,
            remaining: rem,
            margin: m,
            spent: g.spent,
            estimate: est,
            planner_estimate: p_est,
            at_margin: at,
            dispatch,
            plan: can_plan,
            hard_exhausted,
        }
    }

    pub fn begin_wrapup(&self) -> bool {
        let mut g = self.inner.lock().unwrap();
        let first = !g.wrapup;
        g.wrapup = true;
        first
    }

    pub fn start_intent(self: &std::sync::Arc<Self>) -> std::sync::Arc<IntentMeter> {
        std::sync::Arc::new(IntentMeter {
            ledger: std::sync::Arc::clone(self),
            spent: Mutex::new(Spend::default()),
        })
    }

    pub fn start_planner_round(
        self: &std::sync::Arc<Self>,
        wrapup: bool,
    ) -> std::sync::Arc<PlannerMeter> {
        std::sync::Arc::new(PlannerMeter {
            ledger: std::sync::Arc::clone(self),
            wrapup,
            inner: Mutex::new(PlannerMeterInner::default()),
        })
    }
}

impl BudgetState {
    pub fn line(&self) -> String {
        let of = |rem: i64, capacity: i64| -> String {
            if capacity == UNLIMITED {
                "unlimited".to_string()
            } else {
                format!("{rem} of {capacity}")
            }
        };
        format!(
            "[Task budget] remaining: tokens {}, turns {} (wrap-up reserve: {} tokens, {} turns)",
            of(self.remaining.tokens, self.task.tokens),
            of(self.remaining.turns, self.task.turns),
            self.margin.tokens,
            self.margin.turns
        )
    }
}

#[derive(Debug)]
pub struct IntentMeter {
    ledger: std::sync::Arc<BudgetLedger>,
    spent: Mutex<Spend>,
}

impl IntentMeter {
    pub fn record(&self, u: &Usage) {
        let mut g = self.ledger.inner.lock().unwrap();
        let mut s = self.spent.lock().unwrap();
        *s = add_usage(*s, u);
        g.spent = add_usage(g.spent, u);
    }

    pub fn remaining(&self) -> Budget {
        let g = self.ledger.inner.lock().unwrap();
        let s = self.spent.lock().unwrap();
        let parent = if !g.wrapup {
            let rem = self.ledger.task.remaining(g.spent);
            let res = wrapup_margin(self.ledger.task);
            Budget {
                tokens: left(rem.tokens, res.tokens),
                turns: left(rem.turns, res.turns),
            }
        } else {
            Budget::default()
        };
        effective_budget(self.ledger.intent.remaining(*s), parent)
    }

    pub fn exhausted(&self) -> bool {
        let r = self.remaining();
        r.tokens == 0 || r.turns == 0
    }

    pub fn finish(&self) {
        let mut g = self.ledger.inner.lock().unwrap();
        let s = self.spent.lock().unwrap();
        g.worker_runs += 1;
        g.worker_spent.tokens += s.tokens;
        g.worker_spent.turns += s.turns;
    }
}

#[derive(Debug, Default)]
struct PlannerMeterInner {
    spent: Spend,
    finished: bool,
}

#[derive(Debug)]
pub struct PlannerMeter {
    ledger: std::sync::Arc<BudgetLedger>,
    wrapup: bool,
    inner: Mutex<PlannerMeterInner>,
}

impl PlannerMeter {
    pub fn record(&self, u: &Usage) {
        let mut g = self.ledger.inner.lock().unwrap();
        let mut p = self.inner.lock().unwrap();
        p.spent = add_usage(p.spent, u);
        g.spent = add_usage(g.spent, u);
    }

    pub fn remaining(&self) -> Budget {
        let g = self.ledger.inner.lock().unwrap();
        let rem = self.ledger.task.remaining(g.spent);
        let res = wrapup_margin(self.ledger.task);
        if self.wrapup {
            let mut tokens = rem.tokens;
            if res.tokens > 0 && tokens != UNLIMITED {
                tokens = tokens.min(res.tokens);
            }
            let mut turns = rem.turns;
            if res.turns > 0 && turns != UNLIMITED {
                turns = turns.min(res.turns);
            }
            return Budget { tokens, turns };
        }
        if g.wrapup {
            return Budget::default();
        }
        Budget {
            tokens: left(rem.tokens, res.tokens),
            turns: left(rem.turns, res.turns),
        }
    }

    pub fn exhausted(&self) -> bool {
        let r = self.remaining();
        r.tokens == 0 || r.turns == 0
    }

    pub fn hard_exhausted(&self) -> bool {
        self.ledger.state().hard_exhausted
    }

    pub fn finish(&self) {
        let mut g = self.ledger.inner.lock().unwrap();
        let mut p = self.inner.lock().unwrap();
        if p.finished || self.wrapup || (p.spent.tokens == 0 && p.spent.turns == 0) {
            p.finished = true;
            return;
        }
        p.finished = true;
        g.planner_runs += 1;
        g.planner_spent.tokens += p.spent.tokens;
        g.planner_spent.turns += p.spent.turns;
    }
}

pub fn budget_wrapup_blocks(tool: &str) -> bool {
    !matches!(
        tool,
        "record_fact"
            | "insert_assets"
            | "report_finding"
            | "update_finding_report"
            | "record_coverage"
    )
}

pub fn planner_wrapup_blocks(tool: &str) -> bool {
    matches!(
        tool,
        "add_intent"
            | "set_goals"
            | "set_constraints"
            | "add_task_scope"
            | "add_company_scope"
            | "Bash"
            | "WebFetch"
            | "web_search"
            | "Write"
            | "Edit"
            | "MultiEdit"
            | "shell_open"
            | "shell_exec"
            | "shell_write"
            | "shell_read"
            | "shell_close"
    )
}

pub fn planner_budget_exhausted_blocks(tool: &str) -> bool {
    !matches!(
        tool,
        "prove_goal" | "goal_met" | "report_finding" | "update_finding_report"
    )
}

pub const WORKER_BUDGET_WRAPUP: &str = "[Budget reached] This intent's token/turn budget is used up; the tool call was not executed. Do not run any more commands or probes. Write back what you identified but have not persisted yet (insert_assets, record_fact, report_finding), then, in a single standalone sentence of plain text, summarize what you did and your key conclusions.";

pub const PLANNER_BUDGET_WRAPUP: &str = "[Budget reached] This task's token/turn budget is used up; the tool call was not executed. Do not dispatch new intents, add goals, or run probes. Only call prove_goal or report_finding/update_finding_report if already proven by existing evidence, then finish with a single standalone sentence summarizing where the task stands.";

pub const PLANNER_BUDGET_WRAPUP_PROMPT: &str = "**The task's token/turn budget is exhausted and the task is about to end** (a normal end, not an error). Based on the current facts and findings, make the final goal judgment: call prove_goal for goals proven met by evidence. **Do not generate any new intents** (they will not be executed). Then, in a single standalone sentence of plain text, summarize where the task stands.";

#[derive(Clone, Debug, Default)]
pub struct BudgetRound {
    pub line: String,
    pub wrap_up: bool,
    pub meter: Option<std::sync::Arc<PlannerMeter>>,
}

const BUDGET_ROUND_KEY: &str = "apex.budget_round";
const INTENT_METER_KEY: &str = "apex.intent_meter";

pub fn with_budget_round(ctx: AgentContext, r: BudgetRound) -> AgentContext {
    ctx.with_value(BUDGET_ROUND_KEY, r)
}

pub fn budget_round_from(ctx: &AgentContext) -> BudgetRound {
    ctx.get_value::<BudgetRound>(BUDGET_ROUND_KEY)
        .unwrap_or_default()
}

pub fn with_intent_meter(ctx: AgentContext, m: std::sync::Arc<IntentMeter>) -> AgentContext {
    ctx.with_value(INTENT_METER_KEY, m)
}

pub fn intent_meter_from(ctx: &AgentContext) -> Option<std::sync::Arc<IntentMeter>> {
    ctx.get_value::<std::sync::Arc<IntentMeter>>(INTENT_METER_KEY)
}

pub fn planner_budget_block(ctx: &AgentContext) -> String {
    let r = budget_round_from(ctx);
    let mut s = String::new();
    if !r.line.is_empty() {
        s.push_str("\n\n");
        s.push_str(&r.line);
    }
    if r.wrap_up {
        s.push_str("\n\n[Task budget wrap-up (special instruction for this round, overriding the normal planning flow above)]: ");
        s.push_str(PLANNER_BUDGET_WRAPUP_PROMPT);
    }
    s
}

/// Computes planner's `max_turns` for this round clamped by the remaining budget.
pub fn planner_turn_cap(ctx: &AgentContext, planner_max_turns: i32) -> i32 {
    let r = budget_round_from(ctx);
    let Some(meter) = r.meter else {
        if r.wrap_up && (planner_max_turns <= 0 || (BUDGET_WRAPUP_MAX_TURNS as i32) < planner_max_turns) {
            return BUDGET_WRAPUP_MAX_TURNS as i32;
        }
        return planner_max_turns;
    };
    let rem = meter.remaining();
    let mut cap_turns = rem.turns;
    if r.wrap_up {
        if cap_turns == UNLIMITED {
            cap_turns = BUDGET_WRAPUP_MAX_TURNS;
        } else {
            cap_turns = cap_turns.min(BUDGET_WRAPUP_MAX_TURNS);
        }
        if rem.tokens == 0 {
            cap_turns = cap_turns.min(BUDGET_MARGIN_MIN_TURNS);
        }
    }
    if cap_turns == UNLIMITED {
        return planner_max_turns;
    }
    let c = cap_turns.max(1) as i32;
    if planner_max_turns <= 0 || c < planner_max_turns {
        c
    } else {
        planner_max_turns
    }
}

/// Computes worker's `max_turns` for this run clamped by intent's remaining turns.
pub fn worker_turn_cap(ctx: &AgentContext, worker_max_turns: i32) -> i32 {
    let Some(m) = intent_meter_from(ctx) else {
        return worker_max_turns;
    };
    let rem = m.remaining().turns;
    if rem == UNLIMITED {
        return worker_max_turns;
    }
    let c = rem.max(1) as i32;
    if worker_max_turns <= 0 || c < worker_max_turns {
        c
    } else {
        worker_max_turns
    }
}

/// Hook check for planner budget PreToolUse.
pub fn check_planner_budget_pre_tool_use(
    round: &BudgetRound,
    tool_name: &str,
) -> Option<&'static str> {
    if round.wrap_up && planner_wrapup_blocks(tool_name) {
        return Some(PLANNER_BUDGET_WRAPUP);
    }
    if let Some(m) = &round.meter {
        if planner_budget_exhausted_blocks(tool_name) && m.exhausted() {
            return Some(PLANNER_BUDGET_WRAPUP);
        }
    }
    None
}

// Keep TerminalReason imported cleanly if callers inspect reason-based budget checks.
#[allow(dead_code)]
fn _reason_marker(_: TerminalReason) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn spend(l: &BudgetLedger, n: i64) {
        l.record(&Usage {
            input_tokens: n,
            ..Default::default()
        });
    }

    fn finish_worker(l: &std::sync::Arc<BudgetLedger>, n: i64) {
        let m = l.start_intent();
        m.record(&Usage {
            output_tokens: n,
            ..Default::default()
        });
        m.finish();
    }

    #[test]
    fn test_effective_budget_never_exceeds_parent() {
        let cases = [
            (new_budget(50, 5), new_budget(100, 10), Budget { tokens: 50, turns: 5 }),
            (new_budget(200, 20), new_budget(100, 10), Budget { tokens: 100, turns: 10 }),
            (new_budget(0, 0), new_budget(100, 10), Budget { tokens: 100, turns: 10 }),
            (new_budget(70, 7), new_budget(0, 0), Budget { tokens: 70, turns: 7 }),
            (new_budget(0, 0), new_budget(0, 0), Budget { tokens: UNLIMITED, turns: UNLIMITED }),
            (new_budget(70, 7), Budget { tokens: 0, turns: 0 }, Budget { tokens: 0, turns: 0 }),
        ];
        for (own, parent, want) in cases {
            let got = effective_budget(own, parent);
            assert_eq!(got, want);
            assert!(got.tokens <= parent.tokens && got.turns <= parent.turns);
        }

        let l = BudgetLedger::new(new_budget(100_000, 0), new_budget(100_000, 5)).unwrap();
        spend(&l, 70_000);
        let m = l.start_intent();
        assert_eq!(m.remaining(), Budget { tokens: 10_000, turns: 5 });
        let ctx = with_intent_meter(AgentContext::background(), m.clone());
        assert_eq!(worker_turn_cap(&ctx, 40), 5);
        m.record(&Usage {
            input_tokens: 10_000,
            ..Default::default()
        });
        assert!(m.exhausted());
    }

    #[test]
    fn test_wrapup_margin_triggers_once_and_stops_dispatch() {
        assert_eq!(
            wrapup_margin(new_budget(1_000_000, 100)),
            Budget { tokens: 50_000, turns: 5 }
        );
        assert_eq!(
            wrapup_margin(new_budget(100_000, 10)),
            Budget { tokens: 20_000, turns: 2 }
        );

        let l = BudgetLedger::new(new_budget(100_000, 0), new_budget(0, 0)).unwrap();
        finish_worker(&l, 10);
        spend(&l, 100_000 - 10 - 20_001);
        let st = l.state();
        assert!(!st.at_margin && st.dispatch);

        spend(&l, 1);
        let st = l.state();
        assert!(st.at_margin && !st.dispatch);

        let running = l.start_intent();
        let mut wrapups = 0;
        for _ in 0..3 {
            if l.begin_wrapup() {
                wrapups += 1;
            }
        }
        assert_eq!(wrapups, 1);
        assert!(!l.state().dispatch);
        assert!(running.exhausted());
        assert!(budget_wrapup_blocks("Bash"));
        assert!(!budget_wrapup_blocks("record_fact"));

        let ctx = with_budget_round(
            AgentContext::background(),
            BudgetRound {
                line: st.line(),
                wrap_up: true,
                meter: None,
            },
        );
        let block = planner_budget_block(&ctx);
        assert_eq!(block.matches(PLANNER_BUDGET_WRAPUP_PROMPT).count(), 1);
        assert!(block.contains("[Task budget] remaining: tokens 20000 of 100000"));
    }

    #[test]
    fn test_dispatch_stops_under_one_worker_estimate() {
        let l = BudgetLedger::new(new_budget(200_000, 0), new_budget(0, 0)).unwrap();
        spend(&l, 200_000 - DEFAULT_WORKER_ESTIMATE_TOKENS);
        assert!(l.state().dispatch);
        spend(&l, 1);
        let st = l.state();
        assert!(!st.dispatch && !st.at_margin);

        let l = BudgetLedger::new(new_budget(300_000, 0), new_budget(0, 0)).unwrap();
        finish_worker(&l, 90_000);
        finish_worker(&l, 30_000);
        spend(&l, 120_000);
        let st = l.state();
        assert_eq!(st.estimate.tokens, 60_000);
        assert!(st.dispatch);
        spend(&l, 1);
        let st = l.state();
        assert!(!st.dispatch && !st.at_margin);
    }

    #[test]
    fn test_budget_counts_match_usage_fixture() {
        let planner = [
            Usage {
                input_tokens: 12_000,
                output_tokens: 800,
                cache_read_input_tokens: 9_000,
                ..Default::default()
            },
            Usage {
                input_tokens: 15_500,
                output_tokens: 1_200,
                cache_read_input_tokens: 12_000,
                cache_creation_input_tokens: 3_000,
            },
        ];
        let worker = [
            Usage {
                input_tokens: 4_000,
                output_tokens: 300,
                ..Default::default()
            },
            Usage {
                input_tokens: 6_100,
                cache_creation_input_tokens: 6_000,
                ..Default::default()
            },
            Usage::default(),
        ];
        let l = BudgetLedger::new(new_budget(1_000_000, 1_000), new_budget(0, 0)).unwrap();
        for u in &planner {
            l.record(u);
        }
        let m = l.start_intent();
        for u in &worker {
            m.record(u);
        }
        m.finish();
        let want = 12_000 + 800 + 15_500 + 1_200 + 4_000 + 300 + 6_100;
        let st = l.state();
        assert_eq!(st.spent, Spend { tokens: want, turns: 5 });
        assert_eq!(
            st.remaining,
            Budget {
                tokens: 1_000_000 - want,
                turns: 995
            }
        );
        assert_eq!(
            st.estimate,
            Spend {
                tokens: 10_400,
                turns: 3
            }
        );
    }

    #[test]
    fn test_restore_spend_counts_toward_cap() {
        let l = BudgetLedger::new(new_budget(100, 10), new_budget(0, 0)).unwrap();
        l.restore_spend(Spend { tokens: 40, turns: 4 });
        let st = l.state();
        assert_eq!(st.spent, Spend { tokens: 40, turns: 4 });
        assert_eq!(st.remaining, Budget { tokens: 60, turns: 6 });
    }

    #[test]
    fn test_planner_round_reservation_and_metering() {
        let l = BudgetLedger::new(new_budget(250_000, 150), new_budget(30_000, 10)).unwrap();
        let st = l.state();
        assert!(st.dispatch && st.plan && !st.hard_exhausted);

        let pm = l.start_planner_round(false);
        pm.record(&Usage { input_tokens: 10_000, output_tokens: 2_000, ..Default::default() });
        pm.record(&Usage { input_tokens: 12_000, output_tokens: 1_000, ..Default::default() });
        pm.record(&Usage { input_tokens: 9_000, output_tokens: 1_000, ..Default::default() });
        pm.finish();
        pm.finish();

        assert_eq!(l.state().planner_estimate, Spend { tokens: 35_000, turns: 3 });

        spend(&l, 160_000);
        let st = l.state();
        assert!(st.dispatch && !st.at_margin && !st.plan);

        let pm2 = l.start_planner_round(false);
        assert_eq!(pm2.remaining().tokens, 35_000);
        assert!(!pm2.exhausted());
        pm2.record(&Usage { input_tokens: 35_000, ..Default::default() });
        assert!(pm2.exhausted() && !pm2.hard_exhausted());

        let l2 = BudgetLedger::new(new_budget(250_000, 150), new_budget(30_000, 10)).unwrap();
        let in_flight = l2.start_planner_round(false);
        assert!(!in_flight.exhausted());
        l2.begin_wrapup();
        assert!(in_flight.exhausted());

        let wm = l.start_planner_round(true);
        assert_eq!(wm.remaining().tokens, 20_000);
        assert!(!wm.exhausted());
        wm.record(&Usage { input_tokens: 20_000, ..Default::default() });
        assert!(wm.exhausted() && !wm.hard_exhausted());
        wm.record(&Usage { input_tokens: 20_000, ..Default::default() });
        assert!(wm.hard_exhausted() && l.state().hard_exhausted);
        wm.finish();
        assert_eq!(l.state().planner_estimate, Spend { tokens: 35_000, turns: 3 });
    }

    #[test]
    fn test_planner_budget_hooks_and_turn_cap() {
        let ctx = AgentContext::background();
        assert_eq!(planner_turn_cap(&ctx, 25), 25);

        let l = BudgetLedger::new(new_budget(250_000, 10), new_budget(30_000, 5)).unwrap();
        let pm = l.start_planner_round(false);
        let normal_ctx = with_budget_round(
            ctx,
            BudgetRound {
                line: String::new(),
                wrap_up: false,
                meter: Some(pm),
            },
        );
        assert_eq!(planner_turn_cap(&normal_ctx, 0), 8);

        let l_tok = BudgetLedger::new(new_budget(100_000, 0), new_budget(0, 0)).unwrap();
        spend(&l_tok, 80_000);
        let wm = l_tok.start_planner_round(true);
        let wrap_ctx = with_budget_round(
            AgentContext::background(),
            BudgetRound {
                line: String::new(),
                wrap_up: true,
                meter: Some(wm.clone()),
            },
        );
        assert_eq!(planner_turn_cap(&wrap_ctx, 0), BUDGET_WRAPUP_MAX_TURNS as i32);
        wm.record(&Usage { input_tokens: 20_000, ..Default::default() });
        assert_eq!(planner_turn_cap(&wrap_ctx, 0), BUDGET_MARGIN_MIN_TURNS as i32);

        let round = BudgetRound {
            line: String::new(),
            wrap_up: true,
            meter: Some(wm),
        };
        for blocked in ["add_intent", "set_goals", "Bash", "WebFetch"] {
            assert_eq!(
                check_planner_budget_pre_tool_use(&round, blocked),
                Some(PLANNER_BUDGET_WRAPUP)
            );
        }
        for allowed in ["prove_goal", "goal_met", "report_finding", "update_finding_report"] {
            assert_eq!(check_planner_budget_pre_tool_use(&round, allowed), None);
        }
    }
}


/// Optional task/intent monetary cost cap in integer micro-USD (`1 USD = 1_000_000`).
pub const ENV_TASK_BUDGET_COST_MICROUSD: &str = "APEX_TASK_BUDGET_COST_MICROUSD";
pub const ENV_INTENT_BUDGET_COST_MICROUSD: &str = "APEX_INTENT_BUDGET_COST_MICROUSD";

/// Reads optional micro-USD cost budget from environment (`0` or unset = `UNLIMITED`).
pub fn cost_budget_from_env(var_name: &str) -> i64 {
    env::var(var_name)
        .ok()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .map(budget_cap)
        .unwrap_or(UNLIMITED)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CostBudget {
    pub task_microusd: i64,
    pub intent_microusd: i64,
}

impl CostBudget {
    pub fn from_env() -> Self {
        Self {
            task_microusd: cost_budget_from_env(ENV_TASK_BUDGET_COST_MICROUSD),
            intent_microusd: cost_budget_from_env(ENV_INTENT_BUDGET_COST_MICROUSD),
        }
    }

    pub fn is_exceeded(&self, task_spent: i64, intent_spent: i64) -> bool {
        (self.task_microusd < UNLIMITED && task_spent >= self.task_microusd)
            || (self.intent_microusd < UNLIMITED && intent_spent >= self.intent_microusd)
    }
}

#[cfg(test)]
mod cost_budget_tests {
    use super::*;

    #[test]
    fn cost_budget_checks_task_and_intent_caps() {
        let cb = CostBudget {
            task_microusd: 500_000,
            intent_microusd: 100_000,
        };
        assert!(!cb.is_exceeded(90_000, 90_000));
        assert!(cb.is_exceeded(120_000, 100_000));
        assert!(cb.is_exceeded(500_000, 10_000));

        let unlimited = CostBudget {
            task_microusd: UNLIMITED,
            intent_microusd: UNLIMITED,
        };
        assert!(!unlimited.is_exceeded(i64::MAX - 1, i64::MAX - 1));
    }
}
