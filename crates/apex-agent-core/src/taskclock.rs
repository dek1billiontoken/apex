use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ctx::AgentContext;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TaskClock {
    pub deadline_unix: i64,
    pub budget_seconds: i64,
    pub final_round: bool,
}

const TASK_CLOCK_KEY: &str = "apex.agent.task_clock";
const SEED_BUDGET_CAP_KEY: &str = "apex.agent.seed_budget_cap";
const SEED_WRITE_NOTIFY_KEY: &str = "apex.agent.seed_write_notify";

pub fn with_task_clock(ctx: &AgentContext, tc: TaskClock) -> AgentContext {
    ctx.with_value(TASK_CLOCK_KEY, tc)
}

pub fn task_clock_from(ctx: &AgentContext) -> TaskClock {
    ctx.get_value::<TaskClock>(TASK_CLOCK_KEY).unwrap_or_default()
}

pub fn with_seed_budget_cap(ctx: &AgentContext, cap_dur: Duration) -> AgentContext {
    if cap_dur.is_zero() {
        return ctx.clone();
    }
    ctx.with_value(SEED_BUDGET_CAP_KEY, cap_dur)
}

pub fn seed_budget_cap_from(ctx: &AgentContext) -> Duration {
    ctx.get_value::<Duration>(SEED_BUDGET_CAP_KEY)
        .unwrap_or(Duration::ZERO)
}

pub type SeedWriteNotifyFn = Arc<dyn Fn() + Send + Sync>;

pub fn with_seed_write_notify(ctx: &AgentContext, fn_cb: Option<SeedWriteNotifyFn>) -> AgentContext {
    match fn_cb {
        Some(f) => ctx.with_value(SEED_WRITE_NOTIFY_KEY, f),
        None => ctx.clone(),
    }
}

pub fn seed_write_notify_from(ctx: &AgentContext) -> Option<SeedWriteNotifyFn> {
    ctx.get_value::<SeedWriteNotifyFn>(SEED_WRITE_NOTIFY_KEY)
}

pub const DEFAULT_SEED_INTENT_BUDGET: Duration = Duration::from_secs(180);

pub fn seed_intent_budget(task_timeout_seconds: i64, worker_run_timeout: Duration) -> Duration {
    if task_timeout_seconds > 0 {
        let mut cap_dur = Duration::from_secs(task_timeout_seconds as u64) / 5;
        if cap_dur < Duration::from_secs(1) {
            cap_dur = Duration::from_secs(1);
        }
        if !worker_run_timeout.is_zero() && worker_run_timeout < cap_dur {
            return worker_run_timeout;
        }
        return cap_dur;
    }
    if !worker_run_timeout.is_zero() {
        let mut cap_dur = worker_run_timeout / 5;
        if cap_dur < Duration::from_secs(1) {
            cap_dur = Duration::from_secs(1);
        }
        return cap_dur;
    }
    DEFAULT_SEED_INTENT_BUDGET
}

pub fn clamp_max_duration(deadline_unix: i64, own_budget: Duration) -> (Duration, bool) {
    if deadline_unix <= 0 {
        return (own_budget, false);
    }
    let now = SystemTime::now();
    let deadline = UNIX_EPOCH + Duration::from_secs(deadline_unix as u64);
    let remaining = deadline
        .duration_since(now)
        .unwrap_or(Duration::ZERO)
        .max(Duration::from_secs(1));
    let clamped = own_budget.is_zero() || remaining <= own_budget;
    let eff = if !own_budget.is_zero() && own_budget < remaining {
        own_budget
    } else {
        remaining
    };
    (eff, clamped)
}

pub fn planner_time_budget_block_now(tc: TaskClock) -> String {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs() as i64;
    planner_time_budget_block(tc, now_secs)
}

pub fn planner_time_budget_block(tc: TaskClock, now_unix: i64) -> String {
    if tc.deadline_unix <= 0 {
        return String::new();
    }
    let mut rem = tc.deadline_unix - now_unix;
    if rem < 0 {
        rem = 0;
    }
    if tc.budget_seconds > 0 && rem * 4 < tc.budget_seconds {
        return format!(
            "\n\n[Task time budget]: remaining_seconds={} (budget_seconds={}; below 25% of budget — focus mode: dispatch focused exploitation/verification intents only, NOT broad exploration seeds).",
            rem, tc.budget_seconds
        );
    }
    if tc.budget_seconds > 0 {
        return format!(
            "\n\n[Task time budget]: remaining_seconds={} (budget_seconds={}).",
            rem, tc.budget_seconds
        );
    }
    format!("\n\n[Task time budget]: remaining_seconds={}.", rem)
}
