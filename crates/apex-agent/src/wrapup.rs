use std::collections::HashMap;
use std::sync::{Arc, OnceLock, RwLock};

use apex_support::harness::TerminalReason;

pub type WrapupPromptHook = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;
pub type WrapupTurnsHook = Arc<dyn Fn(&str) -> Option<i32> + Send + Sync>;

static WRAPUP_OVERRIDE: OnceLock<RwLock<Option<WrapupPromptHook>>> = OnceLock::new();
static WRAPUP_MAX_TURNS_OVERRIDE: OnceLock<RwLock<Option<WrapupTurnsHook>>> = OnceLock::new();
static WRAPUP_TASK_TIMEOUT_OVERRIDE: OnceLock<RwLock<Option<WrapupPromptHook>>> = OnceLock::new();
static WRAPUP_TASK_TIMEOUT_TURNS_OVERRIDE: OnceLock<RwLock<Option<WrapupTurnsHook>>> =
    OnceLock::new();

fn lock_of<T>(cell: &OnceLock<RwLock<Option<T>>>) -> &RwLock<Option<T>> {
    cell.get_or_init(|| RwLock::new(None))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settlement {
    pub prompt: String,
    pub disabled_tools: Vec<String>,
    pub max_turns: i32,
    pub prompt_by_reason: HashMap<TerminalReason, String>,
}

pub fn set_wrapup_override(f: Option<WrapupPromptHook>) {
    *lock_of(&WRAPUP_OVERRIDE).write().unwrap() = f;
}

pub fn wrapup_override() -> Option<WrapupPromptHook> {
    lock_of(&WRAPUP_OVERRIDE).read().unwrap().clone()
}

pub fn set_wrapup_max_turns_override(f: Option<WrapupTurnsHook>) {
    *lock_of(&WRAPUP_MAX_TURNS_OVERRIDE).write().unwrap() = f;
}

pub fn wrapup_max_turns_override() -> Option<WrapupTurnsHook> {
    lock_of(&WRAPUP_MAX_TURNS_OVERRIDE).read().unwrap().clone()
}

pub fn set_wrapup_task_timeout_override(f: Option<WrapupPromptHook>) {
    *lock_of(&WRAPUP_TASK_TIMEOUT_OVERRIDE).write().unwrap() = f;
}

pub fn wrapup_task_timeout_override() -> Option<WrapupPromptHook> {
    lock_of(&WRAPUP_TASK_TIMEOUT_OVERRIDE)
        .read()
        .unwrap()
        .clone()
}

pub fn set_wrapup_task_timeout_turns_override(f: Option<WrapupTurnsHook>) {
    *lock_of(&WRAPUP_TASK_TIMEOUT_TURNS_OVERRIDE)
        .write()
        .unwrap() = f;
}

pub fn wrapup_task_timeout_turns_override() -> Option<WrapupTurnsHook> {
    lock_of(&WRAPUP_TASK_TIMEOUT_TURNS_OVERRIDE)
        .read()
        .unwrap()
        .clone()
}

pub const GENERIC_WRAPUP_TURNS: i32 = 10;

pub const SETTLE_WRAP_UP_PROMPT: &str = "Your turn budget is about to run out and this intent is about to end. Do not start any new commands/probes. First write back [ALL] content you've identified but not yet persisted — new assets with insert_assets, exploration conclusions/facts with record_fact, confirmed findings with report_finding — then **in a single standalone sentence of plain text** summarize your key conclusions on this intent.";

pub const PLANNER_WRAP_UP_DEFAULT: &str = "Your turn budget for THIS planning round is about to run out — note that only [this round] ends; the system will wake you again as the situation changes to keep planning, the task is not terminated, and you don't need to converge the whole plan here. Land the conclusions this round has already figured out — don't let this round go to waste — but [don't force intents just for the wrap-up] (0 intents this round is still a perfectly normal outcome): (1) if you've identified exploration directions [due for dispatch now], submit them with one add_intent batch call (don't sit on ones you've figured out); (2) for goals proven met by some finding/fact, call prove_goal to mark met (don't miss any); (3) if you've identified a serial exploit chain needing steps, record it with TodoWrite so you can continue dispatching at the next wake. Finish the round directly when done; no summary text needed.";

pub const MAIN_AGENT_WRAP_UP_DEFAULT: &str = "Your turn budget is about to run out and this interaction is about to end. Do not start any new exploration/operation. Please summarize for the user **in a single standalone sentence of plain text**: current progress, key conclusions, and the suggested next step.";

pub const GENERIC_WRAP_UP_DEFAULT: &str = "You are about to be terminated because your budget is exhausted. First write back completed-but-unpersisted results, then summarize **in a single standalone sentence of plain text** what you did and which key conclusions you reached (this sentence is shown as this run's result).";

pub const WORKER_TASK_TIMEOUT_DEFAULT: &str = "**The entire task has reached its timeout limit and is about to end** (not your run's budget — the whole engagement is out of time). This is the last chance: (1) write back [ALL] content you've identified but not yet persisted — new assets with insert_assets, exploration conclusions/facts with record_fact, confirmed findings with report_finding; (2) do not start any new commands/probes; (3) **finally, in a single standalone sentence of plain text** summarize your key conclusions on this intent.";

pub const PLANNER_TASK_TIMEOUT_DEFAULT: &str = "**The entire task has reached its timeout limit and is about to end** (not this round — the whole task terminates). Based on the current [full] set of facts and findings, make the final goal judgment: for goals proven met by evidence, call prove_goal to mark met (don't miss any). **Do not generate any new intents** (any intent dispatched now won't be executed). Conclude once judged; no summary text needed.";

pub fn wrapup_default(agent_key: &str) -> &'static str {
    match agent_key {
        "worker" => SETTLE_WRAP_UP_PROMPT,
        "planner" => PLANNER_WRAP_UP_DEFAULT,
        "mainagent" => MAIN_AGENT_WRAP_UP_DEFAULT,
        _ => GENERIC_WRAP_UP_DEFAULT,
    }
}

pub fn wrapup_turns_default(agent_key: &str) -> i32 {
    match agent_key {
        "worker" | "planner" | "mainagent" => 10,
        _ => GENERIC_WRAPUP_TURNS,
    }
}

pub fn resolve_wrapup(agent_key: &str) -> String {
    if let Some(hook) = wrapup_override() {
        if let Some(t) = hook(agent_key) {
            if !t.trim().is_empty() {
                return t;
            }
        }
    }
    wrapup_default(agent_key).to_string()
}

pub fn resolve_wrapup_turns(agent_key: &str) -> i32 {
    if let Some(hook) = wrapup_max_turns_override() {
        if let Some(v) = hook(agent_key) {
            if v > 0 {
                return v;
            }
        }
    }
    wrapup_turns_default(agent_key)
}

pub fn wrapup_settlement(agent_key: &str, disabled_tools: Vec<String>) -> Settlement {
    Settlement {
        prompt: resolve_wrapup(agent_key),
        disabled_tools,
        max_turns: resolve_wrapup_turns(agent_key),
        prompt_by_reason: HashMap::new(),
    }
}

pub fn task_timeout_wrapup_default(agent_key: &str) -> &'static str {
    match agent_key {
        "worker" => WORKER_TASK_TIMEOUT_DEFAULT,
        "planner" => PLANNER_TASK_TIMEOUT_DEFAULT,
        _ => "",
    }
}

pub fn resolve_task_timeout_wrapup(agent_key: &str) -> String {
    if let Some(hook) = wrapup_task_timeout_override() {
        if let Some(t) = hook(agent_key) {
            if !t.trim().is_empty() {
                return t;
            }
        }
    }
    task_timeout_wrapup_default(agent_key).to_string()
}

pub fn resolve_task_timeout_turns(agent_key: &str) -> i32 {
    if let Some(hook) = wrapup_task_timeout_turns_override() {
        if let Some(v) = hook(agent_key) {
            if v > 0 {
                return v;
            }
        }
    }
    resolve_wrapup_turns(agent_key)
}

pub fn wrapup_settlement_for_task(
    agent_key: &str,
    disabled_tools: Vec<String>,
    clamped: bool,
) -> Settlement {
    let per_run = resolve_wrapup(agent_key);
    let mut st = Settlement {
        prompt: per_run.clone(),
        disabled_tools,
        max_turns: resolve_wrapup_turns(agent_key),
        prompt_by_reason: HashMap::new(),
    };
    if clamped {
        let tt = resolve_task_timeout_wrapup(agent_key);
        if !tt.is_empty() {
            st.prompt_by_reason.insert(TerminalReason::Timeout, tt);
            st.prompt_by_reason.insert(TerminalReason::MaxTurns, per_run);
            st.max_turns = resolve_task_timeout_turns(agent_key);
        }
    }
    st
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wrapup_defaults_and_clamped_settlement() {
        assert_eq!(wrapup_turns_default("worker"), 10);
        assert_eq!(wrapup_turns_default("custom"), GENERIC_WRAPUP_TURNS);
        assert!(wrapup_default("planner").contains("add_intent"));
        assert!(task_timeout_wrapup_default("mainagent").is_empty());

        let unclamped = wrapup_settlement_for_task("worker", vec!["exec".into()], false);
        assert!(unclamped.prompt_by_reason.is_empty());
        assert_eq!(unclamped.max_turns, 10);

        let clamped = wrapup_settlement_for_task("worker", vec!["exec".into()], true);
        assert_eq!(
            clamped.prompt_by_reason.get(&TerminalReason::Timeout).map(String::as_str),
            Some(WORKER_TASK_TIMEOUT_DEFAULT)
        );
        assert_eq!(
            clamped.prompt_by_reason.get(&TerminalReason::MaxTurns).map(String::as_str),
            Some(SETTLE_WRAP_UP_PROMPT)
        );
    }
}
