use apex_support::db::ExplorationStore;
use crate::ctx::AgentContext;

const RUN_INFO_KEY: &str = "apex.agent.run_info";
const SOURCE_TASKS_KEY: &str = "apex.agent.source_tasks";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunInfo {
    pub task_id: i64,
    pub exploration_id: i64,
    pub intent_id: i64,
    pub session_id: String,
}

pub fn exploration_id(ts: Option<&ExplorationStore>) -> i64 {
    ts.map(|s| s.id()).unwrap_or(0)
}

pub fn with_run_info(ctx: &AgentContext, ri: RunInfo) -> AgentContext {
    ctx.with_value(RUN_INFO_KEY, ri)
}

pub fn run_info_from(ctx: &AgentContext) -> RunInfo {
    ctx.get_value::<RunInfo>(RUN_INFO_KEY).unwrap_or_default()
}

pub fn source_tasks_from(ctx: &AgentContext) -> Vec<i64> {
    ctx.get_value::<Vec<i64>>(SOURCE_TASKS_KEY)
        .unwrap_or_default()
}

pub fn with_source_tasks(ctx: &AgentContext, ids: &[i64]) -> AgentContext {
    if ids.is_empty() {
        return ctx.clone();
    }
    ctx.with_value(SOURCE_TASKS_KEY, ids.to_vec())
}
