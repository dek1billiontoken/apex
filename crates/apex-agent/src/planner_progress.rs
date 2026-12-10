use std::fmt;
use std::sync::{Arc, Mutex};

use crate::core::{ApexExplorationStore, ApexPlanningSnapshot};

#[derive(Debug, Clone, Default)]
pub struct ApexPlanningWait {
    pub prerequisite_ids: Vec<i64>,
    pub reason: String,
}

#[derive(Debug, Default)]
pub struct ApexPlanningOutcome {
    inner: Mutex<Option<ApexPlanningWait>>,
}

impl ApexPlanningOutcome {
    pub fn set(&self, wait: ApexPlanningWait) {
        *self.inner.lock().unwrap() = Some(wait);
    }

    pub fn get(&self) -> Option<ApexPlanningWait> {
        self.inner.lock().unwrap().clone()
    }
}

#[derive(Debug, Clone)]
pub struct ApexPlanningNoProgressError {
    pub detail: String,
    pub retryable: bool,
}

impl fmt::Display for ApexPlanningNoProgressError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "planning made no dispatchable progress: {}", self.detail)
    }
}

impl std::error::Error for ApexPlanningNoProgressError {}

pub const PLANNING_ROUND_CONTRACT: &str = r#"
Large-graph planning contract:
- Open goals take precedence over recent met goals. Use list_goals pagination when open_goals_total exceeds the visible list.
- planning_continuations and list_planning_continuations search old checkpoints and blocker facts beyond recent windows. Read node_detail and validate current relevance before continuing; a candidate is not permission to repeat work.
- Round acceptance: when an unmet goal has no ready/running work, dispatch useful authorized non-duplicate work or call report_planning_wait with existing prerequisite IDs. A normal response alone is not progress. Never duplicate paused or scheduled work to satisfy a dispatch count.
- If all remaining steps depend on a real prerequisite, explain why no independent step is available. Waiting never proves completion. Do not mark an unmet goal done to end a round.
- Record incomplete work with checkpoint, and externally blocked work with evidence and revisit_condition. Budget exhaustion is incomplete work, not a negative result. The planner dispatches remaining execution through add_intent.
"#;

pub fn check_planning_progress(
    ts: &ApexExplorationStore,
    outcome: Option<&Arc<ApexPlanningOutcome>>,
    before: &ApexPlanningSnapshot,
    terminal_reason: &str,
    refused: bool,
    tool_errors: &[String],
    now_secs: u64,
) -> Result<(), ApexPlanningNoProgressError> {
    let after = match ts.planning_snapshot() {
        Ok(s) => s,
        Err(e) => {
            return Err(ApexPlanningNoProgressError {
                detail: e.to_string(),
                retryable: false,
            })
        }
    };
    if after.open_goals == 0 {
        return Ok(());
    }
    if after.ready > 0 || after.running > 0 || after.done > before.done {
        let _ = ts.save_planning_progress(
            &after,
            "active",
            "Verified runnable/running work or worker completion",
            None,
        );
        return Ok(());
    }
    let mut errs = tool_errors.to_vec();
    if let Some(o) = outcome {
        if let Some(w) = o.get() {
            match ts.validate_planning_wait(&w.prerequisite_ids, &w.reason, now_secs) {
                Ok(next) => {
                    let _ = ts.save_planning_progress(&after, "waiting", &w.reason, Some(next));
                    return Ok(());
                }
                Err(e) => {
                    errs.push(format!("waiting declaration became invalid: {}", e));
                }
            }
        }
    }
    let mut detail = format!(
        "open_goals={} ready={} running={}; terminal={}. No valid wait was registered. Use add_intent for a useful non-duplicate authorized step, or report_planning_wait with existing prerequisite IDs. Do not mark unmet goals complete.",
        after.open_goals, after.ready, after.running, terminal_reason
    );
    if !errs.is_empty() {
        detail.push_str(&format!(" Tool failures: {}", errs.join("; ")));
    }
    if refused {
        detail = format!(
            "provider refused the request; do not automatically retry. {}",
            detail
        );
    }
    let retryable = !refused && terminal_reason == "completed" && after.open_goals > 0;
    Err(ApexPlanningNoProgressError { detail, retryable })
}
