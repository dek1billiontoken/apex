use std::fmt;

use crate::ctx::AgentContext;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AbortCause {
    pub code: String,
    pub short: String,
    pub text: String,
}

impl fmt::Display for AbortCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for AbortCause {}

fn cause(code: &str, short: &str, text: &str) -> AbortCause {
    AbortCause {
        code: code.to_string(),
        short: short.to_string(),
        text: text.to_string(),
    }
}

pub fn cause_formatted(code: &str, short: &str, text: String) -> AbortCause {
    AbortCause {
        code: code.to_string(),
        short: short.to_string(),
        text,
    }
}

pub fn abort_paused_by_user() -> AbortCause {
    cause(
        "paused_by_user",
        "The user paused the task",
        "The user paused the task via the task control API (POST /api/tasks/{id}/control, action=pause). This Planner/Worker run was actively cancelled; running intents return to frontier(open) and are re-claimed and executed from scratch after the task resumes",
    )
}

pub fn abort_paused_by_orchestrator() -> AbortCause {
    cause(
        "paused_by_orchestrator",
        "The orchestrating agent paused the task",
        "The orchestrating agent called the pause_task tool to pause this task. This Planner/Worker run was actively cancelled; running intents return to frontier(open) and are executed again after resuming",
    )
}

pub fn abort_sandbox_unavailable() -> AbortCause {
    cause(
        "sandbox_unavailable",
        "The sandbox runner is unavailable",
        "The required sandbox runner or Docker backend is unavailable. The task was paused without local execution fallback; running intents return to frontier(open) and can run again after the operator resumes the task",
    )
}

pub fn abort_task_deleted() -> AbortCause {
    cause(
        "task_deleted",
        "The task was deleted",
        "The task is being deleted (DELETE /api/tasks/{id}); the deletion barrier has cancelled the task's running Planner, Worker, and main agent; this run's results will not be used",
    )
}

pub fn abort_paused_on_reload() -> AbortCause {
    cause(
        "paused_on_reload",
        "Restored the paused state on startup",
        "On startup the backend restored the task pause from the state persisted in the database. This run was cancelled; normally no agent is running during the restore phase",
    )
}

pub fn abort_goal_met() -> AbortCause {
    cause(
        "goal_met",
        "The planner judged the task goals met",
        "The planner judged the task goals met and set the task to done, then cancelled the Workers still running; these intents are marked stopped, not failed",
    )
}

pub fn abort_settle_drain_timeout() -> AbortCause {
    cause(
        "settle_drain_timeout",
        "Task timeout wrap-up wait expired",
        "After the task hit timeout it waited for running Workers to wrap up gracefully, but the 90-second drain grace was still not enough, so a hard cancel was performed; intents are marked exhausted, and facts and assets already written during wrap-up are kept",
    )
}

pub fn abort_killed_by_planner() -> AbortCause {
    cause(
        "killed_by_planner",
        "The planner terminated this intent",
        "The planner actively terminated this intent via kill_work, usually meaning the direction went off track or is no longer worth pursuing; the intent is marked stopped and is not automatically re-claimed",
    )
}

pub fn abort_work_paused_by_user() -> AbortCause {
    cause(
        "work_paused_by_user",
        "The user paused this Worker intent",
        "The user paused a running Worker. This call was cancelled and the intent turned paused; all recorded intents, facts, vulnerabilities, and activity records are kept, and execution restarts from scratch after resuming",
    )
}

pub fn abort_work_cancelled_by_user() -> AbortCause {
    cause(
        "work_cancelled_by_user",
        "The user deleted this Worker intent",
        "The user deleted a running Worker. This call was cancelled; after the Worker exits the write area, the server handles the intent per the user-chosen deletion mode — soft delete only marks it deleted and keeps all outputs, hard delete cascades to remove the intent and the downstream nodes supported only by it",
    )
}

pub fn abort_work_claim_lost() -> AbortCause {
    cause(
        "work_claim_lost",
        "Another Worker took this intent over",
        "This Worker's claim on the intent expired (no heartbeat reached the database within the claim TTL) and another Worker took the intent over, so its heartbeat was rejected. This run was cancelled and its result is discarded; the intent now belongs to the new claimer",
    )
}

pub fn abort_work_finished() -> AbortCause {
    cause(
        "work_finished",
        "Worker finished normally, context freed",
        "The Worker finished normally, and the engine released its context resources in detachWork. This is not an interruption; if it appears in an interruption message, the cancel and finish events raced",
    )
}

pub fn abort_operator_handoff() -> AbortCause {
    cause(
        "operator_handoff",
        "Intent paused for operator input",
        "The intent paused and handed off to the operator; waiting for the operator's reply to resume",
    )
}

pub fn abort_paused_race_guard() -> AbortCause {
    cause(
        "paused_race_guard",
        "Refused a new run while task is paused",
        "While the task is paused, the engine refuses to issue a new execution context, preventing a race between claim and pause from letting a Worker keep starting; already-claimed intents return to frontier",
    )
}

pub fn abort_chat_stopped_by_user() -> AbortCause {
    cause(
        "chat_stopped_by_user",
        "The user stopped this conversation turn",
        "The user clicked stop, actively aborting this main agent or conversation agent run. Activity records already produced are kept, and you can continue sending the next message",
    )
}

pub fn abort_chat_paused_with_task() -> AbortCause {
    cause(
        "chat_paused_with_task",
        "Task pause aborted the main agent chat",
        "When the user paused the task, the running main agent conversation was cancelled along with it. Activity records already produced are kept; this turn's messages are not automatically replayed after the task resumes",
    )
}

pub fn abort_chat_turn_finished() -> AbortCause {
    cause(
        "chat_turn_finished",
        "Turn finished normally; context released",
        "This conversation turn finished normally, and the server is releasing that turn's context resources. This is not an interruption; if it appears in an interruption message, the cancel and finish events raced",
    )
}

pub fn abort_shutdown() -> AbortCause {
    cause(
        "shutdown",
        "The backend process is shutting down",
        "The backend process received SIGINT or SIGTERM and is restarting, updating, or shutting down. All running agents are cancelled; after restart, leftover running intents are reset to open and executed again",
    )
}

pub fn abort_run_hard_timeout() -> AbortCause {
    cause(
        "run_hard_timeout",
        "The per-run hard timeout backstop fired",
        "A single run exceeded the soft wall-clock budget plus the extra grace, meaning a model request or a tool did not return for a long time, so normal turn-boundary wrap-up could not run. Focus on the last unreturned tool call before the interruption",
    )
}

const ABORT_CAUSE_KEY: &str = "apex.agent.abort_cause";

pub fn with_abort_cause(ctx: &AgentContext, cause: AbortCause) -> AgentContext {
    ctx.with_value(ABORT_CAUSE_KEY, cause)
}

pub fn abort_reason(ctx: &AgentContext) -> Option<(String, String, String)> {
    if let Some(ac) = ctx.get_value::<AbortCause>(ABORT_CAUSE_KEY) {
        return Some((ac.code.clone(), ac.short.clone(), ac.text.clone()));
    }
    if ctx.is_cancelled() {
        return Some((
            "canceled_no_cause".to_string(),
            "The canceller did not attach a named reason".to_string(),
            "The upstream context was cancelled, but the canceller did not attach a named reason; please register the reason in cancelcause.rs and wire it into that cancellation point".to_string(),
        ));
    }
    None
}
