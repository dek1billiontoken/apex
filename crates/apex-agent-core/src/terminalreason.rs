use std::fmt::Write;
use std::time::{Duration, Instant};

use apex_support::harness::{Terminal, TerminalReason};
use crate::ctx::AgentContext;

use crate::cancelcause::abort_reason;
use crate::first_line;
use crate::providerstop::{is_refusal_stop, last_stop_reason};

#[derive(Debug, Clone)]
pub struct RunTrace {
    pub started_at: Option<Instant>,
    pub id: String,
    pub name: String,
    pub input: String,
    pub at: Option<Instant>,
    pub pending: bool,
}

impl Default for RunTrace {
    fn default() -> Self {
        Self {
            started_at: None,
            id: String::new(),
            name: String::new(),
            input: String::new(),
            at: None,
            pending: false,
        }
    }
}

impl RunTrace {
    pub fn start(&mut self, id: &str, name: &str, input: &str) {
        self.id = id.to_string();
        self.name = name.to_string();
        self.input = input.to_string();
        self.at = Some(Instant::now());
        self.pending = true;
    }

    pub fn done(&mut self, id: &str) {
        if id == self.id {
            self.pending = false;
        }
    }
}

pub const REFUSAL_HINT: &str = "the provider's safety system declined this request, so the model produced no output; the intent was not completed, and resending the same request unchanged is expected to be refused again. With LLM Recording on, the raw response carries the provider's stop details";

pub fn terminal_reason_label(reason: &TerminalReason) -> String {
    if reason.is_empty() {
        "context_canceled".to_string()
    } else {
        reason.as_str().to_string()
    }
}

pub fn terminal_reason_hint(reason: &TerminalReason) -> &'static str {
    match reason {
        TerminalReason::Completed => "the model ended this turn normally but left no text summary; facts and assets are as recorded by this turn's tool calls",
        TerminalReason::MaxTurns => "reached the turn cap (MaxTurns): the SDK ran the wrap-up and wrote back facts and assets; the intent is marked exhausted so the planner can continue in a different direction, rather than being treated as failed",
        TerminalReason::Timeout => "reached this run's wall-clock budget (MaxDuration): at the deadline the in-flight tool is interrupted and the run settles in place, writing back the identified facts and assets; the intent is marked exhausted",
        TerminalReason::ModelError => "the model or API call failed (network, auth, rate limiting, provider 5xx, etc.) and retries were exhausted, so the intent is marked blocked — a transport-layer failure means this intent was barely explored; check its execution (get_worker_trace) before deciding whether to redispatch or switch tactics",
        TerminalReason::BlockingLimit => "context length hit the hard cap and the request was intercepted before being sent; narrow the intent's granularity or compress tool output",
        TerminalReason::PromptTooLong => "the prompt was too long and context-compaction retries were exhausted; cannot continue",
        TerminalReason::ImageError => "the current model does not support this turn's multimodal content; switch to a vision-capable model or avoid returning images from tools",
        TerminalReason::StopHookPrevented => "a Stop hook prevented this turn from ending and the run could not continue afterwards; check whether the task's Guard rules are too strict",
        TerminalReason::HookStopped => "a tool or hook actively stopped execution, e.g. an out-of-scope target or a banned command; check the interception note on the last tool_result",
        TerminalReason::AbortedStreaming => "the run was cancelled while the model was streaming its output",
        TerminalReason::AbortedTools => "the run was cancelled during tool execution",
        TerminalReason::Empty => "the run's context was cancelled, but no Terminal event was produced underneath",
        TerminalReason::Other(_) => "unknown terminal state; harness may have added a TerminalReason — please add it to reasonHint",
    }
}

pub fn round_dur(d: Duration) -> String {
    if d < Duration::from_secs(60) {
        let ms = (d.as_millis() + 50) / 100 * 100;
        if ms % 1000 == 0 {
            format!("{}s", ms / 1000)
        } else {
            format!("{:.1}s", (ms as f64) / 1000.0)
        }
    } else if d < Duration::from_secs(3600) {
        let secs = d.as_secs();
        let m = secs / 60;
        let s = secs % 60;
        format!("{}m{}s", m, s)
    } else {
        let mins = d.as_secs() / 60;
        let h = mins / 60;
        let m = mins % 60;
        format!("{}h{}m0s", h, m)
    }
}

pub fn progress_suffix(term: &Terminal, tr: &RunTrace) -> String {
    let mut parts = Vec::new();
    if term.turns > 0 {
        parts.push(format!("{} turns", term.turns));
    }
    if let Some(started_at) = tr.started_at {
        parts.push(round_dur(started_at.elapsed()));
    }
    if parts.is_empty() {
        String::new()
    } else {
        format!(", ran for {}", parts.join(" / "))
    }
}

pub fn terminal_text(ctx: &AgentContext, term: &Terminal, tr: &RunTrace) -> (String, String) {
    let reason = &term.reason;
    let mut aborted = matches!(
        reason,
        TerminalReason::AbortedStreaming | TerminalReason::AbortedTools
    );
    if reason.is_empty() && ctx.is_cancelled() {
        aborted = true;
    }
    let stop = last_stop_reason(ctx);
    let refused = *reason == TerminalReason::Completed && is_refusal_stop(&stop);

    let sum = if aborted {
        let (code, short) = match abort_reason(ctx) {
            Some((c, s, _)) => (c, s),
            None => (
                String::new(),
                "cancellation reason unavailable".to_string(),
            ),
        };
        let stage = match reason {
            TerminalReason::AbortedStreaming => "the model output stage",
            TerminalReason::AbortedTools => "the tool execution stage",
            _ => "mid-execution",
        };
        if code == "operator_handoff" {
            format!(
                "(paused for operator input: {}; waiting for operator reply)",
                short
            )
        } else {
            format!(
                "(run interrupted: {}; stopped during {}{}, unfinished)",
                short,
                stage,
                progress_suffix(term, tr)
            )
        }
    } else if matches!(reason, TerminalReason::MaxTurns | TerminalReason::Timeout) {
        format!(
            "(run budget cap reached ({}); wrap-up wrote back facts{}; no text summary this run)",
            reason.as_str(),
            progress_suffix(term, tr)
        )
    } else if refused {
        format!(
            "(no text summary; provider refusal (stop_reason {}): {})",
            stop,
            first_line(REFUSAL_HINT, 80)
        )
    } else {
        let hint = terminal_reason_hint(reason);
        format!(
            "(no text summary; terminal state {}: {})",
            terminal_reason_label(reason),
            first_line(hint, 80)
        )
    };

    let mut b = String::new();
    b.push_str(&sum);
    b.push_str("\n\n");
    let display_reason = terminal_reason_label(reason);
    if refused {
        let _ = writeln!(
            b,
            "- **Terminal state**: `{}`, but the last model call ended with stop_reason `{}` - {}",
            display_reason, stop, REFUSAL_HINT
        );
    } else {
        let _ = writeln!(
            b,
            "- **Terminal state**: `{}` - {}",
            display_reason,
            terminal_reason_hint(reason)
        );
    }
    if aborted {
        if let Some((code, _, why)) = abort_reason(ctx) {
            let _ = writeln!(b, "- **Interruption cause** (`{}`): {}", code, why);
        } else {
            b.push_str("- **Interruption cause**: unavailable; the cancelling side may not have attached a named cause\n");
        }
    }
    if let Some(err) = &term.err {
        let _ = writeln!(b, "- **Underlying error**: `{}`", err);
    }
    if aborted && !term.text.trim().is_empty() {
        b.push_str("- **Partial output generated before cancellation**:\n\n");
        b.push_str(&term.text);
        b.push_str("\n\n");
    }
    if term.turns > 0 {
        let _ = writeln!(b, "- **Executed**: {} model turns", term.turns);
    }
    if let Some(started_at) = tr.started_at {
        let _ = writeln!(b, "- **Run duration**: {}", round_dur(started_at.elapsed()));
    }
    let u = &term.usage;
    if u.input_tokens + u.output_tokens + u.cache_read_input_tokens + u.cache_creation_input_tokens > 0 {
        let _ = writeln!(
            b,
            "- **Total tokens**: input {} / output {} / cache read {} / cache write {}",
            u.input_tokens, u.output_tokens, u.cache_read_input_tokens, u.cache_creation_input_tokens
        );
    }
    if tr.name.is_empty() {
        b.push_str("- **Tool calls**: the run ended before any tool call was made\n");
    } else if tr.pending {
        let elapsed = tr
            .at
            .map(|at| round_dur(at.elapsed()))
            .unwrap_or_else(|| "0s".to_string());
        let _ = writeln!(
            b,
            "- **Tool in flight at interruption**: `{}` (ran for {}, **no result returned**)\n\n  ```json\n  {}\n  ```",
            tr.name,
            elapsed,
            first_line(&tr.input, 300)
        );
    } else {
        let _ = writeln!(
            b,
            "- **Last tool before interruption**: `{}` (returned normally)",
            tr.name
        );
    }

    (sum, b)
}
