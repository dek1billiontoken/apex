//! Zero-dependency ANSI terminal dashboard state & frame renderer for `apex run --tui`.

use std::collections::VecDeque;

use crate::events::CliEvent;

const MAX_RECENT_LINES: usize = 12;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SeverityCounts {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
}

impl SeverityCounts {
    pub fn record(&mut self, severity: &str) {
        match severity.trim().to_ascii_lowercase().as_str() {
            "critical" => self.critical += 1,
            "high" => self.high += 1,
            "medium" | "moderate" => self.medium += 1,
            "low" => self.low += 1,
            _ => self.info += 1,
        }
    }

    pub fn total(&self) -> usize {
        self.critical + self.high + self.medium + self.low + self.info
    }
}

#[derive(Debug, Clone)]
pub struct TuiDashboard {
    pub task_id: Option<i64>,
    pub mode: String,
    pub state: String,
    pub scope: Vec<String>,
    pub severities: SeverityCounts,
    pub pending_intercepts: usize,
    pub tool_calls: u64,
    pub spent_microusd: i64,
    pub budget_microusd: i64,
    pub recent: VecDeque<String>,
}

impl Default for TuiDashboard {
    fn default() -> Self {
        Self {
            task_id: None,
            mode: "full".to_string(),
            state: "initializing".to_string(),
            scope: Vec::new(),
            severities: SeverityCounts::default(),
            pending_intercepts: 0,
            tool_calls: 0,
            spent_microusd: 0,
            budget_microusd: 0,
            recent: VecDeque::with_capacity(MAX_RECENT_LINES),
        }
    }
}

impl TuiDashboard {
    pub fn push_log(&mut self, line: String) {
        if self.recent.len() >= MAX_RECENT_LINES {
            self.recent.pop_front();
        }
        self.recent.push_back(line);
    }

    /// Updates the dashboard state from a normalized `CliEvent`.
    pub fn apply(&mut self, ev: &CliEvent) {
        match ev {
            CliEvent::SessionStarted {
                task_id,
                scope,
                mode,
                ..
            } => {
                self.task_id = Some(*task_id);
                self.scope = scope.clone();
                self.mode = mode.clone();
                self.state = "running".to_string();
                self.push_log(format!("session started: task #{task_id} ({mode})"));
            }
            CliEvent::Activity { agent, text, .. } => {
                let prefix = agent.as_deref().unwrap_or("agent");
                self.push_log(format!("[{prefix}] {text}"));
            }
            CliEvent::ToolCall {
                tool,
                args_preview,
                agent,
                ..
            } => {
                self.tool_calls += 1;
                let prefix = agent.as_deref().unwrap_or("worker");
                self.push_log(format!("[{prefix}] -> {tool}({args_preview})"));
            }
            CliEvent::ToolResult {
                tool,
                ok,
                summary,
                elapsed_ms,
                ..
            } => {
                let mark = if *ok { "OK" } else { "ERR" };
                let dur = elapsed_ms.map(|ms| format!(" {ms}ms")).unwrap_or_default();
                self.push_log(format!("[{mark}] {tool}{dur}: {summary}"));
            }
            CliEvent::Finding {
                severity, title, ..
            } => {
                self.severities.record(severity);
                self.push_log(format!(
                    "[FINDING:{}] {title}",
                    severity.to_ascii_uppercase()
                ));
            }
            CliEvent::InterceptPending {
                id,
                tool_name,
                risk_level,
                ..
            } => {
                self.pending_intercepts += 1;
                self.push_log(format!(
                    "[INTERCEPT #{id}] {tool_name} (risk={risk_level}) awaiting approval"
                ));
            }
            CliEvent::InterceptDecided {
                id,
                decision,
                reason,
                ..
            } => {
                self.pending_intercepts = self.pending_intercepts.saturating_sub(1);
                self.push_log(format!("[INTERCEPT #{id}] {decision}: {reason}"));
            }
            CliEvent::Status { state, detail, .. } => {
                self.state = state.clone();
                if let Some(d) = detail {
                    self.push_log(format!("[STATUS] {state}: {d}"));
                }
            }
            CliEvent::Error {
                message, retryable, ..
            } => {
                let tag = if *retryable { "RETRY" } else { "FATAL" };
                self.push_log(format!("[{tag}] {message}"));
            }
            CliEvent::Done {
                status,
                findings_count,
                highest_severity,
                exit_code,
                ..
            } => {
                self.state = status.clone();
                self.push_log(format!(
                    "[DONE] status={status} findings={findings_count} max={highest_severity} exit={exit_code}"
                ));
            }
        }
    }

    /// Renders a compact plain/ANSI dashboard frame suitable for terminal refresh or logs.
    pub fn render_frame(&self) -> String {
        let tid = self
            .task_id
            .map(|id| format!("#{id}"))
            .unwrap_or_else(|| "-".to_string());
        let budget_str = if self.budget_microusd > 0 {
            let pct = ((self.spent_microusd.max(0) as u128) * 100
                / (self.budget_microusd as u128))
                .min(100);
            format!(
                "${:.4}/${:.4} ({pct}%)",
                (self.spent_microusd as f64) / 1_000_000.0,
                (self.budget_microusd as f64) / 1_000_000.0
            )
        } else {
            format!("${:.4} (unlimited)", (self.spent_microusd as f64) / 1_000_000.0)
        };

        let mut out = String::new();
        out.push_str(&format!(
            "APEX TUI | Task {tid} | Mode: {} | State: {} | Tools: {} | Pending: {}\n",
            self.mode, self.state, self.tool_calls, self.pending_intercepts
        ));
        out.push_str(&format!(
            "Findings ({}) | CRIT:{} HIGH:{} MED:{} LOW:{} INFO:{} | Cost: {budget_str}\n",
            self.severities.total(),
            self.severities.critical,
            self.severities.high,
            self.severities.medium,
            self.severities.low,
            self.severities.info,
        ));
        if !self.scope.is_empty() {
            out.push_str(&format!("Scope: {}\n", self.scope.join(", ")));
        }
        for line in &self.recent {
            out.push_str("  ");
            out.push_str(line);
            out.push('\n');
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tui_dashboard_tracks_events_severities_and_budget() {
        let mut dash = TuiDashboard::default();
        dash.budget_microusd = 2_000_000;
        dash.spent_microusd = 500_000;

        dash.apply(&CliEvent::SessionStarted {
            task_id: 12,
            scope: vec!["https://target.example".to_string()],
            mode: "lite".to_string(),
            ts: "2026-12-20T05:00:00Z".to_string(),
        });
        dash.apply(&CliEvent::Finding {
            id: 1,
            severity: "high".to_string(),
            title: "Cookie SQLi".to_string(),
            asset: Some("/api/cookie-lookup".to_string()),
            cvss: Some(8.6),
            ts: "2026-12-20T05:00:05Z".to_string(),
        });
        dash.apply(&CliEvent::InterceptPending {
            id: 9,
            task_id: 12,
            tool_name: "bash".to_string(),
            risk_level: "high".to_string(),
            risk_score: 0.9,
            ts: "2026-12-20T05:00:06Z".to_string(),
        });
        dash.apply(&CliEvent::InterceptDecided {
            id: 9,
            decision: "allow".to_string(),
            reason: "operator approved".to_string(),
            ts: "2026-12-20T05:00:09Z".to_string(),
        });

        assert_eq!(dash.task_id, Some(12));
        assert_eq!(dash.severities.high, 1);
        assert_eq!(dash.pending_intercepts, 0);

        let frame = dash.render_frame();
        assert!(frame.contains("Task #12"));
        assert!(frame.contains("HIGH:1"));
        assert!(frame.contains("$0.5000/$2.0000 (25%)"));
        assert!(frame.contains("Cookie SQLi"));
    }
}
