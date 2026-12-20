//! Normalized JSONL event schema, SSE frame decoder, and headless renderer
//! for `apex run` and `apex tui`.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Machine-readable event emitted as one UTF-8 JSON line per event (`--json-events`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CliEvent {
    SessionStarted {
        task_id: i64,
        scope: Vec<String>,
        mode: String,
        ts: String,
    },
    Activity {
        seq: i64,
        task_id: i64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        text: String,
        #[serde(default)]
        data: Value,
        ts: String,
    },
    ToolCall {
        seq: i64,
        tool: String,
        args_preview: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        agent: Option<String>,
        ts: String,
    },
    ToolResult {
        seq: i64,
        tool: String,
        ok: bool,
        summary: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        elapsed_ms: Option<u64>,
        ts: String,
    },
    Finding {
        id: i64,
        severity: String,
        title: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        asset: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cvss: Option<f64>,
        ts: String,
    },
    InterceptPending {
        id: i64,
        task_id: i64,
        tool_name: String,
        risk_level: String,
        risk_score: f64,
        ts: String,
    },
    InterceptDecided {
        id: i64,
        decision: String,
        reason: String,
        ts: String,
    },
    Status {
        task_id: i64,
        state: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        ts: String,
    },
    Error {
        message: String,
        retryable: bool,
        ts: String,
    },
    Done {
        task_id: i64,
        status: String,
        findings_count: usize,
        highest_severity: String,
        exit_code: u8,
        ts: String,
    },
}

impl CliEvent {
    /// Serializes as a single-line JSON string (without trailing newline).
    pub fn to_jsonl(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SseFrame {
    pub event: Option<String>,
    pub id: Option<String>,
    pub data: String,
}

/// Incremental Server-Sent Events (SSE) decoder for `/api/exploration/activity/stream`.
#[derive(Debug, Default)]
pub struct SseDecoder {
    buf: String,
    cur_event: Option<String>,
    cur_id: Option<String>,
    cur_data: Vec<String>,
}

impl SseDecoder {
    pub fn push(&mut self, chunk: &str) -> Vec<SseFrame> {
        self.buf.push_str(chunk);
        let mut frames = Vec::new();
        while let Some(pos) = self.buf.find('\n') {
            let mut line = self.buf[..pos].to_string();
            self.buf.drain(..=pos);
            if line.ends_with('\r') {
                line.pop();
            }
            if line.is_empty() {
                if !self.cur_data.is_empty() || self.cur_event.is_some() {
                    frames.push(SseFrame {
                        event: self.cur_event.take(),
                        id: self.cur_id.take(),
                        data: self.cur_data.join("\n"),
                    });
                    self.cur_data.clear();
                }
                continue;
            }
            if line.starts_with(':') {
                // Keepalive comment; ignore.
                continue;
            }
            if let Some(rest) = line.strip_prefix("event:") {
                self.cur_event = Some(rest.trim_start().to_string());
            } else if let Some(rest) = line.strip_prefix("id:") {
                self.cur_id = Some(rest.trim_start().to_string());
            } else if let Some(rest) = line.strip_prefix("data:") {
                self.cur_data.push(rest.trim_start().to_string());
            }
        }
        frames
    }
}

/// Renders `CliEvent` values either as strict JSONL or compact human-readable lines.
#[derive(Debug, Clone, Copy)]
pub struct HeadlessRenderer {
    pub json_events: bool,
    pub quiet: bool,
}

impl HeadlessRenderer {
    pub fn format_line(&self, ev: &CliEvent) -> Option<String> {
        if self.json_events {
            return ev.to_jsonl().ok();
        }
        if self.quiet && !matches!(ev, CliEvent::Done { .. } | CliEvent::Error { .. }) {
            return None;
        }
        let line = match ev {
            CliEvent::SessionStarted { task_id, mode, .. } => {
                format!("[apex] session task={task_id} mode={mode}")
            }
            CliEvent::Activity { text, .. } => format!("• {text}"),
            CliEvent::ToolCall { tool, args_preview, .. } => format!("⚙ {tool} {args_preview}"),
            CliEvent::ToolResult { tool, ok, summary, .. } => {
                let mark = if *ok { "✓" } else { "✗" };
                format!("{mark} {tool}: {summary}")
            }
            CliEvent::Finding { id, severity, title, .. } => {
                format!("★ FINDING #{id} [{}] {title}", severity.to_uppercase())
            }
            CliEvent::InterceptPending { id, tool_name, risk_level, .. } => {
                format!("! INTERCEPT #{id} [{}] {tool_name}", risk_level.to_uppercase())
            }
            CliEvent::InterceptDecided { id, decision, reason, .. } => {
                format!("• INTERCEPT #{id} -> {decision} ({reason})")
            }
            CliEvent::Status { task_id, state, .. } => format!("[task {task_id}] {state}"),
            CliEvent::Error { message, .. } => format!("! ERROR: {message}"),
            CliEvent::Done {
                task_id,
                status,
                findings_count,
                highest_severity,
                ..
            } => format!(
                "[done] task={task_id} status={status} findings={findings_count} max={highest_severity}"
            ),
        };
        Some(line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sse_decoder_handles_multiline_keepalive_and_split_chunks() {
        let mut dec = SseDecoder::default();
        assert!(dec.push(": keepalive\n\nevent: activity\nid: 7\ndata: {\"a\":1").is_empty());
        let frames = dec.push("}\ndata: line2\n\n");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].event.as_deref(), Some("activity"));
        assert_eq!(frames[0].id.as_deref(), Some("7"));
        assert_eq!(frames[0].data, "{\"a\":1}\nline2");
    }

    #[test]
    fn jsonl_roundtrip_and_quiet_filtering() {
        let ev = CliEvent::Finding {
            id: 9,
            severity: "high".to_string(),
            title: "IDOR on /api/users".to_string(),
            asset: Some("https://lab.local".to_string()),
            cvss: Some(8.1),
            ts: "2026-12-20T03:00:00Z".to_string(),
        };
        let line = HeadlessRenderer {
            json_events: true,
            quiet: true,
        }
        .format_line(&ev)
        .expect("json_events overrides quiet");
        assert!(!line.contains('\n'));
        let parsed: CliEvent = serde_json::from_str(&line).unwrap();
        assert_eq!(parsed, ev);

        let quiet_text = HeadlessRenderer {
            json_events: false,
            quiet: true,
        }
        .format_line(&ev);
        assert!(quiet_text.is_none());
    }
}
