use std::collections::HashMap;
use std::time::Instant;

use apex_support::harness::{Terminal, TerminalReason};
use apex_support::llm::{BlockType, ContentBlock, Message, Role, Usage};
use futures::stream::{Stream, StreamExt};

use crate::cancelcause::abort_reason;
use crate::ctx::AgentContext;
use crate::terminalreason::{terminal_text, RunTrace};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Activity {
    pub kind: String,
    pub tool: String,
    pub tool_use_id: String,
    pub is_error: bool,
    pub summary: String,
    pub detail: String,
    pub input_tokens: Option<i64>,
    pub output_tokens: Option<i64>,
    pub cache_read_tokens: Option<i64>,
    pub cache_write_tokens: Option<i64>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InterceptContextEntry {
    pub kind: String,
    pub tool: String,
    pub tool_use_id: String,
    pub text: String,
    pub is_error: bool,
}

#[derive(Debug, Clone)]
pub enum CaptureEvent {
    ToolUse {
        id: String,
        name: String,
        input: String,
    },
    ToolResult {
        tool_use_id: String,
        content: Vec<ContentBlock>,
        is_error: bool,
    },
    Text(String),
    Thinking(String),
    Usage(Usage),
    Result(Terminal),
}

pub async fn capture_run_stream<S, F>(
    ctx: &AgentContext,
    mut stream: S,
    mut emit: F,
) -> (String, TerminalReason, Option<String>)
where
    S: Stream<Item = Result<CaptureEvent, String>> + Unpin,
    F: FnMut(Activity),
{
    let mut reason = TerminalReason::Empty;
    let mut tool_names: HashMap<String, String> = HashMap::new();

    let mut tbuf = String::new();
    let mut tkind = String::new();

    let mut last_tool = RunTrace {
        started_at: Some(Instant::now()),
        ..Default::default()
    };
    let mut last_usage: Option<Usage> = None;
    let mut final_text = String::new();
    let mut rerr: Option<String> = None;

    macro_rules! flush_buf {
        () => {
            if !tbuf.is_empty() {
                let s = tbuf.trim().to_string();
                let k = std::mem::take(&mut tkind);
                tbuf.clear();
                if !s.is_empty() {
                    emit(Activity {
                        kind: k,
                        summary: first_line(&s, 200),
                        detail: s,
                        ..Default::default()
                    });
                }
            }
        };
    }

    while let Some(item) = stream.next().await {
        match item {
            Err(err) => {
                flush_buf!();
                if ctx.is_cancelled() {
                    let term = Terminal {
                        reason: reason.clone(),
                        err: Some("context canceled".to_string()),
                        ..Default::default()
                    };
                    let (sum, detail) = terminal_text(ctx, &term, &last_tool);
                    emit(activity_with_usage(
                        Activity {
                            kind: "result".to_string(),
                            is_error: false,
                            summary: first_line(&sum, 400),
                            detail,
                            ..Default::default()
                        },
                        last_usage.as_ref(),
                    ));
                    return (final_text, reason, Some("context canceled".to_string()));
                }
                emit(activity_with_usage(
                    Activity {
                        kind: "result".to_string(),
                        is_error: true,
                        summary: format!("execution error: {}", err),
                        detail: err.clone(),
                        ..Default::default()
                    },
                    last_usage.as_ref(),
                ));
                return (final_text, reason, Some(err));
            }
            Ok(ev) => match ev {
                CaptureEvent::ToolUse { id, name, input } => {
                    flush_buf!();
                    tool_names.insert(id.clone(), name.clone());
                    last_tool.start(&id, &name, &input);
                    emit(Activity {
                        kind: "tool_use".to_string(),
                        tool: name.clone(),
                        tool_use_id: id,
                        summary: format!("{} {}", name, first_line(&input, 200)),
                        detail: input,
                        ..Default::default()
                    });
                }
                CaptureEvent::ToolResult {
                    tool_use_id,
                    content,
                    is_error,
                } => {
                    flush_buf!();
                    let out = blocks_text(&content);
                    last_tool.done(&tool_use_id);
                    let tool = tool_names.get(&tool_use_id).cloned().unwrap_or_default();
                    emit(Activity {
                        kind: "tool_result".to_string(),
                        tool,
                        tool_use_id,
                        is_error,
                        summary: first_line(&out, 200),
                        detail: out,
                        ..Default::default()
                    });
                }
                CaptureEvent::Text(text) => {
                    if !text.is_empty() {
                        if !tkind.is_empty() && tkind != "text" {
                            flush_buf!();
                        }
                        tkind = "text".to_string();
                        tbuf.push_str(&text);
                    }
                }
                CaptureEvent::Thinking(text) => {
                    if !text.is_empty() {
                        if !tkind.is_empty() && tkind != "thinking" {
                            flush_buf!();
                        }
                        tkind = "thinking".to_string();
                        tbuf.push_str(&text);
                    }
                }
                CaptureEvent::Usage(u) => {
                    last_usage = Some(u);
                    emit(Activity {
                        kind: "usage".to_string(),
                        input_tokens: Some(u.input_tokens),
                        output_tokens: Some(u.output_tokens),
                        cache_read_tokens: Some(u.cache_read_input_tokens),
                        cache_write_tokens: Some(u.cache_creation_input_tokens),
                        ..Default::default()
                    });
                }
                CaptureEvent::Result(term) => {
                    final_text = term.text.clone();
                    reason = term.reason.clone();
                    if tkind == "text" && tbuf.trim() == term.text.trim() {
                        tbuf.clear();
                        tkind.clear();
                    }
                    flush_buf!();
                    let (mut sum, mut detail) = (term.text.clone(), term.text.clone());
                    if sum.is_empty()
                        || term.reason == TerminalReason::AbortedTools
                        || term.reason == TerminalReason::AbortedStreaming
                    {
                        let (s, d) = terminal_text(ctx, &term, &last_tool);
                        sum = s;
                        detail = d;
                    }
                    let u = term.usage;
                    let is_handoff = matches!(abort_reason(ctx), Some((code, _, _)) if code == "operator_handoff");
                    let is_err = term.err.is_some() && !is_handoff;
                    emit(Activity {
                        kind: "result".to_string(),
                        is_error: is_err,
                        summary: first_line(&sum, 400),
                        detail,
                        input_tokens: Some(u.input_tokens),
                        output_tokens: Some(u.output_tokens),
                        cache_read_tokens: Some(u.cache_read_input_tokens),
                        cache_write_tokens: Some(u.cache_creation_input_tokens),
                        ..Default::default()
                    });
                    if term.err.is_some() {
                        rerr = term.err;
                    }
                }
            },
        }
    }

    flush_buf!();
    (final_text, reason, rerr)
}

pub fn activity_with_usage(mut activity: Activity, usage: Option<&Usage>) -> Activity {
    if let Some(u) = usage {
        activity.input_tokens = Some(u.input_tokens);
        activity.output_tokens = Some(u.output_tokens);
        activity.cache_read_tokens = Some(u.cache_read_input_tokens);
        activity.cache_write_tokens = Some(u.cache_creation_input_tokens);
    }
    activity
}

pub fn blocks_text(blocks: &[ContentBlock]) -> String {
    let mut b = String::new();
    for bl in blocks {
        if bl.block_type == BlockType::Text && !bl.text.is_empty() {
            if !b.is_empty() {
                b.push('\n');
            }
            b.push_str(&bl.text);
        }
    }
    b
}

pub fn first_line(s: &str, max: usize) -> String {
    let mut s = s.trim();
    if let Some((before, _)) = s.split_once('\n') {
        s = before;
    }
    if s.chars().count() > max {
        let truncated: String = s.chars().take(max).collect();
        return format!("{}…", truncated);
    }
    s.to_string()
}

pub fn approval_history(messages: &[Message]) -> Vec<InterceptContextEntry> {
    let mut entries = Vec::new();
    for message in messages {
        let role_str = match message.role {
            Role::User => "user",
            Role::Assistant => "assistant",
        };
        for block in &message.content {
            let mut entry = InterceptContextEntry {
                kind: role_str.to_string(),
                ..Default::default()
            };
            match block.block_type {
                BlockType::Text => {
                    entry.text = block.text.clone();
                }
                BlockType::ToolUse => {
                    entry.kind = "tool_use".to_string();
                    entry.tool = block.name.clone();
                    entry.tool_use_id = block.id.clone();
                    entry.text = String::from_utf8_lossy(&block.input).to_string();
                }
                BlockType::ToolResult => {
                    entry.kind = "tool_result".to_string();
                    entry.tool_use_id = block.tool_use_id.clone();
                    entry.text = blocks_text(&block.content);
                    entry.is_error = block.is_error;
                }
                _ => continue,
            }
            entries.push(entry);
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_util::sync::CancellationToken;

    fn assert_result_usage(
        activities: &[Activity],
        input: i64,
        output: i64,
        read: i64,
        write: i64,
    ) {
        let results: Vec<&Activity> = activities.iter().filter(|a| a.kind == "result").collect();
        assert_eq!(results.len(), 1);
        let r = results[0];
        assert_eq!(r.input_tokens, Some(input));
        assert_eq!(r.output_tokens, Some(output));
        assert_eq!(r.cache_read_tokens, Some(read));
        assert_eq!(r.cache_write_tokens, Some(write));
    }

    #[tokio::test]
    async fn capture_run_persists_usage_on_provider_failure() {
        let ctx = AgentContext::background();
        let events = vec![
            Ok(CaptureEvent::Usage(Usage {
                input_tokens: 11,
                output_tokens: 7,
                cache_read_input_tokens: 3,
                cache_creation_input_tokens: 2,
            })),
            Ok(CaptureEvent::Text("partial".to_string())),
            Err("provider failed after reporting usage".to_string()),
        ];
        let mut activities = Vec::new();
        let (_, _, err) = capture_run_stream(&ctx, futures::stream::iter(events), |a| {
            activities.push(a);
        })
        .await;
        assert_eq!(err.as_deref(), Some("provider failed after reporting usage"));
        assert_result_usage(&activities, 11, 7, 3, 2);
    }

    #[tokio::test]
    async fn capture_run_persists_usage_on_cancellation() {
        let tok = CancellationToken::new();
        let ctx = AgentContext::with_cancel(tok.clone());
        tok.cancel();
        let events = vec![
            Ok(CaptureEvent::Usage(Usage {
                input_tokens: 13,
                output_tokens: 9,
                cache_read_input_tokens: 5,
                cache_creation_input_tokens: 4,
            })),
            Err("canceled".to_string()),
        ];
        let mut activities = Vec::new();
        let (_, _, err) = capture_run_stream(&ctx, futures::stream::iter(events), |a| {
            activities.push(a);
        })
        .await;
        assert_eq!(err.as_deref(), Some("context canceled"));
        assert_result_usage(&activities, 13, 9, 5, 4);
    }

    #[test]
    fn approval_history_excludes_thinking_blocks() {
        let msgs = vec![Message {
            role: Role::Assistant,
            content: vec![
                ContentBlock {
                    block_type: BlockType::Thinking,
                    thinking: "secret thought".to_string(),
                    ..Default::default()
                },
                ContentBlock {
                    block_type: BlockType::Text,
                    text: "visible".to_string(),
                    ..Default::default()
                },
            ],
        }];
        let hist = approval_history(&msgs);
        assert_eq!(hist.len(), 1);
        assert_eq!(hist[0].kind, "assistant");
        assert_eq!(hist[0].text, "visible");
    }
}
