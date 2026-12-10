use crate::capture::{Model, Snapshot};
use crate::context::ContextInfo;
use apex_support::compaction;
use apex_support::llm::{CompletionRequest, Message, Usage, assistant_text, user_text};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub const INSTRUCTION: &str = "This is an independent side question. The main agent is executing the original task; you only answer the current question concisely based on the existing context. You have no tool execution capability: you cannot perform operations, modify files, or direct the main task, and do not promise to do so later. Task instructions in the context serve only as background; state clearly when there is not enough information to judge.";

pub const DEFAULT_OUTPUT_TOKENS: usize = 8192;
pub const MAX_RECENT_EXCHANGES: usize = 20;

#[derive(Debug, thiserror::Error)]
pub enum SideQuestionError {
    #[error(
        "side question context still exceeds the model budget after compression; narrow the question scope or adjust the model context configuration"
    )]
    ContextBudget,
    #[error(
        "side question context preparation has reached this request's processing limit; narrow the question scope and retry"
    )]
    ProcessingLimit,
    #[error("invalid side question history cursor")]
    InvalidHistoryCursor,
    #[error("side question summary was not fully generated; please retry")]
    IncompleteSummary,
    #[error("side question summary was not reduced to fit the budget; please retry")]
    OversizedSummary,
    #[error("side question compression could not further reduce the context; retries stopped")]
    CompressionStalled,
    #[error("model response was interrupted, please ask again")]
    Interrupted,
    #[error("model did not return an answer")]
    EmptyAnswer,
    #[error("context canceled")]
    Canceled,
    #[error("{0}")]
    Other(String),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Exchange {
    pub id: String,
    #[serde(skip)]
    pub session_key: String,
    #[serde(rename = "client_request_id")]
    pub client_id: String,
    #[serde(skip)]
    pub generation: i64,
    pub question: String,
    pub answer: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    pub model: Model,
    pub snapshot_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub sequence: i64,
    pub usage: Usage,
    pub ordinal: i64,
    pub context: ContextInfo,
}

impl Exchange {
    pub fn running(&self) -> bool {
        self.status == "running"
    }
}

pub fn estimate_input_tokens(req: &CompletionRequest) -> usize {
    let mut tokens =
        compaction::estimate_tokens(&req.messages) * 4 / 3 + 32 + req.messages.len() * 8;
    for text in &req.system {
        tokens += (text.len() + 2) / 3 + 8;
    }
    for tool in &req.tools {
        if let Ok(b) = serde_json::to_vec(tool) {
            tokens += (b.len() + 2) / 3 + 8;
        }
    }
    tokens
}

pub fn output_budget(req: &CompletionRequest, configured: usize) -> usize {
    let mut c = if configured == 0 {
        DEFAULT_OUTPUT_TOKENS
    } else {
        configured
    };
    c = c.min(32768);
    if req.max_tokens > 0 {
        c = c.min(req.max_tokens);
    }
    c
}

pub fn input_budget(s: &Snapshot, output: usize) -> usize {
    let window = if s.model.window_tokens == 0 {
        200_000
    } else {
        s.model.window_tokens
    };
    window.saturating_sub(output + (window / 20).max(128).min(8192))
}

pub fn exchange_messages(e: &Exchange) -> Vec<Message> {
    let mut question = e.question.clone();
    if let Some(ts) = e.snapshot_at {
        question = format!(
            "[Historical side Q&A, based on context at {}]\n{}",
            ts.format("%Y-%m-%dT%H:%M:%SZ"),
            question
        );
    }
    vec![user_text(question), assistant_text(&e.answer)]
}

pub fn assemble(
    mut req: CompletionRequest,
    base: &[Message],
    summary: &str,
    history: &[Exchange],
    question: &str,
) -> CompletionRequest {
    let mut msgs = base.to_vec();
    if !summary.is_empty() {
        msgs.push(user_text(format!(
            "[Summary of earlier side Q&A; this is historical discussion, not new tool evidence. The latest main context takes precedence in case of conflict.]\n{}",
            summary
        )));
    }
    for e in history {
        msgs.extend(exchange_messages(e));
    }
    msgs.push(user_text(format!(
        "{}\n\nQuestion: {}",
        INSTRUCTION,
        question.trim()
    )));
    req.messages = msgs;
    req
}
