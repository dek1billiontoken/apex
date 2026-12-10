use std::collections::HashMap;
use std::pin::Pin;

use async_trait::async_trait;
use futures::Stream;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

pub const ROLE_USER: &str = "user";
pub const ROLE_ASSISTANT: &str = "assistant";

pub const BLOCK_TEXT: &str = "text";
pub const BLOCK_THINKING: &str = "thinking";
pub const BLOCK_TOOL_USE: &str = "tool_use";
pub const BLOCK_TOOL_RESULT: &str = "tool_result";

pub const SE_TEXT_DELTA: &str = "text_delta";
pub const SE_TOOL_USE_START: &str = "tool_use_start";
pub const SE_MESSAGE_START: &str = "message_start";
pub const SE_MESSAGE_DELTA: &str = "message_delta";
pub const SE_MESSAGE_STOP: &str = "message_stop";

#[derive(Debug, Error)]
pub enum LlmError {
    #[error("{0}")]
    Message(String),
    #[error("cancelled")]
    Cancelled,
    #[error("deadline exceeded")]
    DeadlineExceeded,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContentBlock {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub thinking: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub input: String,
    #[serde(default)]
    pub tool_use_id: String,
    #[serde(default)]
    pub is_error: bool,
    #[serde(default)]
    pub content: Vec<ContentBlock>,
}

impl ContentBlock {
    pub fn text_block(text: impl Into<String>) -> Self {
        Self {
            kind: BLOCK_TEXT.to_string(),
            text: text.into(),
            ..Default::default()
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Message {
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub content: Vec<ContentBlock>,
}

impl Message {
    pub fn user_text(text: impl Into<String>) -> Self {
        Self {
            role: ROLE_USER.to_string(),
            content: vec![ContentBlock::text_block(text)],
        }
    }

    pub fn text(&self) -> String {
        let mut out = String::new();
        for b in &self.content {
            if b.kind == BLOCK_TEXT && !b.text.is_empty() {
                out.push_str(&b.text);
            }
        }
        out
    }

    pub fn tool_uses(&self) -> Vec<&ContentBlock> {
        self.content
            .iter()
            .filter(|b| b.kind == BLOCK_TOOL_USE)
            .collect()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Tool {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub input_schema: HashMap<String, Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Usage {
    #[serde(default)]
    pub input_tokens: i64,
    #[serde(default)]
    pub output_tokens: i64,
    #[serde(default)]
    pub cache_read_input_tokens: i64,
    #[serde(default)]
    pub cache_creation_input_tokens: i64,
}

impl Usage {
    pub fn add(&mut self, other: &Usage) {
        self.input_tokens += other.input_tokens;
        self.output_tokens += other.output_tokens;
        self.cache_read_input_tokens += other.cache_read_input_tokens;
        self.cache_creation_input_tokens += other.cache_creation_input_tokens;
    }

    pub fn merge_echo(&mut self, other: &Usage) {
        if other.input_tokens > self.input_tokens {
            self.input_tokens = other.input_tokens;
        }
        self.output_tokens += other.output_tokens;
        if other.cache_read_input_tokens > self.cache_read_input_tokens {
            self.cache_read_input_tokens = other.cache_read_input_tokens;
        }
        if other.cache_creation_input_tokens > self.cache_creation_input_tokens {
            self.cache_creation_input_tokens = other.cache_creation_input_tokens;
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CompletionRequest {
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub system: Vec<String>,
    #[serde(default)]
    pub messages: Vec<Message>,
    #[serde(default)]
    pub tools: Vec<Tool>,
    #[serde(default)]
    pub max_tokens: usize,
    #[serde(default)]
    pub thinking: String,
    #[serde(default)]
    pub temperature: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StreamEvent {
    #[serde(rename = "type", default)]
    pub kind: String,
    #[serde(default)]
    pub text: String,
    #[serde(default)]
    pub thinking: String,
    #[serde(default)]
    pub tool_call_id: String,
    #[serde(default)]
    pub tool_name: String,
    #[serde(default)]
    pub tool_input: String,
    #[serde(default)]
    pub stop_reason: String,
    #[serde(default)]
    pub usage: Option<Usage>,
}

pub type EventStream = Pin<Box<dyn Stream<Item = Result<StreamEvent, LlmError>> + Send>>;

#[async_trait]
pub trait Provider: Send + Sync {
    async fn stream(&self, req: CompletionRequest) -> EventStream;

    async fn complete(
        &self,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError>;
}

pub fn messages_for_api(messages: &[Message]) -> Vec<Message> {
    messages.to_vec()
}

pub fn compaction_estimate_tokens(messages: &[Message]) -> usize {
    let mut bytes = 0usize;
    for m in messages {
        bytes += blocks_bytes(&m.content);
    }
    (bytes + 2) / 3
}

fn blocks_bytes(bs: &[ContentBlock]) -> usize {
    let mut n = 0usize;
    for b in bs {
        n += b.text.len() + b.thinking.len() + b.input.len() + b.name.len();
        if !b.content.is_empty() {
            n += blocks_bytes(&b.content);
        }
    }
    n
}

pub mod permission {
    #[derive(Debug, Clone, Default)]
    pub struct Context {
        pub working_dir: String,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Decision {
        Allow,
        Deny(String),
        AskUser(String),
    }
}

pub mod tool {
    use std::collections::HashMap;
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;

    use serde_json::Value;

    use crate::{ContentBlock, permission};

    #[derive(Debug, Clone, Default)]
    pub struct ToolContext {
        pub max_output_chars: usize,
        pub tool_output_dir: String,
    }

    #[derive(Debug, Clone, Default)]
    pub struct Result {
        pub content: Vec<ContentBlock>,
        pub is_error: bool,
    }

    impl Result {
        pub fn error(msg: impl Into<String>) -> Self {
            Self {
                content: vec![ContentBlock::text_block(msg)],
                is_error: true,
            }
        }
    }

    pub fn capture(tc: Option<&ToolContext>, text: &str) -> String {
        let max_chars = tc
            .map(|c| c.max_output_chars)
            .filter(|&n| n > 0)
            .unwrap_or(30_000);
        if text.len() <= max_chars {
            return text.to_string();
        }
        let mut cut = max_chars;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}...\n[truncated {} bytes]", &text[..cut], text.len() - cut)
    }

    pub type PermissionFn =
        Arc<dyn Fn(&Value, &permission::Context) -> permission::Decision + Send + Sync>;
    pub type RunFn = Arc<
        dyn Fn(Value, Option<ToolContext>) -> Pin<Box<dyn Future<Output = std::result::Result<Result, String>> + Send>>
            + Send
            + Sync,
    >;

    #[derive(Clone)]
    pub struct CoreTool {
        pub name: String,
        pub description: String,
        pub schema: HashMap<String, Value>,
        pub permissions: PermissionFn,
        pub run: RunFn,
    }
}
