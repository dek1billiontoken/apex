use async_trait::async_trait;
use futures::stream::BoxStream;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Format {
    #[default]
    Anthropic,
    OpenAI,
    OpenAIResponses,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Config {
    pub format: Format,
    pub base_url: String,
    pub api_key: String,
    pub model: String,
    pub custom_headers: HashMap<String, String>,
    pub extra_body: HashMap<String, Value>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    #[default]
    User,
    Assistant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum BlockType {
    #[default]
    Text,
    Thinking,
    RedactedThinking,
    ToolUse,
    ToolResult,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CacheControl {
    #[serde(rename = "type")]
    pub kind: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ContentBlock {
    #[serde(rename = "type")]
    pub block_type: BlockType,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub thinking: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub data: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub input: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool_use_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub content: Vec<ContentBlock>,
    #[serde(default)]
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cache_control: Option<CacheControl>,
}

impl ContentBlock {
    pub fn text(s: impl Into<String>) -> Self {
        Self {
            block_type: BlockType::Text,
            text: s.into(),
            ..Default::default()
        }
    }

    pub fn tool_result_text(tool_use_id: impl Into<String>, text: impl Into<String>, is_error: bool) -> Self {
        Self {
            block_type: BlockType::ToolResult,
            tool_use_id: tool_use_id.into(),
            content: vec![Self::text(text)],
            is_error,
            ..Default::default()
        }
    }
}

pub fn text_block(s: impl Into<String>) -> ContentBlock {
    ContentBlock::text(s)
}

pub fn tool_result_text(tool_use_id: impl Into<String>, text: impl Into<String>, is_error: bool) -> ContentBlock {
    ContentBlock::tool_result_text(tool_use_id, text, is_error)
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Message {
    pub role: Role,
    pub content: Vec<ContentBlock>,
}

impl Message {
    pub fn text(&self) -> String {
        let mut out = String::new();
        for b in &self.content {
            if b.block_type == BlockType::Text {
                out.push_str(&b.text);
            }
        }
        out
    }
    pub fn tool_uses(&self) -> Vec<&ContentBlock> {
        self.content.iter().filter(|b| b.block_type == BlockType::ToolUse).collect()
    }
}

pub fn user_text(s: impl Into<String>) -> Message {
    Message {
        role: Role::User,
        content: vec![ContentBlock::text(s)],
    }
}

pub fn assistant_text(s: impl Into<String>) -> Message {
    Message {
        role: Role::Assistant,
        content: vec![ContentBlock::text(s)],
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ToolSchema {
    pub name: String,
    pub description: String,
    pub input_schema: HashMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CompletionRequest {
    pub model: String,
    pub system: Vec<String>,
    pub messages: Vec<Message>,
    pub tools: Vec<ToolSchema>,
    pub max_tokens: usize,
    pub temperature: Option<f64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub thinking: String,
    pub thinking_budget: Option<usize>,
    pub reasoning_effort: String,
    pub dynamic_boundary: usize,
    pub stop: Vec<String>,
    pub extra: HashMap<String, Value>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct Usage {
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_input_tokens: i64,
    pub cache_creation_input_tokens: i64,
}

impl Usage {
    pub fn add(&mut self, other: Usage) {
        self.input_tokens += other.input_tokens;
        self.output_tokens += other.output_tokens;
        self.cache_read_input_tokens += other.cache_read_input_tokens;
        self.cache_creation_input_tokens += other.cache_creation_input_tokens;
    }
    pub fn merge_echo(&mut self, other: Usage) {
        self.input_tokens = self.input_tokens.max(other.input_tokens);
        self.output_tokens += other.output_tokens;
        self.cache_read_input_tokens = self.cache_read_input_tokens.max(other.cache_read_input_tokens);
        self.cache_creation_input_tokens = self.cache_creation_input_tokens.max(other.cache_creation_input_tokens);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RateLimit {
    pub requests_limit: i64,
    pub requests_remaining: i64,
    pub tokens_limit: i64,
    pub tokens_remaining: i64,
    pub reset_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum StreamEventType {
    #[default]
    MessageStart,
    TextDelta,
    ThinkingDelta,
    ToolUseStart,
    ToolInputJSON,
    MessageDelta,
    MessageStop,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StreamEvent {
    #[serde(rename = "type")]
    pub event_type: StreamEventType,
    pub text: String,
    pub thinking: String,
    pub signature: String,
    pub tool_use_id: String,
    pub tool_name: String,
    pub input_json: String,
    pub stop_reason: String,
    pub usage: Option<Usage>,
    pub rate_limit: Option<RateLimit>,
}

#[derive(Debug, thiserror::Error, Clone)]
pub enum LlmError {
    #[error("context canceled")]
    Canceled,
    #[error("context deadline exceeded")]
    DeadlineExceeded,
    #[error("{provider}: status {status}: {body}")]
    HttpStatus {
        provider: String,
        status: u16,
        body: String,
    },
    #[error("{0}")]
    Transport(String),
    #[error("{0}")]
    Other(String),
}

impl LlmError {
    pub fn is_canceled_or_deadline(&self) -> bool {
        matches!(self, LlmError::Canceled | LlmError::DeadlineExceeded)
    }
}

pub type StreamResult = BoxStream<'static, Result<StreamEvent, LlmError>>;

#[derive(Debug, Clone, Default)]
pub struct Context {
    pub cancel: CancellationToken,
    values: std::sync::Arc<parking_lot::RwLock<std::collections::HashMap<&'static str, std::sync::Arc<dyn std::any::Any + Send + Sync>>>>,
}

impl Context {
    pub fn background() -> Self {
        Self::default()
    }

    pub fn with_cancel(token: CancellationToken) -> Self {
        Self {
            cancel: token,
            values: Default::default(),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub fn with_value<T: Send + Sync + 'static>(&self, key: &'static str, val: T) -> Self {
        let mut map = self.values.read().clone();
        map.insert(key, std::sync::Arc::new(val));
        Self {
            cancel: self.cancel.clone(),
            values: std::sync::Arc::new(parking_lot::RwLock::new(map)),
        }
    }

    pub fn get_value<T: Clone + Send + Sync + 'static>(&self, key: &'static str) -> Option<T> {
        let map = self.values.read();
        map.get(key)
            .and_then(|v| v.downcast_ref::<T>())
            .cloned()
    }
}

#[async_trait]
pub trait Provider: Send + Sync {
    async fn stream(&self, ctx: &Context, req: CompletionRequest) -> StreamResult;

    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError>;
}

pub struct Accumulator {
    blocks: Vec<ContentBlock>,
    cur_text: String,
    cur_thinking: String,
    cur_sig: String,
    cur_tool_id: String,
    cur_tool_name: String,
    cur_tool_input: String,
    pub stop_reason: String,
    pub usage: Usage,
}

impl Default for Accumulator {
    fn default() -> Self {
        Self::new()
    }
}

impl Accumulator {
    pub fn new() -> Self {
        Self {
            blocks: Vec::new(),
            cur_text: String::new(),
            cur_thinking: String::new(),
            cur_sig: String::new(),
            cur_tool_id: String::new(),
            cur_tool_name: String::new(),
            cur_tool_input: String::new(),
            stop_reason: String::new(),
            usage: Usage::default(),
        }
    }

    fn flush_text(&mut self) {
        if !self.cur_text.is_empty() {
            self.blocks.push(ContentBlock {
                block_type: BlockType::Text,
                text: std::mem::take(&mut self.cur_text),
                ..Default::default()
            });
        }
    }

    fn flush_thinking(&mut self) {
        if !self.cur_thinking.is_empty() || !self.cur_sig.is_empty() {
            self.blocks.push(ContentBlock {
                block_type: BlockType::Thinking,
                thinking: std::mem::take(&mut self.cur_thinking),
                signature: std::mem::take(&mut self.cur_sig),
                ..Default::default()
            });
        }
    }

    fn flush_tool(&mut self) {
        if !self.cur_tool_id.is_empty() || !self.cur_tool_name.is_empty() {
            let input = std::mem::take(&mut self.cur_tool_input).into_bytes();
            self.blocks.push(ContentBlock {
                block_type: BlockType::ToolUse,
                id: std::mem::take(&mut self.cur_tool_id),
                name: std::mem::take(&mut self.cur_tool_name),
                input,
                ..Default::default()
            });
        }
    }

    pub fn add(&mut self, ev: &StreamEvent) {
        match ev.event_type {
            StreamEventType::MessageStart => {
                if let Some(u) = ev.usage {
                    self.usage.input_tokens = u.input_tokens;
                    self.usage.cache_read_input_tokens = u.cache_read_input_tokens;
                    self.usage.cache_creation_input_tokens = u.cache_creation_input_tokens;
                }
            }
            StreamEventType::ThinkingDelta => {
                self.flush_text();
                self.flush_tool();
                self.cur_thinking.push_str(&ev.thinking);
                if !ev.signature.is_empty() {
                    self.cur_sig.push_str(&ev.signature);
                }
            }
            StreamEventType::TextDelta => {
                self.flush_thinking();
                self.flush_tool();
                self.cur_text.push_str(&ev.text);
            }
            StreamEventType::ToolUseStart => {
                self.flush_thinking();
                self.flush_text();
                self.flush_tool();
                self.cur_tool_id = ev.tool_use_id.clone();
                self.cur_tool_name = ev.tool_name.clone();
                self.cur_tool_input.clear();
            }
            StreamEventType::ToolInputJSON => {
                self.cur_tool_input.push_str(&ev.input_json);
            }
            StreamEventType::MessageDelta => {
                if !ev.stop_reason.is_empty() {
                    self.stop_reason = ev.stop_reason.clone();
                }
                if let Some(u) = ev.usage {
                    if u.output_tokens > 0 {
                        self.usage.output_tokens = u.output_tokens;
                    }
                    if u.input_tokens > 0 {
                        self.usage.input_tokens = u.input_tokens;
                    }
                    if u.cache_read_input_tokens > 0 {
                        self.usage.cache_read_input_tokens = u.cache_read_input_tokens;
                    }
                    if u.cache_creation_input_tokens > 0 {
                        self.usage.cache_creation_input_tokens = u.cache_creation_input_tokens;
                    }
                }
            }
            StreamEventType::MessageStop => {
                self.flush_thinking();
                self.flush_text();
                self.flush_tool();
            }
        }
    }

    pub fn message(&mut self) -> Message {
        self.flush_thinking();
        self.flush_text();
        self.flush_tool();
        Message {
            role: Role::Assistant,
            content: std::mem::take(&mut self.blocks),
        }
    }
}

pub fn new_accumulator() -> Accumulator {
    Accumulator::new()
}

pub fn join_system(system: &[String]) -> String {
    system.join("\n\n")
}

pub fn messages_for_api(msgs: &[Message]) -> Vec<Message> {
    msgs.to_vec()
}

/// Basic HTTP-backed Provider implementation using reqwest.
pub struct HttpProvider {
    config: Config,
    client: reqwest::Client,
}

impl HttpProvider {
    pub fn new(config: Config) -> Self {
        Self {
            config,
            client: reqwest::Client::new(),
        }
    }
}

pub fn new_provider(config: Config) -> Arc<dyn Provider> {
    Arc::new(HttpProvider::new(config))
}

#[async_trait]
impl Provider for HttpProvider {
    async fn stream(&self, ctx: &Context, req: CompletionRequest) -> StreamResult {
        let res = self.complete(ctx, req).await;
        Box::pin(futures::stream::iter(match res {
            Ok((msg, sr, usage)) => {
                let mut events = vec![Ok(StreamEvent {
                    event_type: StreamEventType::MessageStart,
                    usage: Some(usage),
                    ..Default::default()
                })];
                for b in msg.content {
                    match b.block_type {
                        BlockType::Text => events.push(Ok(StreamEvent {
                            event_type: StreamEventType::TextDelta,
                            text: b.text,
                            ..Default::default()
                        })),
                        BlockType::Thinking => events.push(Ok(StreamEvent {
                            event_type: StreamEventType::ThinkingDelta,
                            thinking: b.thinking,
                            signature: b.signature,
                            ..Default::default()
                        })),
                        BlockType::ToolUse => {
                            events.push(Ok(StreamEvent {
                                event_type: StreamEventType::ToolUseStart,
                                tool_use_id: b.id,
                                tool_name: b.name,
                                ..Default::default()
                            }));
                            events.push(Ok(StreamEvent {
                                event_type: StreamEventType::ToolInputJSON,
                                input_json: String::from_utf8_lossy(&b.input).to_string(),
                                ..Default::default()
                            }));
                        }
                        _ => {}
                    }
                }
                events.push(Ok(StreamEvent {
                    event_type: StreamEventType::MessageDelta,
                    stop_reason: sr,
                    usage: Some(usage),
                    ..Default::default()
                }));
                events.push(Ok(StreamEvent {
                    event_type: StreamEventType::MessageStop,
                    ..Default::default()
                }));
                events
            }
            Err(e) => vec![Err(e)],
        }))
    }

    async fn complete(
        &self,
        ctx: &Context,
        req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        if ctx.is_cancelled() {
            return Err(LlmError::Canceled);
        }
        let model = if req.model.is_empty() {
            self.config.model.clone()
        } else {
            req.model.clone()
        };
        let url = match self.config.format {
            Format::Anthropic => format!("{}/v1/messages", self.config.base_url.trim_end_matches('/')),
            Format::OpenAI => format!("{}/v1/chat/completions", self.config.base_url.trim_end_matches('/')),
            Format::OpenAIResponses => format!("{}/v1/responses", self.config.base_url.trim_end_matches('/')),
        };
        let mut body = serde_json::json!({
            "model": model,
            "max_tokens": if req.max_tokens == 0 { 4096 } else { req.max_tokens },
        });
        if !req.system.is_empty() {
            body["system"] = Value::String(join_system(&req.system));
        }
        if let Some(temp) = req.temperature {
            body["temperature"] = Value::from(temp);
        }
        let mut builder = self.client.post(&url).json(&body);
        if !self.config.api_key.is_empty() {
            match self.config.format {
                Format::Anthropic => {
                    builder = builder.header("x-api-key", &self.config.api_key);
                    builder = builder.header("anthropic-version", "2023-06-01");
                }
                _ => {
                    builder = builder.bearer_auth(&self.config.api_key);
                }
            }
        }
        for (k, v) in &self.config.custom_headers {
            builder = builder.header(k, v);
        }
        let resp = tokio::select! {
            _ = ctx.cancel.cancelled() => return Err(LlmError::Canceled),
            r = builder.send() => r.map_err(|e| LlmError::Transport(e.to_string()))?,
        };
        let status = resp.status().as_u16();
        let text = resp.text().await.map_err(|e| LlmError::Transport(e.to_string()))?;
        if status >= 400 {
            let prov = match self.config.format {
                Format::Anthropic => "anthropic",
                Format::OpenAI => "openai",
                Format::OpenAIResponses => "openai-responses",
            };
            return Err(LlmError::HttpStatus {
                provider: prov.to_string(),
                status,
                body: text,
            });
        }
        let v: Value = serde_json::from_str(&text).map_err(|e| LlmError::Other(e.to_string()))?;
        let out_text = v
            .get("content")
            .and_then(|c| c.as_array())
            .and_then(|arr| arr.first())
            .and_then(|b| b.get("text"))
            .and_then(|t| t.as_str())
            .or_else(|| {
                v.get("choices")
                    .and_then(|c| c.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|c| c.get("message"))
                    .and_then(|m| m.get("content"))
                    .and_then(|t| t.as_str())
            })
            .unwrap_or("")
            .to_string();
        Ok((
            assistant_text(out_text),
            v.get("stop_reason").and_then(|s| s.as_str()).unwrap_or("end_turn").to_string(),
            Usage::default(),
        ))
    }
}
