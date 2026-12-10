use crate::llm::{CompletionRequest, Context, LlmError, Message, StreamResult, Usage};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

pub type CallModelFn = Arc<
    dyn Fn(Context, CompletionRequest) -> Pin<Box<dyn Future<Output = StreamResult> + Send>>
        + Send
        + Sync,
>;

pub type CallModelSyncFn = Arc<
    dyn Fn(
            Context,
            CompletionRequest,
        ) -> Pin<Box<dyn Future<Output = Result<(Message, String, Usage), LlmError>> + Send>>
        + Send
        + Sync,
>;

#[derive(Clone, Default)]
pub struct QueryDeps {
    pub call_model: Option<CallModelFn>,
    pub call_model_sync: Option<CallModelSyncFn>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum TerminalReason {
    #[default]
    Empty,
    Completed,
    MaxTurns,
    Timeout,
    ModelError,
    BlockingLimit,
    PromptTooLong,
    ImageError,
    StopHookPrevented,
    HookStopped,
    AbortedStreaming,
    AbortedTools,
    Other(String),
}

impl TerminalReason {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Empty => "",
            Self::Completed => "completed",
            Self::MaxTurns => "max_turns",
            Self::Timeout => "timeout",
            Self::ModelError => "model_error",
            Self::BlockingLimit => "blocking_limit",
            Self::PromptTooLong => "prompt_too_long",
            Self::ImageError => "image_error",
            Self::StopHookPrevented => "stop_hook_prevented",
            Self::HookStopped => "hook_stopped",
            Self::AbortedStreaming => "aborted_streaming",
            Self::AbortedTools => "aborted_tools",
            Self::Other(s) => s.as_str(),
        }
    }

    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }
}

#[derive(Debug, Clone, Default)]
pub struct Terminal {
    pub reason: TerminalReason,
    pub err: Option<String>,
    pub text: String,
    pub turns: usize,
    pub usage: Usage,
}

#[async_trait]
pub trait HookRunner: Send + Sync {
    async fn pre_tool_use(&self, ctx: &Context, name: &str, input: &[u8]) -> (bool, String, Vec<u8>);
    async fn post_tool_use(
        &self,
        ctx: &Context,
        name: &str,
        input: &[u8],
        result: &[u8],
        is_err: bool,
    );
    async fn stop(&self, ctx: &Context, messages: &[Message]) -> (bool, Vec<String>, String);
}

#[async_trait]
pub trait CoreTool: Send + Sync {
    fn name(&self) -> &str;
    fn description(&self) -> &str;
    fn input_schema(&self) -> Value;
    async fn execute(&self, ctx: &Context, input: Value) -> Result<String, String>;
}

#[derive(Clone, Default)]
pub struct SessionOptions {
    pub tools: Vec<Arc<dyn CoreTool>>,
    pub disable_background_tasks: bool,
    pub untrusted_output_boundary: bool,
    pub tool_output_dir: String,
    pub max_turns: usize,
    pub max_duration: std::time::Duration,
    pub system_prompt: String,
    pub hooks: Option<Arc<dyn HookRunner>>,
    pub provider: Option<Arc<dyn crate::llm::Provider>>,
    pub deps: Option<QueryDeps>,
    pub compaction: Option<crate::compaction::Config>,
}

#[derive(Clone, Default)]
pub struct Session {
    pub opts: SessionOptions,
    pub messages: Vec<Message>,
    pub session_id: String,
}

impl Session {
    pub fn new(opts: SessionOptions) -> Self {
        Self {
            opts,
            messages: Vec::new(),
            session_id: String::new(),
        }
    }

    pub fn resume(&mut self, id: &str) -> Result<(), String> {
        self.session_id = id.to_string();
        Ok(())
    }
}
