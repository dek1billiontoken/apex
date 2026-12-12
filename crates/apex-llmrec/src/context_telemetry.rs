use crate::recorder::Recorder;
use apex_support::db::LLMContext;
use apex_support::llm::{BlockType, CompletionRequest, Role, Usage};
use tracing::error;

pub const CONTEXT_TELEMETRY_ENV: &str = "APEX_CONTEXT_TELEMETRY";

pub fn context_telemetry_enabled() -> bool {
    let v = std::env::var(CONTEXT_TELEMETRY_ENV)
        .or_else(|_| std::env::var("ARTEX_CONTEXT_TELEMETRY"))
        .unwrap_or_default();
    !matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "off" | "no")
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContextMetrics {
    pub tool_count: usize,
    pub message_count: usize,
    pub system_static_bytes: i64,
    pub system_dynamic_bytes: i64,
    pub tools_bytes: i64,
    pub messages_user_bytes: i64,
    pub messages_assistant_bytes: i64,
    pub messages_other_bytes: i64,
    pub tool_result_bytes: i64,
    pub last_message_bytes: i64,
}

pub fn measure_context(req: &CompletionRequest) -> ContextMetrics {
    let mut m = ContextMetrics::default();
    if !req.system.is_empty() {
        if req.dynamic_boundary > 0 {
            let b = req.dynamic_boundary.min(req.system.len());
            m.system_static_bytes = joined_segment_bytes(&req.system[..b]);
            m.system_dynamic_bytes = joined_segment_bytes(&req.system[b..]);
        } else {
            m.system_static_bytes = joined_segment_bytes(&req.system);
        }
    }

    m.tool_count = req.tools.len();
    if !req.tools.is_empty() {
        if let Ok(b) = serde_json::to_vec(&req.tools) {
            m.tools_bytes = b.len() as i64;
        }
    }

    m.message_count = req.messages.len();
    for (i, msg) in req.messages.iter().enumerate() {
        let msg_bytes = serde_json::to_vec(msg).map(|b| b.len() as i64).unwrap_or(0);
        match msg.role {
            Role::User => m.messages_user_bytes += msg_bytes,
            Role::Assistant => m.messages_assistant_bytes += msg_bytes,
        }
        if i + 1 == req.messages.len() {
            m.last_message_bytes = msg_bytes;
        }
        for blk in &msg.content {
            if blk.block_type == BlockType::ToolResult {
                if let Ok(b) = serde_json::to_vec(blk) {
                    m.tool_result_bytes += b.len() as i64;
                }
            }
        }
    }
    m
}

fn joined_segment_bytes(segs: &[String]) -> i64 {
    let mut total = 0i64;
    let mut non_empty = 0usize;
    for s in segs {
        let s = s.trim();
        if s.is_empty() {
            continue;
        }
        if non_empty > 0 {
            total += 2;
        }
        total += s.len() as i64;
        non_empty += 1;
    }
    total
}

impl Recorder {
    pub async fn record_context(
        &self,
        task_id: &str,
        worker: &str,
        model: &str,
        m: &ContextMetrics,
        usage: Usage,
        status: &str,
    ) {
        let Some(ref store) = self.store else {
            return;
        };
        let row = LLMContext {
            id: 0,
            task_id: task_id.to_string(),
            worker: worker.to_string(),
            model: model.to_string(),
            profile: self.prof.clone(),
            tool_count: m.tool_count,
            message_count: m.message_count,
            system_static_bytes: m.system_static_bytes,
            system_dynamic_bytes: m.system_dynamic_bytes,
            tools_bytes: m.tools_bytes,
            messages_user_bytes: m.messages_user_bytes,
            messages_assistant_bytes: m.messages_assistant_bytes,
            messages_other_bytes: m.messages_other_bytes,
            tool_result_bytes: m.tool_result_bytes,
            last_message_bytes: m.last_message_bytes,
            input_tokens: usage.input_tokens,
            output_tokens: usage.output_tokens,
            cache_read: usage.cache_read_input_tokens,
            cache_write: usage.cache_creation_input_tokens,
            status: status.to_string(),
        };
        if let Err(err) = store.insert_llm_context(&row).await {
            error!(err = %err, "[llmcontext] insert failed");
        }
    }
}
