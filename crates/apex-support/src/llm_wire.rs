//! Request bodies and response parsing of the tool-calling wire formats the
//! HTTP provider speaks (Anthropic Messages, OpenAI Chat Completions, and
//! OpenAI Responses).
//!
//! Pure functions: no I/O, so the encodings are tested without a server.

use serde_json::{Map, Value, json};

use crate::llm::{
    BlockType, CompletionRequest, Config, ContentBlock, Format, LlmError, Message, Role,
    StreamEvent, StreamEventType, Usage,
};

/// The default output cap when the request carries none.
pub const DEFAULT_MAX_TOKENS: usize = 4096;

/// What to POST: the path relative to the provider base URL and the JSON body.
pub struct WireRequest {
    pub path: String,
    pub body: Value,
}

/// Joins a base URL and the wire path. A bare host (no path) gets `/v1`
/// before an OpenAI-style path; Anthropic's base never carries `/v1`.
pub fn endpoint(format: Format, base_url: &str, path: &str) -> String {
    let base = base_url.trim().trim_end_matches('/');
    match format {
        Format::Anthropic => {
            let base = base.trim_end_matches("/v1");
            format!("{base}{path}")
        }
        _ => {
            if !path.is_empty() && base.ends_with(path) {
                return base.to_string();
            }
            let has_path = base
                .split_once("://")
                .map(|(_, rest)| rest.contains('/'))
                .unwrap_or_else(|| base.contains('/'));
            if has_path {
                format!("{base}{path}")
            } else {
                format!("{base}/v1{path}")
            }
        }
    }
}

pub fn build_request(
    cfg: &Config,
    model: &str,
    req: &CompletionRequest,
) -> Result<WireRequest, LlmError> {
    let mut wire = match cfg.format {
        Format::Anthropic => anthropic_request(model, req),
        Format::OpenAI => openai_request(model, req),
        Format::OpenAIResponses => openai_responses_request(model, req),
    };
    if let Some(obj) = wire.body.as_object_mut() {
        for (k, v) in &cfg.extra_body {
            obj.insert(k.clone(), v.clone());
        }
        for (k, v) in &req.extra {
            obj.insert(k.clone(), v.clone());
        }
    }
    Ok(wire)
}

pub fn parse_response(format: Format, v: &Value) -> Result<(Message, String, Usage), LlmError> {
    match format {
        Format::Anthropic => parse_anthropic(v),
        Format::OpenAI => parse_openai(v),
        Format::OpenAIResponses => parse_openai_responses(v),
    }
}

fn raw_json(input: &[u8]) -> Value {
    if input.is_empty() {
        return json!({});
    }
    serde_json::from_slice(input).unwrap_or_else(|_| json!({}))
}

fn tool_result_text(b: &ContentBlock) -> String {
    let mut out = String::new();
    for c in &b.content {
        if c.block_type == BlockType::Text {
            out.push_str(&c.text);
        }
    }
    out
}

// ---------------------------------------------------------------- Anthropic

fn anthropic_request(model: &str, req: &CompletionRequest) -> WireRequest {
    let mut body = Map::new();
    body.insert("model".into(), json!(model));
    let max = if req.max_tokens == 0 {
        DEFAULT_MAX_TOKENS
    } else {
        req.max_tokens
    };
    body.insert("max_tokens".into(), json!(max));
    let system: Vec<&String> = req.system.iter().filter(|s| !s.trim().is_empty()).collect();
    if !system.is_empty() {
        let blocks: Vec<Value> = system
            .iter()
            .map(|s| json!({"type": "text", "text": s}))
            .collect();
        body.insert("system".into(), Value::Array(blocks));
    }
    let messages: Vec<Value> = req.messages.iter().map(anthropic_message).collect();
    body.insert("messages".into(), Value::Array(messages));
    if !req.tools.is_empty() {
        let tools: Vec<Value> = req
            .tools
            .iter()
            .map(|t| {
                let mut schema: Map<String, Value> = t.input_schema.clone().into_iter().collect();
                schema
                    .entry("type".to_string())
                    .or_insert_with(|| json!("object"));
                json!({"name": t.name, "description": t.description, "input_schema": schema})
            })
            .collect();
        body.insert("tools".into(), Value::Array(tools));
    }
    if let Some(t) = req.temperature {
        body.insert("temperature".into(), json!(t));
    }
    if !req.stop.is_empty() {
        body.insert("stop_sequences".into(), json!(req.stop));
    }
    if let Some(budget) = req.thinking_budget.filter(|b| *b > 0)
        && !matches!(req.thinking.as_str(), "" | "disabled" | "off")
    {
        body.insert(
            "thinking".into(),
            json!({"type": "enabled", "budget_tokens": budget}),
        );
    }
    WireRequest {
        path: "/v1/messages".into(),
        body: Value::Object(body),
    }
}

fn anthropic_message(m: &Message) -> Value {
    let role = match m.role {
        Role::User => "user",
        Role::Assistant => "assistant",
    };
    let content: Vec<Value> = m.content.iter().filter_map(anthropic_block).collect();
    json!({"role": role, "content": content})
}

fn anthropic_block(b: &ContentBlock) -> Option<Value> {
    Some(match b.block_type {
        BlockType::Text => {
            if b.text.is_empty() {
                return None;
            }
            json!({"type": "text", "text": b.text})
        }
        BlockType::Thinking => {
            json!({"type": "thinking", "thinking": b.thinking, "signature": b.signature})
        }
        BlockType::RedactedThinking => json!({"type": "redacted_thinking", "data": b.data}),
        BlockType::ToolUse => {
            json!({"type": "tool_use", "id": b.id, "name": b.name, "input": raw_json(&b.input)})
        }
        BlockType::ToolResult => {
            let text = tool_result_text(b);
            let text = if text.is_empty() {
                "(no output)".to_string()
            } else {
                text
            };
            let mut v = json!({
                "type": "tool_result",
                "tool_use_id": b.tool_use_id,
                "content": [{"type": "text", "text": text}],
            });
            if b.is_error {
                v["is_error"] = json!(true);
            }
            v
        }
    })
}

fn usage_from_anthropic(u: Option<&Value>) -> Usage {
    let g = |k: &str| {
        u.and_then(|u| u.get(k))
            .and_then(Value::as_i64)
            .unwrap_or(0)
    };
    Usage {
        input_tokens: g("input_tokens"),
        output_tokens: g("output_tokens"),
        cache_read_input_tokens: g("cache_read_input_tokens"),
        cache_creation_input_tokens: g("cache_creation_input_tokens"),
    }
}

fn parse_anthropic(v: &Value) -> Result<(Message, String, Usage), LlmError> {
    if v.get("type").and_then(Value::as_str) == Some("error") {
        return Err(LlmError::Other(
            v.pointer("/error/message")
                .and_then(Value::as_str)
                .unwrap_or("provider error")
                .to_string(),
        ));
    }
    let blocks = v
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| LlmError::Other("anthropic response has no content array".into()))?;
    let mut content = Vec::new();
    for b in blocks {
        match b.get("type").and_then(Value::as_str).unwrap_or("") {
            "text" => {
                let t = b.get("text").and_then(Value::as_str).unwrap_or("");
                if !t.is_empty() {
                    content.push(ContentBlock::text(t));
                }
            }
            "thinking" => content.push(ContentBlock {
                block_type: BlockType::Thinking,
                thinking: b
                    .get("thinking")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                signature: b
                    .get("signature")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                ..Default::default()
            }),
            "redacted_thinking" => content.push(ContentBlock {
                block_type: BlockType::RedactedThinking,
                data: b
                    .get("data")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                ..Default::default()
            }),
            "tool_use" => content.push(ContentBlock {
                block_type: BlockType::ToolUse,
                id: b
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                name: b
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                input: serde_json::to_vec(b.get("input").unwrap_or(&json!({}))).unwrap_or_default(),
                ..Default::default()
            }),
            _ => {}
        }
    }
    let stop = v
        .get("stop_reason")
        .and_then(Value::as_str)
        .unwrap_or("end_turn")
        .to_string();
    Ok((
        Message {
            role: Role::Assistant,
            content,
        },
        stop,
        usage_from_anthropic(v.get("usage")),
    ))
}

// ------------------------------------------------------------------- OpenAI

fn openai_request(model: &str, req: &CompletionRequest) -> WireRequest {
    let mut body = Map::new();
    body.insert("model".into(), json!(model));
    let max = if req.max_tokens == 0 {
        DEFAULT_MAX_TOKENS
    } else {
        req.max_tokens
    };
    body.insert("max_tokens".into(), json!(max));
    let mut messages: Vec<Value> = Vec::new();
    let system: Vec<&str> = req
        .system
        .iter()
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .collect();
    if !system.is_empty() {
        messages.push(json!({"role": "system", "content": system.join("\n\n")}));
    }
    for m in &req.messages {
        openai_messages(m, &mut messages);
    }
    body.insert("messages".into(), Value::Array(messages));
    if !req.tools.is_empty() {
        let tools: Vec<Value> = req
            .tools
            .iter()
            .map(|t| {
                let mut schema: Map<String, Value> = t.input_schema.clone().into_iter().collect();
                schema
                    .entry("type".to_string())
                    .or_insert_with(|| json!("object"));
                json!({"type": "function", "function": {
                    "name": t.name, "description": t.description, "parameters": schema}})
            })
            .collect();
        body.insert("tools".into(), Value::Array(tools));
    }
    if let Some(t) = req.temperature {
        body.insert("temperature".into(), json!(t));
    }
    if !req.stop.is_empty() {
        body.insert("stop".into(), json!(req.stop));
    }
    if !req.reasoning_effort.is_empty() {
        body.insert("reasoning_effort".into(), json!(req.reasoning_effort));
    }
    WireRequest {
        path: "/chat/completions".into(),
        body: Value::Object(body),
    }
}

fn openai_messages(m: &Message, out: &mut Vec<Value>) {
    match m.role {
        Role::Assistant => {
            let text: String = m
                .content
                .iter()
                .filter(|b| b.block_type == BlockType::Text)
                .map(|b| b.text.as_str())
                .collect();
            let calls: Vec<Value> = m
                .content
                .iter()
                .filter(|b| b.block_type == BlockType::ToolUse)
                .map(|b| {
                    let args = if b.input.is_empty() {
                        "{}".to_string()
                    } else {
                        String::from_utf8_lossy(&b.input).into_owned()
                    };
                    json!({"id": b.id, "type": "function",
                        "function": {"name": b.name, "arguments": args}})
                })
                .collect();
            let mut msg = Map::new();
            msg.insert("role".into(), json!("assistant"));
            msg.insert(
                "content".into(),
                if text.is_empty() && !calls.is_empty() {
                    Value::Null
                } else {
                    json!(text)
                },
            );
            if !calls.is_empty() {
                msg.insert("tool_calls".into(), Value::Array(calls));
            }
            out.push(Value::Object(msg));
        }
        Role::User => {
            // Tool results are separate `tool` messages and must directly follow
            // the assistant message that called them.
            for b in &m.content {
                if b.block_type == BlockType::ToolResult {
                    let text = tool_result_text(b);
                    out.push(json!({
                        "role": "tool",
                        "tool_call_id": b.tool_use_id,
                        "content": if text.is_empty() { "(no output)".to_string() } else { text },
                    }));
                }
            }
            let text: String = m
                .content
                .iter()
                .filter(|b| b.block_type == BlockType::Text)
                .map(|b| b.text.as_str())
                .collect::<Vec<_>>()
                .join("\n\n");
            if !text.is_empty() {
                out.push(json!({"role": "user", "content": text}));
            }
        }
    }
}

fn parse_openai(v: &Value) -> Result<(Message, String, Usage), LlmError> {
    if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
        return Err(LlmError::Other(
            e.get("message")
                .and_then(Value::as_str)
                .unwrap_or("provider error")
                .to_string(),
        ));
    }
    let choice = v
        .pointer("/choices/0")
        .ok_or_else(|| LlmError::Other("openai response has no choices".into()))?;
    let msg = choice.get("message").unwrap_or(&Value::Null);
    let mut content = Vec::new();
    if let Some(t) = msg.get("content").and_then(Value::as_str)
        && !t.is_empty()
    {
        content.push(ContentBlock::text(t));
    }
    if let Some(calls) = msg.get("tool_calls").and_then(Value::as_array) {
        for c in calls {
            let args = c
                .pointer("/function/arguments")
                .and_then(Value::as_str)
                .unwrap_or("");
            // Keep the arguments verbatim when they are valid JSON; an invalid
            // string becomes `{}` so the tool reports its own missing fields.
            let input = match serde_json::from_str::<Value>(args) {
                Ok(parsed) => serde_json::to_vec(&parsed).unwrap_or_default(),
                Err(_) => b"{}".to_vec(),
            };
            content.push(ContentBlock {
                block_type: BlockType::ToolUse,
                id: c
                    .get("id")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                name: c
                    .pointer("/function/name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string(),
                input,
                ..Default::default()
            });
        }
    }
    let has_tools = content.iter().any(|b| b.block_type == BlockType::ToolUse);
    let stop = match choice
        .get("finish_reason")
        .and_then(Value::as_str)
        .unwrap_or("")
    {
        "tool_calls" | "function_call" => "tool_use",
        "length" => "max_tokens",
        "content_filter" => "content_filter",
        _ if has_tools => "tool_use",
        _ => "end_turn",
    }
    .to_string();
    let u = v.get("usage");
    let g = |p: &str| {
        u.and_then(|u| u.pointer(p))
            .and_then(Value::as_i64)
            .unwrap_or(0)
    };
    let cached = g("/prompt_tokens_details/cached_tokens");
    let usage = Usage {
        input_tokens: (g("/prompt_tokens") - cached).max(0),
        output_tokens: g("/completion_tokens"),
        cache_read_input_tokens: cached,
        cache_creation_input_tokens: 0,
    };
    Ok((
        Message {
            role: Role::Assistant,
            content,
        },
        stop,
        usage,
    ))
}

// --------------------------------------------------------- OpenAI Responses

fn openai_responses_request(model: &str, req: &CompletionRequest) -> WireRequest {
    let mut body = Map::new();
    body.insert("model".into(), json!(model));
    let max = if req.max_tokens == 0 {
        DEFAULT_MAX_TOKENS
    } else {
        req.max_tokens
    };
    body.insert("max_output_tokens".into(), json!(max));
    let system: Vec<&str> = req
        .system
        .iter()
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .collect();
    if !system.is_empty() {
        body.insert("instructions".into(), json!(system.join("\n\n")));
    }
    let mut input: Vec<Value> = Vec::new();
    for m in &req.messages {
        openai_responses_items(m, &mut input);
    }
    body.insert("input".into(), Value::Array(input));
    if !req.tools.is_empty() {
        let tools: Vec<Value> = req
            .tools
            .iter()
            .map(|t| {
                let mut schema: Map<String, Value> = t.input_schema.clone().into_iter().collect();
                schema
                    .entry("type".to_string())
                    .or_insert_with(|| json!("object"));
                json!({
                    "type": "function",
                    "name": t.name,
                    "description": t.description,
                    "parameters": schema,
                })
            })
            .collect();
        body.insert("tools".into(), Value::Array(tools));
    }
    if let Some(t) = req.temperature {
        body.insert("temperature".into(), json!(t));
    }
    if !req.reasoning_effort.is_empty() {
        body.insert(
            "reasoning".into(),
            json!({"effort": req.reasoning_effort}),
        );
    }
    body.insert("stream".into(), json!(false));
    WireRequest {
        path: "/responses".into(),
        body: Value::Object(body),
    }
}

fn openai_responses_items(m: &Message, out: &mut Vec<Value>) {
    match m.role {
        Role::Assistant => {
            let text: String = m
                .content
                .iter()
                .filter(|b| b.block_type == BlockType::Text && !b.text.is_empty())
                .map(|b| b.text.as_str())
                .collect::<Vec<_>>()
                .join("\n\n");
            if !text.is_empty() {
                out.push(json!({
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": text}],
                }));
            }
            for b in &m.content {
                if b.block_type == BlockType::ToolUse {
                    let args = if b.input.is_empty() {
                        "{}".to_string()
                    } else {
                        String::from_utf8_lossy(&b.input).into_owned()
                    };
                    out.push(json!({
                        "type": "function_call",
                        "call_id": b.id,
                        "name": b.name,
                        "arguments": args,
                    }));
                }
            }
        }
        Role::User => {
            // Emit tool outputs first so each `function_call_output` directly
            // follows the assistant `function_call` item that invoked it.
            for b in &m.content {
                if b.block_type == BlockType::ToolResult {
                    let text = tool_result_text(b);
                    out.push(json!({
                        "type": "function_call_output",
                        "call_id": b.tool_use_id,
                        "output": if text.is_empty() { "(no output)".to_string() } else { text },
                    }));
                }
            }
            let text: String = m
                .content
                .iter()
                .filter(|b| b.block_type == BlockType::Text && !b.text.is_empty())
                .map(|b| b.text.as_str())
                .collect::<Vec<_>>()
                .join("\n\n");
            if !text.is_empty() {
                out.push(json!({
                    "type": "message",
                    "role": "user",
                    "content": [{"type": "input_text", "text": text}],
                }));
            }
        }
    }
}

fn usage_from_openai_responses(u: Option<&Value>) -> Usage {
    let g = |p: &str| {
        u.and_then(|u| u.pointer(p))
            .and_then(Value::as_i64)
            .unwrap_or(0)
    };
    let cached = g("/input_tokens_details/cached_tokens");
    Usage {
        input_tokens: (g("/input_tokens") - cached).max(0),
        output_tokens: g("/output_tokens"),
        cache_read_input_tokens: cached,
        cache_creation_input_tokens: 0,
    }
}

fn responses_stop_reason(v: &Value, has_tools: bool) -> String {
    let status = v.get("status").and_then(Value::as_str).unwrap_or("");
    if status == "incomplete" {
        return match v
            .pointer("/incomplete_details/reason")
            .and_then(Value::as_str)
            .unwrap_or("")
        {
            "max_output_tokens" | "max_tokens" | "" => "max_tokens".to_string(),
            "content_filter" => "content_filter".to_string(),
            other => other.to_string(),
        };
    }
    if has_tools {
        "tool_use".to_string()
    } else {
        "end_turn".to_string()
    }
}

fn parse_openai_responses(v: &Value) -> Result<(Message, String, Usage), LlmError> {
    if let Some(e) = v.get("error").filter(|e| !e.is_null()) {
        return Err(LlmError::Other(
            e.get("message")
                .and_then(Value::as_str)
                .unwrap_or("provider error")
                .to_string(),
        ));
    }
    if v.get("status").and_then(Value::as_str) == Some("failed") {
        return Err(LlmError::Other("openai-responses response failed".into()));
    }
    let output = v
        .get("output")
        .and_then(Value::as_array)
        .ok_or_else(|| LlmError::Other("openai-responses response has no output array".into()))?;
    let mut content = Vec::new();
    for item in output {
        match item.get("type").and_then(Value::as_str).unwrap_or("") {
            "message" => {
                if let Some(parts) = item.get("content").and_then(Value::as_array) {
                    for part in parts {
                        match part.get("type").and_then(Value::as_str).unwrap_or("") {
                            "output_text" | "text" => {
                                let t = part.get("text").and_then(Value::as_str).unwrap_or("");
                                if !t.is_empty() {
                                    content.push(ContentBlock::text(t));
                                }
                            }
                            "refusal" => {
                                let r = part.get("refusal").and_then(Value::as_str).unwrap_or("");
                                if !r.is_empty() {
                                    content.push(ContentBlock::text(r));
                                }
                            }
                            _ => {}
                        }
                    }
                } else if let Some(t) = item.get("content").and_then(Value::as_str)
                    && !t.is_empty()
                {
                    content.push(ContentBlock::text(t));
                }
            }
            "function_call" => {
                let id = item
                    .get("call_id")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .or_else(|| item.get("id").and_then(Value::as_str))
                    .unwrap_or("")
                    .to_string();
                let name = item
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                let input = match item.get("arguments") {
                    Some(Value::String(args)) => match serde_json::from_str::<Value>(args) {
                        Ok(parsed) => serde_json::to_vec(&parsed).unwrap_or_default(),
                        Err(_) => b"{}".to_vec(),
                    },
                    Some(other) if !other.is_null() => {
                        serde_json::to_vec(other).unwrap_or_else(|_| b"{}".to_vec())
                    }
                    _ => b"{}".to_vec(),
                };
                content.push(ContentBlock {
                    block_type: BlockType::ToolUse,
                    id,
                    name,
                    input,
                    ..Default::default()
                });
            }
            "reasoning" => {
                if let Some(summary) = item.get("summary").and_then(Value::as_array) {
                    let joined: String = summary
                        .iter()
                        .filter_map(|s| s.get("text").and_then(Value::as_str))
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<_>>()
                        .join("\n");
                    if !joined.is_empty() {
                        content.push(ContentBlock {
                            block_type: BlockType::Thinking,
                            thinking: joined,
                            ..Default::default()
                        });
                    }
                }
            }
            _ => {}
        }
    }
    let has_tools = content.iter().any(|b| b.block_type == BlockType::ToolUse);
    let stop = responses_stop_reason(v, has_tools);
    let usage = usage_from_openai_responses(v.get("usage"));
    Ok((
        Message {
            role: Role::Assistant,
            content,
        },
        stop,
        usage,
    ))
}

/// Parses a single OpenAI Responses Server-Sent Events (SSE) frame into a
/// unified [`StreamEvent`]. Returns `Ok(None)` for informational lifecycle
/// frames that carry no incremental output delta.
pub fn parse_openai_responses_sse_event(
    event: Option<&str>,
    data: &str,
) -> Result<Option<StreamEvent>, LlmError> {
    let trimmed = data.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed == "[DONE]" {
        return Ok(Some(StreamEvent {
            event_type: StreamEventType::MessageStop,
            ..Default::default()
        }));
    }
    let v: Value =
        serde_json::from_str(trimmed).map_err(|e| LlmError::Other(format!("invalid sse json: {e}")))?;
    let kind = v
        .get("type")
        .and_then(Value::as_str)
        .or(event)
        .unwrap_or("");
    match kind {
        "response.created" => {
            let usage = v
                .pointer("/response/usage")
                .map(|u| usage_from_openai_responses(Some(u)));
            Ok(Some(StreamEvent {
                event_type: StreamEventType::MessageStart,
                usage,
                ..Default::default()
            }))
        }
        "response.output_text.delta" => {
            let delta = v.get("delta").and_then(Value::as_str).unwrap_or("");
            if delta.is_empty() {
                return Ok(None);
            }
            Ok(Some(StreamEvent {
                event_type: StreamEventType::TextDelta,
                text: delta.to_string(),
                ..Default::default()
            }))
        }
        "response.reasoning_summary_text.delta" | "response.reasoning_text.delta" => {
            let delta = v.get("delta").and_then(Value::as_str).unwrap_or("");
            if delta.is_empty() {
                return Ok(None);
            }
            Ok(Some(StreamEvent {
                event_type: StreamEventType::ThinkingDelta,
                thinking: delta.to_string(),
                ..Default::default()
            }))
        }
        "response.output_item.added" => {
            let Some(item) = v.get("item") else {
                return Ok(None);
            };
            if item.get("type").and_then(Value::as_str) != Some("function_call") {
                return Ok(None);
            }
            let call_id = item
                .get("call_id")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .or_else(|| item.get("id").and_then(Value::as_str))
                .unwrap_or("")
                .to_string();
            let name = item
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            Ok(Some(StreamEvent {
                event_type: StreamEventType::ToolUseStart,
                tool_use_id: call_id,
                tool_name: name,
                ..Default::default()
            }))
        }
        "response.function_call_arguments.delta" => {
            let delta = v.get("delta").and_then(Value::as_str).unwrap_or("");
            if delta.is_empty() {
                return Ok(None);
            }
            Ok(Some(StreamEvent {
                event_type: StreamEventType::ToolInputJSON,
                input_json: delta.to_string(),
                ..Default::default()
            }))
        }
        "response.completed" | "response.incomplete" => {
            let resp = v.get("response").unwrap_or(&v);
            let has_tools = resp
                .get("output")
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter()
                        .any(|i| i.get("type").and_then(Value::as_str) == Some("function_call"))
                });
            let stop_reason = responses_stop_reason(resp, has_tools);
            let usage = Some(usage_from_openai_responses(resp.get("usage")));
            Ok(Some(StreamEvent {
                event_type: StreamEventType::MessageDelta,
                stop_reason,
                usage,
                ..Default::default()
            }))
        }
        "response.failed" | "error" => {
            let msg = v
                .pointer("/response/error/message")
                .or_else(|| v.pointer("/error/message"))
                .or_else(|| v.get("message"))
                .and_then(Value::as_str)
                .unwrap_or("openai-responses stream failed");
            Err(LlmError::Other(msg.to_string()))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::llm::{Accumulator, ToolSchema, tool_result_text as trt};
    use std::collections::HashMap;

    fn tool() -> ToolSchema {
        let mut schema = HashMap::new();
        schema.insert("type".to_string(), json!("object"));
        schema.insert("properties".to_string(), json!({"q": {"type": "string"}}));
        ToolSchema {
            name: "lookup".into(),
            description: "d".into(),
            input_schema: schema,
        }
    }

    fn convo() -> Vec<Message> {
        vec![
            crate::llm::user_text("go"),
            Message {
                role: Role::Assistant,
                content: vec![
                    ContentBlock::text("calling"),
                    ContentBlock {
                        block_type: BlockType::ToolUse,
                        id: "t1".into(),
                        name: "lookup".into(),
                        input: br#"{"q":"x"}"#.to_vec(),
                        ..Default::default()
                    },
                ],
            },
            Message {
                role: Role::User,
                content: vec![trt("t1", "found", false)],
            },
        ]
    }

    #[test]
    fn anthropic_body_carries_tools_and_tool_results() {
        let req = CompletionRequest {
            system: vec!["sys".into()],
            messages: convo(),
            tools: vec![tool()],
            ..Default::default()
        };
        let w = anthropic_request("m", &req);
        assert_eq!(w.path, "/v1/messages");
        assert_eq!(w.body["tools"][0]["name"], "lookup");
        assert_eq!(w.body["messages"][1]["content"][1]["type"], "tool_use");
        assert_eq!(w.body["messages"][1]["content"][1]["input"]["q"], "x");
        let r = &w.body["messages"][2]["content"][0];
        assert_eq!(r["type"], "tool_result");
        assert_eq!(r["tool_use_id"], "t1");
        assert_eq!(r["content"][0]["text"], "found");
        assert_eq!(w.body["system"][0]["text"], "sys");
    }

    #[test]
    fn anthropic_response_parses_tool_use_and_usage() {
        let v = json!({
            "content": [
                {"type": "text", "text": "ok"},
                {"type": "tool_use", "id": "t9", "name": "lookup", "input": {"q": "y"}}
            ],
            "stop_reason": "tool_use",
            "usage": {"input_tokens": 10, "output_tokens": 4, "cache_read_input_tokens": 2}
        });
        let (m, stop, u) = parse_anthropic(&v).unwrap();
        assert_eq!(stop, "tool_use");
        assert_eq!(m.text(), "ok");
        let uses = m.tool_uses();
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].id, "t9");
        assert_eq!(raw_json(&uses[0].input)["q"], "y");
        assert_eq!(
            (u.input_tokens, u.output_tokens, u.cache_read_input_tokens),
            (10, 4, 2)
        );
    }

    #[test]
    fn openai_body_splits_tool_results_into_tool_messages() {
        let req = CompletionRequest {
            system: vec!["sys".into()],
            messages: convo(),
            tools: vec![tool()],
            ..Default::default()
        };
        let w = openai_request("m", &req);
        assert_eq!(w.path, "/chat/completions");
        let msgs = w.body["messages"].as_array().unwrap();
        assert_eq!(msgs[0]["role"], "system");
        assert_eq!(msgs[2]["tool_calls"][0]["function"]["name"], "lookup");
        assert_eq!(
            msgs[2]["tool_calls"][0]["function"]["arguments"],
            r#"{"q":"x"}"#
        );
        assert_eq!(msgs[3]["role"], "tool");
        assert_eq!(msgs[3]["tool_call_id"], "t1");
        assert_eq!(
            w.body["tools"][0]["function"]["parameters"]["type"],
            "object"
        );
    }

    #[test]
    fn openai_response_maps_finish_reason_and_arguments() {
        let v = json!({
            "choices": [{"finish_reason": "tool_calls", "message": {
                "content": null,
                "tool_calls": [{"id": "c1", "type": "function",
                    "function": {"name": "lookup", "arguments": "{\"q\":\"z\"}"}}]}}],
            "usage": {"prompt_tokens": 12, "completion_tokens": 3,
                "prompt_tokens_details": {"cached_tokens": 5}}
        });
        let (m, stop, u) = parse_openai(&v).unwrap();
        assert_eq!(stop, "tool_use");
        assert_eq!(raw_json(&m.tool_uses()[0].input)["q"], "z");
        assert_eq!(
            (u.input_tokens, u.cache_read_input_tokens, u.output_tokens),
            (7, 5, 3)
        );
        let bad = json!({"choices": [{"finish_reason": "stop", "message": {"content": "hi",
            "tool_calls": [{"id": "c", "function": {"name": "n", "arguments": "not json"}}]}}]});
        let (m, _, _) = parse_openai(&bad).unwrap();
        assert_eq!(m.tool_uses()[0].input, b"{}");
    }

    #[test]
    fn endpoint_joins_without_doubling_v1() {
        assert_eq!(
            endpoint(
                Format::OpenAI,
                "https://api.openai.com/v1",
                "/chat/completions"
            ),
            "https://api.openai.com/v1/chat/completions"
        );
        assert_eq!(
            endpoint(Format::OpenAI, "http://localhost:9", "/chat/completions"),
            "http://localhost:9/v1/chat/completions"
        );
        assert_eq!(
            endpoint(
                Format::OpenAIResponses,
                "https://api.openai.com",
                "/responses"
            ),
            "https://api.openai.com/v1/responses"
        );
        assert_eq!(
            endpoint(
                Format::OpenAIResponses,
                "https://api.openai.com/v1",
                "/responses"
            ),
            "https://api.openai.com/v1/responses"
        );
        assert_eq!(
            endpoint(
                Format::OpenAIResponses,
                "https://ark.cn-beijing.volces.com/api/v3/responses",
                "/responses"
            ),
            "https://ark.cn-beijing.volces.com/api/v3/responses"
        );
        assert_eq!(
            endpoint(
                Format::Anthropic,
                "https://api.anthropic.com",
                "/v1/messages"
            ),
            "https://api.anthropic.com/v1/messages"
        );
    }

    #[test]
    fn openai_responses_build_request_maps_instructions_tools_and_items() {
        let cfg = Config {
            format: Format::OpenAIResponses,
            ..Default::default()
        };
        let mut extra = HashMap::new();
        extra.insert("prompt_cache_key".into(), json!("sess-abc"));
        let req = CompletionRequest {
            system: vec!["sys1".into(), "  ".into(), "sys2".into()],
            messages: convo(),
            tools: vec![tool()],
            max_tokens: 2048,
            temperature: Some(0.25),
            reasoning_effort: "medium".into(),
            extra,
            ..Default::default()
        };
        let w = build_request(&cfg, "gpt-5", &req).unwrap();
        assert_eq!(w.path, "/responses");
        assert_eq!(w.body["model"], "gpt-5");
        assert_eq!(w.body["instructions"], "sys1\n\nsys2");
        assert_eq!(w.body["max_output_tokens"], 2048);
        assert_eq!(w.body["temperature"], 0.25);
        assert_eq!(w.body["stream"], false);
        assert_eq!(w.body["reasoning"]["effort"], "medium");
        assert_eq!(w.body["prompt_cache_key"], "sess-abc");

        // Flat Responses API tool schema
        assert_eq!(w.body["tools"][0]["type"], "function");
        assert_eq!(w.body["tools"][0]["name"], "lookup");
        assert_eq!(w.body["tools"][0]["description"], "d");
        assert_eq!(w.body["tools"][0]["parameters"]["type"], "object");

        // Input item mapping: user msg, assistant msg, function_call, function_call_output
        let input = w.body["input"].as_array().unwrap();
        assert_eq!(input.len(), 4);
        assert_eq!(input[0]["type"], "message");
        assert_eq!(input[0]["role"], "user");
        assert_eq!(input[0]["content"][0]["type"], "input_text");
        assert_eq!(input[0]["content"][0]["text"], "go");

        assert_eq!(input[1]["type"], "message");
        assert_eq!(input[1]["role"], "assistant");
        assert_eq!(input[1]["content"][0]["type"], "output_text");
        assert_eq!(input[1]["content"][0]["text"], "calling");

        assert_eq!(input[2]["type"], "function_call");
        assert_eq!(input[2]["call_id"], "t1");
        assert_eq!(input[2]["name"], "lookup");
        assert_eq!(input[2]["arguments"], r#"{"q":"x"}"#);

        assert_eq!(input[3]["type"], "function_call_output");
        assert_eq!(input[3]["call_id"], "t1");
        assert_eq!(input[3]["output"], "found");
    }

    #[test]
    fn openai_responses_request_honors_stream_override_and_defaults() {
        let mut extra_body = HashMap::new();
        extra_body.insert("stream".into(), json!(true));
        let cfg = Config {
            format: Format::OpenAIResponses,
            extra_body,
            ..Default::default()
        };
        let req = CompletionRequest {
            messages: vec![Message {
                role: Role::User,
                content: vec![trt("c0", "", false), ContentBlock::text("next")],
            }],
            ..Default::default()
        };
        let w = build_request(&cfg, "o4-mini", &req).unwrap();
        assert_eq!(w.body["max_output_tokens"], DEFAULT_MAX_TOKENS);
        assert_eq!(w.body["stream"], true);
        assert!(w.body.get("instructions").is_none());
        let input = w.body["input"].as_array().unwrap();
        assert_eq!(input[0]["type"], "function_call_output");
        assert_eq!(input[0]["output"], "(no output)");
        assert_eq!(input[1]["role"], "user");
        assert_eq!(input[1]["content"][0]["text"], "next");
    }

    #[test]
    fn openai_responses_parse_text_tool_calls_and_usage() {
        let v = json!({
            "id": "resp_123",
            "status": "completed",
            "output": [
                {
                    "type": "reasoning",
                    "summary": [{"type": "summary_text", "text": "plan step"}]
                },
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "checking"}]
                },
                {
                    "type": "function_call",
                    "id": "fc_item_1",
                    "call_id": "call_99",
                    "name": "lookup",
                    "arguments": "{\"q\":\"alpha\"}"
                }
            ],
            "usage": {
                "input_tokens": 100,
                "output_tokens": 25,
                "input_tokens_details": {"cached_tokens": 40}
            }
        });
        let (m, stop, u) = parse_response(Format::OpenAIResponses, &v).unwrap();
        assert_eq!(stop, "tool_use");
        assert_eq!(m.text(), "checking");
        assert_eq!(m.content[0].block_type, BlockType::Thinking);
        assert_eq!(m.content[0].thinking, "plan step");
        let uses = m.tool_uses();
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].id, "call_99");
        assert_eq!(uses[0].name, "lookup");
        assert_eq!(raw_json(&uses[0].input)["q"], "alpha");
        assert_eq!(
            (u.input_tokens, u.cache_read_input_tokens, u.output_tokens),
            (60, 40, 25)
        );
    }

    #[test]
    fn openai_responses_parse_incomplete_error_and_invalid_args() {
        let incomplete = json!({
            "status": "incomplete",
            "incomplete_details": {"reason": "max_output_tokens"},
            "output": [
                {
                    "type": "message",
                    "role": "assistant",
                    "content": [{"type": "output_text", "text": "partial"}]
                }
            ],
            "usage": {"input_tokens": 10, "output_tokens": 10}
        });
        let (m, stop, u) = parse_response(Format::OpenAIResponses, &incomplete).unwrap();
        assert_eq!(stop, "max_tokens");
        assert_eq!(m.text(), "partial");
        assert_eq!((u.input_tokens, u.output_tokens), (10, 10));

        let bad_args = json!({
            "status": "completed",
            "output": [{
                "type": "function_call",
                "id": "fc_1",
                "name": "lookup",
                "arguments": "{not-valid-json"
            }]
        });
        let (m, stop, _) = parse_response(Format::OpenAIResponses, &bad_args).unwrap();
        assert_eq!(stop, "tool_use");
        assert_eq!(m.tool_uses()[0].id, "fc_1");
        assert_eq!(m.tool_uses()[0].input, b"{}");

        let err_resp = json!({
            "status": "failed",
            "error": {"code": "rate_limit", "message": "too many requests"}
        });
        let err = parse_response(Format::OpenAIResponses, &err_resp).unwrap_err();
        assert!(err.to_string().contains("too many requests"));
    }

    #[test]
    fn openai_responses_parse_sse_stream_accumulates_message() {
        let frames = [
            (
                Some("response.created"),
                r#"{"type":"response.created","response":{"id":"r1","status":"in_progress"}}"#,
            ),
            (
                Some("response.output_text.delta"),
                r#"{"type":"response.output_text.delta","delta":"hello "}"#,
            ),
            (
                Some("response.output_text.delta"),
                r#"{"type":"response.output_text.delta","delta":"world"}"#,
            ),
            (
                Some("response.output_item.added"),
                r#"{"type":"response.output_item.added","item":{"type":"function_call","call_id":"call_7","name":"lookup"}}"#,
            ),
            (
                Some("response.function_call_arguments.delta"),
                r#"{"type":"response.function_call_arguments.delta","delta":"{\"q\":"}"#,
            ),
            (
                Some("response.function_call_arguments.delta"),
                r#"{"type":"response.function_call_arguments.delta","delta":"\"ok\"}"}"#,
            ),
            (
                Some("response.completed"),
                r#"{"type":"response.completed","response":{"status":"completed","output":[{"type":"function_call","call_id":"call_7"}],"usage":{"input_tokens":50,"output_tokens":12,"input_tokens_details":{"cached_tokens":20}}}}"#,
            ),
            (None, "[DONE]"),
        ];
        let mut acc = Accumulator::new();
        for (ev, data) in frames {
            if let Some(se) = parse_openai_responses_sse_event(ev, data).unwrap() {
                acc.add(&se);
            }
        }
        let msg = acc.message();
        assert_eq!(msg.text(), "hello world");
        assert_eq!(acc.stop_reason, "tool_use");
        assert_eq!(
            (
                acc.usage.input_tokens,
                acc.usage.cache_read_input_tokens,
                acc.usage.output_tokens
            ),
            (30, 20, 12)
        );
        let uses = msg.tool_uses();
        assert_eq!(uses.len(), 1);
        assert_eq!(uses[0].id, "call_7");
        assert_eq!(uses[0].name, "lookup");
        assert_eq!(raw_json(&uses[0].input)["q"], "ok");
    }
}
