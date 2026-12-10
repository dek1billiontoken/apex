use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine as _;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::provider::{is_quota_exhausted_message, HttpRequest, HttpResponse, HttpTransport};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BedrockGatewayError {
    pub msg: String,
}

impl std::fmt::Display for BedrockGatewayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.msg)
    }
}

impl std::error::Error for BedrockGatewayError {}

pub fn valid_header_name(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    s.bytes().all(|c| {
        c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c)
    })
}

pub fn valid_header_value(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    s.bytes().all(|c| c >= 0x20 && c != 0x7f)
}

fn canonical_header_key(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut upper = true;
    for b in name.bytes() {
        let ch = if upper {
            b.to_ascii_uppercase() as char
        } else {
            b.to_ascii_lowercase() as char
        };
        out.push(ch);
        upper = b == b'-';
    }
    out
}

pub fn parse_bedrock_gateway_headers(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut h = BTreeMap::new();
    if raw.len() > 8192 {
        return Err("custom headers exceed 8 KiB".to_string());
    }
    for line in raw.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.trim().is_empty() {
            continue;
        }
        if h.len() >= 20 {
            return Err("too many custom headers".to_string());
        }
        let Some((name_raw, value_raw)) = line.split_once(':') else {
            return Err("invalid custom header".to_string());
        };
        let name = name_raw.trim();
        let value = value_raw.trim();
        if !valid_header_name(name) || !valid_header_value(value) {
            return Err("invalid custom header".to_string());
        }
        match name.to_ascii_lowercase().as_str() {
            "authorization"
            | "proxy-authorization"
            | "host"
            | "x-api-key"
            | "content-type"
            | "accept"
            | "content-length"
            | "transfer-encoding"
            | "connection"
            | "proxy-connection"
            | "keep-alive"
            | "te"
            | "trailer"
            | "upgrade"
            | "cookie"
            | "anthropic-version"
            | "x-amzn-bedrock-accept"
            | "x-amzn-bedrock-content-type" => {
                return Err(format!("custom header {:?} is reserved", name));
            }
            _ => {}
        }
        let canon = canonical_header_key(name);
        if h.contains_key(&canon) {
            return Err(format!("duplicate custom header {:?}", canon));
        }
        h.insert(canon, value.to_string());
    }
    Ok(h)
}

pub fn validate_bedrock_gateway(
    base_url: &str,
    token: &str,
    model: &str,
    headers: &str,
) -> Result<BTreeMap<String, String>, String> {
    let valid_url = (|| -> Option<()> {
        let (scheme, rest) = base_url.split_once("://")?;
        if rest.contains('?') || rest.contains('#') {
            return None;
        }
        let authority = rest.split('/').next()?;
        if authority.is_empty() || authority.contains('@') {
            return None;
        }
        let hostname = if authority.starts_with('[') {
            let end = authority.find(']')?;
            &authority[1..end]
        } else {
            authority.split(':').next()?
        };
        if hostname.is_empty() {
            return None;
        }
        let is_local = hostname == "localhost" || hostname == "127.0.0.1" || hostname == "::1";
        if scheme != "https" && !(scheme == "http" && is_local) {
            return None;
        }
        Some(())
    })();
    if valid_url.is_none() {
        return Err("Bedrock gateway requires an HTTPS base URL (HTTP only for localhost)".to_string());
    }
    if !valid_header_value(token.trim()) {
        return Err("Bedrock gateway requires a bearer token".to_string());
    }
    if model.trim().is_empty() || model.contains(['?', '#', '\r', '\n']) {
        return Err("Bedrock gateway requires a valid model ID".to_string());
    }
    parse_bedrock_gateway_headers(headers)
}

fn url_path(raw: &str) -> &str {
    let Some((_, rest)) = raw.split_once("://") else {
        return "";
    };
    match rest.find('/') {
        Some(i) => {
            let p = &rest[i..];
            p.split(['?', '#']).next().unwrap_or(p)
        }
        None => "",
    }
}

fn pct_encode_path_seg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

pub struct BedrockGatewayTransport {
    pub base: Arc<dyn HttpTransport>,
    pub base_url: String,
    pub token: String,
    pub model: String,
    pub headers: BTreeMap<String, String>,
    chat_request: Mutex<bool>,
}

impl BedrockGatewayTransport {
    pub fn new(
        base: Arc<dyn HttpTransport>,
        base_url: String,
        token: String,
        model: String,
        headers: BTreeMap<String, String>,
    ) -> Self {
        Self {
            base,
            base_url,
            token,
            model,
            headers,
            chat_request: Mutex::new(false),
        }
    }

    async fn invoke(
        &self,
        orig: &HttpRequest,
        target_url: &str,
        raw: Vec<u8>,
        streaming: bool,
    ) -> Result<HttpResponse, String> {
        let mut hdrs = orig.headers.clone();
        hdrs.retain(|k, _| {
            !k.eq_ignore_ascii_case("x-api-key") && !k.eq_ignore_ascii_case("anthropic-version")
        });
        hdrs.insert("Authorization".to_string(), format!("Bearer {}", self.token));
        hdrs.insert("Content-Type".to_string(), "application/json".to_string());
        hdrs.insert("X-Amzn-Bedrock-Accept".to_string(), "application/json".to_string());
        hdrs.insert(
            "Accept".to_string(),
            if streaming {
                "application/vnd.amazon.eventstream".to_string()
            } else {
                "application/json".to_string()
            },
        );
        for (k, v) in &self.headers {
            hdrs.insert(k.clone(), v.clone());
        }
        self.base
            .round_trip(HttpRequest {
                method: orig.method.clone(),
                url: target_url.to_string(),
                headers: hdrs,
                body: raw,
            })
            .await
    }
}

#[async_trait]
impl HttpTransport for BedrockGatewayTransport {
    async fn round_trip(&self, req: HttpRequest) -> Result<HttpResponse, String> {
        let expected_path = format!("{}/v1/messages", url_path(&self.base_url).trim_end_matches('/'));
        if url_path(&req.url) != expected_path {
            return Err("unexpected Bedrock gateway request path".to_string());
        }
        let mut body: serde_json::Map<String, Value> =
            serde_json::from_slice(&req.body).map_err(|e| e.to_string())?;
        let streaming = body
            .get("stream")
            .and_then(|v| v.as_bool())
            .ok_or_else(|| "missing stream mode".to_string())?;
        body.remove("stream");
        body.remove("model");
        body.insert(
            "anthropic_version".to_string(),
            Value::String("bedrock-2023-05-31".to_string()),
        );
        let mut raw = serde_json::to_vec(&body).map_err(|e| e.to_string())?;

        let suffix = if streaming {
            "/invoke-with-response-stream"
        } else {
            "/invoke"
        };
        let target_url = format!(
            "{}/model/{}{}",
            self.base_url.trim_end_matches('/'),
            pct_encode_path_seg(&self.model),
            suffix
        );

        let prefer_chat = *self.chat_request.lock();
        let mut sent_chat = false;
        if prefer_chat {
            if let Some(rewritten) = anthropic_request_to_chat_completion(&raw) {
                raw = rewritten;
                sent_chat = true;
            }
        }

        let mut resp = self.invoke(&req, &target_url, raw.clone(), streaming).await?;
        if resp.status == 400 && !sent_chat {
            if let Some(rewritten) = anthropic_request_to_chat_completion(&raw) {
                resp = self.invoke(&req, &target_url, rewritten, streaming).await?;
                if (200..300).contains(&resp.status) {
                    *self.chat_request.lock() = true;
                }
            }
        }

        if !(200..300).contains(&resp.status) {
            let mut quota_exhausted = false;
            if resp.status == 429 {
                let sample = &resp.body[..resp.body.len().min(64 << 10)];
                quota_exhausted = is_quota_exhausted_message(&String::from_utf8_lossy(sample));
            }
            let mut message = format!("Bedrock gateway returned HTTP {}", resp.status);
            if quota_exhausted {
                message.push_str(": quota_exceeded");
            }
            let sanitized = serde_json::json!({ "message": message }).to_string().into_bytes();
            let mut headers = HashMap::new();
            headers.insert("Content-Type".to_string(), "application/json".to_string());
            if let Some(ra) = resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("Retry-After"))
                .map(|(_, v)| v.clone())
            {
                headers.insert("Retry-After".to_string(), ra);
            }
            return Ok(HttpResponse {
                status: resp.status,
                status_text: resp.status_text,
                headers,
                body: sanitized,
            });
        }

        if !streaming {
            let adapted = rewrite_bedrock_model_json(&resp.body).map_err(|e| e.msg)?;
            let mut headers = resp.headers.clone();
            headers.insert("Content-Type".to_string(), "application/json".to_string());
            return Ok(HttpResponse {
                status: resp.status,
                status_text: resp.status_text,
                headers,
                body: adapted,
            });
        }

        let content_type = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
            .map(|(_, v)| v.to_ascii_lowercase())
            .unwrap_or_default();

        if !content_type.starts_with("application/vnd.amazon.eventstream") {
            let sse = match chat_completion_to_sse(&resp.body)? {
                Some(s) => s,
                None => return Err("Bedrock gateway returned a non-eventstream response".to_string()),
            };
            let mut headers = resp.headers.clone();
            headers.insert("Content-Type".to_string(), "text/event-stream".to_string());
            return Ok(HttpResponse {
                status: resp.status,
                status_text: resp.status_text,
                headers,
                body: sse.into_bytes(),
            });
        }

        let sse = decode_eventstream_to_sse(&resp.body)?;
        let mut headers = resp.headers.clone();
        headers.insert("Content-Type".to_string(), "text/event-stream".to_string());
        Ok(HttpResponse {
            status: resp.status,
            status_text: resp.status_text,
            headers,
            body: sse.into_bytes(),
        })
    }
}

/// Decodes AWS EventStream binary frames into Anthropic SSE text.
pub fn decode_eventstream_to_sse(mut bytes: &[u8]) -> Result<String, String> {
    let mut out = String::new();
    let mut chat = ChatChunkWriter::default();
    let mut saw_chat = false;

    while !bytes.is_empty() {
        if bytes.len() < 16 {
            return Err("truncated eventstream frame".to_string());
        }
        let total_len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        let headers_len = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]) as usize;
        if total_len < 16 || total_len > bytes.len() || 12 + headers_len > total_len - 4 {
            return Err("invalid eventstream frame lengths".to_string());
        }
        let frame = &bytes[..total_len];
        bytes = &bytes[total_len..];

        let headers_slice = &frame[12..12 + headers_len];
        let payload_slice = &frame[12 + headers_len..total_len - 4];

        let headers = parse_eventstream_headers(headers_slice)?;
        let msg_type = headers.get(":message-type").map(String::as_str).unwrap_or("");
        if msg_type == "exception" || msg_type == "error" {
            return Err("Bedrock gateway stream exception".to_string());
        }
        let evt_type = headers.get(":event-type").map(String::as_str).unwrap_or("");
        if msg_type != "event" || evt_type != "chunk" {
            return Err("unexpected Bedrock gateway event frame".to_string());
        }

        let mut decoded_payload: Vec<u8> = payload_slice.to_vec();
        if let Ok(wrapper) = serde_json::from_slice::<BytesWrapper>(payload_slice) {
            if !wrapper.bytes.is_empty() {
                decoded_payload = base64::engine::general_purpose::STANDARD
                    .decode(&wrapper.bytes)
                    .map_err(|e| e.to_string())?;
            }
        }

        match bedrock_payload_kind(&decoded_payload) {
            "chat" => {
                saw_chat = true;
                chat.write(&decoded_payload, &mut out)?;
            }
            "anthropic" => {
                if saw_chat {
                    return Err("invalid Bedrock gateway event".to_string());
                }
                let val: Value = serde_json::from_slice(&decoded_payload).map_err(|e| e.to_string())?;
                let compact = serde_json::to_string(&val).map_err(|e| e.to_string())?;
                let ev_type = val.get("type").and_then(|t| t.as_str()).unwrap_or("");
                out.push_str(&format!("event: {}\ndata: {}\n\n", ev_type, compact));
            }
            _ => return Err("invalid Bedrock gateway event".to_string()),
        }
    }

    if saw_chat {
        chat.close(&mut out)?;
    }
    Ok(out)
}

#[derive(Deserialize)]
struct BytesWrapper {
    #[serde(default)]
    bytes: String,
}

fn parse_eventstream_headers(mut slice: &[u8]) -> Result<HashMap<String, String>, String> {
    let mut map = HashMap::new();
    while !slice.is_empty() {
        let name_len = slice[0] as usize;
        slice = &slice[1..];
        if slice.len() < name_len + 1 {
            return Err("truncated eventstream header".to_string());
        }
        let name = String::from_utf8_lossy(&slice[..name_len]).to_string();
        let val_type = slice[name_len];
        slice = &slice[name_len + 1..];
        match val_type {
            0 | 1 => {} // bool true/false, 0 bytes
            2 => slice = slice.get(1..).ok_or("truncated header")?,
            3 => slice = slice.get(2..).ok_or("truncated header")?,
            4 => slice = slice.get(4..).ok_or("truncated header")?,
            5 | 8 => slice = slice.get(8..).ok_or("truncated header")?,
            6 | 7 => {
                if slice.len() < 2 {
                    return Err("truncated header length".to_string());
                }
                let vlen = u16::from_be_bytes([slice[0], slice[1]]) as usize;
                slice = &slice[2..];
                if slice.len() < vlen {
                    return Err("truncated header value".to_string());
                }
                if val_type == 7 {
                    let val = String::from_utf8_lossy(&slice[..vlen]).to_string();
                    map.insert(name, val);
                }
                slice = &slice[vlen..];
            }
            9 => slice = slice.get(16..).ok_or("truncated header")?,
            _ => return Err("unsupported eventstream header type".to_string()),
        }
    }
    Ok(map)
}

#[derive(Deserialize)]
struct AnthInMessage {
    #[serde(default)]
    role: String,
    #[serde(default)]
    content: Value,
}

#[derive(Deserialize)]
struct AnthInBlock {
    #[serde(rename = "type", default)]
    block_type: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    thinking: String,
    #[serde(default)]
    id: String,
    #[serde(default)]
    name: String,
    #[serde(default)]
    input: Value,
    #[serde(default)]
    tool_use_id: String,
    #[serde(default)]
    content: Value,
}

#[derive(Serialize)]
struct OaOutMessage {
    role: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    content: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    reasoning: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    tool_call_id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tool_calls: Vec<OaOutCall>,
}

#[derive(Serialize)]
struct OaOutCall {
    id: String,
    #[serde(rename = "type")]
    call_type: String,
    function: OaOutFunction,
}

#[derive(Serialize)]
struct OaOutFunction {
    name: String,
    arguments: String,
}

#[derive(Serialize)]
struct OaOutTool {
    #[serde(rename = "type")]
    tool_type: String,
    function: OaOutToolFn,
}

#[derive(Serialize)]
struct OaOutToolFn {
    name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    parameters: Option<Value>,
}

#[derive(Serialize)]
struct ChatInvokeRequest {
    #[serde(skip_serializing_if = "is_zero_i64")]
    max_tokens: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    temperature: Option<f64>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    stop: Vec<String>,
    messages: Vec<OaOutMessage>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    tools: Vec<OaOutTool>,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

pub fn anthropic_request_to_chat_completion(raw: &[u8]) -> Option<Vec<u8>> {
    #[derive(Deserialize)]
    struct Doc {
        #[serde(default)]
        max_tokens: i64,
        temperature: Option<f64>,
        #[serde(default)]
        stop_sequences: Vec<String>,
        #[serde(default)]
        system: Value,
        #[serde(default)]
        messages: Vec<AnthInMessage>,
        #[serde(default)]
        tools: Vec<ToolDoc>,
    }
    #[derive(Deserialize)]
    struct ToolDoc {
        #[serde(default)]
        name: String,
        #[serde(default)]
        description: String,
        #[serde(default)]
        input_schema: Value,
    }

    let doc: Doc = serde_json::from_slice(raw).ok()?;
    let mut msgs = Vec::new();
    let sys = json_text(&doc.system);
    if !sys.is_empty() {
        msgs.push(OaOutMessage {
            role: "system".to_string(),
            content: sys,
            reasoning: String::new(),
            tool_call_id: String::new(),
            tool_calls: vec![],
        });
    }
    for m in doc.messages {
        msgs.extend(openai_messages(m));
    }
    if msgs.is_empty() {
        return None;
    }

    let mut tools = Vec::new();
    for t in doc.tools {
        if t.name.is_empty() {
            continue;
        }
        let params = if t.input_schema.is_null() {
            serde_json::json!({"type": "object"})
        } else {
            t.input_schema
        };
        tools.push(OaOutTool {
            tool_type: "function".to_string(),
            function: OaOutToolFn {
                name: t.name,
                description: t.description,
                parameters: Some(params),
            },
        });
    }

    let out = ChatInvokeRequest {
        max_tokens: doc.max_tokens,
        temperature: doc.temperature,
        stop: doc.stop_sequences,
        messages: msgs,
        tools,
    };
    serde_json::to_vec(&out).ok()
}

fn openai_messages(m: AnthInMessage) -> Vec<OaOutMessage> {
    if !m.content.is_array() {
        let mut text = json_text(&m.content);
        if text.is_empty() && m.role.is_empty() {
            return vec![];
        }
        if m.role == "assistant" && text.is_empty() {
            text = "…".to_string();
        }
        if text.is_empty() {
            return vec![];
        }
        return vec![OaOutMessage {
            role: m.role,
            content: text,
            reasoning: String::new(),
            tool_call_id: String::new(),
            tool_calls: vec![],
        }];
    }

    let blocks: Vec<AnthInBlock> = serde_json::from_value(m.content).unwrap_or_default();
    if m.role == "assistant" {
        let mut msg = OaOutMessage {
            role: "assistant".to_string(),
            content: String::new(),
            reasoning: String::new(),
            tool_call_id: String::new(),
            tool_calls: vec![],
        };
        for b in blocks {
            match b.block_type.as_str() {
                "text" => msg.content.push_str(&b.text),
                "thinking" => msg.reasoning.push_str(&b.thinking),
                "tool_use" => {
                    let id = if b.id.is_empty() {
                        format!("tool_{}", msg.tool_calls.len())
                    } else {
                        b.id
                    };
                    let args = if b.input.is_object() || b.input.is_array() {
                        serde_json::to_string(&b.input).unwrap_or_else(|_| "{}".to_string())
                    } else {
                        "{}".to_string()
                    };
                    msg.tool_calls.push(OaOutCall {
                        id,
                        call_type: "function".to_string(),
                        function: OaOutFunction {
                            name: b.name,
                            arguments: args,
                        },
                    });
                }
                _ => {}
            }
        }
        if msg.content.is_empty() && msg.tool_calls.is_empty() {
            msg.content = "…".to_string();
        }
        return vec![msg];
    }

    let mut text = String::new();
    let mut tool_msgs = Vec::new();
    for b in blocks {
        match b.block_type.as_str() {
            "text" => text.push_str(&b.text),
            "tool_result" => tool_msgs.push(OaOutMessage {
                role: "tool".to_string(),
                content: json_text(&b.content),
                reasoning: String::new(),
                tool_call_id: b.tool_use_id,
                tool_calls: vec![],
            }),
            _ => {}
        }
    }
    if !text.is_empty() {
        tool_msgs.push(OaOutMessage {
            role: "user".to_string(),
            content: text,
            reasoning: String::new(),
            tool_call_id: String::new(),
            tool_calls: vec![],
        });
    }
    tool_msgs
}

pub fn rewrite_bedrock_model_json(raw: &[u8]) -> Result<Vec<u8>, BedrockGatewayError> {
    if is_anthropic_model_json(raw) {
        return Ok(raw.to_vec());
    }
    anthropic_from_chat_completion(raw).ok_or_else(|| bedrock_shape_error(raw))
}

fn is_anthropic_model_json(raw: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(raw) else {
        return false;
    };
    let t = v.get("type").and_then(|x| x.as_str()).unwrap_or("");
    if t == "message" || t == "error" {
        return true;
    }
    v.get("content").is_some_and(|c| c.is_array())
}

fn bedrock_shape_error(raw: &[u8]) -> BedrockGatewayError {
    let Ok(v) = serde_json::from_slice::<Value>(raw) else {
        return BedrockGatewayError {
            msg: "Bedrock gateway response was not JSON".to_string(),
        };
    };
    let Some(obj) = v.as_object() else {
        return BedrockGatewayError {
            msg: "Bedrock gateway response was not a JSON object".to_string(),
        };
    };
    let mut keys: Vec<String> = obj.keys().cloned().collect();
    keys.sort();
    if keys.len() > 8 {
        keys.truncate(8);
        keys.push("…".to_string());
    }
    let finish = obj
        .get("choices")
        .and_then(|c| c.as_array())
        .and_then(|arr| arr.first())
        .and_then(|ch| ch.get("finish_reason"))
        .and_then(|f| f.as_str())
        .unwrap_or("");
    let object_str = obj.get("object").and_then(|o| o.as_str()).unwrap_or("");
    BedrockGatewayError {
        msg: format!(
            "Bedrock gateway response was not an Anthropic message or a chat completion (object={}, finish_reason={}, keys={})",
            object_str,
            finish,
            keys.join(",")
        ),
    }
}

#[derive(Deserialize, Default)]
struct ChatDoc {
    #[serde(default)]
    object: String,
    #[serde(default)]
    choices: Vec<ChatChoice>,
    #[serde(default)]
    usage: ChatUsageBlock,
}

#[derive(Deserialize, Default)]
struct ChatChoice {
    #[serde(default)]
    finish_reason: String,
    #[serde(default)]
    message: ChatMessage,
    #[serde(default)]
    delta: ChatMessage,
}

#[derive(Deserialize, Default)]
struct ChatMessage {
    #[serde(default)]
    content: Value,
    #[serde(default)]
    reasoning: String,
    #[serde(default)]
    reasoning_content: String,
    #[serde(default)]
    reasoning_text: String,
    #[serde(default)]
    tool_calls: Vec<ChatToolCall>,
}

#[derive(Deserialize, Default)]
struct ChatToolCall {
    #[serde(default)]
    index: usize,
    #[serde(default)]
    id: String,
    #[serde(default)]
    function: ChatToolFn,
}

#[derive(Deserialize, Default)]
struct ChatToolFn {
    #[serde(default)]
    name: String,
    #[serde(default)]
    arguments: String,
}

#[derive(Deserialize, Default)]
struct ChatUsageBlock {
    #[serde(default)]
    prompt_tokens: i64,
    #[serde(default)]
    completion_tokens: i64,
}

#[derive(Serialize)]
struct AnthBlock {
    #[serde(rename = "type")]
    block_type: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    text: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    thinking: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    input: Option<Value>,
}

#[derive(Serialize)]
struct AnthMessage {
    #[serde(rename = "type")]
    msg_type: String,
    role: String,
    content: Vec<AnthBlock>,
    #[serde(skip_serializing_if = "String::is_empty")]
    stop_reason: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    usage: Option<AnthUsage>,
}

#[derive(Serialize)]
struct AnthUsage {
    input_tokens: i64,
    output_tokens: i64,
}

pub fn anthropic_from_chat_completion(raw: &[u8]) -> Option<Vec<u8>> {
    let doc: ChatDoc = serde_json::from_slice(raw).ok()?;
    if doc.object != "chat.completion" {
        return None;
    }
    let mut msg = AnthMessage {
        msg_type: "message".to_string(),
        role: "assistant".to_string(),
        content: vec![],
        stop_reason: String::new(),
        usage: None,
    };
    if let Some(ch) = doc.choices.into_iter().next() {
        msg.content = blocks_from_message(ch.message);
        msg.stop_reason = map_finish_reason(&ch.finish_reason);
    }
    if doc.usage.prompt_tokens != 0 || doc.usage.completion_tokens != 0 {
        msg.usage = Some(AnthUsage {
            input_tokens: doc.usage.prompt_tokens,
            output_tokens: doc.usage.completion_tokens,
        });
    }
    serde_json::to_vec(&msg).ok()
}

fn blocks_from_message(m: ChatMessage) -> Vec<AnthBlock> {
    let mut blocks = Vec::new();
    let think = pick_reasoning_text(&[&m.reasoning, &m.reasoning_content, &m.reasoning_text]);
    if !think.is_empty() {
        blocks.push(AnthBlock {
            block_type: "thinking".to_string(),
            text: String::new(),
            thinking: think,
            id: String::new(),
            name: String::new(),
            input: None,
        });
    }
    let text = json_text(&m.content);
    if !text.is_empty() {
        blocks.push(AnthBlock {
            block_type: "text".to_string(),
            text,
            thinking: String::new(),
            id: String::new(),
            name: String::new(),
            input: None,
        });
    }
    for (i, tc) in m.tool_calls.into_iter().enumerate() {
        let id = if tc.id.is_empty() {
            format!("tool_{}", i)
        } else {
            tc.id
        };
        let name = if tc.function.name.is_empty() {
            "tool".to_string()
        } else {
            tc.function.name
        };
        let input = tool_input(&tc.function.arguments);
        blocks.push(AnthBlock {
            block_type: "tool_use".to_string(),
            text: String::new(),
            thinking: String::new(),
            id,
            name,
            input: Some(input),
        });
    }
    blocks
}

fn pick_reasoning_text(fields: &[&str]) -> String {
    for f in fields {
        if !f.is_empty() {
            return (*f).to_string();
        }
    }
    String::new()
}

fn json_text(raw: &Value) -> String {
    if raw.is_null() {
        return String::new();
    }
    if let Some(s) = raw.as_str() {
        return s.to_string();
    }
    if let Some(arr) = raw.as_array() {
        let mut out = String::new();
        for p in arr {
            let t = p.get("type").and_then(|v| v.as_str()).unwrap_or("");
            if t.is_empty() || t == "text" {
                if let Some(txt) = p.get("text").and_then(|v| v.as_str()) {
                    out.push_str(txt);
                }
            }
        }
        return out;
    }
    String::new()
}

fn tool_input(arguments: &str) -> Value {
    let trimmed = arguments.trim();
    if !trimmed.is_empty() && (trimmed.starts_with('{') || trimmed.starts_with('[')) {
        if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
            return v;
        }
    }
    serde_json::json!({})
}

fn map_finish_reason(s: &str) -> String {
    match s {
        "stop" => "end_turn".to_string(),
        "length" => "max_tokens".to_string(),
        "tool_calls" => "tool_use".to_string(),
        other => other.to_string(),
    }
}

pub fn chat_completion_to_sse(raw: &[u8]) -> Result<Option<String>, String> {
    let doc: ChatDoc = match serde_json::from_slice(raw) {
        Ok(d) => d,
        Err(_) => return Ok(None),
    };
    if doc.object != "chat.completion" {
        return Ok(None);
    }
    let mut out = String::new();
    let mut c = ChatChunkWriter::default();
    c.write(raw, &mut out)?;
    c.finish("", &mut out)?;
    Ok(Some(out))
}

fn bedrock_payload_kind(payload: &[u8]) -> &'static str {
    let Ok(v) = serde_json::from_slice::<Value>(payload) else {
        return "invalid";
    };
    let obj = v.get("object").and_then(|o| o.as_str()).unwrap_or("");
    if obj == "chat.completion" || obj == "chat.completion.chunk" {
        return "chat";
    }
    let ty = v.get("type").and_then(|t| t.as_str()).unwrap_or("");
    if valid_event_type(ty) {
        return "anthropic";
    }
    "invalid"
}

fn valid_event_type(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

#[derive(Default)]
struct ChatChunkWriter {
    started: bool,
    finished: bool,
    input: i64,
    output: i64,
    tools: HashMap<usize, ChatToolState>,
}

#[derive(Default)]
struct ChatToolState {
    started: bool,
    id: String,
    name: String,
    pending: String,
}

impl ChatChunkWriter {
    fn write(&mut self, payload: &[u8], out: &mut String) -> Result<(), String> {
        let mut doc: ChatDoc = serde_json::from_slice(payload)
            .map_err(|_| "invalid Bedrock gateway event".to_string())?;
        if doc.usage.prompt_tokens != 0 {
            self.input = doc.usage.prompt_tokens;
        }
        if doc.usage.completion_tokens != 0 {
            self.output = doc.usage.completion_tokens;
        }
        if doc.choices.is_empty() {
            return Ok(());
        }
        let mut ch = doc.choices.remove(0);
        self.emit_message(ch.delta, out)?;
        for (i, tc) in ch.message.tool_calls.iter_mut().enumerate() {
            tc.index = i;
        }
        self.emit_message(ch.message, out)?;
        if !ch.finish_reason.is_empty() {
            self.finish(&map_finish_reason(&ch.finish_reason), out)?;
        }
        Ok(())
    }

    fn emit_message(&mut self, m: ChatMessage, out: &mut String) -> Result<(), String> {
        let think = pick_reasoning_text(&[&m.reasoning, &m.reasoning_content, &m.reasoning_text]);
        let text = json_text(&m.content);
        if think.is_empty() && text.is_empty() && m.tool_calls.is_empty() {
            return Ok(());
        }
        self.ensure_start(out)?;
        if !think.is_empty() {
            write_sse(
                out,
                "content_block_delta",
                &serde_json::json!({
                    "type": "content_block_delta",
                    "delta": { "type": "thinking_delta", "thinking": think }
                }),
            )?;
        }
        if !text.is_empty() {
            write_sse(
                out,
                "content_block_delta",
                &serde_json::json!({
                    "type": "content_block_delta",
                    "delta": { "type": "text_delta", "text": text }
                }),
            )?;
        }
        for tc in m.tool_calls {
            self.emit_tool(tc, out)?;
        }
        Ok(())
    }

    fn emit_tool(&mut self, tc: ChatToolCall, out: &mut String) -> Result<(), String> {
        let st = self.tools.entry(tc.index).or_default();
        if !tc.id.is_empty() {
            st.id = tc.id;
        }
        if !tc.function.name.is_empty() {
            st.name = tc.function.name;
        }
        if !st.started {
            st.pending.push_str(&tc.function.arguments);
            if st.name.is_empty() {
                return Ok(());
            }
            if st.id.is_empty() {
                st.id = format!("tool_{}", tc.index);
            }
            st.started = true;
            write_sse(
                out,
                "content_block_start",
                &serde_json::json!({
                    "type": "content_block_start",
                    "content_block": {
                        "type": "tool_use",
                        "id": st.id,
                        "name": st.name
                    }
                }),
            )?;
            if st.pending.is_empty() {
                return Ok(());
            }
            let frag = std::mem::take(&mut st.pending);
            return write_sse(
                out,
                "content_block_delta",
                &serde_json::json!({
                    "type": "content_block_delta",
                    "delta": { "type": "input_json_delta", "partial_json": frag }
                }),
            );
        }
        if tc.function.arguments.is_empty() {
            return Ok(());
        }
        write_sse(
            out,
            "content_block_delta",
            &serde_json::json!({
                "type": "content_block_delta",
                "delta": { "type": "input_json_delta", "partial_json": tc.function.arguments }
            }),
        )
    }

    fn ensure_start(&mut self, out: &mut String) -> Result<(), String> {
        if self.started {
            return Ok(());
        }
        self.started = true;
        write_sse(
            out,
            "message_start",
            &serde_json::json!({
                "type": "message_start",
                "message": { "usage": { "input_tokens": self.input, "output_tokens": 0 } }
            }),
        )
    }

    fn finish(&mut self, stop: &str, out: &mut String) -> Result<(), String> {
        if self.finished {
            return Ok(());
        }
        self.ensure_start(out)?;
        self.finished = true;
        let stop_reason = if stop.is_empty() { "end_turn" } else { stop };
        write_sse(
            out,
            "message_delta",
            &serde_json::json!({
                "type": "message_delta",
                "delta": { "stop_reason": stop_reason },
                "usage": { "input_tokens": self.input, "output_tokens": self.output }
            }),
        )?;
        write_sse(
            out,
            "message_stop",
            &serde_json::json!({ "type": "message_stop" }),
        )
    }

    fn close(&mut self, out: &mut String) -> Result<(), String> {
        if self.finished || !self.started {
            return Ok(());
        }
        self.finish("end_turn", out)
    }
}

fn write_sse(out: &mut String, event: &str, payload: &Value) -> Result<(), String> {
    let b = serde_json::to_string(payload).map_err(|e| e.to_string())?;
    out.push_str(&format!("event: {}\ndata: {}\n\n", event, b));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bedrock_headers_validation() {
        let h = parse_bedrock_gateway_headers("X-Team: purple\r\nX-Env: prod\n").unwrap();
        assert_eq!(h.get("X-Team").map(String::as_str), Some("purple"));
        assert_eq!(h.get("X-Env").map(String::as_str), Some("prod"));

        assert!(parse_bedrock_gateway_headers("Authorization: Bearer x").is_err());
        assert!(parse_bedrock_gateway_headers("X-Dup: a\nX-Dup: b").is_err());
        assert!(parse_bedrock_gateway_headers("Bad Header: v").is_err());
        assert!(parse_bedrock_gateway_headers("X-Ctrl: bad\nvalue").is_err());
    }

    #[test]
    fn validate_bedrock_gateway_rules() {
        assert!(validate_bedrock_gateway(
            "https://gw.example.com/bedrock",
            "tok-123",
            "anthropic.claude-3",
            ""
        )
        .is_ok());
        assert!(validate_bedrock_gateway(
            "http://127.0.0.1:8080/bedrock",
            "tok-123",
            "anthropic.claude-3",
            ""
        )
        .is_ok());
        assert!(validate_bedrock_gateway(
            "http://remote.example.com/bedrock",
            "tok-123",
            "anthropic.claude-3",
            ""
        )
        .is_err());
        assert!(validate_bedrock_gateway(
            "https://gw.example.com",
            "",
            "anthropic.claude-3",
            ""
        )
        .is_err());
    }

    #[test]
    fn rewrite_chat_completion_to_anthropic() {
        let oa = serde_json::json!({
            "object": "chat.completion",
            "choices": [{
                "finish_reason": "tool_calls",
                "message": {
                    "reasoning_content": "let me think",
                    "content": "calling tool",
                    "tool_calls": [{
                        "id": "call_1",
                        "function": { "name": "scan", "arguments": "{\"target\":\"example.com\"}" }
                    }]
                }
            }],
            "usage": { "prompt_tokens": 12, "completion_tokens": 8 }
        });
        let raw = serde_json::to_vec(&oa).unwrap();
        let adapted = rewrite_bedrock_model_json(&raw).unwrap();
        let v: Value = serde_json::from_slice(&adapted).unwrap();
        assert_eq!(v["type"], "message");
        assert_eq!(v["stop_reason"], "tool_use");
        assert_eq!(v["content"][0]["type"], "thinking");
        assert_eq!(v["content"][1]["type"], "text");
        assert_eq!(v["content"][2]["type"], "tool_use");
        assert_eq!(v["content"][2]["name"], "scan");
    }

    fn build_eventstream_frame(event_type: &str, payload: &[u8]) -> Vec<u8> {
        let mut hdrs = Vec::new();
        for (k, v) in [(":message-type", "event"), (":event-type", event_type)] {
            hdrs.push(k.len() as u8);
            hdrs.extend_from_slice(k.as_bytes());
            hdrs.push(7); // string
            hdrs.extend_from_slice(&(v.len() as u16).to_be_bytes());
            hdrs.extend_from_slice(v.as_bytes());
        }
        let total_len = (12 + hdrs.len() + payload.len() + 4) as u32;
        let headers_len = hdrs.len() as u32;
        let mut frame = Vec::with_capacity(total_len as usize);
        frame.extend_from_slice(&total_len.to_be_bytes());
        frame.extend_from_slice(&headers_len.to_be_bytes());
        frame.extend_from_slice(&0u32.to_be_bytes()); // prelude crc
        frame.extend_from_slice(&hdrs);
        frame.extend_from_slice(payload);
        frame.extend_from_slice(&0u32.to_be_bytes()); // message crc
        frame
    }

    #[test]
    fn decode_eventstream_chat_chunks_to_sse() {
        let chunk1 = serde_json::json!({
            "object": "chat.completion.chunk",
            "choices": [{ "delta": { "content": "hello " } }]
        });
        let chunk2 = serde_json::json!({
            "object": "chat.completion.chunk",
            "choices": [{ "delta": { "content": "world" }, "finish_reason": "stop" }],
            "usage": { "prompt_tokens": 5, "completion_tokens": 2 }
        });
        let w1 = serde_json::json!({
            "bytes": base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&chunk1).unwrap())
        });
        let w2 = serde_json::json!({
            "bytes": base64::engine::general_purpose::STANDARD.encode(serde_json::to_vec(&chunk2).unwrap())
        });
        let mut stream = build_eventstream_frame("chunk", &serde_json::to_vec(&w1).unwrap());
        stream.extend_from_slice(&build_eventstream_frame("chunk", &serde_json::to_vec(&w2).unwrap()));

        let sse = decode_eventstream_to_sse(&stream).unwrap();
        assert!(sse.contains("event: message_start"));
        assert!(sse.contains("hello "));
        assert!(sse.contains("world"));
        assert!(sse.contains("event: message_stop"));
    }
}
