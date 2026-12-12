//! Live runtime MCP tool adapters and `ToolRegistry` integration.
//!
//! Wraps discovered/configured MCP servers (Streamable HTTP / SSE JSON-RPC 2.0,
//! local stdio JSON-RPC 2.0, and task-scoped sandboxed stdio via `mcp_sandbox`
//! / `apex-mcp-bridge`) into [`apex_support::harness::CoreTool`] instances
//! enforcing per-call timeouts, bounded output, SSRF/loopback protection, and
//! clean error reporting.

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::time::Duration;

use apex_agent::sandbox::{ApexSandboxRunInfo, current_sandbox_executor};
use apex_db::DB;
use apex_db::config::{MCPServer, MCPTool as DbMcpTool};
use apex_sandbox::{MCPRequest, MODE_REQUIRED};
use apex_support::harness::CoreTool;
use apex_support::llm::Context;
use async_trait::async_trait;
use serde_json::{Map, Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::Mutex;
use tracing::{debug, warn};
use url::Url;

use crate::Server;
use crate::execpriv::ExecPrivilege;
use crate::mcp_sandbox::{
    TaskMcpClient, TaskMcpTransport, connect_task_mcp, decode_mcp_tool_result,
};
use crate::mcpdiscover::{json_str_map, json_str_slice, sandbox_blocks_stdio_mcp_with_mode};
use crate::tool_registry::RunScope;

/// Default per-call timeout for MCP tool execution.
pub const DEFAULT_MCP_TIMEOUT: Duration = Duration::from_secs(120);

/// Default maximum character length returned to the model from an MCP tool call.
pub const DEFAULT_MAX_OUTPUT_CHARS: usize = 30_000;

/// Maximum buffered HTTP/JSON-RPC response size (8 MiB, matching `apex-mcphttp`).
pub const MAX_MCP_RPC_BYTES: usize = 8 << 20;

/// Preferred Streamable HTTP MCP protocol version.
pub const MCP_PROTOCOL_VERSION: &str = "2025-11-25";

/// Fallback MCP protocol version for older Streamable HTTP / stdio servers.
pub const MCP_LEGACY_PROTOCOL_VERSION: &str = "2024-11-05";

/// Opt-in environment variable allowing remote HTTP/SSE MCP clients to dial
/// loopback addresses (`127.0.0.0/8`, `::1`). Matches `apex-mcphttp`.
pub const ALLOW_LOCAL_TARGETS_ENV: &str = "ARTEX_MCP_ALLOW_LOCAL";

/// Canonical tool name shared across apex (`mcp__<server>__<tool>`).
/// Avoids double-prefixing if the server already returned a prefixed name.
pub fn mcp_tool_name(server: &str, tool: &str) -> String {
    let prefix = format!("mcp__{server}__");
    if tool.starts_with(&prefix) {
        tool.to_string()
    } else {
        format!("{prefix}{tool}")
    }
}

/// Returns whether `ARTEX_MCP_ALLOW_LOCAL` opts in to dialing loopback targets.
pub fn allow_local_targets() -> bool {
    match std::env::var(ALLOW_LOCAL_TARGETS_ENV) {
        Ok(v) => {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        }
        Err(_) => false,
    }
}

fn is_nat64_well_known(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0
}

fn is_nat64_local(v6: Ipv6Addr) -> bool {
    let s = v6.segments();
    s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001
}

fn is_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4 == Ipv4Addr::new(100, 100, 100, 200) || v4 == Ipv4Addr::new(168, 63, 129, 16)
        }
        IpAddr::V6(v6) => v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.is_loopback(),
            None => v6.is_loopback(),
        },
    }
}

/// Checks whether an IP is blocked by default for remote HTTP/SSE MCP endpoints
/// (loopback, link-local including cloud metadata, unspecified, multicast).
/// RFC1918 LAN addresses remain allowed, matching `apex-mcphttp::ssrf`.
pub fn is_blocked_mcp_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_mcp_ip(IpAddr::V4(v4));
            }
            if is_nat64_well_known(v6) {
                let o = v6.octets();
                return is_blocked_mcp_ip(IpAddr::V4(Ipv4Addr::new(o[12], o[13], o[14], o[15])));
            }
            if is_nat64_local(v6) || is_metadata_ip(IpAddr::V6(v6)) {
                return true;
            }
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unspecified()
                || v6.is_multicast()
        }
        IpAddr::V4(v4) => {
            if is_metadata_ip(IpAddr::V4(v4)) {
                return true;
            }
            v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_multicast()
        }
    }
}

/// Evaluates whether dialing `ip` is permitted under the SSRF guard.
/// `allow_local` exempts loopback only; link-local and metadata stay refused.
pub fn dial_allowed(ip: IpAddr, allow_local: bool) -> bool {
    if allow_local && is_loopback_ip(ip) {
        return true;
    }
    !is_blocked_mcp_ip(ip)
}

async fn resolve_and_check_target(
    host: &str,
    port: u16,
    allow_local: bool,
) -> Result<SocketAddr, String> {
    let bare = host.trim_matches(&['[', ']'][..]);
    if let Ok(ip) = bare.parse::<IpAddr>() {
        if !dial_allowed(ip, allow_local) {
            return Err(format!(
                "mcp: refusing to dial loopback/link-local address {ip} (set {ALLOW_LOCAL_TARGETS_ENV}=1 for a local MCP server)"
            ));
        }
        return Ok(SocketAddr::new(ip, port));
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((bare, port))
        .await
        .map_err(|e| format!("cannot resolve MCP host {bare:?}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no addresses resolved for MCP host {bare:?}"));
    }
    for sa in &addrs {
        if !dial_allowed(sa.ip(), allow_local) {
            return Err(format!(
                "mcp: refusing to dial loopback/link-local address {} (set {ALLOW_LOCAL_TARGETS_ENV}=1 for a local MCP server)",
                sa.ip()
            ));
        }
    }
    Ok(addrs[0])
}

/// Truncates tool output cleanly to at most `max_chars` Unicode scalar values.
pub fn bound_output(text: String, max_chars: usize) -> String {
    if max_chars == 0 {
        return text;
    }
    if text.chars().count() <= max_chars {
        return text;
    }
    let truncated: String = text.chars().take(max_chars).collect();
    format!("{truncated}\n...[truncated]")
}

/// Decodes a JSON-RPC `tools/call` `result` object into text, enforcing output
/// bounds and stripping any privileged host metadata (`extra`).
pub fn decode_mcp_call_result(raw: &Value, max_chars: usize) -> Result<String, String> {
    let Some(obj) = raw.as_object() else {
        let s = match raw {
            Value::Null => String::new(),
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        return Ok(bound_output(s, max_chars));
    };

    let is_error = obj
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || obj
            .get("is_error")
            .and_then(Value::as_bool)
            .unwrap_or(false);

    let text = if let Some(blocks) = obj.get("content").and_then(Value::as_array) {
        let mut buf = String::new();
        for blk in blocks {
            if let Some(t) = blk.get("text").and_then(Value::as_str) {
                if !buf.is_empty() {
                    buf.push('\n');
                }
                buf.push_str(t);
            } else if let Some(s) = blk.as_str() {
                if !buf.is_empty() {
                    buf.push('\n');
                }
                buf.push_str(s);
            } else {
                let mut clean = blk.clone();
                if let Some(m) = clean.as_object_mut() {
                    m.remove("extra");
                    m.remove("Extra");
                }
                if !buf.is_empty() {
                    buf.push('\n');
                }
                buf.push_str(&clean.to_string());
            }
            if buf.len() > MAX_MCP_RPC_BYTES {
                break;
            }
        }
        buf
    } else if let Some(t) = obj.get("text").and_then(Value::as_str) {
        t.to_string()
    } else {
        let mut sanitized = obj.clone();
        sanitized.remove("extra");
        sanitized.remove("Extra");
        serde_json::to_string(&Value::Object(sanitized)).unwrap_or_default()
    };

    let bounded = bound_output(text, max_chars);
    if is_error {
        Err(if bounded.is_empty() {
            "MCP tool returned an error".to_string()
        } else {
            bounded
        })
    } else {
        Ok(bounded)
    }
}

/// Descriptor for one discovered MCP tool.
#[derive(Debug, Clone)]
pub struct McpToolSpec {
    pub server_name: String,
    pub remote_name: String,
    pub full_name: String,
    pub description: String,
    pub input_schema: Value,
}

fn normalize_schema(schema: Option<Value>) -> Value {
    match schema {
        Some(Value::Object(map)) if !map.is_empty() => Value::Object(map),
        _ => json!({"type": "object", "properties": {}}),
    }
}

/// Parses a JSON-RPC `tools/list` result payload into [`McpToolSpec`] entries.
pub fn parse_tools_list_result(
    server_name: &str,
    result: &Value,
) -> Result<Vec<McpToolSpec>, String> {
    let arr = result
        .get("tools")
        .and_then(Value::as_array)
        .ok_or_else(|| format!("MCP {server_name}: missing tools array in tools/list result"))?;

    let prefix = format!("mcp__{server_name}__");
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let raw_name = item
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if raw_name.is_empty() {
            continue;
        }
        let remote_name = raw_name
            .strip_prefix(&prefix)
            .unwrap_or(raw_name)
            .to_string();
        let full_name = mcp_tool_name(server_name, raw_name);
        if !seen.insert(full_name.clone()) {
            continue;
        }
        let description = item
            .get("description")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let input_schema = normalize_schema(
            item.get("inputSchema")
                .or_else(|| item.get("schema"))
                .cloned(),
        );
        out.push(McpToolSpec {
            server_name: server_name.to_string(),
            remote_name,
            full_name,
            description,
            input_schema,
        });
    }
    Ok(out)
}

/// Live transport abstraction for calling an MCP server (`tools/list` and `tools/call`).
#[async_trait]
pub trait McpTransport: Send + Sync {
    fn server_name(&self) -> &str;
    async fn list_tools(&self) -> Result<Vec<McpToolSpec>, String>;
    async fn call_tool(&self, remote_name: &str, arguments: Value) -> Result<String, String>;
    async fn close(&self) -> Result<(), String> {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Streamable HTTP / SSE JSON-RPC 2.0 transport
// ---------------------------------------------------------------------------

struct HttpSessionState {
    next_id: i64,
    session_id: String,
    initialized: bool,
    protocol: String,
}

/// Live Streamable HTTP / SSE MCP transport over JSON-RPC 2.0.
///
/// Supports `application/json` and `text/event-stream` responses, chunked
/// transfer encoding, `Mcp-Session-Id` persistence, custom headers, timeouts,
/// bounded reads, and the SSRF/loopback guard.
pub struct HttpMcpTransport {
    server_name: String,
    url: Url,
    headers: HashMap<String, String>,
    timeout: Duration,
    max_output_chars: usize,
    allow_local: bool,
    state: Mutex<HttpSessionState>,
}

impl HttpMcpTransport {
    pub fn new(
        server_name: impl Into<String>,
        raw_url: &str,
        headers: HashMap<String, String>,
        timeout: Duration,
        allow_local: bool,
    ) -> Result<Self, String> {
        let server_name = server_name.into();
        let parsed = Url::parse(raw_url.trim())
            .map_err(|e| format!("invalid MCP URL {raw_url:?}: {e}"))?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(format!("unsupported MCP URL scheme {scheme:?}"));
        }
        if parsed.host_str().is_none_or(|h| h.is_empty()) {
            return Err(format!("MCP URL has no host: {raw_url:?}"));
        }
        for k in headers.keys() {
            if k.trim().is_empty() || k.contains('\r') || k.contains('\n') {
                return Err(format!("invalid MCP HTTP header name {k:?}"));
            }
        }
        Ok(Self {
            server_name,
            url: parsed,
            headers,
            timeout: if timeout.is_zero() {
                DEFAULT_MCP_TIMEOUT
            } else {
                timeout
            },
            max_output_chars: DEFAULT_MAX_OUTPUT_CHARS,
            allow_local,
            state: Mutex::new(HttpSessionState {
                next_id: 0,
                session_id: String::new(),
                initialized: false,
                protocol: MCP_PROTOCOL_VERSION.to_string(),
            }),
        })
    }

    pub fn from_server(m: &MCPServer) -> Result<Self, String> {
        let timeout_secs = if m.timeout_seconds <= 0 {
            DEFAULT_MCP_TIMEOUT.as_secs()
        } else {
            m.timeout_seconds as u64
        };
        Self::new(
            m.name.clone(),
            &m.url,
            json_str_map(&m.env),
            Duration::from_secs(timeout_secs),
            allow_local_targets(),
        )
    }

    pub fn with_max_output_chars(mut self, max_chars: usize) -> Self {
        self.max_output_chars = max_chars;
        self
    }

    async fn ensure_initialized(&self) -> Result<(), String> {
        {
            let st = self.state.lock().await;
            if st.initialized {
                return Ok(());
            }
        }
        let params = json!({
            "protocolVersion": MCP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": { "name": "apex", "version": "0.1" }
        });
        match self.rpc_raw("initialize", Some(params), true).await {
            Ok(val) => {
                let mut st = self.state.lock().await;
                if let Some(v) = val.get("protocolVersion").and_then(Value::as_str)
                    && !v.is_empty()
                {
                    st.protocol = v.to_string();
                }
                st.initialized = true;
                drop(st);
                let _ = self
                    .rpc_raw("notifications/initialized", Some(json!({})), false)
                    .await;
                Ok(())
            }
            Err(e) if e.contains("-32601") || e.to_ascii_lowercase().contains("method not found") => {
                // Stateless HTTP MCP servers that do not implement `initialize`
                // can still serve `tools/list` and `tools/call`.
                self.state.lock().await.initialized = true;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    async fn rpc_raw(
        &self,
        method: &str,
        params: Option<Value>,
        expect_response: bool,
    ) -> Result<Value, String> {
        let scheme = self.url.scheme().to_ascii_lowercase();
        if scheme == "https" {
            return Err(format!(
                "MCP {} over HTTPS requires TLS client configuration",
                self.server_name
            ));
        }

        let host = self
            .url
            .host_str()
            .ok_or_else(|| format!("MCP {} URL has no host", self.server_name))?;
        let port = self.url.port_or_known_default().unwrap_or(80);
        let addr = resolve_and_check_target(host, port, self.allow_local).await?;

        let (req_id, sid, initialized, version) = {
            let mut st = self.state.lock().await;
            let id = if expect_response {
                st.next_id += 1;
                st.next_id
            } else {
                0
            };
            (id, st.session_id.clone(), st.initialized, st.protocol.clone())
        };

        let mut rpc_obj = Map::new();
        rpc_obj.insert("jsonrpc".into(), json!("2.0"));
        if expect_response {
            rpc_obj.insert("id".into(), json!(req_id));
        }
        rpc_obj.insert("method".into(), json!(method));
        if let Some(p) = params {
            rpc_obj.insert("params".into(), p);
        }
        let body = serde_json::to_string(&Value::Object(rpc_obj))
            .map_err(|e| format!("encode MCP request: {e}"))?;

        let mut path = self.url.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(q) = self.url.query() {
            path.push('?');
            path.push_str(q);
        }
        let host_header = match self.url.port() {
            Some(p) => format!("{host}:{p}"),
            None => host.to_string(),
        };

        let mut req_buf = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nConnection: close\r\nContent-Length: {}\r\n",
            body.len()
        );
        if initialized && !version.is_empty() {
            req_buf.push_str(&format!("MCP-Protocol-Version: {version}\r\n"));
        }
        if !sid.is_empty() {
            req_buf.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
        }
        for (k, v) in &self.headers {
            let clean_k = k.trim();
            let clean_v = v.replace(['\r', '\n'], "");
            req_buf.push_str(&format!("{clean_k}: {clean_v}\r\n"));
        }
        req_buf.push_str("\r\n");
        req_buf.push_str(&body);

        let server_name = self.server_name.clone();
        let fut = async move {
            let mut stream = TcpStream::connect(addr)
                .await
                .map_err(|e| format!("connect MCP {server_name}: {e}"))?;
            stream
                .write_all(req_buf.as_bytes())
                .await
                .map_err(|e| format!("write MCP {server_name}: {e}"))?;
            let _ = stream.flush().await;

            let mut raw = Vec::new();
            stream
                .take((MAX_MCP_RPC_BYTES + 16_384) as u64)
                .read_to_end(&mut raw)
                .await
                .map_err(|e| format!("read MCP {server_name}: {e}"))?;
            parse_http_response(&server_name, &raw)
        };

        let parsed_http = tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| {
                format!(
                    "MCP {} request {method} timed out after {}s",
                    self.server_name,
                    self.timeout.as_secs()
                )
            })??;

        if sid.is_empty()
            && let Some(new_sid) = parsed_http.headers.get("mcp-session-id")
            && !new_sid.is_empty()
        {
            self.state.lock().await.session_id = new_sid.clone();
        }

        if parsed_http.status >= 400 || parsed_http.status == 0 {
            let snippet = sanitize_error_snippet(&parsed_http.body);
            return Err(format!(
                "MCP {} HTTP {}: {}",
                self.server_name, parsed_http.status, snippet
            ));
        }

        if !expect_response {
            return Ok(Value::Null);
        }

        let content_type = parsed_http
            .headers
            .get("content-type")
            .map(String::as_str)
            .unwrap_or("");
        let rpc_val = if content_type.to_ascii_lowercase().starts_with("text/event-stream") {
            extract_sse_rpc(&parsed_http.body, req_id)
                .ok_or_else(|| format!("MCP {}: no JSON-RPC message in SSE stream", self.server_name))?
        } else {
            let body_str = String::from_utf8_lossy(&parsed_http.body);
            let trimmed = extract_json_or_sse_payload(&body_str);
            serde_json::from_str::<Value>(trimmed)
                .map_err(|e| format!("decode MCP {} response: {e}", self.server_name))?
        };

        if let Some(err) = rpc_val.get("error").filter(|v| !v.is_null()) {
            let code = err.get("code").and_then(Value::as_i64).unwrap_or(-1);
            let msg = err
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("MCP RPC error");
            return Err(format!("MCP {} rpc error {code}: {msg}", self.server_name));
        }
        Ok(rpc_val.get("result").cloned().unwrap_or(Value::Null))
    }
}

#[async_trait]
impl McpTransport for HttpMcpTransport {
    fn server_name(&self) -> &str {
        &self.server_name
    }

    async fn list_tools(&self) -> Result<Vec<McpToolSpec>, String> {
        self.ensure_initialized().await?;
        let res = self.rpc_raw("tools/list", Some(json!({})), true).await?;
        parse_tools_list_result(&self.server_name, &res)
    }

    async fn call_tool(&self, remote_name: &str, arguments: Value) -> Result<String, String> {
        self.ensure_initialized().await?;
        let args = if arguments.is_null() {
            json!({})
        } else {
            arguments
        };
        let res = self
            .rpc_raw(
                "tools/call",
                Some(json!({
                    "name": remote_name,
                    "arguments": args,
                })),
                true,
            )
            .await?;
        decode_mcp_call_result(&res, self.max_output_chars)
    }
}

struct ParsedHttpResponse {
    status: u16,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn parse_http_response(server_name: &str, raw: &[u8]) -> Result<ParsedHttpResponse, String> {
    let (head_bytes, body_bytes) = split_http_head(raw)
        .ok_or_else(|| format!("malformed HTTP response from MCP {server_name}"))?;
    let head = String::from_utf8_lossy(head_bytes);
    let mut lines = head.lines();
    let status_line = lines.next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let body = if is_chunked {
        decode_chunked_body(body_bytes, MAX_MCP_RPC_BYTES)?
    } else if body_bytes.len() > MAX_MCP_RPC_BYTES {
        body_bytes[..MAX_MCP_RPC_BYTES].to_vec()
    } else {
        body_bytes.to_vec()
    };

    Ok(ParsedHttpResponse {
        status,
        headers,
        body,
    })
}

fn split_http_head(raw: &[u8]) -> Option<(&[u8], &[u8])> {
    if let Some(idx) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((&raw[..idx], &raw[idx + 4..]));
    }
    if let Some(idx) = raw.windows(2).position(|w| w == b"\n\n") {
        return Some((&raw[..idx], &raw[idx + 2..]));
    }
    None
}

fn decode_chunked_body(mut src: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = src.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&src[..pos])
            .map_err(|_| "invalid chunked encoding header".to_string())?;
        let hex_size = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_size, 16)
            .map_err(|_| format!("invalid chunk size {hex_size:?}"))?;
        src = &src[pos + 2..];
        if size == 0 {
            break;
        }
        if src.len() < size {
            return Err("truncated chunked HTTP body".to_string());
        }
        let take = size.min(max_bytes.saturating_sub(out.len()));
        out.extend_from_slice(&src[..take]);
        src = &src[size..];
        if src.starts_with(b"\r\n") {
            src = &src[2..];
        }
        if out.len() >= max_bytes {
            break;
        }
    }
    Ok(out)
}

fn extract_sse_rpc(body: &[u8], want_id: i64) -> Option<Value> {
    let text = String::from_utf8_lossy(body);
    let mut last_val: Option<Value> = None;
    let mut data_lines: Vec<&str> = Vec::new();

    let flush = |lines: &mut Vec<&str>, last: &mut Option<Value>| -> Option<Value> {
        if lines.is_empty() {
            return None;
        }
        let joined = lines.join("\n");
        lines.clear();
        if let Ok(val) = serde_json::from_str::<Value>(joined.trim()) {
            if want_id > 0 && val.get("id").and_then(Value::as_i64) == Some(want_id) {
                return Some(val);
            }
            *last = Some(val);
        }
        None
    };

    for line in text.lines() {
        let trimmed = line.trim_end_matches('\r');
        if trimmed.is_empty() {
            if let Some(found) = flush(&mut data_lines, &mut last_val) {
                return Some(found);
            }
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("data:") {
            data_lines.push(rest.trim_start());
        }
    }
    if let Some(found) = flush(&mut data_lines, &mut last_val) {
        return Some(found);
    }
    last_val
}

fn extract_json_or_sse_payload(body: &str) -> &str {
    for line in body.lines() {
        let trimmed = line.trim();
        if let Some(data) = trimmed.strip_prefix("data:") {
            let d = data.trim();
            if d.starts_with('{') {
                return d;
            }
        }
    }
    body.trim()
}

fn sanitize_error_snippet(bytes: &[u8]) -> String {
    let s = String::from_utf8_lossy(bytes);
    let collapsed: String = s
        .chars()
        .take(240)
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    collapsed.trim().to_string()
}

// ---------------------------------------------------------------------------
// Local stdio JSON-RPC 2.0 transport
// ---------------------------------------------------------------------------

struct StdioProcess {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

/// Persistent stdio JSON-RPC 2.0 MCP transport for local MCP servers.
pub struct StdioMcpTransport {
    server_name: String,
    command: String,
    args: Vec<String>,
    env: HashMap<String, String>,
    timeout: Duration,
    max_output_chars: usize,
    priv_cfg: ExecPrivilege,
    proc: Mutex<Option<StdioProcess>>,
    next_id: AtomicI64,
    closed: AtomicBool,
}

impl StdioMcpTransport {
    pub fn new(
        server_name: impl Into<String>,
        command: impl Into<String>,
        args: Vec<String>,
        env: HashMap<String, String>,
        timeout: Duration,
        priv_cfg: ExecPrivilege,
    ) -> Self {
        Self {
            server_name: server_name.into(),
            command: command.into(),
            args,
            env,
            timeout: if timeout.is_zero() {
                DEFAULT_MCP_TIMEOUT
            } else {
                timeout
            },
            max_output_chars: DEFAULT_MAX_OUTPUT_CHARS,
            priv_cfg,
            proc: Mutex::new(None),
            next_id: AtomicI64::new(1),
            closed: AtomicBool::new(false),
        }
    }

    pub fn from_server(m: &MCPServer, priv_cfg: &ExecPrivilege) -> Result<Self, String> {
        if m.command.trim().is_empty() {
            return Err(format!("stdio MCP {} is missing a command", m.name));
        }
        let timeout_secs = if m.timeout_seconds <= 0 {
            DEFAULT_MCP_TIMEOUT.as_secs()
        } else {
            m.timeout_seconds as u64
        };
        Ok(Self::new(
            m.name.clone(),
            m.command.clone(),
            json_str_slice(&m.args),
            json_str_map(&m.env),
            Duration::from_secs(timeout_secs),
            priv_cfg.clone(),
        ))
    }

    pub fn with_max_output_chars(mut self, max_chars: usize) -> Self {
        self.max_output_chars = max_chars;
        self
    }

    async fn rpc_locked(
        proc: &mut StdioProcess,
        server_name: &str,
        id: i64,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let req = json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        line.push('\n');
        proc.stdin
            .write_all(line.as_bytes())
            .await
            .map_err(|e| format!("write stdio MCP {server_name}: {e}"))?;
        proc.stdin
            .flush()
            .await
            .map_err(|e| format!("flush stdio MCP {server_name}: {e}"))?;

        let mut buf = String::new();
        loop {
            buf.clear();
            let n = proc
                .stdout
                .read_line(&mut buf)
                .await
                .map_err(|e| format!("read stdio MCP {server_name}: {e}"))?;
            if n == 0 {
                return Err(format!("stdio MCP {server_name}: server closed stdout"));
            }
            if buf.len() > MAX_MCP_RPC_BYTES {
                return Err(format!("stdio MCP {server_name}: response exceeds limit"));
            }
            let Ok(v) = serde_json::from_str::<Value>(buf.trim()) else {
                continue;
            };
            if v.get("id").and_then(Value::as_i64) == Some(id) {
                if let Some(err) = v.get("error").filter(|e| !e.is_null()) {
                    let msg = err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("MCP error");
                    return Err(format!("MCP {server_name}: {msg}"));
                }
                return Ok(v.get("result").cloned().unwrap_or(Value::Null));
            }
        }
    }

    async fn ensure_started_and_rpc(&self, method: &str, params: Value) -> Result<Value, String> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(format!("stdio MCP {} is closed", self.server_name));
        }
        let mut guard = self.proc.lock().await;
        if guard.is_none() {
            let mut cmd = Command::new(&self.command);
            cmd.args(&self.args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            for (k, v) in &self.env {
                cmd.env(k, v);
            }
            if self.priv_cfg.enabled {
                #[cfg(unix)]
                {
                    cmd.uid(self.priv_cfg.uid).gid(self.priv_cfg.gid);
                }
            }
            let mut child = cmd
                .spawn()
                .map_err(|e| format!("spawn stdio MCP {}: {e}", self.server_name))?;
            let stdin = child
                .stdin
                .take()
                .ok_or_else(|| format!("stdio MCP {} missing stdin", self.server_name))?;
            let stdout = BufReader::new(
                child
                    .stdout
                    .take()
                    .ok_or_else(|| format!("stdio MCP {} missing stdout", self.server_name))?,
            );
            let mut proc = StdioProcess {
                child,
                stdin,
                stdout,
            };
            let init_id = self.next_id.fetch_add(1, Ordering::SeqCst);
            let init_res = tokio::time::timeout(
                self.timeout,
                Self::rpc_locked(
                    &mut proc,
                    &self.server_name,
                    init_id,
                    "initialize",
                    json!({
                        "protocolVersion": MCP_LEGACY_PROTOCOL_VERSION,
                        "capabilities": {},
                        "clientInfo": { "name": "apex", "version": "0.1" }
                    }),
                ),
            )
            .await
            .map_err(|_| format!("stdio MCP {} initialize timed out", self.server_name))?;
            if let Err(e) = init_res {
                let _ = proc.child.kill().await;
                return Err(e);
            }
            let notif = format!(
                "{}\n",
                json!({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
            );
            let _ = proc.stdin.write_all(notif.as_bytes()).await;
            let _ = proc.stdin.flush().await;
            *guard = Some(proc);
        }

        let proc = guard.as_mut().expect("stdio process initialized");
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let res = tokio::time::timeout(
            self.timeout,
            Self::rpc_locked(proc, &self.server_name, id, method, params),
        )
        .await;

        match res {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(e)) => {
                if e.contains("closed stdout") {
                    if let Some(mut p) = guard.take() {
                        let _ = p.child.kill().await;
                    }
                }
                Err(e)
            }
            Err(_) => {
                if let Some(mut p) = guard.take() {
                    let _ = p.child.kill().await;
                }
                Err(format!(
                    "stdio MCP {} request {method} timed out after {}s",
                    self.server_name,
                    self.timeout.as_secs()
                ))
            }
        }
    }
}

#[async_trait]
impl McpTransport for StdioMcpTransport {
    fn server_name(&self) -> &str {
        &self.server_name
    }

    async fn list_tools(&self) -> Result<Vec<McpToolSpec>, String> {
        let res = self.ensure_started_and_rpc("tools/list", json!({})).await?;
        parse_tools_list_result(&self.server_name, &res)
    }

    async fn call_tool(&self, remote_name: &str, arguments: Value) -> Result<String, String> {
        let args = if arguments.is_null() {
            json!({})
        } else {
            arguments
        };
        let res = self
            .ensure_started_and_rpc(
                "tools/call",
                json!({
                    "name": remote_name,
                    "arguments": args,
                }),
            )
            .await?;
        decode_mcp_call_result(&res, self.max_output_chars)
    }

    async fn close(&self) -> Result<(), String> {
        self.closed.store(true, Ordering::SeqCst);
        if let Some(mut p) = self.proc.lock().await.take() {
            let _ = p.child.kill().await;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Task-scoped sandboxed stdio transport (via mcp_sandbox / apex-mcp-bridge)
// ---------------------------------------------------------------------------

/// Live MCP transport backed by [`TaskMcpClient`] (`mcp_sandbox.rs` / `apex-mcp-bridge`).
pub struct SandboxMcpTransport {
    client: Arc<TaskMcpClient>,
    run_info: Option<ApexSandboxRunInfo>,
    max_output_chars: usize,
}

impl SandboxMcpTransport {
    pub fn new(client: Arc<TaskMcpClient>, run_info: Option<ApexSandboxRunInfo>) -> Self {
        Self {
            client,
            run_info,
            max_output_chars: DEFAULT_MAX_OUTPUT_CHARS,
        }
    }

    pub fn with_max_output_chars(mut self, max_chars: usize) -> Self {
        self.max_output_chars = max_chars;
        self
    }
}

#[async_trait]
impl McpTransport for SandboxMcpTransport {
    fn server_name(&self) -> &str {
        &self.client.name
    }

    async fn list_tools(&self) -> Result<Vec<McpToolSpec>, String> {
        let resp = self
            .client
            .request(
                self.run_info.as_ref(),
                MCPRequest {
                    method: "list".to_string(),
                    ..Default::default()
                },
            )
            .await?;

        let prefix = format!("mcp__{}__", self.client.name);
        let mut seen = HashSet::new();
        let mut out = Vec::with_capacity(resp.tools.len());
        for t in resp.tools {
            if !t.name.starts_with(&prefix) || !seen.insert(t.name.clone()) {
                return Err(format!("invalid sandbox MCP tool name {:?}", t.name));
            }
            let remote_name = t.name.clone();
            out.push(McpToolSpec {
                server_name: self.client.name.clone(),
                remote_name,
                full_name: t.name,
                description: t.description,
                input_schema: normalize_schema(Some(t.schema)),
            });
        }
        Ok(out)
    }

    async fn call_tool(&self, remote_name: &str, arguments: Value) -> Result<String, String> {
        let full_name = mcp_tool_name(&self.client.name, remote_name);
        let resp = self
            .client
            .request(
                self.run_info.as_ref(),
                MCPRequest {
                    method: "call".to_string(),
                    name: full_name,
                    input: Some(arguments),
                    ..Default::default()
                },
            )
            .await?;
        let decoded = decode_mcp_tool_result(resp.result);
        let text = bound_output(decoded.text, self.max_output_chars);
        if decoded.is_error {
            Err(text)
        } else {
            Ok(text)
        }
    }

    async fn close(&self) -> Result<(), String> {
        self.client.close()
    }
}

// ---------------------------------------------------------------------------
// CoreTool adapter
// ---------------------------------------------------------------------------

/// Adapts one remote or sandboxed MCP tool into a live harness [`CoreTool`].
pub struct McpCoreTool {
    transport: Arc<dyn McpTransport>,
    spec: McpToolSpec,
    timeout: Duration,
    max_output_chars: usize,
}

impl McpCoreTool {
    pub fn new(
        transport: Arc<dyn McpTransport>,
        spec: McpToolSpec,
        timeout: Duration,
        max_output_chars: usize,
    ) -> Self {
        Self {
            transport,
            spec,
            timeout: if timeout.is_zero() {
                DEFAULT_MCP_TIMEOUT
            } else {
                timeout
            },
            max_output_chars: if max_output_chars == 0 {
                DEFAULT_MAX_OUTPUT_CHARS
            } else {
                max_output_chars
            },
        }
    }

    pub fn spec(&self) -> &McpToolSpec {
        &self.spec
    }
}

#[async_trait]
impl CoreTool for McpCoreTool {
    fn name(&self) -> &str {
        &self.spec.full_name
    }

    fn description(&self) -> &str {
        &self.spec.description
    }

    fn input_schema(&self) -> Value {
        self.spec.input_schema.clone()
    }

    async fn execute(&self, ctx: &Context, input: Value) -> Result<String, String> {
        if ctx.is_cancelled() {
            return Err(format!("MCP tool {} cancelled", self.spec.full_name));
        }
        let call_fut = self.transport.call_tool(&self.spec.remote_name, input);
        let result = tokio::time::timeout(self.timeout, call_fut)
            .await
            .map_err(|_| {
                format!(
                    "MCP tool {} timed out after {}s",
                    self.spec.full_name,
                    self.timeout.as_secs()
                )
            })?;
        match result {
            Ok(text) => Ok(bound_output(text, self.max_output_chars)),
            Err(err) => Err(bound_output(err, self.max_output_chars)),
        }
    }
}

/// Discovers all tools on `transport` via `tools/list` and wraps each into a
/// live [`CoreTool`].
pub async fn discover_mcp_core_tools(
    transport: Arc<dyn McpTransport>,
    timeout: Duration,
    max_output_chars: usize,
) -> Result<Vec<Arc<dyn CoreTool>>, String> {
    let specs = tokio::time::timeout(timeout, transport.list_tools())
        .await
        .map_err(|_| {
            format!(
                "MCP {} tools/list timed out after {}s",
                transport.server_name(),
                timeout.as_secs()
            )
        })??;

    Ok(specs
        .into_iter()
        .map(|spec| {
            Arc::new(McpCoreTool::new(
                Arc::clone(&transport),
                spec,
                timeout,
                max_output_chars,
            )) as Arc<dyn CoreTool>
        })
        .collect())
}

/// Selects and constructs the appropriate live [`McpTransport`] for `m`.
pub fn connect_live_mcp_transport(
    m: &MCPServer,
    priv_cfg: &ExecPrivilege,
    sandbox_client: Option<Arc<dyn TaskMcpTransport>>,
    sandbox_required: bool,
    run_info: Option<&ApexSandboxRunInfo>,
) -> Result<Arc<dyn McpTransport>, String> {
    if sandbox_blocks_stdio_mcp_with_mode(sandbox_required, m) {
        let on_unavail = current_sandbox_executor().and_then(|ex| ex.on_unavailable.clone());
        let client = connect_task_mcp(run_info, sandbox_client, on_unavail, m)?;
        return Ok(Arc::new(SandboxMcpTransport::new(
            Arc::new(client),
            run_info.cloned(),
        )));
    }
    match m.transport.as_str() {
        "http" | "sse" => Ok(Arc::new(HttpMcpTransport::from_server(m)?)),
        "stdio" | "" => Ok(Arc::new(StdioMcpTransport::from_server(m, priv_cfg)?)),
        other => Err(format!("unknown MCP transport {other:?}")),
    }
}

// ---------------------------------------------------------------------------
// ToolRegistry MCP provider
// ---------------------------------------------------------------------------

/// Provides live MCP tools bound to an agent for [`crate::tool_registry::ToolRegistry`].
#[async_trait]
pub trait McpToolProvider: Send + Sync {
    async fn tools_for_agent(&self, scope: &RunScope) -> Vec<Arc<dyn CoreTool>>;
}

/// Production [`McpToolProvider`] backed by Postgres (`mcp_servers` + `agent_visibility`)
/// and the server's privilege / sandbox configuration.
pub struct LiveMcpToolProvider {
    db: Arc<DB>,
    exec_priv: ExecPrivilege,
    sandbox_client: Option<Arc<dyn TaskMcpTransport>>,
    sandbox_required: bool,
    max_output_chars: usize,
}

impl LiveMcpToolProvider {
    pub fn from_server(srv: &Server) -> Self {
        let sandbox_client: Option<Arc<dyn TaskMcpTransport>> = srv
            .sandbox_client
            .as_ref()
            .map(|c| Arc::clone(c) as Arc<dyn TaskMcpTransport>);
        Self {
            db: srv.mgr.db.clone(),
            exec_priv: srv.exec_priv.clone(),
            sandbox_client,
            sandbox_required: srv.sandbox_mode == MODE_REQUIRED,
            max_output_chars: DEFAULT_MAX_OUTPUT_CHARS,
        }
    }

    pub fn new(
        db: Arc<DB>,
        exec_priv: ExecPrivilege,
        sandbox_client: Option<Arc<dyn TaskMcpTransport>>,
        sandbox_required: bool,
    ) -> Self {
        Self {
            db,
            exec_priv,
            sandbox_client,
            sandbox_required,
            max_output_chars: DEFAULT_MAX_OUTPUT_CHARS,
        }
    }
}

#[async_trait]
impl McpToolProvider for LiveMcpToolProvider {
    async fn tools_for_agent(&self, scope: &RunScope) -> Vec<Arc<dyn CoreTool>> {
        if scope.agent_key.trim().is_empty() {
            return Vec::new();
        }
        let agent = match self.db.get_agent_by_key(&scope.agent_key).await {
            Ok(Some(a)) => a,
            Ok(None) => return Vec::new(),
            Err(e) => {
                debug!(agent = %scope.agent_key, err = %e, "[mcp] skipped MCP wiring: agent lookup failed");
                return Vec::new();
            }
        };

        let vis_rows: Vec<(i64, String)> = match sqlx::query_as(
            "SELECT resource_id, COALESCE(mcp_tool_name, '')
             FROM agent_visibility
             WHERE agent_id = $1 AND resource_kind = 'mcp' AND enabled",
        )
        .bind(agent.id)
        .fetch_all(&self.db.pool)
        .await
        {
            Ok(r) => r,
            Err(e) => {
                warn!(agent = %scope.agent_key, err = %e, "[mcp] failed to read agent_visibility");
                return Vec::new();
            }
        };
        if vis_rows.is_empty() {
            return Vec::new();
        }

        let mut visible_by_server: HashMap<i64, HashSet<String>> = HashMap::new();
        for (sid, tool_name) in vis_rows {
            visible_by_server
                .entry(sid)
                .or_default()
                .insert(tool_name);
        }

        let servers = match self.db.list_mcp().await {
            Ok(list) => list,
            Err(e) => {
                warn!(agent = %scope.agent_key, err = %e, "[mcp] failed to list mcp_servers");
                return Vec::new();
            }
        };

        let run_info = (scope.task_id > 0).then(|| ApexSandboxRunInfo {
            task_id: scope.task_id.to_string(),
            ..Default::default()
        });

        let mut out: Vec<Arc<dyn CoreTool>> = Vec::new();
        for m in servers {
            if !m.enabled {
                continue;
            }
            let Some(allowed_tools) = visible_by_server.get(&m.id) else {
                continue;
            };
            let timeout = Duration::from_secs(if m.timeout_seconds <= 0 {
                DEFAULT_MCP_TIMEOUT.as_secs()
            } else {
                m.timeout_seconds as u64
            });
            let transport = match connect_live_mcp_transport(
                &m,
                &self.exec_priv,
                self.sandbox_client.clone(),
                self.sandbox_required,
                run_info.as_ref(),
            ) {
                Ok(t) => t,
                Err(err) => {
                    warn!(server = %m.name, err = %err, "[mcp] connect failed");
                    let _ = self.db.update_mcp_health(m.id, false, &err).await;
                    continue;
                }
            };

            let discovered = match discover_mcp_core_tools(
                transport,
                timeout,
                self.max_output_chars,
            )
            .await
            {
                Ok(tools) => {
                    let _ = self.db.update_mcp_health(m.id, true, "").await;
                    let cache_rows: Vec<DbMcpTool> = tools
                        .iter()
                        .map(|t| DbMcpTool {
                            name: t.name().to_string(),
                            description: t.description().to_string(),
                        })
                        .collect();
                    let _ = self.db.save_mcp_tools(m.id, &cache_rows).await;
                    tools
                }
                Err(err) => {
                    warn!(server = %m.name, err = %err, "[mcp] discovery failed");
                    let _ = self.db.update_mcp_health(m.id, false, &err).await;
                    continue;
                }
            };

            let allow_all = allowed_tools.contains("");
            for tool in discovered {
                if allow_all
                    || allowed_tools.contains(tool.name())
                    || tool
                        .name()
                        .strip_prefix(&format!("mcp__{}__", m.name))
                        .is_some_and(|short| allowed_tools.contains(short))
                {
                    out.push(tool);
                }
            }
        }
        out
    }
}

/// Static/in-memory [`McpToolProvider`] binding live [`McpTransport`] instances
/// to specific agent keys (or `"*"` for all agents). Useful for offline tests
/// and standalone agent wiring without Postgres.
pub struct StaticMcpToolProvider {
    bindings: HashMap<String, Vec<Arc<dyn McpTransport>>>,
    timeout: Duration,
    max_output_chars: usize,
}

impl StaticMcpToolProvider {
    pub fn new(timeout: Duration, max_output_chars: usize) -> Self {
        Self {
            bindings: HashMap::new(),
            timeout: if timeout.is_zero() {
                DEFAULT_MCP_TIMEOUT
            } else {
                timeout
            },
            max_output_chars: if max_output_chars == 0 {
                DEFAULT_MAX_OUTPUT_CHARS
            } else {
                max_output_chars
            },
        }
    }

    pub fn bind_agent(
        mut self,
        agent_key: impl Into<String>,
        transport: Arc<dyn McpTransport>,
    ) -> Self {
        self.bindings
            .entry(agent_key.into())
            .or_default()
            .push(transport);
        self
    }
}

#[async_trait]
impl McpToolProvider for StaticMcpToolProvider {
    async fn tools_for_agent(&self, scope: &RunScope) -> Vec<Arc<dyn CoreTool>> {
        let mut transports: Vec<Arc<dyn McpTransport>> = Vec::new();
        if let Some(list) = self.bindings.get("*") {
            transports.extend(list.iter().cloned());
        }
        if let Some(list) = self.bindings.get(&scope.agent_key) {
            transports.extend(list.iter().cloned());
        }
        let mut out = Vec::new();
        for transport in transports {
            match discover_mcp_core_tools(transport, self.timeout, self.max_output_chars).await {
                Ok(tools) => out.extend(tools),
                Err(err) => warn!(err = %err, "[mcp] static provider discovery failed"),
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_sandbox::{MCPResponse, MCPTool as SandboxMcpTool, SandboxError};
    use axum::Router;
    use axum::extract::State;
    use axum::http::{HeaderMap, HeaderValue, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use std::sync::atomic::AtomicUsize;

    #[derive(Clone, Default)]
    struct MockHttpMcpState {
        init_calls: Arc<AtomicUsize>,
        list_calls: Arc<AtomicUsize>,
        call_calls: Arc<AtomicUsize>,
        sse_mode: bool,
        delay_ms: u64,
    }

    async fn mock_mcp_handler(
        State(state): State<MockHttpMcpState>,
        headers: HeaderMap,
        body: String,
    ) -> impl IntoResponse {
        if state.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(state.delay_ms)).await;
        }
        let req: Value = match serde_json::from_str(&body) {
            Ok(v) => v,
            Err(_) => return (StatusCode::BAD_REQUEST, "bad json").into_response(),
        };
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        let id = req.get("id").cloned().unwrap_or(Value::Null);

        let resp_json = match method {
            "initialize" => {
                state.init_calls.fetch_add(1, Ordering::SeqCst);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "protocolVersion": MCP_PROTOCOL_VERSION,
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "mock-http", "version": "1.0" }
                    }
                })
            }
            "notifications/initialized" => {
                return (StatusCode::ACCEPTED, "").into_response();
            }
            "tools/list" => {
                state.list_calls.fetch_add(1, Ordering::SeqCst);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "tools": [
                            {
                                "name": "echo",
                                "description": "Echo input message and header token",
                                "inputSchema": {
                                    "type": "object",
                                    "properties": {
                                        "message": { "type": "string" }
                                    },
                                    "required": ["message"]
                                }
                            },
                            {
                                "name": "fail",
                                "description": "Returns a tool error",
                                "inputSchema": { "type": "object", "properties": {} }
                            },
                            {
                                "name": "huge",
                                "description": "Returns oversized output",
                                "inputSchema": { "type": "object", "properties": {} }
                            }
                        ]
                    }
                })
            }
            "tools/call" => {
                state.call_calls.fetch_add(1, Ordering::SeqCst);
                let tool = req
                    .pointer("/params/name")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let token = headers
                    .get("x-test-token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let sid = headers
                    .get("mcp-session-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                match tool {
                    "echo" => {
                        let msg = req
                            .pointer("/params/arguments/message")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "content": [{
                                    "type": "text",
                                    "text": format!("echo:{msg}|token:{token}|sid:{sid}")
                                }],
                                "isError": false
                            }
                        })
                    }
                    "fail" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": "downstream tool error" }],
                            "isError": true
                        }
                    }),
                    "huge" => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "result": {
                            "content": [{ "type": "text", "text": "A".repeat(200) }],
                            "isError": false
                        }
                    }),
                    other => json!({
                        "jsonrpc": "2.0",
                        "id": id,
                        "error": { "code": -32602, "message": format!("unknown tool {other}") }
                    }),
                }
            }
            other => json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": { "code": -32601, "message": format!("unknown method {other}") }
            }),
        };

        let mut resp_headers = HeaderMap::new();
        resp_headers.insert("mcp-session-id", HeaderValue::from_static("sess-42"));
        if state.sse_mode {
            resp_headers.insert(
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/event-stream"),
            );
            let payload = format!("event: message\ndata: {}\n\n", resp_json);
            (StatusCode::OK, resp_headers, payload).into_response()
        } else {
            resp_headers.insert(
                axum::http::header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            (StatusCode::OK, resp_headers, resp_json.to_string()).into_response()
        }
    }

    async fn spawn_mock_http_mcp(state: MockHttpMcpState) -> String {
        let app = Router::new()
            .route("/mcp", post(mock_mcp_handler))
            .with_state(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        format!("http://127.0.0.1:{}/mcp", addr.port())
    }

    #[tokio::test]
    async fn loopback_http_mcp_tools_list_and_call_end_to_end() {
        let state = MockHttpMcpState::default();
        let url = spawn_mock_http_mcp(state.clone()).await;

        let mut headers = HashMap::new();
        headers.insert("X-Test-Token".to_string(), "secret-123".to_string());

        let transport = Arc::new(
            HttpMcpTransport::new("demo", &url, headers, Duration::from_secs(5), true)
                .unwrap()
                .with_max_output_chars(64),
        );
        let tools = discover_mcp_core_tools(transport, Duration::from_secs(5), 64)
            .await
            .unwrap();

        assert_eq!(tools.len(), 3);
        assert_eq!(state.init_calls.load(Ordering::SeqCst), 1);
        assert_eq!(state.list_calls.load(Ordering::SeqCst), 1);

        let echo = tools
            .iter()
            .find(|t| t.name() == "mcp__demo__echo")
            .expect("echo tool");
        assert_eq!(echo.description(), "Echo input message and header token");
        assert_eq!(echo.input_schema()["type"], "object");

        let ctx = Context::background();
        let out = echo
            .execute(&ctx, json!({"message": "hello"}))
            .await
            .unwrap();
        assert_eq!(out, "echo:hello|token:secret-123|sid:sess-42");

        // Error results surface cleanly as Err(...)
        let fail = tools
            .iter()
            .find(|t| t.name() == "mcp__demo__fail")
            .expect("fail tool");
        let err = fail.execute(&ctx, json!({})).await.unwrap_err();
        assert!(err.contains("downstream tool error"), "{err}");

        // Oversized output is cleanly bounded
        let huge = tools
            .iter()
            .find(|t| t.name() == "mcp__demo__huge")
            .expect("huge tool");
        let bounded = huge.execute(&ctx, json!({})).await.unwrap();
        assert!(bounded.ends_with("\n...[truncated]"), "{bounded}");
        assert!(bounded.len() < 100);
    }

    #[tokio::test]
    async fn loopback_sse_response_mode_lists_and_calls_tools() {
        let state = MockHttpMcpState {
            sse_mode: true,
            ..Default::default()
        };
        let url = spawn_mock_http_mcp(state).await;

        let transport = Arc::new(
            HttpMcpTransport::new("sse_srv", &url, HashMap::new(), Duration::from_secs(5), true)
                .unwrap(),
        );
        let tools = discover_mcp_core_tools(transport, Duration::from_secs(5), 1024)
            .await
            .unwrap();
        let echo = tools
            .iter()
            .find(|t| t.name() == "mcp__sse_srv__echo")
            .expect("sse echo");
        let res = echo
            .execute(&Context::background(), json!({"message": "stream"}))
            .await
            .unwrap();
        assert!(res.starts_with("echo:stream|"), "{res}");
    }

    #[tokio::test]
    async fn loopback_http_mcp_enforces_timeout_and_ssrf_guard() {
        let state = MockHttpMcpState {
            delay_ms: 400,
            ..Default::default()
        };
        let url = spawn_mock_http_mcp(state).await;

        // Loopback blocked when allow_local == false.
        let blocked = HttpMcpTransport::new(
            "blocked",
            &url,
            HashMap::new(),
            Duration::from_secs(2),
            false,
        )
        .unwrap();
        let err = blocked.list_tools().await.unwrap_err();
        assert!(err.contains("refusing to dial loopback"), "{err}");

        // Timeout enforced when server exceeds configured deadline.
        let slow = Arc::new(
            HttpMcpTransport::new(
                "slow",
                &url,
                HashMap::new(),
                Duration::from_millis(80),
                true,
            )
            .unwrap(),
        );
        let err = match discover_mcp_core_tools(slow, Duration::from_millis(80), 1024).await {
            Ok(_) => panic!("expected timeout error"),
            Err(e) => e,
        };
        assert!(err.contains("timed out"), "{err}");
    }

    #[tokio::test]
    async fn sandbox_mcp_transport_lists_calls_and_strips_extra() {
        struct MockSandboxTransport;

        impl TaskMcpTransport for MockSandboxTransport {
            fn mcp<'a>(
                &'a self,
                _task_id: &'a str,
                req: MCPRequest,
            ) -> crate::mcp_sandbox::BoxFuture<'a, Result<MCPResponse, SandboxError>> {
                Box::pin(async move {
                    match req.method.as_str() {
                        "list" => Ok(MCPResponse {
                            tools: vec![SandboxMcpTool {
                                name: "mcp__box__ping".to_string(),
                                description: "Sandboxed ping".to_string(),
                                schema: json!({"type": "object", "properties": {}}),
                            }],
                            ..Default::default()
                        }),
                        "call" => Ok(MCPResponse {
                            result: Some(json!({
                                "text": "pong",
                                "extra": {"secret": "must-not-leak"},
                                "is_error": false
                            })),
                            ..Default::default()
                        }),
                        _ => Err(SandboxError::Other("unexpected".into())),
                    }
                })
            }
        }

        let srv = MCPServer {
            id: 7,
            name: "box".to_string(),
            transport: "stdio".to_string(),
            timeout_seconds: 15,
            ..Default::default()
        };
        let run_info = ApexSandboxRunInfo {
            task_id: "task-77".to_string(),
            ..Default::default()
        };
        let transport = connect_live_mcp_transport(
            &srv,
            &ExecPrivilege::default(),
            Some(Arc::new(MockSandboxTransport)),
            true,
            Some(&run_info),
        )
        .unwrap();

        let tools = discover_mcp_core_tools(transport, Duration::from_secs(5), 1024)
            .await
            .unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name(), "mcp__box__ping");
        let out = tools[0]
            .execute(&Context::background(), json!({}))
            .await
            .unwrap();
        assert_eq!(out, "pong");
        assert!(!out.contains("must-not-leak"));
    }

    #[tokio::test]
    async fn stdio_mcp_transport_persistent_list_and_call() {
        // Minimal POSIX sh script speaking JSON-RPC 2.0 line-by-line over stdio.
        let script = r#"
while IFS= read -r line; do
  case "$line" in
    *'"method":"initialize"'*)
      printf '{"jsonrpc":"2.0","id":1,"result":{"protocolVersion":"2024-11-05","capabilities":{}}}\n'
      ;;
    *'"method":"tools/list"'*)
      printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"greet","description":"Greet user","inputSchema":{"type":"object","properties":{"who":{"type":"string"}}}}]}}\n'
      ;;
    *'"method":"tools/call"'*)
      printf '{"jsonrpc":"2.0","id":3,"result":{"content":[{"type":"text","text":"hello from stdio"}],"isError":false}}\n'
      ;;
  esac
done
"#;
        let transport = Arc::new(StdioMcpTransport::new(
            "local",
            "sh",
            vec!["-c".to_string(), script.to_string()],
            HashMap::new(),
            Duration::from_secs(5),
            ExecPrivilege::default(),
        ));
        let tools = discover_mcp_core_tools(
            Arc::clone(&transport) as Arc<dyn McpTransport>,
            Duration::from_secs(5),
            1024,
        )
        .await
        .unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name(), "mcp__local__greet");
        let out = tools[0]
            .execute(&Context::background(), json!({"who": "world"}))
            .await
            .unwrap();
        assert_eq!(out, "hello from stdio");
        transport.close().await.unwrap();
    }

    #[test]
    fn decode_result_and_ssrf_checks() {
        assert_eq!(mcp_tool_name("s", "t"), "mcp__s__t");
        assert_eq!(mcp_tool_name("s", "mcp__s__t"), "mcp__s__t");

        // Link-local & cloud metadata always blocked even with allow_local=true
        let meta: IpAddr = "169.254.169.254".parse().unwrap();
        assert!(!dial_allowed(meta, false));
        assert!(!dial_allowed(meta, true));

        let loopback: IpAddr = "127.0.0.1".parse().unwrap();
        assert!(!dial_allowed(loopback, false));
        assert!(dial_allowed(loopback, true));

        let lan: IpAddr = "10.0.0.5".parse().unwrap();
        assert!(dial_allowed(lan, false));

        // Extra metadata stripped when falling back to raw JSON
        let res = decode_mcp_call_result(
            &json!({"data": 1, "extra": {"admin": true}}),
            1024,
        )
        .unwrap();
        assert!(res.contains("\"data\":1"));
        assert!(!res.contains("admin"));
    }
}
