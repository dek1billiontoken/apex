use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::process::Command;
use tracing::{info, warn};
use url::Url;

use apex_agent::core::{ApexCoreTool, ApexSpecTool, ApexToolResult};
use apex_agent::sandbox::{current_sandbox_executor, sandbox_required, ApexSandboxRunInfo};
use apex_db::config::{MCPServer, MCPTool};
use apex_sandbox::MODE_REQUIRED;

use crate::execpriv::ExecPrivilege;
use crate::mcp_sandbox::{connect_task_mcp, TaskMcpClient, TaskMcpTransport};
use crate::Server;

const STARTUP_DISCOVERY_TIMEOUT: Duration = Duration::from_secs(90);
const DEFAULT_MCP_TIMEOUT_SECS: i32 = 120;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Shared interface of a connected MCP server (stdio, Streamable HTTP, legacy SSE,
/// or task-scoped sandboxed stdio), so tools/list and cleanup are uniform.
pub trait McpClient: Send + Sync {
    fn tools(&self) -> BoxFuture<'_, Result<Vec<Arc<dyn ApexCoreTool>>, String>>;
    fn close(&self) -> BoxFuture<'_, Result<(), String>>;
}

pub struct TaskMcpClientAdapter {
    pub inner: Arc<TaskMcpClient>,
    pub run_info: Option<ApexSandboxRunInfo>,
}

impl McpClient for TaskMcpClientAdapter {
    fn tools(&self) -> BoxFuture<'_, Result<Vec<Arc<dyn ApexCoreTool>>, String>> {
        Box::pin(async move { self.inner.tools(self.run_info.as_ref()).await })
    }

    fn close(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move { self.inner.close() })
    }
}

pub struct StdioMcpClient {
    pub name: String,
    pub command: String,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub timeout: Duration,
    pub priv_cfg: ExecPrivilege,
}

impl McpClient for StdioMcpClient {
    fn tools(&self) -> BoxFuture<'_, Result<Vec<Arc<dyn ApexCoreTool>>, String>> {
        Box::pin(async move {
            let mut cmd = Command::new(&self.command);
            cmd.args(&self.args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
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
                .map_err(|e| format!("spawn stdio MCP {}: {e}", self.name))?;
            let mut stdin = child
                .stdin
                .take()
                .ok_or_else(|| "stdio MCP missing stdin".to_string())?;
            let stdout = child
                .stdout
                .take()
                .ok_or_else(|| "stdio MCP missing stdout".to_string())?;

            let init_req = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "apex", "version": "1.0" }
                }
            });
            let initialized_notif = json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            });
            let list_req = json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            });

            let payload = format!(
                "{}\n{}\n{}\n",
                init_req, initialized_notif, list_req
            );
            stdin
                .write_all(payload.as_bytes())
                .await
                .map_err(|e| format!("write stdio MCP {}: {e}", self.name))?;
            let _ = stdin.flush().await;
            drop(stdin);

            let server_name = self.name.clone();
            let read_fut = async {
                let mut reader = BufReader::new(stdout);
                let mut line = String::new();
                let mut list_resp: Option<Value> = None;
                loop {
                    line.clear();
                    let n = reader
                        .read_line(&mut line)
                        .await
                        .map_err(|e| format!("read stdio MCP {server_name}: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
                        if val.get("id").and_then(|v| v.as_i64()) == Some(2) {
                            list_resp = Some(val);
                            break;
                        }
                    }
                }
                let _ = child.kill().await;
                let resp = list_resp
                    .ok_or_else(|| format!("stdio MCP {server_name}: no tools/list response"))?;
                parse_mcp_tools_list_response(&server_name, &resp)
            };

            tokio::time::timeout(self.timeout, read_fut)
                .await
                .map_err(|_| format!("stdio MCP {} timed out", self.name))?
        })
    }

    fn close(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move { Ok(()) })
    }
}

pub struct HttpMcpClient {
    pub name: String,
    pub url: String,
    pub headers: HashMap<String, String>,
    pub insecure: bool,
    pub timeout: Duration,
    pub sse: bool,
}

impl McpClient for HttpMcpClient {
    fn tools(&self) -> BoxFuture<'_, Result<Vec<Arc<dyn ApexCoreTool>>, String>> {
        Box::pin(async move {
            let parsed = Url::parse(&self.url)
                .map_err(|e| format!("invalid MCP URL {}: {e}", self.url))?;
            let scheme = parsed.scheme().to_ascii_lowercase();
            if scheme != "http" && scheme != "https" {
                return Err(format!("unsupported MCP URL scheme: {scheme}"));
            }
            if scheme == "https" {
                return Err(format!(
                    "{} MCP over HTTPS requires TLS client configuration",
                    if self.sse { "sse" } else { "http" }
                ));
            }
            let host = parsed
                .host_str()
                .ok_or_else(|| "MCP URL has no host".to_string())?;
            let port = parsed.port_or_known_default().unwrap_or(80);
            let mut path = parsed.path().to_string();
            if path.is_empty() {
                path = "/".to_string();
            }
            if let Some(q) = parsed.query() {
                path.push('?');
                path.push_str(q);
            }
            let host_header = match parsed.port() {
                Some(p) => format!("{host}:{p}"),
                None => host.to_string(),
            };

            let body = serde_json::to_string(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/list",
                "params": {}
            }))
            .unwrap_or_default();

            let mut req_buf = format!(
                "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nConnection: close\r\nContent-Length: {}\r\n",
                body.len()
            );
            for (k, v) in &self.headers {
                req_buf.push_str(&format!("{k}: {v}\r\n"));
            }
            req_buf.push_str("\r\n");
            req_buf.push_str(&body);

            let fut = async {
                let mut stream = TcpStream::connect((host, port))
                    .await
                    .map_err(|e| format!("connect MCP {}: {e}", self.name))?;
                stream
                    .write_all(req_buf.as_bytes())
                    .await
                    .map_err(|e| format!("write MCP {}: {e}", self.name))?;
                let mut raw = Vec::new();
                stream
                    .take(1 << 20)
                    .read_to_end(&mut raw)
                    .await
                    .map_err(|e| format!("read MCP {}: {e}", self.name))?;
                let text = String::from_utf8_lossy(&raw);
                let (head, resp_body) = text
                    .split_once("\r\n\r\n")
                    .or_else(|| text.split_once("\n\n"))
                    .ok_or_else(|| format!("malformed HTTP response from MCP {}", self.name))?;
                let status_line = head.lines().next().unwrap_or("");
                let status: u16 = status_line
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                if status >= 400 || status == 0 {
                    return Err(format!("MCP {} returned HTTP {status}", self.name));
                }
                let json_payload = extract_json_payload(resp_body);
                let val: Value = serde_json::from_str(json_payload)
                    .map_err(|e| format!("decode MCP {} response: {e}", self.name))?;
                parse_mcp_tools_list_response(&self.name, &val)
            };

            tokio::time::timeout(self.timeout, fut)
                .await
                .map_err(|_| format!("MCP {} request timed out", self.name))?
        })
    }

    fn close(&self) -> BoxFuture<'_, Result<(), String>> {
        Box::pin(async move { Ok(()) })
    }
}

fn extract_json_payload(body: &str) -> &str {
    // Support SSE "data: {...}" payloads as well as plain JSON responses.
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

/// Parses a JSON-RPC `tools/list` response into `ApexCoreTool` entries.
pub fn parse_mcp_tools_list_response(
    server_name: &str,
    resp: &Value,
) -> Result<Vec<Arc<dyn ApexCoreTool>>, String> {
    if let Some(err) = resp.get("error").filter(|v| !v.is_null()) {
        let msg = err
            .get("message")
            .and_then(|v| v.as_str())
            .unwrap_or("MCP error");
        return Err(format!("MCP {server_name}: {msg}"));
    }
    let arr = resp
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .ok_or_else(|| format!("MCP {server_name}: missing result.tools array"))?;

    let mut out: Vec<Arc<dyn ApexCoreTool>> = Vec::with_capacity(arr.len());
    for item in arr {
        let raw_name = item
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim();
        if raw_name.is_empty() {
            continue;
        }
        let full_name = if raw_name.starts_with(&format!("mcp__{server_name}__")) {
            raw_name.to_string()
        } else {
            format!("mcp__{server_name}__{raw_name}")
        };
        let description = item
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let schema = item
            .get("inputSchema")
            .or_else(|| item.get("schema"))
            .cloned()
            .unwrap_or_else(|| json!({"type": "object", "properties": {}}));

        let tool_name_for_err = full_name.clone();
        out.push(Arc::new(ApexSpecTool {
            name: full_name,
            description,
            input_schema: schema,
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |_input, _tc| {
                Ok(ApexToolResult::errorf(format!(
                    "MCP tool {tool_name_for_err} requires an active MCP session"
                )))
            }),
        }));
    }
    Ok(out)
}

pub fn sandbox_blocks_stdio_mcp_with_mode(required: bool, m: &MCPServer) -> bool {
    required && (m.transport.is_empty() || m.transport == "stdio")
}

/// Reports whether this stdio MCP must not run on the panel.
/// In `APEX_SANDBOX=required` the panel never starts agent-controlled local processes:
/// task stdio calls go to the runner; global discovery has no task workspace and stays refused.
pub fn sandbox_blocks_stdio_mcp(srv: Option<&Server>, m: &MCPServer) -> bool {
    let required = srv.is_some_and(|s| s.sandbox_mode == MODE_REQUIRED) || sandbox_required();
    sandbox_blocks_stdio_mcp_with_mode(required, m)
}

pub fn json_str_slice(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default()
}

pub fn json_str_map(v: &Value) -> HashMap<String, String> {
    v.as_object()
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

pub fn validate_mcp_server_config(m: &MCPServer) -> Result<(), String> {
    if m.name.trim().is_empty() {
        return Err("MCP server name is required".to_string());
    }
    match m.transport.as_str() {
        "stdio" => {
            if m.command.trim().is_empty() {
                return Err("stdio transport is missing a command".to_string());
            }
        }
        "http" | "sse" => {
            if m.url.trim().is_empty() {
                return Err(format!("{} transport is missing a URL", m.transport));
            }
            let u = Url::parse(m.url.trim())
                .map_err(|e| format!("invalid {} URL: {e}", m.transport))?;
            let scheme = u.scheme().to_ascii_lowercase();
            if scheme != "http" && scheme != "https" {
                return Err(format!("{} URL must use http or https", m.transport));
            }
        }
        other => {
            return Err(format!("unknown transport {:?}", other));
        }
    }
    Ok(())
}

/// Dials one MCP server per its transport. Callers must `close` the returned client.
pub fn connect_mcp(
    srv: Option<&Server>,
    m: &MCPServer,
    priv_cfg: &ExecPrivilege,
    run_info: Option<&ApexSandboxRunInfo>,
) -> Result<Box<dyn McpClient>, String> {
    if sandbox_blocks_stdio_mcp(srv, m) {
        let transport: Option<Arc<dyn TaskMcpTransport>> = srv
            .and_then(|s| s.sandbox_client.as_ref())
            .map(|c| Arc::clone(c) as Arc<dyn TaskMcpTransport>);
        let on_unavail = current_sandbox_executor().and_then(|ex| ex.on_unavailable.clone());
        let client = connect_task_mcp(run_info, transport, on_unavail, m)?;
        return Ok(Box::new(TaskMcpClientAdapter {
            inner: Arc::new(client),
            run_info: run_info.cloned(),
        }));
    }

    let timeout_secs = if m.timeout_seconds <= 0 {
        DEFAULT_MCP_TIMEOUT_SECS
    } else {
        m.timeout_seconds
    };
    let timeout = Duration::from_secs(timeout_secs as u64);

    match m.transport.as_str() {
        "stdio" => {
            if m.command.trim().is_empty() {
                return Err("stdio transport is missing a command".to_string());
            }
            Ok(Box::new(StdioMcpClient {
                name: m.name.clone(),
                command: m.command.clone(),
                args: json_str_slice(&m.args),
                env: json_str_map(&m.env),
                timeout,
                priv_cfg: priv_cfg.clone(),
            }))
        }
        "http" => {
            if m.url.trim().is_empty() {
                return Err("http transport is missing a URL".to_string());
            }
            Ok(Box::new(HttpMcpClient {
                name: m.name.clone(),
                url: m.url.clone(),
                headers: json_str_map(&m.env),
                insecure: m.insecure,
                timeout,
                sse: false,
            }))
        }
        "sse" => {
            if m.url.trim().is_empty() {
                return Err("sse transport is missing a URL".to_string());
            }
            Ok(Box::new(HttpMcpClient {
                name: m.name.clone(),
                url: m.url.clone(),
                headers: json_str_map(&m.env),
                insecure: m.insecure,
                timeout,
                sse: true,
            }))
        }
        other => Err(format!("unknown transport {:?}", other)),
    }
}

/// Connects to one MCP server, lists its tools, updates health status, and persists
/// the discovered tool names/descriptions into `mcp_tools_cache`.
pub async fn discover_and_cache_mcp(srv: &Server, m: &MCPServer) -> Result<Vec<MCPTool>, String> {
    if sandbox_blocks_stdio_mcp(Some(srv), m) {
        return Err(
            "stdio MCP servers are not started on the panel while APEX_SANDBOX=required; configure an administrator MCP runtime profile on the runner; discovery takes place in a task"
                .to_string(),
        );
    }

    let client = match connect_mcp(Some(srv), m, &srv.exec_priv, None) {
        Ok(cl) => cl,
        Err(err) => {
            let _ = srv.db().update_mcp_health(m.id, false, &err).await;
            return Err(err);
        }
    };

    let listed = client.tools().await;
    let _ = client.close().await;

    let ts = match listed {
        Ok(ts) => ts,
        Err(err) => {
            let _ = srv.db().update_mcp_health(m.id, false, &err).await;
            return Err(err);
        }
    };

    let _ = srv.db().update_mcp_health(m.id, true, "").await;
    let tools: Vec<MCPTool> = ts
        .iter()
        .map(|t| MCPTool {
            name: t.name().to_string(),
            description: t.description().to_string(),
        })
        .collect();

    srv.db()
        .save_mcp_tools(m.id, &tools)
        .await
        .map_err(|e| e.to_string())?;

    info!(server = %m.name, count = tools.len(), "[mcp] discovered and cached tools");
    Ok(tools)
}

/// Fills the tool cache for any enabled MCP server that has none yet.
/// Runs sequentially so multiple stdio servers are never spawned concurrently.
pub async fn discover_empty_mcps_on_startup(srv: Arc<Server>) {
    let servers = match srv.db().list_mcp().await {
        Ok(list) => list,
        Err(err) => {
            warn!(err = %err, "[mcp] startup auto-discovery: failed to read the list");
            return;
        }
    };

    for m in servers {
        if !m.enabled || !m.tools.is_empty() {
            continue;
        }
        match tokio::time::timeout(STARTUP_DISCOVERY_TIMEOUT, discover_and_cache_mcp(&srv, &m)).await
        {
            Ok(Ok(_)) => {}
            Ok(Err(err)) => {
                warn!(server = %m.name, err = %err, "[mcp] startup auto-discovery failed");
            }
            Err(_) => {
                warn!(server = %m.name, "[mcp] startup auto-discovery timed out");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sandbox_blocks_stdio_mcp_policy() {
        let stdio = MCPServer {
            name: "fs".to_string(),
            transport: "stdio".to_string(),
            command: "/usr/bin/mcp-fs".to_string(),
            ..Default::default()
        };
        let empty_transport = MCPServer {
            name: "default".to_string(),
            transport: String::new(),
            ..Default::default()
        };
        let http = MCPServer {
            name: "remote".to_string(),
            transport: "http".to_string(),
            url: "http://127.0.0.1:9000/mcp".to_string(),
            ..Default::default()
        };
        let sse = MCPServer {
            name: "events".to_string(),
            transport: "sse".to_string(),
            url: "http://127.0.0.1:9001/sse".to_string(),
            ..Default::default()
        };

        assert!(sandbox_blocks_stdio_mcp_with_mode(true, &stdio));
        assert!(sandbox_blocks_stdio_mcp_with_mode(true, &empty_transport));
        assert!(!sandbox_blocks_stdio_mcp_with_mode(true, &http));
        assert!(!sandbox_blocks_stdio_mcp_with_mode(true, &sse));

        assert!(!sandbox_blocks_stdio_mcp_with_mode(false, &stdio));
        assert!(!sandbox_blocks_stdio_mcp_with_mode(false, &empty_transport));
    }

    #[test]
    fn test_connect_mcp_validation_and_helpers() {
        let missing_cmd = MCPServer {
            name: "bad_stdio".to_string(),
            transport: "stdio".to_string(),
            ..Default::default()
        };
        let err = connect_mcp(None, &missing_cmd, &ExecPrivilege::default(), None)
            .err()
            .unwrap();
        assert!(err.contains("missing a command"));

        let missing_http = MCPServer {
            name: "bad_http".to_string(),
            transport: "http".to_string(),
            ..Default::default()
        };
        let err = connect_mcp(None, &missing_http, &ExecPrivilege::default(), None)
            .err()
            .unwrap();
        assert!(err.contains("missing a URL"));

        let missing_sse = MCPServer {
            name: "bad_sse".to_string(),
            transport: "sse".to_string(),
            ..Default::default()
        };
        let err = connect_mcp(None, &missing_sse, &ExecPrivilege::default(), None)
            .err()
            .unwrap();
        assert!(err.contains("missing a URL"));

        let unknown = MCPServer {
            name: "bad_kind".to_string(),
            transport: "grpc".to_string(),
            ..Default::default()
        };
        let err = connect_mcp(None, &unknown, &ExecPrivilege::default(), None)
            .err()
            .unwrap();
        assert!(err.contains("unknown transport"));

        assert_eq!(
            json_str_slice(&json!(["--flag", 123, "val"])),
            vec!["--flag".to_string(), "val".to_string()]
        );
        let env = json_str_map(&json!({"API_KEY": "abc", "IGNORED": 42}));
        assert_eq!(env.get("API_KEY").map(String::as_str), Some("abc"));
        assert!(!env.contains_key("IGNORED"));
    }

    #[test]
    fn test_parse_mcp_tools_list_response_and_sse_extract() {
        let resp = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "result": {
                "tools": [
                    {
                        "name": "search",
                        "description": "Search docs",
                        "inputSchema": { "type": "object" }
                    },
                    {
                        "name": "mcp__docs__fetch",
                        "description": "Fetch doc"
                    }
                ]
            }
        });
        let tools = parse_mcp_tools_list_response("docs", &resp).unwrap();
        assert_eq!(tools.len(), 2);
        assert_eq!(tools[0].name(), "mcp__docs__search");
        assert_eq!(tools[0].description(), "Search docs");
        assert_eq!(tools[1].name(), "mcp__docs__fetch");

        let err_resp = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "error": { "code": -32601, "message": "method not found" }
        });
        let err = parse_mcp_tools_list_response("docs", &err_resp)
            .err()
            .unwrap();
        assert!(err.contains("method not found"));

        let sse_body = "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[]}}\n\n";
        assert_eq!(
            extract_json_payload(sse_body),
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[]}}"
        );
    }

    #[tokio::test]
    async fn test_stdio_mcp_client_discovery() {
        let client = StdioMcpClient {
            name: "mock".to_string(),
            command: "sh".to_string(),
            args: vec![
                "-c".to_string(),
                r#"printf '{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"ping","description":"Ping tool","inputSchema":{"type":"object"}}]}}\n'"#.to_string(),
            ],
            env: HashMap::new(),
            timeout: Duration::from_secs(5),
            priv_cfg: ExecPrivilege::default(),
        };
        let tools = client.tools().await.unwrap();
        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].name(), "mcp__mock__ping");
        assert_eq!(tools[0].description(), "Ping tool");
        assert!(client.close().await.is_ok());
    }
}
