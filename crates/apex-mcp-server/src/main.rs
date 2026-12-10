//! `apex-mcp-server` exposes a running APEX instance over the Model Context
//! Protocol (MCP) JSON-RPC 2.0 stdio transport so external MCP clients and IDEs
//! can inspect tasks, coverage, findings, and reports or launch tasks and
//! finding retests through APEX's authenticated HTTP API.
//!
//! Port of ARTEX `cmd/artex-mcp-server`.

use serde::Deserialize;
use serde_json::{Map, Value, json};
use std::time::Duration;
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt};

const PROTOCOL_VERSION: &str = "2024-11-05";
const SERVER_NAME: &str = "apex-mcp-server";
const SERVER_VERSION: &str = "0.1.0";
const MAX_RPC_REQUEST: usize = 1 << 20; // 1 MiB
const MAX_HTTP_BODY_BYTES: usize = 512 << 10;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

struct ApiClient {
    base_url: String,
    token: String,
    http: reqwest::Client,
}

impl ApiClient {
    fn new(raw_url: &str, token: &str) -> Result<Self, String> {
        let raw_url = raw_url.trim();
        if raw_url.is_empty() {
            return Err("APEX_URL is required (for example http://127.0.0.1:8787)".into());
        }
        let u = url::Url::parse(raw_url).map_err(|e| format!("invalid APEX_URL: {e}"))?;
        let host = u.host_str().unwrap_or("");
        if (u.scheme() != "http" && u.scheme() != "https") || host.is_empty() {
            return Err("APEX_URL must be an http:// or https:// URL with a host".into());
        }
        if !u.username().is_empty() || u.password().is_some() {
            return Err("APEX_URL must not embed credentials; pass APEX_TOKEN instead".into());
        }
        let mut hostport = host.to_string();
        if let Some(p) = u.port() {
            hostport = format!("{hostport}:{p}");
        }
        let base = format!("{}://{}{}", u.scheme(), hostport, u.path())
            .trim_end_matches('/')
            .to_string();
        let http = reqwest::Client::builder()
            .timeout(DEFAULT_TIMEOUT)
            // Never follow redirects so the Bearer token cannot leak to another origin.
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        Ok(Self {
            base_url: base,
            token: token.trim().to_string(),
            http,
        })
    }

    fn sanitize_err(&self, s: &str) -> String {
        let mut s = apex_config::redact(s);
        if !self.token.is_empty() {
            s = s.replace(&self.token, "[REDACTED]");
        }
        s
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<String, String> {
        let mut req = self
            .http
            .request(method, format!("{}{}", self.base_url, path))
            .header("Accept", "application/json");
        if let Some(b) = &body {
            let raw = serde_json::to_vec(b).map_err(|e| format!("marshal request: {e}"))?;
            req = req.header("Content-Type", "application/json").body(raw);
        }
        if !self.token.is_empty() {
            req = req.header("Authorization", format!("Bearer {}", self.token));
        }
        let mut resp = req
            .send()
            .await
            .map_err(|e| format!("request failed: {}", self.sanitize_err(&e.to_string())))?;
        let status = resp.status().as_u16();
        let mut raw: Vec<u8> = Vec::new();
        let mut truncated = false;
        loop {
            match resp.chunk().await {
                Ok(Some(c)) => {
                    raw.extend_from_slice(&c);
                    if raw.len() > MAX_HTTP_BODY_BYTES {
                        raw.truncate(MAX_HTTP_BODY_BYTES);
                        truncated = true;
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    return Err(format!(
                        "read response: {}",
                        self.sanitize_err(&e.to_string())
                    ));
                }
            }
        }
        if (300..400).contains(&status) {
            return Err(format!(
                "APEX server returned redirect HTTP {status} (redirects are refused to protect credentials)"
            ));
        }
        if !(200..300).contains(&status) {
            let text = String::from_utf8_lossy(&raw);
            let mut snippet = self.sanitize_err(&text).trim().to_string();
            if snippet.len() > 512 {
                let mut cut = 512;
                while !snippet.is_char_boundary(cut) {
                    cut -= 1;
                }
                snippet = format!("{}...", &snippet[..cut]);
            }
            return Err(format!("APEX API HTTP {status}: {snippet}"));
        }
        let mut out = String::from_utf8_lossy(&raw).into_owned();
        if truncated {
            out.push_str("\n[response truncated at 512 KiB]");
        }
        Ok(out)
    }
}

fn tools() -> Value {
    fn obj(props: Value, required: &[&str]) -> Value {
        let mut m = json!({"type": "object", "properties": props, "additionalProperties": false});
        if !required.is_empty() {
            m["required"] = json!(required);
        }
        m
    }
    fn s(d: &str) -> Value {
        json!({"type": "string", "description": d})
    }
    let ro = json!({"readOnlyHint": true, "destructiveHint": false});
    let wr = json!({"readOnlyHint": false, "destructiveHint": false});
    let tool = |name: &str, desc: &str, schema: Value, ann: &Value| json!({"name": name, "description": desc, "inputSchema": schema, "annotations": ann});
    let task_only = || obj(json!({"task_id": s("numeric task ID")}), &["task_id"]);
    json!([
        tool(
            "apex_health",
            "Check APEX server health, version, and build commit.",
            obj(json!({}), &[]),
            &ro
        ),
        tool(
            "apex_list_tasks",
            "List APEX penetration testing tasks and the active task ID.",
            obj(json!({}), &[]),
            &ro
        ),
        tool(
            "apex_get_task",
            "Get detailed metadata and status for a single APEX task.",
            task_only(),
            &ro
        ),
        tool(
            "apex_create_task",
            "Create a new APEX task with a target description, goal, and optional task_mode ('goal' or 'coverage') and coverage_profile ('web_api', 'auth_access', 'recon_surface').",
            obj(
                json!({
                    "name": s("optional display name for the task"),
                    "description": s("target scope, context, and instructions"),
                    "goal": s("primary security testing objective"),
                    "task_mode": {"type": "string", "enum": ["goal", "coverage"], "description": "optional execution mode (default goal)"},
                    "coverage_profile": {"type": "string", "enum": ["web_api", "auth_access", "recon_surface"], "description": "optional coverage profile when task_mode is coverage"},
                }),
                &["description", "goal"]
            ),
            &wr,
        ),
        tool(
            "apex_list_findings",
            "List vulnerability findings, optionally filtered to a single task_id.",
            obj(
                json!({"task_id": s("optional numeric task ID filter")}),
                &[]
            ),
            &ro
        ),
        tool(
            "apex_get_task_coverage",
            "Get asset test coverage and coverage gaps for a task.",
            task_only(),
            &ro
        ),
        tool(
            "apex_get_task_frontier",
            "Get the Active-SLAM coverage frontier report for a coverage-mode task.",
            obj(
                json!({
                    "task_id": s("numeric task ID"),
                    "limit": {"type": "integer", "minimum": 1, "maximum": 200, "description": "optional max uncovered cells (default 50)"},
                }),
                &["task_id"]
            ),
            &ro,
        ),
        tool(
            "apex_get_task_egress",
            "Get the applied sandbox egress allowlist and recent proxy decisions for a task.",
            task_only(),
            &ro
        ),
        tool(
            "apex_get_task_report",
            "Get the structured vulnerability report for a task.",
            task_only(),
            &ro
        ),
        tool(
            "apex_start_finding_retest",
            "Start an independent vulnerability retest session for a finding.",
            obj(
                json!({
                    "finding_id": s("numeric standalone finding ID"),
                    "notes": s("optional supplementary operator notes for the retest"),
                }),
                &["finding_id"]
            ),
            &wr,
        ),
    ])
}

fn validate_numeric_id(raw: &str, label: &str) -> Result<String, String> {
    match raw.trim().parse::<i64>() {
        Ok(n) if n > 0 => Ok(n.to_string()),
        _ => Err(format!("invalid {label}: must be a positive integer")),
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct Args {
    task_id: String,
    name: String,
    description: String,
    goal: String,
    task_mode: String,
    coverage_profile: String,
    limit: i64,
    finding_id: String,
    notes: String,
}

fn query_escape(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

struct McpServer {
    client: ApiClient,
    tools: Value,
}

impl McpServer {
    fn new(client: ApiClient) -> Self {
        Self {
            client,
            tools: tools(),
        }
    }

    async fn call_tool(&self, name: &str, raw_args: Option<&Value>) -> Result<String, String> {
        use reqwest::Method;
        let parse = || -> Result<Args, String> {
            match raw_args {
                None | Some(Value::Null) => Ok(Args::default()),
                Some(v) => {
                    serde_json::from_value(v.clone()).map_err(|e| format!("invalid arguments: {e}"))
                }
            }
        };
        let task_path = |suffix: &str| -> Result<String, String> {
            let a = parse()?;
            let id = validate_numeric_id(&a.task_id, "task_id")?;
            Ok(format!("/api/tasks/{id}{suffix}"))
        };
        let c = &self.client;
        match name {
            "apex_health" => c.request(Method::GET, "/api/health", None).await,
            "apex_list_tasks" => c.request(Method::GET, "/api/tasks", None).await,
            "apex_get_task" => c.request(Method::GET, &task_path("")?, None).await,
            "apex_create_task" => {
                let a = parse()?;
                if a.description.trim().is_empty() || a.goal.trim().is_empty() {
                    return Err("description and goal are required".into());
                }
                let mut p = Map::new();
                p.insert("name".into(), json!(a.name.trim()));
                p.insert("description".into(), json!(a.description.trim()));
                p.insert("goal".into(), json!(a.goal.trim()));
                if !a.task_mode.trim().is_empty() {
                    p.insert("task_mode".into(), json!(a.task_mode.trim()));
                }
                if !a.coverage_profile.trim().is_empty() {
                    p.insert("coverage_profile".into(), json!(a.coverage_profile.trim()));
                }
                c.request(Method::POST, "/api/tasks", Some(Value::Object(p)))
                    .await
            }
            "apex_list_findings" => {
                let a = parse()?;
                let mut path = "/api/exploration/findings".to_string();
                if !a.task_id.trim().is_empty() {
                    let id = validate_numeric_id(&a.task_id, "task_id")?;
                    path.push_str(&format!("?task={}", query_escape(&id)));
                }
                c.request(Method::GET, &path, None).await
            }
            "apex_get_task_coverage" => {
                c.request(Method::GET, &task_path("/coverage")?, None).await
            }
            "apex_get_task_frontier" => {
                let a = parse()?;
                let mut path = task_path("/coverage/frontier")?;
                if a.limit > 0 {
                    path.push_str(&format!("?limit={}", a.limit.min(200)));
                }
                c.request(Method::GET, &path, None).await
            }
            "apex_get_task_egress" => c.request(Method::GET, &task_path("/egress")?, None).await,
            "apex_get_task_report" => {
                let a = parse()?;
                let id = validate_numeric_id(&a.task_id, "task_id")?;
                c.request(
                    Method::GET,
                    &format!("/api/report?task={}", query_escape(&id)),
                    None,
                )
                .await
            }
            "apex_start_finding_retest" => {
                let a = parse()?;
                let id = validate_numeric_id(&a.finding_id, "finding_id")?;
                let mut body = Map::new();
                if !a.notes.trim().is_empty() {
                    body.insert("notes".into(), json!(a.notes.trim()));
                }
                c.request(
                    Method::POST,
                    &format!("/api/exploration/findings/{id}/retests"),
                    Some(Value::Object(body)),
                )
                .await
            }
            _ => Err(format!("unknown tool: {name}")),
        }
    }

    async fn handle_request(&self, req: &Value) -> Option<Value> {
        // Notifications have no id and receive no response.
        let id = req.get("id").cloned();
        let is_notification = id.is_none();
        let id = id.unwrap_or(Value::Null);
        let reply = |result: Option<Value>, err: Option<(i64, String)>| -> Option<Value> {
            if is_notification {
                return None;
            }
            let mut r = json!({"jsonrpc": "2.0", "id": id});
            if let Some(res) = result {
                r["result"] = res;
            }
            if let Some((code, message)) = err {
                r["error"] = json!({"code": code, "message": message});
            }
            Some(r)
        };
        let method = req.get("method").and_then(Value::as_str).unwrap_or("");
        match method {
            "initialize" => reply(
                Some(json!({
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                })),
                None,
            ),
            "notifications/initialized" | "notifications/cancelled" => None,
            "ping" => reply(Some(json!({})), None),
            "tools/list" => reply(Some(json!({"tools": self.tools})), None),
            "tools/call" => {
                let params = req.get("params");
                let name = params
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if !params.is_some_and(Value::is_object) || name.trim().is_empty() {
                    return reply(None, Some((-32602, "invalid tools/call params".into())));
                }
                let args = params.and_then(|p| p.get("arguments"));
                match self.call_tool(name, args).await {
                    Ok(text) => reply(
                        Some(json!({"content": [{"type": "text", "text": text}]})),
                        None,
                    ),
                    Err(e) => reply(
                        Some(json!({"content": [{"type": "text", "text": e}], "isError": true})),
                        None,
                    ),
                }
            }
            _ => reply(None, Some((-32601, format!("method not found: {method}")))),
        }
    }

    async fn serve<R, W>(&self, input: R, mut out: W) -> std::io::Result<()>
    where
        R: AsyncBufRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut lines = input.lines();
        while let Some(line) = lines.next_line().await? {
            if line.len() > MAX_RPC_REQUEST {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "token too long",
                ));
            }
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let resp = match serde_json::from_str::<Value>(line) {
                Ok(req) if req.is_object() => self.handle_request(&req).await,
                _ => Some(json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {"code": -32700, "message": "parse error"},
                })),
            };
            if let Some(r) = resp {
                let mut b = serde_json::to_vec(&r)?;
                b.push(b'\n');
                out.write_all(&b).await?;
                out.flush().await?;
            }
        }
        Ok(())
    }
}

#[tokio::main]
async fn main() {
    let url = std::env::var("APEX_URL").unwrap_or_default();
    let token = std::env::var("APEX_TOKEN").unwrap_or_default();
    let client = match ApiClient::new(&url, &token) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{SERVER_NAME}: {e}");
            std::process::exit(1);
        }
    };
    let srv = McpServer::new(client);
    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    if let Err(e) = srv.serve(stdin, tokio::io::stdout()).await {
        eprintln!("{SERVER_NAME}: {}", srv.client.sanitize_err(&e.to_string()));
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;
    use tokio::net::TcpListener;

    #[test]
    fn new_api_client_validation() {
        for bad in [
            "",
            "ftp://x",
            "http://",
            "http://user:pw@127.0.0.1",
            "not a url",
        ] {
            assert!(ApiClient::new(bad, "").is_err(), "{bad} accepted");
        }
        let c = ApiClient::new(" http://127.0.0.1:8787/base/ ", " tok ").unwrap();
        assert_eq!(c.base_url, "http://127.0.0.1:8787/base");
        assert_eq!(c.token, "tok");
    }

    #[test]
    fn numeric_ids() {
        assert_eq!(validate_numeric_id(" 42 ", "task_id").unwrap(), "42");
        assert!(validate_numeric_id("0", "task_id").is_err());
        assert!(validate_numeric_id("-1", "task_id").is_err());
        assert!(validate_numeric_id("1/../2", "task_id").is_err());
    }

    /// One-shot HTTP server returning `response`; yields the received request.
    async fn one_shot(response: &'static str) -> (String, tokio::task::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            let n = s.read(&mut buf).await.unwrap();
            s.write_all(response.as_bytes()).await.unwrap();
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });
        (format!("http://{addr}"), h)
    }

    #[tokio::test]
    async fn refuses_redirects_and_redacts_token() {
        let (u, h) = one_shot(
            "HTTP/1.1 302 Found\r\nLocation: http://evil.example/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let c = ApiClient::new(&u, "secret-token").unwrap();
        let err = c
            .request(reqwest::Method::GET, "/api/health", None)
            .await
            .unwrap_err();
        assert!(err.contains("redirect HTTP 302"), "{err}");
        let req = h.await.unwrap();
        assert!(req.contains("Bearer secret-token"));

        let (u, _h) = one_shot(
            "HTTP/1.1 401 Unauthorized\r\nContent-Length: 20\r\nConnection: close\r\n\r\nbad secret-token xx\n",
        )
        .await;
        let c = ApiClient::new(&u, "secret-token").unwrap();
        let err = c
            .request(reqwest::Method::GET, "/x", None)
            .await
            .unwrap_err();
        assert!(
            err.contains("HTTP 401") && err.contains("[REDACTED]"),
            "{err}"
        );
        assert!(!err.contains("secret-token"));
    }

    #[tokio::test]
    async fn stdio_protocol_and_tools() {
        let (u, h) = one_shot(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
        )
        .await;
        let srv = McpServer::new(ApiClient::new(&u, "t").unwrap());
        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}\n",
            "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n",
            "\n",
            "not json\n",
            "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\",\"params\":{\"name\":\"apex_get_task\",\"arguments\":{\"task_id\":\"abc\"}}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":{\"name\":\"apex_get_task_frontier\",\"arguments\":{\"task_id\":\"7\",\"limit\":999}}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"nope\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{}}\n",
        );
        let mut out = Vec::new();
        srv.serve(tokio::io::BufReader::new(input.as_bytes()), &mut out)
            .await
            .unwrap();
        let resps: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        assert_eq!(resps.len(), 7);
        assert_eq!(resps[0]["result"]["protocolVersion"], PROTOCOL_VERSION);
        assert_eq!(resps[1]["error"]["code"], -32700);
        assert_eq!(resps[2]["result"]["tools"].as_array().unwrap().len(), 10);
        assert_eq!(resps[3]["result"]["isError"], true);
        assert_eq!(resps[4]["result"]["content"][0]["text"], "{\"ok\":true}");
        assert_eq!(resps[5]["error"]["code"], -32601);
        assert_eq!(resps[6]["error"]["code"], -32602);
        let req = h.await.unwrap();
        assert!(
            req.starts_with("GET /api/tasks/7/coverage/frontier?limit=200 "),
            "{req}"
        );
    }
}
