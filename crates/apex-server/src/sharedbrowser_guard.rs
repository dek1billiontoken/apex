use apex_agent::runinfo::RunInfo;
use apex_agent::sandbox::{sandbox_required, ApexSandboxRunInfo};
use apex_db::config::MCPServer;
use apex_sandbox::EgressPolicy;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use uuid::Uuid;

use crate::sharedbrowser::SharedBrowser;

pub const BROWSER_MCP_NAME: &str = "browser";

/// Appended to the description of every browser MCP tool while the shared
/// browser is on, so the model knows the operator can see and take over the
/// page, and what to do at a CAPTCHA.
pub const SHARED_BROWSER_TOOL_NOTE: &str = "\nThis browser is shared with the human operator, who watches it live and can take over. \
At a CAPTCHA, a \"verify you are human\" page, an email/SMS code or a 2FA prompt: do not try to solve or bypass it; \
call ask_operator (attach a screenshot) and the operator completes it in this same browser, then continue after their reply.";

/// Reports whether an MCP row is the browser MCP the shared browser takes over:
/// the seeded `"browser"` server running Playwright MCP.
pub fn is_shared_browser_mcp(m: &MCPServer) -> bool {
    if m.name != BROWSER_MCP_NAME || m.transport != "stdio" {
        return false;
    }
    let args = json_str_slice(&m.args);
    let line = if args.is_empty() {
        m.command.clone()
    } else {
        format!("{} {}", m.command, args.join(" "))
    };
    line.contains("playwright-mcp") || line.contains("@playwright/mcp")
}

/// Extracts a `Vec<String>` from a JSON `Value` array (ignoring non-string elements).
pub fn json_str_slice(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|item| item.as_str().map(ToString::to_string))
                .collect()
        })
        .unwrap_or_default()
}

/// Extracts a `HashMap<String, String>` from a JSON `Value` object.
pub fn json_str_map(v: &Value) -> HashMap<String, String> {
    v.as_object()
        .map(|obj| {
            obj.iter()
                .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string())))
                .collect()
        })
        .unwrap_or_default()
}

/// Reads the proxy that `syncBrowserMCPProxy` put on the row, and the recording
/// proxy CA PEM path (`NODE_EXTRA_CA_CERTS`) when capture is on.
/// Chromium trusts only that CA's SPKI pin (`--ignore-certificate-errors-spki-list`)
/// rather than disabling certificate verification globally.
pub fn browser_mcp_proxy(args: &[String], env: &HashMap<String, String>) -> (String, String) {
    let mut proxy = String::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a == "--proxy-server" && i + 1 < args.len() {
            proxy = args[i + 1].clone();
            i += 2;
            continue;
        } else if let Some(v) = a.strip_prefix("--proxy-server=") {
            proxy = v.to_string();
        }
        i += 1;
    }
    let mut ca_cert_path = String::new();
    if !proxy.is_empty() {
        if let Some(ca) = env.get("NODE_EXTRA_CA_CERTS") {
            ca_cert_path = ca.trim().to_string();
        }
    }
    (proxy, ca_cert_path)
}

/// Rewrites the browser MCP's arguments to drive the shared browser: launch
/// options that no longer apply (headless, isolated profile, proxy, a browser
/// binary or profile of its own) are dropped, and `--cdp-endpoint` is set to
/// ARTEX's per-run authenticated CDP proxy endpoint.
pub fn shared_browser_mcp_args(args: &[String], endpoint: &str) -> Vec<String> {
    let with_value = [
        "--proxy-server",
        "--proxy-bypass",
        "--user-data-dir",
        "--cdp-endpoint",
        "--executable-path",
        "--storage-state",
        "--device",
        "--user-agent",
    ];
    let flags = ["--headless", "--isolated", "--headed"];

    let mut out = Vec::with_capacity(args.len() + 2);
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        let (name, has_eq) = match a.split_once('=') {
            Some((n, _)) => (n, true),
            None => (a.as_str(), false),
        };
        if flags.contains(&name) {
            i += 1;
            continue;
        }
        if with_value.contains(&name) {
            if !has_eq {
                i += 1; // skip next argument (its value)
            }
            i += 1;
            continue;
        }
        out.push(a.clone());
        i += 1;
    }
    out.push("--cdp-endpoint".to_string());
    out.push(endpoint.to_string());
    out
}

/// Names the agent run for the browser lease: the worker intent when there is
/// one (the key `ask_operator` uses too), else the task and agent, the chat
/// session, or a per-run id.
pub fn browser_run_holder(ri: &RunInfo, agent_key: &str) -> (String, String) {
    if ri.task_id != 0 && ri.intent_id != 0 {
        return (
            format!("t{}/i{}", ri.task_id, ri.intent_id),
            format!("task {} · intent {} ({agent_key})", ri.task_id, ri.intent_id),
        );
    }
    if ri.task_id != 0 {
        return (
            format!("t{}/{agent_key}", ri.task_id),
            format!("task {} ({agent_key})", ri.task_id),
        );
    }
    if !ri.session_id.is_empty() {
        return (
            format!("chat/{}", ri.session_id),
            format!("chat ({agent_key})"),
        );
    }
    (format!("run/{}", Uuid::new_v4()), agent_key.to_string())
}

/// Returns the isolated profile directory name for a run: per task
/// (`"task-<id>"`), per chat session (`"session-<sanitized>"`), or a fresh
/// ephemeral scope when neither is present. Different tasks and sessions never
/// share cookies, storage, or history.
pub fn browser_profile_scope(ri: &RunInfo) -> String {
    if ri.task_id != 0 {
        return format!("task-{}", ri.task_id);
    }
    if !ri.session_id.trim().is_empty() {
        return format!("session-{}", sanitize_profile_scope(&ri.session_id));
    }
    format!("run-{}", sanitize_profile_scope(&Uuid::new_v4().to_string()))
}

/// Restricts a profile scope segment to `[A-Za-z0-9_-]` (max 64 bytes) so
/// untrusted session IDs can never traverse out of `ProfileDir`.
pub fn sanitize_profile_scope(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(64));
    for b in input.bytes() {
        if out.len() >= 64 {
            break;
        }
        if b.is_ascii_alphanumeric() || b == b'-' || b == b'_' {
            out.push(b as char);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches(|c| c == '_' || c == '-');
    if trimmed.is_empty() {
        "default".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Extracts every URL argument from a browser MCP tool invocation.
pub fn extract_browser_input_urls(tool_name: &str, raw: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let lower_tool = tool_name.to_ascii_lowercase();
    let nav_tool = lower_tool.contains("navigat")
        || lower_tool.contains("goto")
        || lower_tool.contains("open");

    fn walk(
        key: &str,
        v: &Value,
        nav_tool: bool,
        seen: &mut HashSet<String>,
        out: &mut Vec<String>,
    ) {
        match v {
            Value::Object(map) => {
                for (k, val) in map {
                    walk(&k.to_ascii_lowercase(), val, nav_tool, seen, out);
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    walk(key, item, nav_tool, seen, out);
                }
            }
            Value::String(s) => {
                let s = s.trim();
                if s.is_empty() {
                    return;
                }
                if matches!(key, "url" | "href" | "uri" | "target_url" | "target") {
                    if seen.insert(s.to_string()) {
                        out.push(s.to_string());
                    }
                    return;
                }
                let low = s.to_ascii_lowercase();
                if low.starts_with("http://")
                    || low.starts_with("https://")
                    || low.starts_with("ws://")
                    || low.starts_with("wss://")
                    || low.starts_with("file://")
                    || low.starts_with("chrome://")
                    || low.starts_with("javascript:")
                    || (nav_tool && s.contains("://"))
                {
                    if seen.insert(s.to_string()) {
                        out.push(s.to_string());
                    }
                }
            }
            _ => {}
        }
    }

    walk("", raw, nav_tool, &mut seen, &mut out);
    out
}

/// Enforces `EgressPolicy` on every URL extracted from a browser MCP tool call.
pub async fn check_browser_input_with_policy(
    policy: &EgressPolicy,
    tool_name: &str,
    raw: &Value,
) -> Result<(), String> {
    let urls = extract_browser_input_urls(tool_name, raw);
    for u in urls {
        policy.check_url(&u).await?;
    }
    Ok(())
}

/// Extracts every URL argument from a browser MCP tool invocation and enforces
/// the task's `EgressPolicy` (deny by default; blocks non-scope IPs, IMDS,
/// loopback, RFC1918, non-scope domains, and dangerous schemes).
pub async fn sandbox_check_browser_input(
    info: &ApexSandboxRunInfo,
    tool_name: &str,
    raw: &Value,
) -> Result<(), String> {
    let resolved = info.current().unwrap_or_else(|_| info.clone());
    let policy = EgressPolicy::new(
        &resolved.task_id,
        &resolved.scope_domains,
        &resolved.scope_cidrs,
        None,
    )
    .map_err(|e| format!("invalid task egress policy: {e}"))?;
    check_browser_input_with_policy(&policy, tool_name, raw).await
}

/// Guards one browser MCP tool invocation with sandbox URL enforcement and the
/// shared-browser arbitration gate.
pub struct SharedBrowserToolGuard {
    pub browser: Option<Arc<SharedBrowser>>,
    pub holder: String,
    pub label: String,
    pub sandbox_info: Option<ApexSandboxRunInfo>,
}

impl SharedBrowserToolGuard {
    pub async fn check(&self, tool_name: &str, input: &Value) -> Result<(), String> {
        if sandbox_required() {
            let info = self.sandbox_info.clone().unwrap_or_default();
            sandbox_check_browser_input(&info, tool_name, input)
                .await
                .map_err(|e| format!("sandbox browser navigation blocked: {e}"))?;
        }
        if let Some(browser) = &self.browser {
            let refusal = browser.agent_gate(&self.holder, &self.label, tool_name).await;
            if !refusal.is_empty() {
                return Err(refusal);
            }
        }
        Ok(())
    }
}

/// Starts (or reuses) the shared browser for the run's isolated task/session
/// profile, issues a per-run authenticated CDP proxy token, and returns a copy
/// of the MCP row pointed at that authenticated endpoint plus a revoke callback
/// for cleanup.
pub async fn prepare_shared_browser_mcp(
    browser: &Arc<SharedBrowser>,
    m: &MCPServer,
    ri: &RunInfo,
    holder: &str,
) -> Option<(MCPServer, Box<dyn FnOnce() + Send>)> {
    let args = json_str_slice(&m.args);
    let env = json_str_map(&m.env);
    let (proxy, ca_cert_path) = browser_mcp_proxy(&args, &env);
    let scope = browser_profile_scope(ri);
    if let Err(err) = browser
        .ensure(&scope, &proxy, &ca_cert_path, holder)
        .await
    {
        tracing::warn!(error = %err, "[browser] shared browser unavailable, agents fall back to a private headless browser");
        return None;
    }
    let (endpoint, revoke) = match browser.issue_mcp_endpoint(holder).await {
        Ok(res) => res,
        Err(err) => {
            tracing::warn!(error = %err, "[browser] shared browser unavailable, agents fall back to a private headless browser");
            return None;
        }
    };
    let mut cp = m.clone();
    cp.args = Value::Array(
        shared_browser_mcp_args(&args, &endpoint)
            .into_iter()
            .map(Value::String)
            .collect(),
    );
    Some((cp, revoke))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_shared_browser_mcp_args() {
        let input: Vec<String> = vec![
            "--headless",
            "--browser",
            "chromium",
            "--proxy-server",
            "http://127.0.0.1:8788",
            "--isolated",
            "--user-data-dir=/tmp/x",
            "--caps",
            "vision",
            "--cdp-endpoint",
            "http://old",
            "--storage-state",
            "s.json",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let got = shared_browser_mcp_args(&input, "ws://127.0.0.1:9222/cdp/tok/devtools/browser");
        assert_eq!(
            got,
            vec![
                "--browser",
                "chromium",
                "--caps",
                "vision",
                "--cdp-endpoint",
                "ws://127.0.0.1:9222/cdp/tok/devtools/browser",
            ]
        );
        assert_eq!(input.len(), 13);
    }

    #[test]
    fn test_browser_mcp_proxy() {
        let mut env = HashMap::new();
        env.insert(
            "NODE_EXTRA_CA_CERTS".to_string(),
            "/app/data/ca.pem".to_string(),
        );
        let (p, ca) = browser_mcp_proxy(
            &[
                "--headless".into(),
                "--proxy-server".into(),
                "http://127.0.0.1:8788".into(),
            ],
            &env,
        );
        assert_eq!(p, "http://127.0.0.1:8788");
        assert_eq!(ca, "/app/data/ca.pem");

        let (p, ca) = browser_mcp_proxy(
            &["--proxy-server=socks5://10.0.0.1:1080".into()],
            &HashMap::new(),
        );
        assert_eq!(p, "socks5://10.0.0.1:1080");
        assert_eq!(ca, "");

        let (p, ca) = browser_mcp_proxy(&["--headless".into()], &HashMap::new());
        assert_eq!(p, "");
        assert_eq!(ca, "");
    }

    #[test]
    fn test_is_shared_browser_mcp() {
        let row = |name: &str, transport: &str, cmd: &str, args: &[&str]| MCPServer {
            name: name.to_string(),
            transport: transport.to_string(),
            command: cmd.to_string(),
            args: json!(args),
            ..Default::default()
        };
        assert!(is_shared_browser_mcp(&row(
            "browser",
            "stdio",
            "playwright-mcp",
            &["--headless"]
        )));
        assert!(is_shared_browser_mcp(&row(
            "browser",
            "stdio",
            "npx",
            &["-y", "@playwright/mcp@latest"]
        )));
        assert!(!is_shared_browser_mcp(&row(
            "browser",
            "stdio",
            "my-own-browser-mcp",
            &[]
        )));
        assert!(!is_shared_browser_mcp(&row(
            "other",
            "stdio",
            "playwright-mcp",
            &[]
        )));
        assert!(!is_shared_browser_mcp(&row(
            "browser",
            "http",
            "playwright-mcp",
            &[]
        )));
    }

    #[test]
    fn test_browser_run_holder_and_profile_scope() {
        let (k1, _) = browser_run_holder(
            &RunInfo {
                task_id: 7,
                intent_id: 42,
                ..Default::default()
            },
            "worker",
        );
        let (k2, _) = browser_run_holder(
            &RunInfo {
                task_id: 7,
                intent_id: 42,
                ..Default::default()
            },
            "pentest",
        );
        assert_eq!(k1, "t7/i42");
        assert_eq!(k1, k2);

        let (a, _) = browser_run_holder(&RunInfo::default(), "chat");
        let (b, _) = browser_run_holder(&RunInfo::default(), "chat");
        assert_ne!(a, b);

        assert_eq!(
            browser_profile_scope(&RunInfo {
                task_id: 5,
                ..Default::default()
            }),
            "task-5"
        );
        assert_eq!(
            browser_profile_scope(&RunInfo {
                session_id: "../../etc/passwd".into(),
                ..Default::default()
            }),
            "session-etc_passwd"
        );
        assert_eq!(sanitize_profile_scope("///.."), "default");
    }

    #[test]
    fn test_extract_browser_input_urls() {
        let input = json!({
            "url": "https://target.example/login",
            "nested": {
                "href": "http://169.254.169.254/latest/meta-data/",
                "note": "visit javascript:alert(1) or file:///etc/passwd"
            },
            "items": ["chrome://settings", "plain-text"]
        });
        let urls = extract_browser_input_urls("browser_navigate", &input);
        assert!(urls.contains(&"https://target.example/login".to_string()));
        assert!(urls.contains(&"http://169.254.169.254/latest/meta-data/".to_string()));
        assert!(urls.contains(&"chrome://settings".to_string()));
        assert!(!urls.contains(&"plain-text".to_string()));
    }

    #[tokio::test]
    async fn test_egress_policy_blocks_dangerous_schemes_and_private_ips() {
        let policy = EgressPolicy::new(
            "7",
            &["target.example".to_string()],
            &[],
            None,
        )
        .unwrap();

        for blocked in [
            "file:///etc/passwd",
            "chrome://settings",
            "javascript:alert(1)",
            "http://127.0.0.1:8080/",
            "http://169.254.169.254/latest/meta-data/",
            "http://10.0.0.1/admin",
            "https://evil.other/steal",
        ] {
            let input = json!({ "url": blocked });
            let res = check_browser_input_with_policy(&policy, "browser_navigate", &input).await;
            assert!(res.is_err(), "expected {blocked} to be blocked, got Ok");
        }
    }
}
