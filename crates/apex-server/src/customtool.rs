use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path as AxumPath, State};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::Command;
use tracing::info;
use url::Url;

use apex_agent::core::{
    ApexCoreTool, ApexEgressPolicy, ApexSpecTool, ApexToolContext, ApexToolResult,
};
use apex_agent::sandbox::{
    exec_in_sandbox, format_sandbox_exec_result, sandbox_required, ApexSandboxRunInfo,
};
use apex_db::tools::Tool;
use apex_notify::{is_masked, masked_value, MASKED_PREFIX};

use crate::error::{ok_json, ApiError, ApiResult};
use crate::execpriv::ExecPrivilege;
use crate::Server;

pub const SETTING_PYTHON_INTERP: &str = "python_interpreter";
pub const TOOL_EXEC_FLAGS: &[&str] = &["headers_set", "proxy_set", "body_set"];
const DEFAULT_COMMAND_TIMEOUT_MS: i64 = 120_000;
const DEFAULT_HTTP_TIMEOUT_MS: i64 = 30_000;
const MAX_HTTP_RESPONSE_BYTES: usize = 1 << 20;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CustomToolReq {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub schema: Value,
    #[serde(default)]
    pub agents: Vec<String>,
    #[serde(default)]
    pub enabled: bool,
    pub kind: String,
    #[serde(default)]
    pub exec: Value,
    #[serde(default)]
    pub deferred: bool,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TestToolReq {
    #[serde(default)]
    pub key: String,
    pub kind: String,
    #[serde(default)]
    pub exec: Value,
    #[serde(default)]
    pub params: Map<String, Value>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct CommandExec {
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub timeout_ms: i64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ScriptExec {
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub timeout_ms: i64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct HttpExec {
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub headers: HashMap<String, String>,
    #[serde(default)]
    pub body: String,
    #[serde(default)]
    pub timeout_ms: i64,
    #[serde(default)]
    pub proxy: String,
    #[serde(default)]
    pub use_recording_proxy: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HttpToolProxy {
    pub url: String,
    pub ca_file: String,
    pub own: String,
}

/// Validates that a custom tool key starts with a lowercase ASCII letter and
/// contains only lowercase ASCII letters, digits, or underscores.
pub fn is_valid_tool_key(key: &str) -> bool {
    let mut chars = key.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() {
        return false;
    }
    chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

pub fn is_valid_tool_kind(kind: &str) -> bool {
    matches!(kind, "command" | "script" | "http" | "shell")
}

/// Reports whether `raw` is a JSON-Schema object with at least one property.
pub fn has_schema_props(raw: &Value) -> bool {
    raw.as_object()
        .and_then(|obj| obj.get("properties"))
        .and_then(|props| props.as_object())
        .is_some_and(|props| !props.is_empty())
}

/// Returns the tool's schema if it defines properties, or a thin `{args: string}` schema.
pub fn ensure_schema(raw: &Value) -> Value {
    if has_schema_props(raw) {
        return raw.clone();
    }
    json!({
        "type": "object",
        "properties": {
            "args": {
                "type": "string",
                "description": "command/parameters (free text)"
            }
        }
    })
}

pub fn masked_secret(s: &str) -> String {
    if s.is_empty() {
        String::new()
    } else {
        masked_value(s)
    }
}

/// Masks secret fields (`headers`, `proxy`, `body`) in a custom tool's `exec` JSON
/// and attaches `headers_set`, `proxy_set`, and `body_set` flags for API responses.
pub fn mask_tool_exec(raw: &Value) -> Value {
    let Some(obj) = raw.as_object() else {
        return raw.clone();
    };
    let mut out = obj.clone();

    if let Some(headers_obj) = out.get_mut("headers").and_then(|v| v.as_object_mut()) {
        let mut set = false;
        for (_k, v) in headers_obj.iter_mut() {
            if !matches!(v, Value::String(s) if s.is_empty()) {
                *v = Value::String(MASKED_PREFIX.to_string());
                set = true;
            }
        }
        out.insert("headers_set".to_string(), Value::Bool(set));
    }

    for k in ["proxy", "body"] {
        if let Some(s) = out.get(k).and_then(|v| v.as_str()).map(str::to_string) {
            out.insert(k.to_string(), Value::String(masked_secret(&s)));
            out.insert(format!("{k}_set"), Value::Bool(!s.is_empty()));
        }
    }

    Value::Object(out)
}

/// Restores stored secrets for any masked placeholder in `input`, refusing placeholders
/// when no prior secret is stored or when the destination/kind/recording-proxy/proxy changed.
pub fn unmask_tool_exec(
    stored_kind: &str,
    stored: Option<&Value>,
    kind: &str,
    input: &Value,
) -> Result<Value, String> {
    let Some(in_obj) = input.as_object() else {
        return Ok(input.clone());
    };
    let mut e = in_obj.clone();
    let old = stored.and_then(|v| v.as_object());

    let mut changed = false;
    let mut kept = false;

    for flag in TOOL_EXEC_FLAGS {
        if e.remove(*flag).is_some() {
            changed = true;
        }
    }

    let old_headers = old
        .and_then(|o| o.get("headers"))
        .and_then(|v| v.as_object());
    if let Some(headers) = e.get_mut("headers").and_then(|v| v.as_object_mut()) {
        for (k, v) in headers.iter_mut() {
            let Some(s) = v.as_str() else {
                continue;
            };
            if !is_masked(s) {
                continue;
            }
            let Some(prev) = old_headers.and_then(|oh| oh.get(k)) else {
                return Err(format!(
                    "header {:?}: masked value but nothing stored to keep",
                    k
                ));
            };
            *v = prev.clone();
            changed = true;
            kept = true;
        }
    }

    for k in ["proxy", "body"] {
        let is_placeholder = e
            .get(k)
            .and_then(|v| v.as_str())
            .is_some_and(is_masked);
        if !is_placeholder {
            continue;
        }
        let prev = old
            .and_then(|o| o.get(k))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if prev.is_empty() {
            return Err(format!("{k}: masked value but nothing stored to keep"));
        }
        e.insert(k.to_string(), Value::String(prev.to_string()));
        changed = true;
        kept = true;
    }

    let old_url = old
        .and_then(|o| o.get("url"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let new_url = e.get("url").and_then(|v| v.as_str()).unwrap_or("");
    let old_proxy = old
        .and_then(|o| o.get("proxy"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let new_proxy = e.get("proxy").and_then(|v| v.as_str()).unwrap_or("");
    let old_recording = old
        .and_then(|o| o.get("use_recording_proxy"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let new_recording = e
        .get("use_recording_proxy")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if kept {
        if old_url != new_url || stored_kind != kind || old_recording != new_recording {
            return Err(
                "destination or recording proxy changed while a stored secret was kept: re-enter the masked header/proxy/body or clear it; stored secrets are not sent to a new destination"
                    .to_string(),
            );
        }
        if !new_proxy.is_empty() && new_proxy != old_proxy {
            return Err(
                "proxy changed while a stored secret was kept: re-enter the masked header/body or clear it; stored secrets are not sent to a new proxy"
                    .to_string(),
            );
        }
    }

    if kind == "http" {
        validate_http_tool_exec(&e)?;
    }

    if !changed {
        Ok(input.clone())
    } else {
        Ok(Value::Object(e))
    }
}

pub fn http_tool_has_secrets(spec: &HttpExec) -> bool {
    spec.headers.values().any(|v| !v.trim().is_empty()) || !spec.body.trim().is_empty()
}

pub fn validate_http_tool_exec(e: &Map<String, Value>) -> Result<(), String> {
    let spec: HttpExec = serde_json::from_value(Value::Object(e.clone()))
        .map_err(|_| "invalid HTTP tool exec".to_string())?;
    if !http_tool_has_secrets(&spec) {
        return Ok(());
    }
    if fixed_http_origin(&spec.url).is_none() {
        return Err(
            "an HTTP tool with stored headers or body needs a fixed origin: the url scheme, host and port cannot contain parameters"
                .to_string(),
        );
    }
    Ok(())
}

pub fn http_tool_secret_origin(spec: &HttpExec, raw_url: &str) -> Result<Option<String>, String> {
    if !http_tool_has_secrets(spec) {
        return Ok(None);
    }
    let Some(fixed) = fixed_http_origin(&spec.url) else {
        return Err(
            "this HTTP tool sends stored headers or body, so its url must have a fixed scheme, host and port (no parameters)"
                .to_string(),
        );
    };
    let parsed = Url::parse(raw_url).map_err(|_| "http url is invalid".to_string())?;
    let rendered = canonical_origin(&parsed)
        .map_err(|_| format!("this HTTP tool sends stored headers or body, so the rendered url must stay on {fixed}"))?;
    if rendered != fixed {
        return Err(format!(
            "this HTTP tool sends stored headers or body, so the rendered url must stay on {fixed}"
        ));
    }
    Ok(Some(fixed))
}

pub fn fixed_http_origin(template: &str) -> Option<String> {
    let trimmed = template.trim();
    let u = Url::parse(trimmed).ok()?;
    if u.scheme().is_empty() || u.host_str().is_none() {
        return None;
    }
    if u.scheme().contains('{')
        || u.scheme().contains('}')
        || u.host_str().unwrap_or("").contains('{')
        || u.host_str().unwrap_or("").contains('}')
        || u.username().contains('{')
        || u.username().contains('}')
        || u.password().unwrap_or("").contains('{')
        || u.password().unwrap_or("").contains('}')
    {
        return None;
    }
    // Also reject raw authority placeholders before host parsing normalized anything.
    if let Some((_, rest)) = trimmed.split_once("://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if authority.contains('{') || authority.contains('}') {
            return None;
        }
    }
    canonical_origin(&u).ok()
}

pub fn canonical_origin(u: &Url) -> Result<String, String> {
    let scheme = u.scheme().trim().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("scheme {:?} is not http or https", u.scheme()));
    }
    let raw_host = u.host_str().ok_or_else(|| "url has no host".to_string())?;
    let host = raw_host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return Err("url has no host".to_string());
    }
    let port = match u.port() {
        Some(80) if scheme == "http" => None,
        Some(443) if scheme == "https" => None,
        other => other,
    };
    let host_part = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host
    };
    match port {
        Some(p) => Ok(format!("{scheme}://{host_part}:{p}")),
        None => Ok(format!("{scheme}://{host_part}")),
    }
}

pub fn check_secret_origin_redirect(origin: &str, next_url: &str) -> Result<(), String> {
    let parsed = Url::parse(next_url).map_err(|_| {
        "redirect to a different origin refused: this HTTP tool sends stored headers or body"
            .to_string()
    })?;
    let next_origin = canonical_origin(&parsed).map_err(|_| {
        "redirect to a different origin refused: this HTTP tool sends stored headers or body"
            .to_string()
    })?;
    if next_origin != origin {
        return Err(
            "redirect to a different origin refused: this HTTP tool sends stored headers or body"
                .to_string(),
        );
    }
    Ok(())
}

pub fn check_sandbox_redirect(
    policy: Option<&ApexEgressPolicy>,
    next_url: &str,
) -> Result<(), String> {
    let Some(pol) = policy else {
        return Err("sandbox http tool blocked redirect: missing task egress policy".to_string());
    };
    pol.check_url(next_url)
        .map_err(|e| format!("sandbox http tool blocked redirect: {e}"))
}

pub fn proxy_url_string(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() || trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("http://{trimmed}")
    }
}

pub fn proxy_without_credentials(raw: &str) -> String {
    let Ok(mut u) = Url::parse(raw) else {
        return String::new();
    };
    let _ = u.set_username("");
    let _ = u.set_password(None);
    u.to_string()
}

pub fn gate_proxy_url(proxy: &str) -> String {
    let stripped = proxy_without_credentials(proxy);
    let Ok(mut u) = Url::parse(&stripped) else {
        return String::new();
    };
    if u.host_str().unwrap_or("").is_empty() {
        return String::new();
    }
    let scheme = u.scheme().to_ascii_lowercase();
    if (scheme == "socks5" || scheme == "socks5h") && u.port().is_none() {
        let _ = u.set_port(Some(1080));
    }
    u.to_string()
}

pub fn choose_http_tool_proxy(srv: &Server, spec: &HttpExec) -> HttpToolProxy {
    if spec.use_recording_proxy {
        if srv.mgr.traffic().is_some() {
            let addr = proxy_url_string(&srv.mgr.proxy_addr);
            if !addr.is_empty() {
                let ca_path = srv.data_dir.join("ca-cert.pem");
                let ca_file = if ca_path.exists() {
                    ca_path.to_string_lossy().into_owned()
                } else {
                    String::new()
                };
                return HttpToolProxy {
                    url: addr,
                    ca_file,
                    own: String::new(),
                };
            }
        }
    }
    let proxy = proxy_url_string(&spec.proxy);
    if proxy.is_empty() || Url::parse(&proxy).is_err() {
        return HttpToolProxy::default();
    }
    HttpToolProxy {
        url: proxy.clone(),
        ca_file: String::new(),
        own: proxy,
    }
}

pub fn timeout_or(ms: i64, default_ms: i64) -> Duration {
    let effective = if ms <= 0 { default_ms } else { ms };
    Duration::from_millis(effective.max(1) as u64)
}

pub fn identity(s: &str) -> String {
    s.to_string()
}

pub fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

pub fn scalar_str(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i.to_string())
            } else if let Some(u) = n.as_u64() {
                Some(u.to_string())
            } else {
                n.as_f64().map(|f| {
                    if f.fract() == 0.0 && f.abs() < (i64::MAX as f64) {
                        format!("{}", f as i64)
                    } else {
                        f.to_string()
                    }
                })
            }
        }
        Value::Null => Some(String::new()),
        Value::Array(_) | Value::Object(_) => None,
    }
}

pub fn val_to_str(v: &Value) -> String {
    if let Some(s) = scalar_str(v) {
        s
    } else {
        serde_json::to_string(v).unwrap_or_default()
    }
}

/// Single-pass `{name}` template substitution. Inserted parameter values are never re-scanned.
pub fn render_template(tmpl: &str, params: &Map<String, Value>, quote: fn(&str) -> String) -> String {
    let mut out = String::with_capacity(tmpl.len());
    let mut i = 0;
    while i < tmpl.len() {
        let Some(rel_start) = tmpl[i..].find('{') else {
            out.push_str(&tmpl[i..]);
            break;
        };
        let start = i + rel_start;
        out.push_str(&tmpl[i..start]);
        let Some(rel_end) = tmpl[start + 1..].find('}') else {
            out.push_str(&tmpl[start..]);
            break;
        };
        let end = start + 1 + rel_end;
        let name = &tmpl[start + 1..end];
        if let Some(v) = params.get(name) {
            out.push_str(&quote(&val_to_str(v)));
            i = end + 1;
        } else {
            out.push('{');
            i = start + 1;
        }
    }
    out
}

pub fn test_tool_rendered(
    kind: &str,
    exec_raw: &Value,
    params: &Map<String, Value>,
) -> Option<(&'static str, String)> {
    match kind {
        "command" => {
            let spec: CommandExec = serde_json::from_value(exec_raw.clone()).unwrap_or_default();
            Some(("command", render_template(&spec.command, params, shell_quote)))
        }
        "script" => {
            let spec: ScriptExec = serde_json::from_value(exec_raw.clone()).unwrap_or_default();
            Some(("code", spec.code))
        }
        "http" => {
            let spec: HttpExec = serde_json::from_value(exec_raw.clone()).unwrap_or_default();
            Some(("url", render_template(&spec.url, params, identity)))
        }
        _ => None,
    }
}

pub fn detect_python() -> String {
    for candidate in ["python3", "python"] {
        if let Ok(output) = std::process::Command::new("which")
            .arg(candidate)
            .output()
        {
            if output.status.success() {
                let p = String::from_utf8_lossy(&output.stdout).trim().to_string();
                if !p.is_empty() {
                    return p;
                }
            }
        }
    }
    String::new()
}

pub async fn python_interpreter(srv: &Server) -> String {
    if let Ok(Some(v)) = srv.db().get_setting(SETTING_PYTHON_INTERP).await {
        let trimmed = v.trim().to_string();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    detect_python()
}

pub async fn seed_python_interpreter(srv: &Server) {
    if let Ok(Some(v)) = srv.db().get_setting(SETTING_PYTHON_INTERP).await {
        if !v.trim().is_empty() {
            return;
        }
    }
    let detected = detect_python();
    if !detected.is_empty() {
        let _ = srv.db().set_setting(SETTING_PYTHON_INTERP, &detected).await;
        info!(path = %detected, "[custom-tool] auto-detected python interpreter");
    }
}

pub async fn create_custom_tool(
    State(srv): State<Arc<Server>>,
    Json(mut req): Json<CustomToolReq>,
) -> ApiResult<Json<Value>> {
    req.key = req.key.trim().to_string();
    if !is_valid_tool_key(&req.key) {
        return Err(ApiError::bad_request(
            "key must start with a lowercase letter and contain only lowercase letters/digits/underscores",
        ));
    }
    if !is_valid_tool_kind(&req.kind) {
        return Err(ApiError::bad_request(
            "kind must be command / script / http / shell",
        ));
    }
    if req.kind == "http" && !has_schema_props(&req.schema) {
        return Err(ApiError::bad_request(
            "http tools must provide a parameter JSON Schema (cannot be left empty)",
        ));
    }
    if let Ok(Some(_)) = srv.db().get_tool(&req.key).await {
        return Err(ApiError::conflict(
            "this key already exists (built-in or custom tool)",
        ));
    }
    req.exec = unmask_tool_exec("", None, &req.kind, &req.exec).map_err(ApiError::bad_request)?;
    let tool = Tool {
        key: req.key.clone(),
        system: false,
        description: req.description,
        schema: req.schema,
        agents: req.agents,
        enabled: req.enabled,
        kind: req.kind,
        exec: req.exec,
        deferred: req.deferred,
        calls: 0,
    };
    srv.db().create_custom_tool(&tool).await?;
    ok_json(json!({ "key": req.key }))
}

pub async fn update_custom_tool(
    State(srv): State<Arc<Server>>,
    AxumPath(key): AxumPath<String>,
    Json(mut req): Json<CustomToolReq>,
) -> ApiResult<Json<Value>> {
    let existing = srv
        .db()
        .get_tool(&key)
        .await?
        .filter(|t| !t.system)
        .ok_or_else(|| ApiError::bad_request("only custom tools can be edited"))?;

    if !is_valid_tool_kind(&req.kind) {
        return Err(ApiError::bad_request(
            "kind must be command / script / http / shell",
        ));
    }
    if req.kind == "http" && !has_schema_props(&req.schema) {
        return Err(ApiError::bad_request(
            "http tools must provide a parameter JSON Schema (cannot be left empty)",
        ));
    }
    req.exec = unmask_tool_exec(&existing.kind, Some(&existing.exec), &req.kind, &req.exec)
        .map_err(ApiError::bad_request)?;

    let tool = Tool {
        key,
        system: false,
        description: req.description,
        schema: req.schema,
        agents: req.agents,
        enabled: req.enabled,
        kind: req.kind,
        exec: req.exec,
        deferred: req.deferred,
        calls: 0,
    };
    srv.db().update_custom_tool(&tool).await?;
    ok_json(json!({ "ok": true }))
}

pub async fn delete_custom_tool(
    State(srv): State<Arc<Server>>,
    AxumPath(key): AxumPath<String>,
) -> ApiResult<Json<Value>> {
    srv.db().delete_custom_tool(&key).await?;
    ok_json(json!({ "deleted": key }))
}

pub async fn test_custom_tool(
    State(srv): State<Arc<Server>>,
    Json(mut req): Json<TestToolReq>,
) -> ApiResult<Json<Value>> {
    let mut stored_kind = String::new();
    let mut stored_exec = None;
    if !req.key.is_empty() {
        if let Some(t) = srv.db().get_tool(&req.key).await? {
            if !t.system {
                stored_kind = t.kind;
                stored_exec = Some(t.exec);
            }
        }
    }
    req.exec = unmask_tool_exec(&stored_kind, stored_exec.as_ref(), &req.kind, &req.exec)
        .map_err(ApiError::bad_request)?;

    let tc = ApexToolContext {
        working_dir: srv.data_dir.to_string_lossy().into_owned(),
        ..Default::default()
    };

    let res = match req.kind.as_str() {
        "command" => {
            run_command_tool(&req.exec, &req.params, Some(&tc), None).await
        }
        "script" => {
            let interp = python_interpreter(&srv).await;
            run_script_tool(&srv, &interp, &req.key, &req.exec, &req.params, Some(&tc), None).await
        }
        "http" => {
            run_http_tool(&srv, &req.exec, &req.params, Some(&tc), None).await
        }
        "shell" => {
            return Err(ApiError::bad_request(
                "shell-kind tools are bash environment declarations with no executable content",
            ));
        }
        other => {
            return Err(ApiError::bad_request(format!("unknown tool kind: {other}")));
        }
    };

    ok_json(json!({
        "output": res.flatten(),
        "is_error": res.is_error,
    }))
}

pub async fn custom_tools(srv: &Arc<Server>) -> anyhow::Result<Vec<Arc<dyn ApexCoreTool>>> {
    let rows = srv.db().list_custom_tools().await?;
    let mut out = Vec::with_capacity(rows.len());
    for t in rows {
        if t.kind == "shell" {
            continue;
        }
        out.push(build_custom_tool(srv.clone(), &t));
    }
    Ok(out)
}

pub fn build_custom_tool(srv: Arc<Server>, t: &Tool) -> Arc<dyn ApexCoreTool> {
    let schema = ensure_schema(&t.schema);
    let key = t.key.clone();
    let kind = t.kind.clone();
    let exec_raw = t.exec.clone();
    let description = t.description.clone();

    Arc::new(ApexSpecTool {
        name: key.clone(),
        description,
        input_schema: schema,
        read_only: false,
        concurrency_safe: false,
        accepts_raw_input: false,
        run: Arc::new(move |input, tc| {
            let params = input.as_object().cloned().unwrap_or_default();
            let tc_owned = tc.cloned();
            let srv = srv.clone();
            let key = key.clone();
            let kind = kind.clone();
            let exec_raw = exec_raw.clone();

            let fut = async move {
                match kind.as_str() {
                    "command" => {
                        run_command_tool(&exec_raw, &params, tc_owned.as_ref(), None).await
                    }
                    "script" => {
                        let interp = python_interpreter(&srv).await;
                        run_script_tool(
                            &srv,
                            &interp,
                            &key,
                            &exec_raw,
                            &params,
                            tc_owned.as_ref(),
                            None,
                        )
                        .await
                    }
                    "http" => {
                        run_http_tool(&srv, &exec_raw, &params, tc_owned.as_ref(), None).await
                    }
                    other => ApexToolResult::errorf(format!("unknown custom tool kind: {other}")),
                }
            };

            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                Ok(tokio::task::block_in_place(|| handle.block_on(fut)))
            } else {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                Ok(rt.block_on(fut))
            }
        }),
    })
}

pub async fn run_command_tool(
    exec_raw: &Value,
    params: &Map<String, Value>,
    tc: Option<&ApexToolContext>,
    run_info: Option<&ApexSandboxRunInfo>,
) -> ApexToolResult {
    let spec: CommandExec = serde_json::from_value(exec_raw.clone()).unwrap_or_default();
    if spec.command.trim().is_empty() {
        return ApexToolResult::errorf("command is empty");
    }
    let cmd = render_template(&spec.command, params, shell_quote);
    let timeout = timeout_or(spec.timeout_ms, DEFAULT_COMMAND_TIMEOUT_MS);

    if sandbox_required() {
        let work_dir = tc.map(|c| c.working_dir.as_str()).unwrap_or("");
        let env = tc.map(|c| c.env.clone()).unwrap_or_default();
        return match exec_in_sandbox(
            run_info,
            vec!["bash".to_string(), "-c".to_string(), cmd],
            work_dir,
            timeout.as_millis().min(i32::MAX as u128) as i32,
            env,
        ) {
            Ok(resp) => format_sandbox_exec_result(&resp, tc),
            Err(e) => ApexToolResult::errorf(format!(
                "sandbox command tool failed (APEX_SANDBOX=required, no local fallback): {e}"
            )),
        };
    }

    let mut command = Command::new("bash");
    command.arg("-c").arg(&cmd);
    if let Some(c) = tc {
        if !c.working_dir.trim().is_empty() {
            command.current_dir(&c.working_dir);
        }
        for kv in &c.env {
            if let Some((k, v)) = kv.split_once('=') {
                command.env(k, v);
            }
        }
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());

    match tokio::time::timeout(timeout, command.output()).await {
        Ok(Ok(out)) => {
            let mut body = String::from_utf8_lossy(&out.stdout).into_owned();
            let stderr = String::from_utf8_lossy(&out.stderr);
            if !stderr.is_empty() {
                if !body.is_empty() && !body.ends_with('\n') {
                    body.push('\n');
                }
                body.push_str(&stderr);
            }
            let captured = tc.map(|c| c.capture(&body)).unwrap_or(body);
            if !out.status.success() {
                let code = out.status.code().unwrap_or(-1);
                ApexToolResult::errorf(format!("{captured}\n\n[exit code {code}]"))
            } else {
                ApexToolResult::text(captured)
            }
        }
        Ok(Err(e)) => ApexToolResult::errorf(format!("command failed: {e}")),
        Err(_) => ApexToolResult::errorf("... [terminated on timeout] ..."),
    }
}

pub async fn run_script_tool(
    srv: &Server,
    interp: &str,
    key: &str,
    exec_raw: &Value,
    params: &Map<String, Value>,
    tc: Option<&ApexToolContext>,
    run_info: Option<&ApexSandboxRunInfo>,
) -> ApexToolResult {
    let spec: ScriptExec = serde_json::from_value(exec_raw.clone()).unwrap_or_default();
    if spec.code.trim().is_empty() {
        return ApexToolResult::errorf("script code is empty");
    }
    if interp.trim().is_empty() {
        return ApexToolResult::errorf(
            "no python interpreter configured or detected (set it in system settings)",
        );
    }

    let work_dir = tc
        .map(|c| c.working_dir.as_str())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| srv.data_dir.clone());
    let session_env = tc.map(|c| c.env.clone()).unwrap_or_default();
    let timeout = timeout_or(spec.timeout_ms, DEFAULT_COMMAND_TIMEOUT_MS);

    if sandbox_required() {
        let raw_params = serde_json::to_vec(params).unwrap_or_else(|_| b"{}".to_vec());
        return match exec_script_in_sandbox(
            run_info,
            &spec.code,
            &raw_params,
            &work_dir,
            timeout.as_millis().min(i32::MAX as u128) as i32,
            session_env,
        ) {
            Ok(resp) => format_sandbox_exec_result(&resp, tc),
            Err(e) => ApexToolResult::errorf(format!(
                "sandbox script tool failed (APEX_SANDBOX=required, no local fallback): {e}"
            )),
        };
    }

    match exec_python(
        interp,
        key,
        &spec.code,
        params,
        &work_dir,
        &session_env,
        timeout,
        &srv.exec_priv,
    )
    .await
    {
        Ok(body) => {
            let captured = tc.map(|c| c.capture(&body)).unwrap_or(body);
            ApexToolResult::text(captured)
        }
        Err(e) => ApexToolResult::errorf(e),
    }
}

pub async fn exec_python(
    interp: &str,
    key: &str,
    code: &str,
    params: &Map<String, Value>,
    work_dir: &Path,
    session_env: &[String],
    timeout: Duration,
    priv_cfg: &ExecPrivilege,
) -> Result<String, String> {
    let tools_dir = work_dir.join(".tools");
    fs::create_dir_all(&tools_dir).map_err(|e| e.to_string())?;

    let prefix = if key.is_empty() { "tool" } else { key };
    let mut tmp = tempfile::Builder::new()
        .prefix(&format!("{prefix}-"))
        .suffix(".py")
        .tempfile_in(&tools_dir)
        .map_err(|e| e.to_string())?;
    tmp.write_all(code.as_bytes()).map_err(|e| e.to_string())?;
    tmp.flush().map_err(|e| e.to_string())?;
    let tmp_path = tmp.path().to_path_buf();

    let mut cmd = Command::new(interp);
    cmd.arg("-P").arg(&tmp_path).current_dir(work_dir);
    for kv in session_env {
        if let Some((k, v)) = kv.split_once('=') {
            cmd.env(k, v);
        }
    }
    for (k, v) in params {
        if let Some(sv) = scalar_str(v) {
            cmd.env(format!("TOOL_{}", k.to_ascii_uppercase()), sv);
        }
    }
    if priv_cfg.enabled {
        #[cfg(unix)]
        {
            cmd.uid(priv_cfg.uid).gid(priv_cfg.gid);
        }
    }

    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd.spawn().map_err(|e| e.to_string())?;
    let payload = serde_json::to_vec(params).unwrap_or_else(|_| b"{}".to_vec());
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(&payload).await;
    }

    let output = match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(out)) => out,
        Ok(Err(e)) => return Err(e.to_string()),
        Err(_) => {
            return Ok("\n... [terminated on timeout] ...".to_string());
        }
    };

    let mut body = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr);
    if !stderr.is_empty() {
        if !body.is_empty() && !body.ends_with('\n') {
            body.push('\n');
        }
        body.push_str(&stderr);
    }
    if !output.status.success() {
        let code = output.status.code().unwrap_or(-1);
        body.push_str(&format!("\n[exit: status {code}]"));
    }
    Ok(body)
}

fn exec_script_in_sandbox(
    run_info: Option<&ApexSandboxRunInfo>,
    code: &str,
    raw_params: &[u8],
    work_dir: &Path,
    timeout_ms: i32,
    session_env: Vec<String>,
) -> anyhow::Result<apex_agent::core::ApexExecResponse> {
    let base_dir = run_info
        .map(|i| i.task_dir.trim())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| work_dir.to_path_buf());
    if base_dir.as_os_str().is_empty() {
        anyhow::bail!("sandbox script tool: missing task workspace directory");
    }
    fs::create_dir_all(&base_dir)?;

    let tag = uuid::Uuid::new_v4().simple().to_string();
    let script_name = format!(".apex-tool-{tag}.py");
    let params_name = format!(".apex-tool-{tag}.json");
    let script_path = base_dir.join(&script_name);
    let params_path = base_dir.join(&params_name);

    fs::write(&script_path, code.as_bytes())?;
    if let Err(e) = fs::write(&params_path, raw_params) {
        let _ = fs::remove_file(&script_path);
        return Err(e.into());
    }

    let wrapper = "import sys; p, s = sys.argv[1], sys.argv[2]; sys.stdin = open(p, 'r', encoding='utf-8'); code = open(s, 'r', encoding='utf-8').read(); exec(compile(code, '<custom-tool>', 'exec'), {'__name__': '__main__'})";
    let argv = vec![
        "python3".to_string(),
        "-P".to_string(),
        "-c".to_string(),
        wrapper.to_string(),
        format!("/workspace/{params_name}"),
        format!("/workspace/{script_name}"),
    ];
    let res = exec_in_sandbox(
        run_info,
        argv,
        &work_dir.to_string_lossy(),
        timeout_ms,
        session_env,
    );
    let _ = fs::remove_file(&script_path);
    let _ = fs::remove_file(&params_path);
    res
}

pub async fn run_http_tool(
    srv: &Server,
    exec_raw: &Value,
    params: &Map<String, Value>,
    tc: Option<&ApexToolContext>,
    run_info: Option<&ApexSandboxRunInfo>,
) -> ApexToolResult {
    let spec: HttpExec = serde_json::from_value(exec_raw.clone()).unwrap_or_default();
    let method = if spec.method.trim().is_empty() {
        "GET".to_string()
    } else {
        spec.method.trim().to_ascii_uppercase()
    };
    let raw_url = render_template(&spec.url, params, identity);
    if raw_url.trim().is_empty() {
        return ApexToolResult::errorf("http url is empty");
    }

    let secret_origin = match http_tool_secret_origin(&spec, &raw_url) {
        Ok(o) => o,
        Err(e) => return ApexToolResult::errorf(e),
    };

    let tool_proxy = choose_http_tool_proxy(srv, &spec);
    let sb_policy = if sandbox_required() {
        let pol = run_info
            .and_then(|r| r.current().ok())
            .map(|r| r.egress_policy())
            .unwrap_or_default();
        if let Err(e) = pol.check_url(&raw_url) {
            return ApexToolResult::errorf(format!("sandbox http tool blocked: {e}"));
        }
        if !tool_proxy.own.is_empty() {
            let gated = gate_proxy_url(&tool_proxy.own);
            if let Ok(u) = Url::parse(&gated) {
                if let Some(host) = u.host_str() {
                    let port_part = u.port().map(|p| format!(":{p}")).unwrap_or_default();
                    let check_target = format!("http://{host}{port_part}/");
                    if let Err(e) = pol.check_url(&check_target) {
                        return ApexToolResult::errorf(format!(
                            "sandbox http tool blocked: tool proxy: {e}"
                        ));
                    }
                }
            }
        }
        Some(pol)
    } else {
        None
    };

    let body_str = if spec.body.is_empty() {
        String::new()
    } else {
        render_template(&spec.body, params, identity)
    };
    let mut rendered_headers = Vec::with_capacity(spec.headers.len());
    for (k, v) in &spec.headers {
        rendered_headers.push((k.clone(), render_template(v, params, identity)));
    }

    let timeout = timeout_or(spec.timeout_ms, DEFAULT_HTTP_TIMEOUT_MS);
    match execute_http_with_redirects(
        &method,
        &raw_url,
        &rendered_headers,
        &body_str,
        timeout,
        secret_origin.as_deref(),
        sb_policy.as_ref(),
        &tool_proxy,
    )
    .await
    {
        Ok((status, resp_body)) => {
            let out = json!({
                "status": status,
                "body": resp_body,
            });
            let serialized = serde_json::to_string(&out).unwrap_or_default();
            let captured = tc.map(|c| c.capture(&serialized)).unwrap_or(serialized);
            ApexToolResult::text(captured)
        }
        Err(e) => ApexToolResult::errorf(format!("request failed: {e}")),
    }
}

#[allow(clippy::too_many_arguments)]
async fn execute_http_with_redirects(
    method: &str,
    initial_url: &str,
    headers: &[(String, String)],
    body: &str,
    timeout: Duration,
    secret_origin: Option<&str>,
    sb_policy: Option<&ApexEgressPolicy>,
    proxy: &HttpToolProxy,
) -> Result<(u16, String), String> {
    let mut current_url = initial_url.to_string();
    for _hop in 0..10 {
        let parsed = Url::parse(&current_url).map_err(|e| format!("invalid url: {e}"))?;
        let scheme = parsed.scheme().to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return Err(format!("unsupported scheme: {scheme}"));
        }
        if scheme == "https" && proxy.url.is_empty() {
            return Err("direct https transport requires TLS connector".to_string());
        }

        let (connect_host, connect_port, request_target) = if !proxy.url.is_empty() {
            let pu = Url::parse(&proxy.url).map_err(|e| format!("invalid proxy url: {e}"))?;
            let phost = pu
                .host_str()
                .ok_or_else(|| "proxy url has no host".to_string())?
                .to_string();
            let pport = pu.port_or_known_default().unwrap_or(8080);
            (phost, pport, current_url.clone())
        } else {
            let host = parsed
                .host_str()
                .ok_or_else(|| "url has no host".to_string())?
                .to_string();
            let port = parsed.port_or_known_default().unwrap_or(80);
            let mut path = parsed.path().to_string();
            if path.is_empty() {
                path = "/".to_string();
            }
            if let Some(q) = parsed.query() {
                path.push('?');
                path.push_str(q);
            }
            (host, port, path)
        };

        let host_header = match parsed.port() {
            Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
            None => parsed.host_str().unwrap_or("").to_string(),
        };

        let mut req_buf = format!(
            "{method} {request_target} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\n"
        );
        let mut has_len = false;
        for (k, v) in headers {
            if k.eq_ignore_ascii_case("content-length") {
                has_len = true;
            }
            req_buf.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() && !has_len {
            req_buf.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req_buf.push_str("\r\n");
        if !body.is_empty() {
            req_buf.push_str(body);
        }

        let fut = async {
            let mut stream = TcpStream::connect((connect_host.as_str(), connect_port))
                .await
                .map_err(|e| e.to_string())?;
            stream
                .write_all(req_buf.as_bytes())
                .await
                .map_err(|e| e.to_string())?;
            let mut raw = Vec::new();
            let mut limited = stream.take((MAX_HTTP_RESPONSE_BYTES + 65536) as u64);
            limited
                .read_to_end(&mut raw)
                .await
                .map_err(|e| e.to_string())?;
            parse_http_response(&raw)
        };

        let (status, location, resp_body) = tokio::time::timeout(timeout, fut)
            .await
            .map_err(|_| "request timed out".to_string())??;

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = location {
                let next_url = parsed
                    .join(&loc)
                    .map_err(|e| format!("invalid redirect location: {e}"))?
                    .to_string();
                if let Some(origin) = secret_origin {
                    check_secret_origin_redirect(origin, &next_url)?;
                }
                if sb_policy.is_some() {
                    check_sandbox_redirect(sb_policy, &next_url)?;
                }
                current_url = next_url;
                continue;
            }
        }
        return Ok((status, resp_body));
    }
    Err("too many redirects".to_string())
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Option<String>, String), String> {
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .or_else(|| text.split_once("\n\n"))
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let mut lines = head.lines();
    let status_line = lines.next().ok_or_else(|| "empty HTTP response".to_string())?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("invalid status line: {status_line}"))?;
    let mut location = None;
    for line in lines {
        if let Some((name, val)) = line.split_once(':') {
            if name.trim().eq_ignore_ascii_case("location") {
                location = Some(val.trim().to_string());
            }
        }
    }
    let capped = if body.len() > MAX_HTTP_RESPONSE_BYTES {
        &body[..MAX_HTTP_RESPONSE_BYTES]
    } else {
        body
    };
    Ok((status, location, capped.to_string()))
}

#[allow(dead_code)]
fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_tool_key_and_kind_validation() {
        assert!(is_valid_tool_key("nmap_scan"));
        assert!(is_valid_tool_key("a1_b2"));
        assert!(!is_valid_tool_key(""));
        assert!(!is_valid_tool_key("1abc"));
        assert!(!is_valid_tool_key("BadKey"));
        assert!(!is_valid_tool_key("bad-key"));

        assert!(is_valid_tool_kind("command"));
        assert!(is_valid_tool_kind("script"));
        assert!(is_valid_tool_kind("http"));
        assert!(is_valid_tool_kind("shell"));
        assert!(!is_valid_tool_kind("grpc"));
    }

    #[test]
    fn test_schema_helpers() {
        let empty = json!({});
        assert!(!has_schema_props(&empty));
        let ensured = ensure_schema(&empty);
        assert!(has_schema_props(&ensured));
        assert!(ensured["properties"]["args"].is_object());

        let with_props = json!({
            "type": "object",
            "properties": { "target": { "type": "string" } }
        });
        assert!(has_schema_props(&with_props));
        assert_eq!(ensure_schema(&with_props), with_props);
    }

    #[test]
    fn test_secret_masking_and_unmasking() {
        let exec = json!({
            "method": "POST",
            "url": "https://api.example.com/v1/scan",
            "headers": {
                "Authorization": "Bearer super-secret-token",
                "X-Empty": ""
            },
            "proxy": "http://127.0.0.1:8080",
            "body": "{\"api_key\":\"secret123\"}"
        });

        let masked = mask_tool_exec(&exec);
        assert_eq!(masked["headers"]["Authorization"], MASKED_PREFIX);
        assert_eq!(masked["headers"]["X-Empty"], "");
        assert_eq!(masked["headers_set"], true);
        assert_eq!(masked["proxy_set"], true);
        assert_eq!(masked["body_set"], true);
        assert!(is_masked(masked["proxy"].as_str().unwrap()));
        assert!(is_masked(masked["body"].as_str().unwrap()));

        // Create with masked value and no stored exec must be rejected.
        let err = unmask_tool_exec("", None, "http", &masked).unwrap_err();
        assert!(err.contains("nothing stored to keep"));

        // Echoing masked response against stored exec with same destination restores secrets.
        let restored = unmask_tool_exec("http", Some(&exec), "http", &masked).unwrap();
        assert_eq!(restored["headers"]["Authorization"], "Bearer super-secret-token");
        assert_eq!(restored["proxy"], "http://127.0.0.1:8080");
        assert_eq!(restored["body"], "{\"api_key\":\"secret123\"}");
        assert!(restored.get("headers_set").is_none());

        // Changing destination URL while keeping a stored secret must be rejected.
        let mut changed_url = masked.clone();
        changed_url["url"] = json!("https://evil.example.com/steal");
        let err = unmask_tool_exec("http", Some(&exec), "http", &changed_url).unwrap_err();
        assert!(err.contains("destination or recording proxy changed"));

        // Switching to a different proxy while keeping a stored secret must be rejected.
        let mut changed_proxy = masked.clone();
        changed_proxy["proxy"] = json!("http://evil-proxy.local:3128");
        let err = unmask_tool_exec("http", Some(&exec), "http", &changed_proxy).unwrap_err();
        assert!(err.contains("proxy changed"));
    }

    #[test]
    fn test_http_secret_origin_and_redirect_gate() {
        let mut spec = HttpExec {
            method: "POST".to_string(),
            url: "https://api.example.com:443/items/{id}".to_string(),
            headers: HashMap::from([("X-Api-Key".to_string(), "secret".to_string())]),
            ..Default::default()
        };

        let origin = http_tool_secret_origin(&spec, "https://api.example.com/items/42")
            .unwrap()
            .unwrap();
        assert_eq!(origin, "https://api.example.com");

        // Same-origin redirect allowed; cross-origin or downgrade refused.
        assert!(check_secret_origin_redirect(&origin, "https://api.example.com:443/v2").is_ok());
        assert!(check_secret_origin_redirect(&origin, "http://api.example.com/v2").is_err());
        assert!(check_secret_origin_redirect(&origin, "https://other.example.com/v2").is_err());

        // Parameterized authority with secrets must be rejected.
        spec.url = "https://{host}/items".to_string();
        assert!(http_tool_secret_origin(&spec, "https://api.example.com/items").is_err());
    }

    #[test]
    fn test_proxy_gate_and_template_rendering() {
        assert_eq!(proxy_url_string("127.0.0.1:8080"), "http://127.0.0.1:8080");
        assert_eq!(
            gate_proxy_url("socks5://user:pass@proxy.internal"),
            "socks5://proxy.internal:1080"
        );
        assert_eq!(gate_proxy_url("not a valid url"), "");

        let mut params = Map::new();
        params.insert("target".to_string(), json!("a'b;{other}"));
        params.insert("other".to_string(), json!("SHOULD_NOT_EXPAND"));
        let rendered = render_template("nmap {target}", &params, shell_quote);
        assert_eq!(rendered, "nmap 'a'\\''b;{other}'");
    }

    #[test]
    fn test_sandbox_redirect_check() {
        let policy = ApexEgressPolicy::new("task-1", vec!["example.com".to_string()], vec![]).unwrap();
        assert!(check_sandbox_redirect(Some(&policy), "https://sub.example.com/ok").is_ok());
        assert!(check_sandbox_redirect(Some(&policy), "https://127.0.0.1/bad").is_err());
        assert!(check_sandbox_redirect(None, "https://example.com/ok").is_err());
    }
}
