//! Built-in host file and web `CoreTool` adapters for live Postgres-backed
//! agent runs (`Read`, `Write`, `Edit`, `Glob`, `Grep`, `WebFetch`, `web_search`).
//!
//! File tools delegate directly to `apex_agent::filetools::WorkRoot` so every
//! operation is confined to the task's `run_dir` under `data_dir` with symlink
//! and path-traversal protection. Web tools use `reqwest` with explicit proxy,
//! CA cert, SSRF/egress, redirect-hop, timeout, and streaming size-cap controls.

use std::collections::HashSet;
use std::io::Read as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use apex_agent::core::{ApexEgressPolicy, ApexToolResult};
use apex_agent::filetools::{
    edit_tool_spec, glob_tool_spec, grep_tool_spec, is_binary_data, open_or_create_work_root,
    read_tool_spec, run_confined_edit, run_confined_glob, run_confined_grep, run_confined_read,
    run_confined_write, write_tool_spec,
};
use apex_agent::sandbox::sandbox_required;
use apex_agent::toolcatalog::builtin_file_web_descriptor;
use apex_agent::webfetch::{web_fetch_tool_spec, web_search_tool_spec};
use apex_support::harness::CoreTool;
use apex_support::llm::Context;
use async_trait::async_trait;
use flate2::read::GzDecoder;
use http::header::{HeaderName, HeaderValue};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use url::Url;

use crate::agent_tools::ToolCtx;

const DEFAULT_USER_AGENT: &str =
    "Mozilla/5.0 (compatible; Google-Agent; +https://developers.google.com/crawling/docs/crawlers-fetchers/google-agent)";

pub const WEBFETCH_DEFAULT_TIMEOUT_SECS: u64 = 30;
pub const WEBFETCH_MAX_TIMEOUT_SECS: u64 = 120;
pub const WEBFETCH_DEFAULT_MAX_BYTES: usize = 512 * 1024;
pub const WEBFETCH_MIN_MAX_BYTES: usize = 1024;
pub const WEBFETCH_HARD_MAX_BYTES: usize = 1024 * 1024;
pub const WEBFETCH_MAX_REDIRECTS: usize = 5;
pub const WEBFETCH_MAX_OUTPUT_CHARS: usize = 32_000;

pub const WEBSEARCH_DEFAULT_MAX_RESULTS: usize = 5;
pub const WEBSEARCH_HARD_MAX_RESULTS: usize = 10;
pub const WEBSEARCH_DEFAULT_TIMEOUT_SECS: u64 = 20;
pub const WEBSEARCH_MAX_BODY_BYTES: usize = 512 * 1024;
const WEBSEARCH_MAX_QUERY_CHARS: usize = 500;
const WEBSEARCH_MAX_TITLE_CHARS: usize = 240;
const WEBSEARCH_MAX_SNIPPET_CHARS: usize = 500;

/// Canonical descriptor lookup for any built-in file or web host tool.
pub fn builtin_descriptor(name: &str) -> Option<(String, String, Value)> {
    builtin_file_web_descriptor(name)
}

/// Build the full read/write workspace file toolset for a worker run.
pub fn workspace_file_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let base = c.env.data_dir.clone();
    let dir = c.run_dir.clone();
    vec![
        Arc::new(ReadTool::new(base.clone(), dir.clone())),
        Arc::new(WriteTool::new(base.clone(), dir.clone())),
        Arc::new(EditTool::new(base.clone(), dir.clone())),
        Arc::new(GlobTool::new(base.clone(), dir.clone())),
        Arc::new(GrepTool::new(base, dir)),
    ]
}

/// Build the read-only workspace file toolset for a planner run.
pub fn readonly_file_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    let base = c.env.data_dir.clone();
    let dir = c.run_dir.clone();
    vec![
        Arc::new(ReadTool::new(base.clone(), dir.clone())),
        Arc::new(GlobTool::new(base.clone(), dir.clone())),
        Arc::new(GrepTool::new(base, dir)),
    ]
}

/// Build the built-in web tools (`WebFetch`, `web_search`) for a live run.
pub fn web_tools(c: &ToolCtx) -> Vec<Arc<dyn CoreTool>> {
    vec![
        Arc::new(WebFetchTool::from_ctx(c)),
        Arc::new(WebSearchTool::from_ctx(c)),
    ]
}

// ---------------------------------------------------------------------------
// Workspace-confined file tools (Read, Write, Edit, Glob, Grep)
// ---------------------------------------------------------------------------

fn apex_result_to_core(res: anyhow::Result<ApexToolResult>) -> Result<String, String> {
    match res {
        Ok(r) if r.is_error => Err(r.flatten().to_string()),
        Ok(r) => Ok(r.flatten().to_string()),
        Err(e) => Err(e.to_string()),
    }
}

async fn run_file_op<F>(
    ctx: &Context,
    base: PathBuf,
    dir: PathBuf,
    tool_name: &'static str,
    op: F,
) -> Result<String, String>
where
    F: FnOnce(&apex_agent::filetools::WorkRoot) -> anyhow::Result<ApexToolResult> + Send + 'static,
{
    if ctx.cancel.is_cancelled() {
        return Err("cancelled".to_string());
    }
    let handle = tokio::task::spawn_blocking(move || {
        let base_s = base.to_string_lossy().to_string();
        let dir_s = dir.to_string_lossy().to_string();
        let w = match open_or_create_work_root(&base_s, &dir_s) {
            Ok(w) => w,
            Err(e) => return Err(format!("Error: {tool_name} cannot run: {e}")),
        };
        apex_result_to_core(op(&w))
    });
    tokio::select! {
        res = handle => res.map_err(|e| format!("Error: {tool_name} task failed: {e}"))?,
        _ = ctx.cancel.cancelled() => Err("cancelled".to_string()),
    }
}

pub struct ReadTool {
    base: PathBuf,
    dir: PathBuf,
}

impl ReadTool {
    pub fn new(base: PathBuf, dir: PathBuf) -> Self {
        Self { base, dir }
    }
}

#[async_trait]
impl CoreTool for ReadTool {
    fn name(&self) -> &str {
        read_tool_spec().0
    }
    fn description(&self) -> &str {
        read_tool_spec().1
    }
    fn input_schema(&self) -> Value {
        read_tool_spec().2
    }
    async fn execute(&self, ctx: &Context, input: Value) -> Result<String, String> {
        run_file_op(ctx, self.base.clone(), self.dir.clone(), "Read", move |w| {
            run_confined_read(w, &input, None)
        })
        .await
    }
}

pub struct WriteTool {
    base: PathBuf,
    dir: PathBuf,
}

impl WriteTool {
    pub fn new(base: PathBuf, dir: PathBuf) -> Self {
        Self { base, dir }
    }
}

#[async_trait]
impl CoreTool for WriteTool {
    fn name(&self) -> &str {
        write_tool_spec().0
    }
    fn description(&self) -> &str {
        write_tool_spec().1
    }
    fn input_schema(&self) -> Value {
        write_tool_spec().2
    }
    async fn execute(&self, ctx: &Context, input: Value) -> Result<String, String> {
        run_file_op(ctx, self.base.clone(), self.dir.clone(), "Write", move |w| {
            run_confined_write(w, &input)
        })
        .await
    }
}

pub struct EditTool {
    base: PathBuf,
    dir: PathBuf,
}

impl EditTool {
    pub fn new(base: PathBuf, dir: PathBuf) -> Self {
        Self { base, dir }
    }
}

#[async_trait]
impl CoreTool for EditTool {
    fn name(&self) -> &str {
        edit_tool_spec().0
    }
    fn description(&self) -> &str {
        edit_tool_spec().1
    }
    fn input_schema(&self) -> Value {
        edit_tool_spec().2
    }
    async fn execute(&self, ctx: &Context, input: Value) -> Result<String, String> {
        run_file_op(ctx, self.base.clone(), self.dir.clone(), "Edit", move |w| {
            run_confined_edit(w, &input)
        })
        .await
    }
}

pub struct GlobTool {
    base: PathBuf,
    dir: PathBuf,
}

impl GlobTool {
    pub fn new(base: PathBuf, dir: PathBuf) -> Self {
        Self { base, dir }
    }
}

#[async_trait]
impl CoreTool for GlobTool {
    fn name(&self) -> &str {
        glob_tool_spec().0
    }
    fn description(&self) -> &str {
        glob_tool_spec().1
    }
    fn input_schema(&self) -> Value {
        glob_tool_spec().2
    }
    async fn execute(&self, ctx: &Context, input: Value) -> Result<String, String> {
        run_file_op(ctx, self.base.clone(), self.dir.clone(), "Glob", move |w| {
            run_confined_glob(w, &input)
        })
        .await
    }
}

pub struct GrepTool {
    base: PathBuf,
    dir: PathBuf,
}

impl GrepTool {
    pub fn new(base: PathBuf, dir: PathBuf) -> Self {
        Self { base, dir }
    }
}

#[async_trait]
impl CoreTool for GrepTool {
    fn name(&self) -> &str {
        grep_tool_spec().0
    }
    fn description(&self) -> &str {
        grep_tool_spec().1
    }
    fn input_schema(&self) -> Value {
        grep_tool_spec().2
    }
    async fn execute(&self, ctx: &Context, input: Value) -> Result<String, String> {
        run_file_op(ctx, self.base.clone(), self.dir.clone(), "Grep", move |w| {
            run_confined_grep(w, &input)
        })
        .await
    }
}

// ---------------------------------------------------------------------------
// Shared HTTP / SSRF / Proxy / Text utilities
// ---------------------------------------------------------------------------

fn normalize_proxy_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.contains("://") {
        Some(trimmed.to_string())
    } else {
        Some(format!("http://{trimmed}"))
    }
}

fn effective_user_agent() -> String {
    let env_ua = std::env::var("APEX_TARGET_USER_AGENT")
        .or_else(|_| std::env::var("ARTEX_TARGET_USER_AGENT"))
        .unwrap_or_default();
    let trimmed = env_ua.trim();
    if !trimmed.is_empty() && !trimmed.chars().any(|c| c.is_control()) {
        trimmed.to_string()
    } else {
        DEFAULT_USER_AGENT.to_string()
    }
}

fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4 == Ipv4Addr::new(169, 254, 169, 254)
                || v4 == Ipv4Addr::new(169, 254, 170, 2)
                || v4 == Ipv4Addr::new(100, 100, 100, 200)
        }
        IpAddr::V6(v6) => {
            // AWS IMDSv2 IPv6 endpoint fd00:ec2::254
            v6 == Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254)
        }
    }
}

/// Returns true if `ip` is loopback, private, link-local, unspecified,
/// CGNAT (100.64.0.0/10), broadcast, multicast, or cloud metadata.
pub fn is_blocked_ssrf_ip(ip: IpAddr) -> bool {
    if is_cloud_metadata_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            let is_cgnat = o[0] == 100 && (o[1] & 0b1100_0000) == 64;
            let is_this_net = o[0] == 0;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || is_cgnat
                || is_this_net
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_blocked_ssrf_ip(IpAddr::V4(mapped));
            }
            let seg0 = v6.segments()[0];
            let is_unique_local = (seg0 & 0xfe00) == 0xfc00;
            let is_link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_unique_local
                || is_link_local
        }
    }
}

fn is_blocked_hostname(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    h.is_empty()
        || h == "localhost"
        || h.ends_with(".localhost")
        || h.ends_with(".local")
        || h == "metadata"
        || h == "metadata.google.internal"
        || h == "instance-data"
}

fn build_http_client(
    proxy_addr: Option<&str>,
    ca_cert_path: Option<&Path>,
    timeout: Duration,
    follow_redirects: bool,
) -> Result<reqwest::Client, String> {
    let mut builder = reqwest::Client::builder()
        .connect_timeout(timeout.min(Duration::from_secs(15)))
        .timeout(timeout)
        .user_agent(effective_user_agent())
        .redirect(if follow_redirects {
            reqwest::redirect::Policy::limited(WEBFETCH_MAX_REDIRECTS)
        } else {
            reqwest::redirect::Policy::none()
        });

    if let Some(raw_proxy) = proxy_addr.and_then(normalize_proxy_url) {
        let proxy = reqwest::Proxy::all(&raw_proxy)
            .map_err(|e| format!("invalid proxy URL {raw_proxy:?}: {e}"))?;
        builder = builder.proxy(proxy);
    }

    if let Some(ca_path) = ca_cert_path {
        if ca_path.is_file() {
            if let Ok(pem) = std::fs::read(ca_path) {
                if let Ok(cert) = reqwest::Certificate::from_pem(&pem) {
                    builder = builder.add_root_certificate(cert);
                }
            }
        }
    }

    builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
    cancel: &tokio_util::sync::CancellationToken,
) -> Result<(Vec<u8>, bool), String> {
    let mut buf = Vec::new();
    let mut truncated = false;
    loop {
        let next = tokio::select! {
            c = resp.chunk() => c.map_err(|e| format!("error reading response body: {e}"))?,
            _ = cancel.cancelled() => return Err("cancelled".to_string()),
        };
        let Some(chunk) = next else {
            break;
        };
        let remaining = max_bytes.saturating_sub(buf.len());
        if chunk.len() > remaining {
            buf.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break;
        }
        buf.extend_from_slice(&chunk);
        if buf.len() >= max_bytes {
            // Check if there is still more data without reading it all into memory.
            let extra = tokio::select! {
                c = resp.chunk() => c.ok().flatten(),
                _ = cancel.cancelled() => return Err("cancelled".to_string()),
            };
            if extra.is_some_and(|c| !c.is_empty()) {
                truncated = true;
            }
            break;
        }
    }
    Ok((buf, truncated))
}

fn maybe_gunzip_bounded(
    raw: Vec<u8>,
    content_encoding: &str,
    max_bytes: usize,
) -> Result<(Vec<u8>, bool), String> {
    let is_gzip = content_encoding
        .split(',')
        .any(|part| part.trim().eq_ignore_ascii_case("gzip"));
    if !is_gzip || raw.is_empty() {
        return Ok((raw, false));
    }
    let decoder = GzDecoder::new(&raw[..]);
    let mut out = Vec::new();
    let mut limited = decoder.take((max_bytes as u64).saturating_add(1));
    limited
        .read_to_end(&mut out)
        .map_err(|e| format!("failed to gunzip response body: {e}"))?;
    if out.len() > max_bytes {
        out.truncate(max_bytes);
        Ok((out, true))
    } else {
        Ok((out, false))
    }
}

fn truncate_utf8_chars(s: &str, max_chars: usize) -> (String, bool) {
    let mut count = 0usize;
    for (idx, _) in s.char_indices() {
        if count == max_chars {
            return (s[..idx].to_string(), true);
        }
        count += 1;
    }
    (s.to_string(), false)
}

/// Decode common HTML entities (named, decimal, and hexadecimal).
pub fn decode_html_entities(input: &str) -> String {
    if !input.contains('&') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'&' {
            if let Some(rel_semi) = input[i..].find(';') {
                if rel_semi > 1 && rel_semi <= 16 {
                    let entity = &input[i + 1..i + rel_semi];
                    if let Some(decoded) = decode_single_entity(entity) {
                        out.push_str(&decoded);
                        i += rel_semi + 1;
                        continue;
                    }
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn decode_single_entity(entity: &str) -> Option<String> {
    match entity {
        "amp" => Some("&".to_string()),
        "lt" => Some("<".to_string()),
        "gt" => Some(">".to_string()),
        "quot" => Some("\"".to_string()),
        "apos" => Some("'".to_string()),
        "nbsp" => Some(" ".to_string()),
        "mdash" => Some("—".to_string()),
        "ndash" => Some("–".to_string()),
        "hellip" => Some("...".to_string()),
        "copy" => Some("©".to_string()),
        "reg" => Some("®".to_string()),
        "laquo" => Some("«".to_string()),
        "raquo" => Some("»".to_string()),
        s if s.starts_with("#x") || s.starts_with("#X") => u32::from_str_radix(&s[2..], 16)
            .ok()
            .and_then(char::from_u32)
            .map(|c| c.to_string()),
        s if s.starts_with('#') => s[1..]
            .parse::<u32>()
            .ok()
            .and_then(char::from_u32)
            .map(|c| c.to_string()),
        _ => None,
    }
}

/// Extract optional `<title>` and clean readable plain text from an HTML page.
pub fn extract_html_text(html: &str) -> (Option<String>, String) {
    let title = extract_html_title(html);

    // Strip comments and non-content elements (`script`, `style`, `noscript`, `svg`, `template`).
    let stripped = strip_html_blocks(html);

    let mut out = String::with_capacity(stripped.len() / 2 + 64);
    let bytes = stripped.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            if let Some(rel_end) = stripped[i..].find('>') {
                let raw_tag = &stripped[i + 1..i + rel_end];
                let trimmed = raw_tag.trim();
                let is_closing = trimmed.starts_with('/');
                let name_start = if is_closing { 1 } else { 0 };
                let tag_name: String = trimmed[name_start..]
                    .chars()
                    .take_while(|c| c.is_ascii_alphanumeric())
                    .map(|c| c.to_ascii_lowercase())
                    .collect();

                if !is_closing && tag_name == "li" {
                    if !out.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                    out.push_str("- ");
                } else if matches!(
                    tag_name.as_str(),
                    "p" | "div"
                        | "section"
                        | "article"
                        | "main"
                        | "header"
                        | "footer"
                        | "nav"
                        | "aside"
                        | "h1"
                        | "h2"
                        | "h3"
                        | "h4"
                        | "h5"
                        | "h6"
                        | "br"
                        | "hr"
                        | "tr"
                        | "li"
                        | "ul"
                        | "ol"
                        | "pre"
                        | "blockquote"
                        | "dt"
                        | "dd"
                        | "title"
                ) {
                    if !out.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                } else if matches!(tag_name.as_str(), "td" | "th") && is_closing {
                    out.push('\t');
                }
                i += rel_end + 1;
                continue;
            }
        }
        let ch = stripped[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    let decoded = decode_html_entities(&out);
    let cleaned = collapse_text_whitespace(&decoded);
    (title, cleaned)
}

fn extract_html_title(html: &str) -> Option<String> {
    let re = Regex::new(r"(?is)<title\b[^>]*>(.*?)</title>").ok()?;
    let cap = re.captures(html)?;
    let raw = cap.get(1)?.as_str();
    let decoded = decode_html_entities(raw);
    let collapsed = decoded.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() {
        None
    } else {
        Some(collapsed)
    }
}

fn strip_html_blocks(html: &str) -> String {
    let mut cur = html.to_string();
    // Comments first.
    if let Ok(re) = Regex::new(r"(?s)<!--.*?-->") {
        cur = re.replace_all(&cur, " ").into_owned();
    }
    for tag in ["script", "style", "noscript", "svg", "template", "head"] {
        let pat = format!(r"(?is)<{tag}\b[^>]*>.*?</{tag}\s*>");
        if let Ok(re) = Regex::new(&pat) {
            cur = re.replace_all(&cur, "\n").into_owned();
        }
    }
    cur
}

fn collapse_text_whitespace(text: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    let mut blank_run = 0usize;
    for raw_line in text.lines() {
        let mut collapsed = String::new();
        let mut prev_space = false;
        for ch in raw_line.trim().chars() {
            if ch == '\t' {
                if !collapsed.is_empty() && !collapsed.ends_with('\t') {
                    collapsed.push('\t');
                }
                prev_space = false;
            } else if ch.is_whitespace() {
                if !prev_space {
                    collapsed.push(' ');
                    prev_space = true;
                }
            } else {
                collapsed.push(ch);
                prev_space = false;
            }
        }
        let trimmed = collapsed.trim().to_string();
        if trimmed.is_empty() {
            if !lines.is_empty() && blank_run == 0 {
                lines.push(String::new());
            }
            blank_run += 1;
        } else {
            blank_run = 0;
            lines.push(trimmed);
        }
    }
    while lines.last().is_some_and(|l| l.is_empty()) {
        lines.pop();
    }
    lines.join("\n")
}

// ---------------------------------------------------------------------------
// WebFetch tool
// ---------------------------------------------------------------------------

#[derive(Clone, Default)]
pub struct WebFetchConfig {
    pub proxy_addr: String,
    pub ca_cert_path: Option<PathBuf>,
    pub egress_policy: Option<ApexEgressPolicy>,
    pub allow_private_addrs: bool,
    pub require_egress_policy: bool,
}

pub struct WebFetchTool {
    ctx: Option<ToolCtx>,
    static_cfg: Option<WebFetchConfig>,
}

impl WebFetchTool {
    pub fn from_ctx(c: &ToolCtx) -> Self {
        Self {
            ctx: Some(c.clone()),
            static_cfg: None,
        }
    }

    pub fn with_config(cfg: WebFetchConfig) -> Self {
        Self {
            ctx: None,
            static_cfg: Some(cfg),
        }
    }

    async fn resolve_config(&self) -> Result<WebFetchConfig, String> {
        if let Some(cfg) = &self.static_cfg {
            return Ok(cfg.clone());
        }
        let Some(c) = &self.ctx else {
            return Ok(WebFetchConfig::default());
        };
        let ca = c.env.data_dir.join("ca-cert.pem");
        let ca_cert_path = ca.is_file().then_some(ca);

        let mut scope_domains = Vec::new();
        let mut scope_cidrs = Vec::new();
        if c.task_id > 0 {
            if let Ok(grants) = c.env.db.task_egress_grants(c.task_id).await {
                for g in grants {
                    let val = g.value.trim().to_string();
                    if val.is_empty() {
                        continue;
                    }
                    if g.kind == "cidr" || g.kind == "ip" {
                        scope_cidrs.push(val);
                    } else {
                        scope_domains.push(val);
                    }
                }
            }
        }
        let egress_policy = if !scope_domains.is_empty() || !scope_cidrs.is_empty() {
            ApexEgressPolicy::new(c.task_id.to_string(), scope_domains, scope_cidrs).ok()
        } else {
            None
        };
        let allow_private_addrs = std::env::var("APEX_WEBFETCH_ALLOW_PRIVATE")
            .ok()
            .is_some_and(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"));

        Ok(WebFetchConfig {
            proxy_addr: c.env.proxy_addr.clone(),
            ca_cert_path,
            egress_policy,
            allow_private_addrs,
            require_egress_policy: sandbox_required(),
        })
    }
}

/// Validate a target URL against scheme, credentials, egress scope, and SSRF
/// (hostname, literal IP, and DNS resolution when not routed via an upstream proxy).
pub async fn validate_fetch_url(raw_url: &str, cfg: &WebFetchConfig) -> Result<Url, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("Error: url is required".to_string());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("Error: invalid url {trimmed:?}: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "Error: unsupported URL scheme {other:?}; only http and https are allowed"
            ));
        }
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Error: URLs with embedded credentials are not allowed".to_string());
    }
    let host = parsed
        .host_str()
        .map(|h| h.trim_start_matches('[').trim_end_matches(']'))
        .filter(|h| !h.is_empty())
        .ok_or_else(|| "Error: URL is missing a host".to_string())?;

    // Egress policy check (when required by sandbox or when task scope grants exist).
    if let Some(pol) = &cfg.egress_policy {
        if !pol.host_in_scope(host) {
            return Err(format!(
                "Error: WebFetch blocked by task egress policy: host {host} is outside task scope"
            ));
        }
    } else if cfg.require_egress_policy {
        return Err(
            "Error: WebFetch blocked: sandbox mode requires an active task egress policy"
                .to_string(),
        );
    }

    // Cloud metadata endpoints are always forbidden regardless of allow_private_addrs.
    let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
    if matches!(
        host_lc.as_str(),
        "metadata" | "metadata.google.internal" | "instance-data"
    ) {
        return Err(format!(
            "Error: WebFetch blocked by SSRF policy: metadata host {host} is forbidden"
        ));
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        if is_cloud_metadata_ip(ip) {
            return Err(format!(
                "Error: WebFetch blocked by SSRF policy: metadata IP {ip} is forbidden"
            ));
        }
        if !cfg.allow_private_addrs && is_blocked_ssrf_ip(ip) {
            return Err(format!(
                "Error: WebFetch blocked by SSRF policy: non-public IP {ip} is forbidden"
            ));
        }
        return Ok(parsed);
    }

    if !cfg.allow_private_addrs && is_blocked_hostname(host) {
        return Err(format!(
            "Error: WebFetch blocked by SSRF policy: local/internal host {host} is forbidden"
        ));
    }

    // When talking directly (no upstream proxy), resolve DNS and verify every returned IP.
    if !cfg.allow_private_addrs && cfg.proxy_addr.trim().is_empty() {
        let port = parsed.port_or_known_default().unwrap_or(80);
        if let Ok(addrs) = tokio::net::lookup_host((host, port)).await {
            for sock in addrs {
                let ip = sock.ip();
                if is_blocked_ssrf_ip(ip) {
                    return Err(format!(
                        "Error: WebFetch blocked by SSRF policy: host {host} resolved to forbidden IP {ip}"
                    ));
                }
            }
        }
    }

    Ok(parsed)
}

fn parse_custom_headers(input: &Value) -> Result<http::HeaderMap, String> {
    let mut map = http::HeaderMap::new();
    let Some(obj) = input.get("headers").and_then(|v| v.as_object()) else {
        return Ok(map);
    };
    for (k, v) in obj {
        let val_str = v
            .as_str()
            .ok_or_else(|| format!("Error: header {k:?} value must be a string"))?;
        if val_str.contains('\r') || val_str.contains('\n') {
            return Err(format!("Error: header {k:?} contains illegal CR/LF"));
        }
        let lower = k.trim().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host" | "content-length" | "transfer-encoding" | "connection"
        ) {
            return Err(format!("Error: header {k:?} cannot be overridden"));
        }
        let name = HeaderName::from_bytes(k.trim().as_bytes())
            .map_err(|e| format!("Error: invalid header name {k:?}: {e}"))?;
        let val = HeaderValue::from_str(val_str)
            .map_err(|e| format!("Error: invalid header value for {k:?}: {e}"))?;
        map.insert(name, val);
    }
    Ok(map)
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

fn looks_like_html(content_type: &str, body_preview: &str) -> bool {
    let ct = content_type.to_ascii_lowercase();
    if ct.contains("text/html") || ct.contains("application/xhtml") {
        return true;
    }
    if ct.contains("application/json")
        || ct.contains("text/plain")
        || ct.contains("application/xml")
        || ct.contains("text/xml")
    {
        return false;
    }
    let trimmed = body_preview.trim_start().to_ascii_lowercase();
    trimmed.starts_with("<!doctype html") || trimmed.starts_with("<html")
}

fn is_binary_content_type(content_type: &str) -> bool {
    let ct = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    ct.starts_with("image/")
        || ct.starts_with("audio/")
        || ct.starts_with("video/")
        || ct.starts_with("font/")
        || matches!(
            ct.as_str(),
            "application/octet-stream"
                | "application/pdf"
                | "application/zip"
                | "application/gzip"
                | "application/wasm"
        )
}

async fn execute_web_fetch(
    cfg: &WebFetchConfig,
    ctx: &Context,
    input: Value,
) -> Result<String, String> {
    if ctx.cancel.is_cancelled() {
        return Err("cancelled".to_string());
    }
    let raw_url = input
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let method_str = input
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("GET")
        .trim()
        .to_ascii_uppercase();
    let method = match method_str.as_str() {
        "GET" => reqwest::Method::GET,
        "HEAD" => reqwest::Method::HEAD,
        other => {
            return Err(format!(
                "Error: unsupported HTTP method {other:?}; WebFetch supports GET and HEAD"
            ));
        }
    };
    let timeout_secs = input
        .get("timeout")
        .and_then(|v| v.as_i64())
        .map(|n| n.clamp(1, WEBFETCH_MAX_TIMEOUT_SECS as i64) as u64)
        .unwrap_or(WEBFETCH_DEFAULT_TIMEOUT_SECS);
    let max_bytes = input
        .get("max_bytes")
        .and_then(|v| v.as_i64())
        .map(|n| {
            n.clamp(
                WEBFETCH_MIN_MAX_BYTES as i64,
                WEBFETCH_HARD_MAX_BYTES as i64,
            ) as usize
        })
        .unwrap_or(WEBFETCH_DEFAULT_MAX_BYTES);
    let raw_mode = input.get("raw").and_then(|v| v.as_bool()).unwrap_or(false);
    let mut headers = parse_custom_headers(&input)?;
    if !headers.contains_key(http::header::ACCEPT_ENCODING) {
        headers.insert(
            http::header::ACCEPT_ENCODING,
            HeaderValue::from_static("gzip, identity"),
        );
    }

    let timeout = Duration::from_secs(timeout_secs);
    let proxy_opt = (!cfg.proxy_addr.trim().is_empty()).then_some(cfg.proxy_addr.as_str());
    let client = build_http_client(proxy_opt, cfg.ca_cert_path.as_deref(), timeout, false)?;

    let mut current_url = validate_fetch_url(&raw_url, cfg).await?;
    let initial_url = current_url.clone();
    let mut redirects = 0usize;

    let resp = loop {
        let req_fut = client
            .request(method.clone(), current_url.clone())
            .headers(headers.clone())
            .send();
        let resp = tokio::select! {
            r = tokio::time::timeout(timeout, req_fut) => match r {
                Ok(Ok(resp)) => resp,
                Ok(Err(e)) => return Err(format!("Error: WebFetch request failed for {current_url}: {e}")),
                Err(_) => return Err(format!("Error: WebFetch timed out after {timeout_secs}s for {current_url}")),
            },
            _ = ctx.cancel.cancelled() => return Err("cancelled".to_string()),
        };

        let status = resp.status();
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = resp.headers().get(http::header::LOCATION) {
                if redirects >= WEBFETCH_MAX_REDIRECTS {
                    return Err(format!(
                        "Error: WebFetch exceeded maximum redirects ({WEBFETCH_MAX_REDIRECTS})"
                    ));
                }
                let loc_str = loc
                    .to_str()
                    .map_err(|_| "Error: invalid non-UTF8 redirect Location header".to_string())?;
                let next_url = current_url
                    .join(loc_str)
                    .map_err(|e| format!("Error: invalid redirect URL {loc_str:?}: {e}"))?;
                let validated = validate_fetch_url(next_url.as_str(), cfg).await?;
                if !same_origin(&current_url, &validated) {
                    headers.remove(http::header::AUTHORIZATION);
                    headers.remove(http::header::COOKIE);
                    headers.remove(http::header::PROXY_AUTHORIZATION);
                }
                current_url = validated;
                redirects += 1;
                continue;
            }
        }
        break resp;
    };

    let status = resp.status();
    let content_type = resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let content_encoding = resp
        .headers()
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let content_length = resp
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());

    if method == reqwest::Method::HEAD {
        let mut out = format!(
            "URL: {initial_url}\nStatus: {} {}\n",
            status.as_u16(),
            status.canonical_reason().unwrap_or("")
        );
        if current_url != initial_url {
            out.push_str(&format!("Final-URL: {current_url}\n"));
        }
        if !content_type.is_empty() {
            out.push_str(&format!("Content-Type: {content_type}\n"));
        }
        if let Some(cl) = content_length {
            out.push_str(&format!("Content-Length: {cl}\n"));
        }
        for (k, v) in resp.headers() {
            if let Ok(vs) = v.to_str() {
                if matches!(
                    k.as_str(),
                    "server"
                        | "x-powered-by"
                        | "location"
                        | "cache-control"
                        | "last-modified"
                        | "etag"
                        | "allow"
                ) {
                    out.push_str(&format!("{}: {vs}\n", k.as_str()));
                }
            }
        }
        return Ok(out);
    }

    let (raw_bytes, mut truncated) = read_bounded_body(resp, max_bytes, &ctx.cancel).await?;
    let (decoded_bytes, gunzip_truncated) =
        maybe_gunzip_bounded(raw_bytes, &content_encoding, max_bytes)?;
    truncated |= gunzip_truncated;

    let mut header_block = format!(
        "URL: {initial_url}\nStatus: {} {}\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("")
    );
    if current_url != initial_url {
        header_block.push_str(&format!("Final-URL: {current_url}\n"));
    }
    if !content_type.is_empty() {
        header_block.push_str(&format!("Content-Type: {content_type}\n"));
    }
    header_block.push_str(&format!("Bytes: {}\n", decoded_bytes.len()));

    if is_binary_content_type(&content_type) || is_binary_data(&decoded_bytes) {
        if truncated {
            header_block.push_str("Truncated: true\n");
        }
        header_block.push_str(&format!(
            "\n[binary response body omitted — {} bytes]",
            decoded_bytes.len()
        ));
        return Ok(header_block);
    }

    let body_text = String::from_utf8_lossy(&decoded_bytes);
    let (title, rendered) = if !raw_mode && looks_like_html(&content_type, &body_text) {
        extract_html_text(&body_text)
    } else {
        (None, body_text.into_owned())
    };
    if let Some(t) = title {
        header_block.push_str(&format!("Title: {t}\n"));
    }

    let (clipped, char_truncated) = truncate_utf8_chars(&rendered, WEBFETCH_MAX_OUTPUT_CHARS);
    truncated |= char_truncated;
    if truncated {
        header_block.push_str("Truncated: true\n");
    }

    let mut out = header_block;
    out.push('\n');
    out.push_str(&clipped);
    if truncated {
        out.push_str("\n... [response truncated to size/output limit] ...");
    }
    Ok(out)
}

#[async_trait]
impl CoreTool for WebFetchTool {
    fn name(&self) -> &str {
        web_fetch_tool_spec().0
    }
    fn description(&self) -> &str {
        web_fetch_tool_spec().1
    }
    fn input_schema(&self) -> Value {
        web_fetch_tool_spec().2
    }
    async fn execute(&self, ctx: &Context, input: Value) -> Result<String, String> {
        let cfg = self.resolve_config().await?;
        execute_web_fetch(&cfg, ctx, input).await
    }
}

// ---------------------------------------------------------------------------
// web_search tool
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchResult {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

#[derive(Debug, Clone)]
pub struct WebSearchConfig {
    pub backend: String,
    pub tavily_api_key: String,
    pub brave_api_key: String,
    pub keenable_api_key: String,
    pub proxy_addr: String,
    pub ca_cert_path: Option<PathBuf>,
    pub timeout_secs: u64,
    pub tavily_endpoint: String,
    pub brave_endpoint: String,
    pub keenable_endpoint: String,
    pub ddg_html_endpoint: String,
    pub ddg_lite_endpoint: String,
}

impl Default for WebSearchConfig {
    fn default() -> Self {
        Self {
            backend: "auto".to_string(),
            tavily_api_key: String::new(),
            brave_api_key: String::new(),
            keenable_api_key: String::new(),
            proxy_addr: String::new(),
            ca_cert_path: None,
            timeout_secs: WEBSEARCH_DEFAULT_TIMEOUT_SECS,
            tavily_endpoint: "https://api.tavily.com/search".to_string(),
            brave_endpoint: "https://api.search.brave.com/res/v1/web/search".to_string(),
            keenable_endpoint: "https://api.keenable.ai/v1/search".to_string(),
            ddg_html_endpoint: "https://html.duckduckgo.com/html/".to_string(),
            ddg_lite_endpoint: "https://lite.duckduckgo.com/lite/".to_string(),
        }
    }
}

pub struct WebSearchTool {
    ctx: Option<ToolCtx>,
    static_cfg: Option<WebSearchConfig>,
}

impl WebSearchTool {
    pub fn from_ctx(c: &ToolCtx) -> Self {
        Self {
            ctx: Some(c.clone()),
            static_cfg: None,
        }
    }

    pub fn with_config(cfg: WebSearchConfig) -> Self {
        Self {
            ctx: None,
            static_cfg: Some(cfg),
        }
    }

    async fn resolve_config(&self) -> WebSearchConfig {
        if let Some(cfg) = &self.static_cfg {
            return cfg.clone();
        }
        let mut cfg = WebSearchConfig::default();

        // Environment fallbacks first; DB settings override when non-empty.
        cfg.backend = env_first(&["APEX_WEB_SEARCH_BACKEND", "ARTEX_WEB_SEARCH_BACKEND"])
            .unwrap_or_else(|| "auto".to_string());
        cfg.tavily_api_key = env_first(&["TAVILY_SEARCH_API_KEY", "TAVILY_API_KEY"])
            .unwrap_or_default();
        cfg.brave_api_key = env_first(&["BRAVE_SEARCH_API_KEY", "BRAVE_API_KEY"])
            .unwrap_or_default();
        cfg.keenable_api_key = env_first(&["KEENABLE_SEARCH_API_KEY", "KEENABLE_API_KEY"])
            .unwrap_or_default();
        cfg.proxy_addr = env_first(&["APEX_WEB_SEARCH_PROXY", "ARTEX_WEB_SEARCH_PROXY"])
            .unwrap_or_default();
        if let Some(ts) = env_first(&["APEX_WEB_SEARCH_TIMEOUT_SECS", "ARTEX_WEB_SEARCH_TIMEOUT_SECS"])
            .and_then(|s| s.parse::<u64>().ok())
        {
            cfg.timeout_secs = ts.clamp(3, 60);
        }

        if let Some(c) = &self.ctx {
            let ca = c.env.data_dir.join("ca-cert.pem");
            if ca.is_file() {
                cfg.ca_cert_path = Some(ca);
            }
            if let Ok(Some(v)) = c.env.db.get_setting("web_search_backend").await {
                if !v.trim().is_empty() {
                    cfg.backend = v.trim().to_ascii_lowercase();
                }
            }
            if let Ok(Some(v)) = c.env.db.get_setting("tavily_search_api_key").await {
                if !v.trim().is_empty() {
                    cfg.tavily_api_key = v.trim().to_string();
                }
            }
            if let Ok(Some(v)) = c.env.db.get_setting("brave_search_api_key").await {
                if !v.trim().is_empty() {
                    cfg.brave_api_key = v.trim().to_string();
                }
            }
            if let Ok(Some(v)) = c.env.db.get_setting("keenable_search_api_key").await {
                if !v.trim().is_empty() {
                    cfg.keenable_api_key = v.trim().to_string();
                }
            }
            if cfg.proxy_addr.is_empty() {
                if let Ok(Some(v)) = c.env.db.get_setting("web_search_proxy").await {
                    if !v.trim().is_empty() {
                        cfg.proxy_addr = v.trim().to_string();
                    }
                }
            }
            if cfg.proxy_addr.is_empty() {
                if let Ok(Some(v)) = c.env.db.get_setting("global_proxy").await {
                    if !v.trim().is_empty() {
                        cfg.proxy_addr = v.trim().to_string();
                    }
                }
            }
            if cfg.proxy_addr.is_empty() && !c.env.proxy_addr.trim().is_empty() {
                cfg.proxy_addr = c.env.proxy_addr.trim().to_string();
            }
        }
        cfg
    }
}

fn env_first(keys: &[&str]) -> Option<String> {
    for k in keys {
        if let Ok(v) = std::env::var(k) {
            let t = v.trim();
            if !t.is_empty() {
                return Some(t.to_string());
            }
        }
    }
    None
}

fn normalize_domain_list(input: &Value, key: &str) -> Vec<String> {
    input
        .get(key)
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str())
                .map(|s| {
                    s.trim()
                        .to_ascii_lowercase()
                        .trim_start_matches("*.")
                        .trim_start_matches('.')
                        .trim_end_matches('.')
                        .to_string()
                })
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn host_matches_domain(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

/// Deduplicate, validate URLs, apply domain allow/block lists, clip lengths,
/// and cap at `max_results`.
pub fn filter_and_bound_results(
    raw: Vec<SearchResult>,
    allowed_domains: &[String],
    blocked_domains: &[String],
    max_results: usize,
) -> Vec<SearchResult> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for item in raw {
        let Ok(parsed) = Url::parse(item.url.trim()) else {
            continue;
        };
        if !matches!(parsed.scheme(), "http" | "https") {
            continue;
        }
        let Some(host) = parsed.host_str().map(|h| h.to_ascii_lowercase()) else {
            continue;
        };
        if !allowed_domains.is_empty()
            && !allowed_domains
                .iter()
                .any(|d| host_matches_domain(&host, d))
        {
            continue;
        }
        if blocked_domains
            .iter()
            .any(|d| host_matches_domain(&host, d))
        {
            continue;
        }
        let canonical = parsed.as_str().to_string();
        if !seen.insert(canonical.clone()) {
            continue;
        }
        let (title, _) = truncate_utf8_chars(item.title.trim(), WEBSEARCH_MAX_TITLE_CHARS);
        let (snippet, _) = truncate_utf8_chars(item.snippet.trim(), WEBSEARCH_MAX_SNIPPET_CHARS);
        out.push(SearchResult {
            title: if title.is_empty() {
                canonical.clone()
            } else {
                title
            },
            url: canonical,
            snippet,
        });
        if out.len() >= max_results {
            break;
        }
    }
    out
}

/// Unwrap DuckDuckGo `/l/?uddg=...` redirect URLs into the real destination URL.
pub fn unwrap_ddg_url(href: &str) -> Option<String> {
    let decoded_href = decode_html_entities(href.trim());
    let normalized = if decoded_href.starts_with("//") {
        format!("https:{decoded_href}")
    } else if decoded_href.starts_with('/') {
        format!("https://duckduckgo.com{decoded_href}")
    } else {
        decoded_href
    };
    let parsed = Url::parse(&normalized).ok()?;
    if parsed.host_str().is_some_and(|h| h.ends_with("duckduckgo.com"))
        && parsed.path().starts_with("/l/")
    {
        for (k, v) in parsed.query_pairs() {
            if k == "uddg" && !v.is_empty() {
                return Some(v.into_owned());
            }
        }
        return None;
    }
    if matches!(parsed.scheme(), "http" | "https") {
        Some(parsed.into())
    } else {
        None
    }
}

fn strip_inline_html(s: &str) -> String {
    let re = Regex::new(r"(?s)<[^>]*>").unwrap();
    let no_tags = re.replace_all(s, "");
    decode_html_entities(&no_tags)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parse results from DuckDuckGo HTML endpoint (`https://html.duckduckgo.com/html/`).
pub fn parse_ddg_html(html: &str) -> Vec<SearchResult> {
    let link_re = Regex::new(
        r#"(?is)<a\b[^>]*class="[^"]*\bresult__a\b[^"]*"[^>]*href="([^"]+)"[^>]*>(.*?)</a>"#,
    )
    .unwrap();
    let link_re_alt = Regex::new(
        r#"(?is)<a\b[^>]*href="([^"]+)"[^>]*class="[^"]*\bresult__a\b[^"]*"[^>]*>(.*?)</a>"#,
    )
    .unwrap();
    let snippet_re = Regex::new(
        r#"(?is)<(?:a|div|span)\b[^>]*class="[^"]*\bresult__snippet\b[^"]*"[^>]*>(.*?)</(?:a|div|span)>"#,
    )
    .unwrap();

    let mut links: Vec<(usize, String, String)> = Vec::new();
    for cap in link_re.captures_iter(html) {
        if let (Some(m), Some(href), Some(title)) = (cap.get(0), cap.get(1), cap.get(2)) {
            if let Some(u) = unwrap_ddg_url(href.as_str()) {
                links.push((m.start(), u, strip_inline_html(title.as_str())));
            }
        }
    }
    for cap in link_re_alt.captures_iter(html) {
        if let (Some(m), Some(href), Some(title)) = (cap.get(0), cap.get(1), cap.get(2)) {
            if !links.iter().any(|(pos, _, _)| *pos == m.start()) {
                if let Some(u) = unwrap_ddg_url(href.as_str()) {
                    links.push((m.start(), u, strip_inline_html(title.as_str())));
                }
            }
        }
    }
    links.sort_by_key(|(pos, _, _)| *pos);

    let mut out = Vec::with_capacity(links.len());
    for (idx, (start, url, title)) in links.iter().enumerate() {
        let end = links
            .get(idx + 1)
            .map(|(next_pos, _, _)| *next_pos)
            .unwrap_or(html.len());
        let window = &html[*start..end];
        let snippet = snippet_re
            .captures(window)
            .and_then(|c| c.get(1))
            .map(|m| strip_inline_html(m.as_str()))
            .unwrap_or_default();
        out.push(SearchResult {
            title: title.clone(),
            url: url.clone(),
            snippet,
        });
    }
    out
}

/// Parse results from DuckDuckGo Lite endpoint (`https://lite.duckduckgo.com/lite/`).
pub fn parse_ddg_lite(html: &str) -> Vec<SearchResult> {
    let link_re = Regex::new(
        r#"(?is)<a\b[^>]*href="([^"]+)"[^>]*class=['"][^'"]*\bresult-link\b[^'"]*['"][^>]*>(.*?)</a>"#,
    )
    .unwrap();
    let link_re_alt = Regex::new(
        r#"(?is)<a\b[^>]*class=['"][^'"]*\bresult-link\b[^'"]*['"][^>]*href="([^"]+)"[^>]*>(.*?)</a>"#,
    )
    .unwrap();
    let snippet_re = Regex::new(
        r#"(?is)<td\b[^>]*class=['"][^'"]*\bresult-snippet\b[^'"]*['"][^>]*>(.*?)</td>"#,
    )
    .unwrap();

    let mut links: Vec<(usize, String, String)> = Vec::new();
    for cap in link_re.captures_iter(html) {
        if let (Some(m), Some(href), Some(title)) = (cap.get(0), cap.get(1), cap.get(2)) {
            if let Some(u) = unwrap_ddg_url(href.as_str()) {
                links.push((m.start(), u, strip_inline_html(title.as_str())));
            }
        }
    }
    for cap in link_re_alt.captures_iter(html) {
        if let (Some(m), Some(href), Some(title)) = (cap.get(0), cap.get(1), cap.get(2)) {
            if !links.iter().any(|(pos, _, _)| *pos == m.start()) {
                if let Some(u) = unwrap_ddg_url(href.as_str()) {
                    links.push((m.start(), u, strip_inline_html(title.as_str())));
                }
            }
        }
    }
    links.sort_by_key(|(pos, _, _)| *pos);

    let mut out = Vec::with_capacity(links.len());
    for (idx, (start, url, title)) in links.iter().enumerate() {
        let end = links
            .get(idx + 1)
            .map(|(next_pos, _, _)| *next_pos)
            .unwrap_or(html.len());
        let window = &html[*start..end];
        let snippet = snippet_re
            .captures(window)
            .and_then(|c| c.get(1))
            .map(|m| strip_inline_html(m.as_str()))
            .unwrap_or_default();
        out.push(SearchResult {
            title: title.clone(),
            url: url.clone(),
            snippet,
        });
    }
    out
}

/// Parse Tavily Search JSON response (`{ "results": [{ title, url, content }] }`).
pub fn parse_tavily_response(body: &str) -> Result<Vec<SearchResult>, String> {
    let v: Value =
        serde_json::from_str(body).map_err(|e| format!("invalid Tavily JSON response: {e}"))?;
    let Some(arr) = v.get("results").and_then(|r| r.as_array()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let url = item
            .get("url")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if url.is_empty() {
            continue;
        }
        let title = item
            .get("title")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let snippet = item
            .get("content")
            .or_else(|| item.get("snippet"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        out.push(SearchResult {
            title,
            url,
            snippet,
        });
    }
    Ok(out)
}

/// Parse Brave Search JSON response (`{ "web": { "results": [{ title, url, description }] } }`).
pub fn parse_brave_response(body: &str) -> Result<Vec<SearchResult>, String> {
    let v: Value =
        serde_json::from_str(body).map_err(|e| format!("invalid Brave JSON response: {e}"))?;
    let Some(arr) = v
        .get("web")
        .and_then(|w| w.get("results"))
        .and_then(|r| r.as_array())
    else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let url = item
            .get("url")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if url.is_empty() {
            continue;
        }
        let title = item
            .get("title")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let snippet = item
            .get("description")
            .or_else(|| item.get("snippet"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        out.push(SearchResult {
            title: strip_inline_html(&title),
            url,
            snippet: strip_inline_html(&snippet),
        });
    }
    Ok(out)
}

/// Parse Keenable Search JSON response (`{ "results": [{ title, url, snippet|content }] }`).
pub fn parse_keenable_response(body: &str) -> Result<Vec<SearchResult>, String> {
    let v: Value =
        serde_json::from_str(body).map_err(|e| format!("invalid Keenable JSON response: {e}"))?;
    let Some(arr) = v
        .get("results")
        .or_else(|| v.get("items"))
        .and_then(|r| r.as_array())
    else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let url = item
            .get("url")
            .or_else(|| item.get("link"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if url.is_empty() {
            continue;
        }
        let title = item
            .get("title")
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        let snippet = item
            .get("snippet")
            .or_else(|| item.get("content"))
            .or_else(|| item.get("description"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        out.push(SearchResult {
            title,
            url,
            snippet,
        });
    }
    Ok(out)
}

async fn run_search_http(
    req: reqwest::RequestBuilder,
    timeout: Duration,
    ctx: &Context,
    backend_label: &str,
) -> Result<String, String> {
    let resp = tokio::select! {
        r = tokio::time::timeout(timeout, req.send()) => match r {
            Ok(Ok(resp)) => resp,
            Ok(Err(e)) => return Err(format!("web_search unavailable ({backend_label}): {e}")),
            Err(_) => return Err(format!("web_search timed out after {}s ({backend_label})", timeout.as_secs())),
        },
        _ = ctx.cancel.cancelled() => return Err("cancelled".to_string()),
    };
    let status = resp.status();
    let ce = resp
        .headers()
        .get(http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let (raw, _) = read_bounded_body(resp, WEBSEARCH_MAX_BODY_BYTES, &ctx.cancel).await?;
    let (bytes, _) = maybe_gunzip_bounded(raw, &ce, WEBSEARCH_MAX_BODY_BYTES)?;
    let text = String::from_utf8_lossy(&bytes).into_owned();
    if !status.is_success() {
        let (preview, _) = truncate_utf8_chars(text.trim(), 200);
        return Err(format!(
            "web_search backend {backend_label} returned HTTP {}: {}",
            status.as_u16(),
            preview
        ));
    }
    Ok(text)
}

async fn search_tavily(
    client: &reqwest::Client,
    cfg: &WebSearchConfig,
    ctx: &Context,
    query: &str,
    max_results: usize,
    allowed_domains: &[String],
    blocked_domains: &[String],
) -> Result<Vec<SearchResult>, String> {
    if cfg.tavily_api_key.is_empty() {
        return Err("web_search backend tavily selected but tavily_search_api_key is not configured".to_string());
    }
    let mut payload = json!({
        "api_key": cfg.tavily_api_key,
        "query": query,
        "max_results": max_results,
        "search_depth": "basic"
    });
    if !allowed_domains.is_empty() {
        payload["include_domains"] = json!(allowed_domains);
    }
    if !blocked_domains.is_empty() {
        payload["exclude_domains"] = json!(blocked_domains);
    }
    let req = client
        .post(&cfg.tavily_endpoint)
        .header(http::header::ACCEPT, "application/json")
        .json(&payload);
    let body = run_search_http(req, Duration::from_secs(cfg.timeout_secs), ctx, "tavily").await?;
    parse_tavily_response(&body)
}

async fn search_brave(
    client: &reqwest::Client,
    cfg: &WebSearchConfig,
    ctx: &Context,
    query: &str,
    max_results: usize,
) -> Result<Vec<SearchResult>, String> {
    if cfg.brave_api_key.is_empty() {
        return Err("web_search backend brave selected but brave_search_api_key is not configured".to_string());
    }
    let req = client
        .get(&cfg.brave_endpoint)
        .query(&[("q", query), ("count", &max_results.to_string())])
        .header("X-Subscription-Token", &cfg.brave_api_key)
        .header(http::header::ACCEPT, "application/json")
        .header(http::header::ACCEPT_ENCODING, "gzip, identity");
    let body = run_search_http(req, Duration::from_secs(cfg.timeout_secs), ctx, "brave").await?;
    parse_brave_response(&body)
}

async fn search_keenable(
    client: &reqwest::Client,
    cfg: &WebSearchConfig,
    ctx: &Context,
    query: &str,
    max_results: usize,
) -> Result<Vec<SearchResult>, String> {
    if cfg.keenable_api_key.is_empty() {
        return Err("web_search backend keenable selected but keenable_search_api_key is not configured".to_string());
    }
    let req = client
        .post(&cfg.keenable_endpoint)
        .bearer_auth(&cfg.keenable_api_key)
        .header(http::header::ACCEPT, "application/json")
        .json(&json!({ "query": query, "max_results": max_results }));
    let body = run_search_http(req, Duration::from_secs(cfg.timeout_secs), ctx, "keenable").await?;
    parse_keenable_response(&body)
}

async fn search_ddg(
    client: &reqwest::Client,
    cfg: &WebSearchConfig,
    ctx: &Context,
    query: &str,
) -> Result<(&'static str, Vec<SearchResult>), String> {
    let timeout = Duration::from_secs(cfg.timeout_secs);
    let html_req = client
        .get(&cfg.ddg_html_endpoint)
        .query(&[("q", query)])
        .header(http::header::ACCEPT, "text/html,application/xhtml+xml")
        .header(http::header::ACCEPT_ENCODING, "gzip, identity");
    let html_err = match run_search_http(html_req, timeout, ctx, "duckduckgo_html").await {
        Ok(body) => {
            let parsed = parse_ddg_html(&body);
            if !parsed.is_empty() {
                return Ok(("duckduckgo_html", parsed));
            }
            "DuckDuckGo HTML returned no parseable results (possible challenge/empty page)"
                .to_string()
        }
        Err(e) => e,
    };

    let lite_req = client
        .get(&cfg.ddg_lite_endpoint)
        .query(&[("q", query)])
        .header(http::header::ACCEPT, "text/html,application/xhtml+xml")
        .header(http::header::ACCEPT_ENCODING, "gzip, identity");
    match run_search_http(lite_req, timeout, ctx, "duckduckgo_lite").await {
        Ok(body) => {
            let parsed = parse_ddg_lite(&body);
            if !parsed.is_empty() {
                Ok(("duckduckgo_lite", parsed))
            } else {
                // Distinguish clean empty response vs blocked challenge.
                let lc = body.to_ascii_lowercase();
                if lc.contains("captcha") || lc.contains("anomaly") || lc.contains("bot") {
                    Err(format!(
                        "web_search blocked by DuckDuckGo bot challenge; configure tavily_search_api_key or brave_search_api_key (html attempt: {html_err})"
                    ))
                } else {
                    Ok(("duckduckgo_lite", Vec::new()))
                }
            }
        }
        Err(lite_err) => Err(format!(
            "web_search failed offline/upstream (duckduckgo_html: {html_err}; duckduckgo_lite: {lite_err})"
        )),
    }
}

async fn execute_web_search(
    cfg: &WebSearchConfig,
    ctx: &Context,
    input: Value,
) -> Result<String, String> {
    if ctx.cancel.is_cancelled() {
        return Err("cancelled".to_string());
    }
    let query_raw = input
        .get("query")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    if query_raw.is_empty() {
        return Err("Error: query is required".to_string());
    }
    let (query, _) = truncate_utf8_chars(query_raw, WEBSEARCH_MAX_QUERY_CHARS);
    let max_results = input
        .get("max_results")
        .and_then(|v| v.as_i64())
        .map(|n| n.clamp(1, WEBSEARCH_HARD_MAX_RESULTS as i64) as usize)
        .unwrap_or(WEBSEARCH_DEFAULT_MAX_RESULTS);
    let allowed_domains = normalize_domain_list(&input, "allowed_domains");
    let blocked_domains = normalize_domain_list(&input, "blocked_domains");

    let proxy_opt = (!cfg.proxy_addr.trim().is_empty()).then_some(cfg.proxy_addr.as_str());
    let client = build_http_client(
        proxy_opt,
        cfg.ca_cert_path.as_deref(),
        Duration::from_secs(cfg.timeout_secs),
        true,
    )?;

    let backend_choice = cfg.backend.trim().to_ascii_lowercase();
    let (used_backend, raw_results) = match backend_choice.as_str() {
        "tavily" => (
            "tavily",
            search_tavily(
                &client,
                cfg,
                ctx,
                &query,
                max_results,
                &allowed_domains,
                &blocked_domains,
            )
            .await?,
        ),
        "brave" => (
            "brave",
            search_brave(&client, cfg, ctx, &query, max_results).await?,
        ),
        "keenable" => (
            "keenable",
            search_keenable(&client, cfg, ctx, &query, max_results).await?,
        ),
        "duckduckgo" | "ddg" => search_ddg(&client, cfg, ctx, &query).await?,
        "" | "auto" => {
            if !cfg.tavily_api_key.is_empty() {
                (
                    "tavily",
                    search_tavily(
                        &client,
                        cfg,
                        ctx,
                        &query,
                        max_results,
                        &allowed_domains,
                        &blocked_domains,
                    )
                    .await?,
                )
            } else if !cfg.brave_api_key.is_empty() {
                (
                    "brave",
                    search_brave(&client, cfg, ctx, &query, max_results).await?,
                )
            } else if !cfg.keenable_api_key.is_empty() {
                (
                    "keenable",
                    search_keenable(&client, cfg, ctx, &query, max_results).await?,
                )
            } else {
                search_ddg(&client, cfg, ctx, &query).await?
            }
        }
        other => {
            return Err(format!(
                "Error: unknown web_search backend {other:?} (expected auto, tavily, brave, keenable, or duckduckgo)"
            ));
        }
    };

    let filtered = filter_and_bound_results(
        raw_results,
        &allowed_domains,
        &blocked_domains,
        max_results,
    );

    let out = json!({
        "query": query,
        "backend": used_backend,
        "total": filtered.len(),
        "results": filtered,
    });
    serde_json::to_string_pretty(&out).map_err(|e| e.to_string())
}

#[async_trait]
impl CoreTool for WebSearchTool {
    fn name(&self) -> &str {
        web_search_tool_spec().0
    }
    fn description(&self) -> &str {
        web_search_tool_spec().1
    }
    fn input_schema(&self) -> Value {
        web_search_tool_spec().2
    }
    async fn execute(&self, ctx: &Context, input: Value) -> Result<String, String> {
        let cfg = self.resolve_config().await;
        execute_web_search(&cfg, ctx, input).await
    }
}

// ---------------------------------------------------------------------------
// Offline unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn make_workspace() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = tmp.path().join("data");
        let run_dir = base.join("tasks").join("42").join("i7");
        std::fs::create_dir_all(&base).unwrap();
        (tmp, base, run_dir)
    }

    async fn spawn_mock_http_server(
        handler: impl Fn(String) -> Vec<u8> + Send + Sync + 'static,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().unwrap();
        let handler = Arc::new(handler);
        let task = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let h = handler.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]).to_string();
                    let resp = h(req);
                    let _ = stream.write_all(&resp).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        (format!("http://127.0.0.1:{}", addr.port()), task)
    }

    #[tokio::test]
    async fn file_tools_read_write_edit_glob_grep_end_to_end() {
        let (_tmp, base, run_dir) = make_workspace();
        let ctx = Context::background();

        let write_tool = WriteTool::new(base.clone(), run_dir.clone());
        let read_tool = ReadTool::new(base.clone(), run_dir.clone());
        let edit_tool = EditTool::new(base.clone(), run_dir.clone());
        let glob_tool = GlobTool::new(base.clone(), run_dir.clone());
        let grep_tool = GrepTool::new(base.clone(), run_dir.clone());

        // Write creates missing run_dir and nested parent directories automatically.
        let w_out = write_tool
            .execute(
                &ctx,
                json!({
                    "file_path": "notes/scan.txt",
                    "content": "line one\nalpha token\nline three\nalpha token\n"
                }),
            )
            .await
            .expect("write should succeed");
        assert!(w_out.contains("Created notes/scan.txt"), "{w_out}");

        // Read with offset/limit returns 1-indexed numbered lines.
        let r_out = read_tool
            .execute(
                &ctx,
                json!({ "file_path": "notes/scan.txt", "offset": 2, "limit": 2 }),
            )
            .await
            .expect("read should succeed");
        assert!(r_out.contains("     2\talpha token"), "{r_out}");
        assert!(r_out.contains("     3\tline three"), "{r_out}");
        assert!(!r_out.contains("line one"), "{r_out}");

        // Edit rejects ambiguous match when replace_all=false.
        let ambig = edit_tool
            .execute(
                &ctx,
                json!({
                    "file_path": "notes/scan.txt",
                    "old_string": "alpha token",
                    "new_string": "beta token"
                }),
            )
            .await
            .expect_err("ambiguous edit must fail");
        assert!(ambig.contains("not unique"), "{ambig}");

        // Edit rejects missing match and empty old_string.
        let missing = edit_tool
            .execute(
                &ctx,
                json!({
                    "file_path": "notes/scan.txt",
                    "old_string": "does-not-exist",
                    "new_string": "x"
                }),
            )
            .await
            .expect_err("missing edit must fail");
        assert!(missing.contains("not found"), "{missing}");

        let empty_old = edit_tool
            .execute(
                &ctx,
                json!({
                    "file_path": "notes/scan.txt",
                    "old_string": "",
                    "new_string": "x"
                }),
            )
            .await
            .expect_err("empty old_string must fail");
        assert!(empty_old.contains("must not be empty"), "{empty_old}");

        // Edit with replace_all=true replaces all matches.
        let e_out = edit_tool
            .execute(
                &ctx,
                json!({
                    "file_path": "notes/scan.txt",
                    "old_string": "alpha token",
                    "new_string": "beta token",
                    "replace_all": true
                }),
            )
            .await
            .expect("replace_all should succeed");
        assert!(e_out.contains("2 replacement(s)"), "{e_out}");

        // Glob matches inside subdirectory while preserving subdirectory path.
        let g_out = glob_tool
            .execute(&ctx, json!({ "pattern": "*.txt", "path": "notes" }))
            .await
            .expect("glob should succeed");
        assert!(g_out.contains("notes/scan.txt"), "{g_out}");

        // Grep supports regex + case-insensitive + content mode with line numbers.
        let gr_out = grep_tool
            .execute(
                &ctx,
                json!({
                    "pattern": "BETA\\s+token",
                    "-i": true,
                    "output_mode": "content",
                    "-n": true
                }),
            )
            .await
            .expect("grep should succeed");
        assert!(gr_out.contains("notes/scan.txt:2:beta token"), "{gr_out}");
        assert!(gr_out.contains("notes/scan.txt:4:beta token"), "{gr_out}");
    }

    #[tokio::test]
    async fn file_tools_reject_path_traversal_and_symlink_escape() {
        let (tmp, base, run_dir) = make_workspace();
        std::fs::create_dir_all(&run_dir).unwrap();
        let outside = tmp.path().join("secret.txt");
        std::fs::write(&outside, "TOP_SECRET").unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, run_dir.join("escape_link.txt")).unwrap();

        let ctx = Context::background();
        let read_tool = ReadTool::new(base.clone(), run_dir.clone());
        let write_tool = WriteTool::new(base.clone(), run_dir.clone());
        let edit_tool = EditTool::new(base.clone(), run_dir.clone());
        let glob_tool = GlobTool::new(base.clone(), run_dir.clone());
        let grep_tool = GrepTool::new(base.clone(), run_dir.clone());

        // Relative traversal escape rejected across all tools.
        assert!(
            read_tool
                .execute(&ctx, json!({ "file_path": "../../../secret.txt" }))
                .await
                .is_err()
        );
        assert!(
            write_tool
                .execute(
                    &ctx,
                    json!({ "file_path": "../../../pwn.txt", "content": "x" })
                )
                .await
                .is_err()
        );
        assert!(
            edit_tool
                .execute(
                    &ctx,
                    json!({
                        "file_path": "../../../secret.txt",
                        "old_string": "TOP",
                        "new_string": "BOT"
                    })
                )
                .await
                .is_err()
        );
        assert!(
            glob_tool
                .execute(&ctx, json!({ "pattern": "*.txt", "path": "../../.." }))
                .await
                .is_err()
        );
        assert!(
            grep_tool
                .execute(&ctx, json!({ "pattern": "TOP_SECRET", "path": "../../.." }))
                .await
                .is_err()
        );

        // Absolute path outside workspace rejected.
        assert!(
            read_tool
                .execute(
                    &ctx,
                    json!({ "file_path": outside.to_string_lossy().to_string() })
                )
                .await
                .is_err()
        );

        // Symlink pointing outside workspace rejected.
        #[cfg(unix)]
        {
            let err = read_tool
                .execute(&ctx, json!({ "file_path": "escape_link.txt" }))
                .await
                .expect_err("symlink escape must fail");
            assert!(err.contains("symlink"), "{err}");

            let werr = write_tool
                .execute(
                    &ctx,
                    json!({ "file_path": "escape_link.txt", "content": "overwrite" }),
                )
                .await
                .expect_err("symlink write must fail");
            assert!(
                werr.contains("symlink") || werr.contains("outside"),
                "{werr}"
            );
            assert_eq!(std::fs::read_to_string(&outside).unwrap(), "TOP_SECRET");
        }
    }

    #[tokio::test]
    async fn read_clips_very_long_lines() {
        let (_tmp, base, run_dir) = make_workspace();
        let ctx = Context::background();
        let write_tool = WriteTool::new(base.clone(), run_dir.clone());
        let read_tool = ReadTool::new(base.clone(), run_dir.clone());

        let long_line = "A".repeat(3500);
        write_tool
            .execute(&ctx, json!({ "file_path": "big.txt", "content": long_line }))
            .await
            .unwrap();
        let out = read_tool
            .execute(&ctx, json!({ "file_path": "big.txt" }))
            .await
            .unwrap();
        assert!(out.contains("[line truncated]"), "{out}");
    }

    #[tokio::test]
    async fn webfetch_html_extraction_gzip_head_and_size_cap() {
        let (base_url, handle) = spawn_mock_http_server(|req| {
            let first_line = req.lines().next().unwrap_or("");
            if first_line.starts_with("HEAD /page") {
                return b"HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nServer: mock-httpd\r\nContent-Length: 123\r\nConnection: close\r\n\r\n".to_vec();
            }
            if first_line.starts_with("GET /page") {
                let html = "<!doctype html><html><head><title>Portal &amp; Docs</title><style>body{display:none}</style></head><body><script>alert(1)</script><h1>Welcome</h1><p>Hello &lt;world&gt;!</p><ul><li>Item 1</li><li>Item 2</li></ul></body></html>";
                return format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    html.len(),
                    html
                )
                .into_bytes();
            }
            if first_line.starts_with("GET /gzip") {
                let mut enc = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(b"{\"ok\":true,\"note\":\"compressed\"}").unwrap();
                let gz = enc.finish().unwrap();
                let mut resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    gz.len()
                )
                .into_bytes();
                resp.extend_from_slice(&gz);
                return resp;
            }
            if first_line.starts_with("GET /big") {
                let body = "X".repeat(8192);
                return format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes();
            }
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found".to_vec()
        })
        .await;

        let tool = WebFetchTool::with_config(WebFetchConfig {
            allow_private_addrs: true,
            ..Default::default()
        });
        let ctx = Context::background();

        // HTML extraction strips script/style and decodes entities.
        let page = tool
            .execute(&ctx, json!({ "url": format!("{base_url}/page") }))
            .await
            .expect("html fetch");
        assert!(page.contains("Status: 200 OK"), "{page}");
        assert!(page.contains("Title: Portal & Docs"), "{page}");
        assert!(page.contains("Welcome"), "{page}");
        assert!(page.contains("Hello <world>!"), "{page}");
        assert!(page.contains("- Item 1"), "{page}");
        assert!(!page.contains("alert(1)"), "{page}");
        assert!(!page.contains("display:none"), "{page}");

        // Gzip response is decompressed transparently.
        let gz = tool
            .execute(&ctx, json!({ "url": format!("{base_url}/gzip") }))
            .await
            .expect("gzip fetch");
        assert!(gz.contains("\"compressed\""), "{gz}");

        // HEAD returns status & selected response headers.
        let head = tool
            .execute(
                &ctx,
                json!({ "url": format!("{base_url}/page"), "method": "HEAD" }),
            )
            .await
            .expect("head fetch");
        assert!(head.contains("server: mock-httpd"), "{head}");

        // Size cap truncates cleanly without failing.
        let capped = tool
            .execute(
                &ctx,
                json!({ "url": format!("{base_url}/big"), "max_bytes": 1024 }),
            )
            .await
            .expect("size-capped fetch");
        assert!(capped.contains("Bytes: 1024"), "{capped}");
        assert!(capped.contains("Truncated: true"), "{capped}");

        handle.abort();
    }

    #[tokio::test]
    async fn webfetch_blocks_ssrf_bad_schemes_and_out_of_scope() {
        let ctx = Context::background();
        let strict = WebFetchTool::with_config(WebFetchConfig::default());

        // Non-http(s) schemes blocked.
        let err = strict
            .execute(&ctx, json!({ "url": "file:///etc/passwd" }))
            .await
            .expect_err("file scheme must fail");
        assert!(err.contains("scheme"), "{err}");

        // Loopback, private RFC1918, and cloud metadata blocked by default.
        for bad in [
            "http://127.0.0.1:8080/admin",
            "http://localhost/secret",
            "http://10.0.0.1/internal",
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://user:pass@example.com/",
        ] {
            assert!(
                strict.execute(&ctx, json!({ "url": bad })).await.is_err(),
                "expected SSRF block for {bad}"
            );
        }

        // Metadata IP stays blocked even when allow_private_addrs=true.
        let lab = WebFetchTool::with_config(WebFetchConfig {
            allow_private_addrs: true,
            ..Default::default()
        });
        assert!(
            lab.execute(
                &ctx,
                json!({ "url": "http://169.254.169.254/latest/meta-data/" })
            )
            .await
            .is_err()
        );

        // Task egress policy blocks out-of-scope domains.
        let scoped = WebFetchTool::with_config(WebFetchConfig {
            egress_policy: Some(
                ApexEgressPolicy::new("1", vec!["example.com".to_string()], vec![]).unwrap(),
            ),
            ..Default::default()
        });
        let scope_err = scoped
            .execute(&ctx, json!({ "url": "https://evil.org/data" }))
            .await
            .expect_err("out-of-scope domain must fail");
        assert!(scope_err.contains("outside task scope"), "{scope_err}");
    }

    #[test]
    fn web_search_parsers_and_domain_filtering() {
        // DuckDuckGo HTML parser + redirect unwrapping + entity decoding.
        let ddg_html = r#"
        <div class="result">
          <a class="result__a" href="//duckduckgo.com/l/?uddg=https%3A%2F%2Fnvd.nist.gov%2Fvuln%2Fdetail%2FCVE-2025-0001&rut=abc">CVE-2025-0001 &amp; Advisory</a>
          <a class="result__snippet">Critical <b>RCE</b> flaw in widget service.</a>
        </div>
        <div class="result">
          <a class="result__a" href="https://blocked.example.com/post">Spam Post</a>
          <div class="result__snippet">Ignored snippet.</div>
        </div>
        "#;
        let parsed = parse_ddg_html(ddg_html);
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].url, "https://nvd.nist.gov/vuln/detail/CVE-2025-0001");
        assert_eq!(parsed[0].title, "CVE-2025-0001 & Advisory");
        assert_eq!(parsed[0].snippet, "Critical RCE flaw in widget service.");

        let filtered = filter_and_bound_results(
            parsed,
            &["nist.gov".to_string()],
            &["blocked.example.com".to_string()],
            5,
        );
        assert_eq!(filtered.len(), 1);
        assert_eq!(filtered[0].url, "https://nvd.nist.gov/vuln/detail/CVE-2025-0001");

        // DuckDuckGo Lite parser.
        let ddg_lite = r#"
        <table>
          <tr><td><a rel="nofollow" href="/l/?uddg=https%3A%2F%2Fgithub.com%2Forg%2Frepo" class="result-link">Repo Home</a></td></tr>
          <tr><td class="result-snippet">Rust <b>security</b> scanner.</td></tr>
        </table>
        "#;
        let lite = parse_ddg_lite(ddg_lite);
        assert_eq!(lite.len(), 1);
        assert_eq!(lite[0].url, "https://github.com/org/repo");
        assert_eq!(lite[0].snippet, "Rust security scanner.");

        // Tavily and Brave JSON parsers.
        let tavily = parse_tavily_response(
            r#"{"results":[{"title":"T1","url":"https://a.example/1","content":"Snippet 1"}]}"#,
        )
        .unwrap();
        assert_eq!(tavily.len(), 1);
        assert_eq!(tavily[0].snippet, "Snippet 1");

        let brave = parse_brave_response(
            r#"{"web":{"results":[{"title":"<b>B1</b>","url":"https://b.example/2","description":"Desc &amp; more"}]}}"#,
        )
        .unwrap();
        assert_eq!(brave.len(), 1);
        assert_eq!(brave[0].title, "B1");
        assert_eq!(brave[0].snippet, "Desc & more");
    }

    #[tokio::test]
    async fn web_search_tool_local_mock_and_graceful_offline_errors() {
        let (base_url, handle) = spawn_mock_http_server(|req| {
            let first = req.lines().next().unwrap_or("");
            if first.starts_with("GET /ddg-html") {
                let html = r#"<a class="result__a" href="https://docs.rs/reqwest">reqwest docs</a><a class="result__snippet">Ergonomic HTTP client</a>"#;
                return format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    html.len(),
                    html
                )
                .into_bytes();
            }
            if first.starts_with("POST /tavily") {
                let body = r#"{"results":[{"title":"Advisory","url":"https://cve.org/C1","content":"Details"}]}"#;
                return format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes();
            }
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 7\r\nConnection: close\r\n\r\nblocked".to_vec()
        })
        .await;

        let ctx = Context::background();

        // DuckDuckGo fallback path works via mock endpoint.
        let ddg_tool = WebSearchTool::with_config(WebSearchConfig {
            backend: "duckduckgo".to_string(),
            ddg_html_endpoint: format!("{base_url}/ddg-html"),
            ddg_lite_endpoint: format!("{base_url}/ddg-lite"),
            ..Default::default()
        });
        let raw = ddg_tool
            .execute(&ctx, json!({ "query": "reqwest rust", "max_results": 3 }))
            .await
            .expect("ddg search should succeed");
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["backend"], "duckduckgo_html");
        assert_eq!(parsed["total"], 1);
        assert_eq!(parsed["results"][0]["url"], "https://docs.rs/reqwest");

        // Tavily API path works via mock endpoint.
        let tavily_tool = WebSearchTool::with_config(WebSearchConfig {
            backend: "auto".to_string(),
            tavily_api_key: "test-key".to_string(),
            tavily_endpoint: format!("{base_url}/tavily"),
            ..Default::default()
        });
        let raw_t = tavily_tool
            .execute(&ctx, json!({ "query": "cve" }))
            .await
            .expect("tavily search should succeed");
        let parsed_t: Value = serde_json::from_str(&raw_t).unwrap();
        assert_eq!(parsed_t["backend"], "tavily");
        assert_eq!(parsed_t["results"][0]["url"], "https://cve.org/C1");

        // Blocked/503 endpoints return a clean descriptive error.
        let blocked_tool = WebSearchTool::with_config(WebSearchConfig {
            backend: "duckduckgo".to_string(),
            ddg_html_endpoint: format!("{base_url}/fail"),
            ddg_lite_endpoint: format!("{base_url}/fail"),
            ..Default::default()
        });
        let err = blocked_tool
            .execute(&ctx, json!({ "query": "offline test" }))
            .await
            .expect_err("503 should error gracefully");
        assert!(err.contains("503"), "{err}");

        // Empty query rejected cleanly.
        assert!(
            ddg_tool
                .execute(&ctx, json!({ "query": "   " }))
                .await
                .is_err()
        );

        handle.abort();
    }

    #[tokio::test]
    async fn webfetch_redirects_ssrf_hop_raw_mode_and_proxy() {
        let (base_url, handle) = spawn_mock_http_server(|req| {
            let first = req.lines().next().unwrap_or("");
            if first.starts_with("GET /redir-ok") {
                return b"HTTP/1.1 302 Found\r\nLocation: /dest\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
            }
            if first.starts_with("GET /dest") {
                let html = "<html><body><p>Landed</p></body></html>";
                return format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    html.len(),
                    html
                )
                .into_bytes();
            }
            if first.starts_with("GET /redir-imds") {
                return b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
            }
            // Mock HTTP proxy handler: reqwest sends `GET http://target.example/proxied HTTP/1.1`
            if first.starts_with("GET http://target.example/proxied") {
                let body = "proxied-ok";
                return format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes();
            }
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        })
        .await;

        let ctx = Context::background();
        let tool = WebFetchTool::with_config(WebFetchConfig {
            allow_private_addrs: true,
            ..Default::default()
        });

        // Relative redirect followed cleanly and Final-URL reported.
        let ok = tool
            .execute(&ctx, json!({ "url": format!("{base_url}/redir-ok") }))
            .await
            .expect("redirect should succeed");
        assert!(ok.contains(&format!("Final-URL: {base_url}/dest")), "{ok}");
        assert!(ok.contains("Landed"), "{ok}");

        // Raw mode preserves HTML tags intact.
        let raw = tool
            .execute(
                &ctx,
                json!({ "url": format!("{base_url}/dest"), "raw": true }),
            )
            .await
            .expect("raw mode should succeed");
        assert!(raw.contains("<p>Landed</p>"), "{raw}");

        // Redirect hop to cloud metadata IP is blocked!
        let ssrf = tool
            .execute(&ctx, json!({ "url": format!("{base_url}/redir-imds") }))
            .await
            .expect_err("redirect to IMDS must be blocked");
        assert!(ssrf.contains("SSRF") || ssrf.contains("metadata"), "{ssrf}");

        // Illegal headers rejected.
        assert!(
            tool.execute(
                &ctx,
                json!({
                    "url": format!("{base_url}/dest"),
                    "headers": { "Host": "evil.com" }
                })
            )
            .await
            .is_err()
        );
        assert!(
            tool.execute(
                &ctx,
                json!({
                    "url": format!("{base_url}/dest"),
                    "headers": { "X-Test": "a\r\nInjected: b" }
                })
            )
            .await
            .is_err()
        );

        // Proxy configuration routes HTTP request through configured proxy_addr.
        let proxy_tool = WebFetchTool::with_config(WebFetchConfig {
            proxy_addr: base_url.clone(),
            ..Default::default()
        });
        let proxied = proxy_tool
            .execute(&ctx, json!({ "url": "http://target.example/proxied" }))
            .await
            .expect("proxied fetch should succeed");
        assert!(proxied.contains("proxied-ok"), "{proxied}");

        handle.abort();
    }

    #[tokio::test]
    async fn web_search_ddg_lite_fallback_and_brave_mock() {
        let (base_url, handle) = spawn_mock_http_server(|req| {
            let first = req.lines().next().unwrap_or("");
            if first.starts_with("GET /ddg-html-empty") {
                return b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 20\r\nConnection: close\r\n\r\n<html>nothing</html>".to_vec();
            }
            if first.starts_with("GET /ddg-lite-ok") {
                let html = r#"<a href="/l/?uddg=https%3A%2F%2Fowasp.org%2Ftop10" class="result-link">OWASP Top 10</a><td class="result-snippet">Web security risks.</td>"#;
                return format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    html.len(),
                    html
                )
                .into_bytes();
            }
            if first.starts_with("GET /brave") {
                let body = r#"{"web":{"results":[{"title":"Rust Book","url":"https://doc.rust-lang.org/book/","description":"Official guide"},{"title":"Blocked","url":"https://spam.invalid/x","description":"Nope"}]}}"#;
                return format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                )
                .into_bytes();
            }
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
        })
        .await;

        let ctx = Context::background();

        // DuckDuckGo HTML empty -> automatically falls back to DuckDuckGo Lite.
        let fallback_tool = WebSearchTool::with_config(WebSearchConfig {
            backend: "duckduckgo".to_string(),
            ddg_html_endpoint: format!("{base_url}/ddg-html-empty"),
            ddg_lite_endpoint: format!("{base_url}/ddg-lite-ok"),
            ..Default::default()
        });
        let raw = fallback_tool
            .execute(&ctx, json!({ "query": "owasp" }))
            .await
            .expect("lite fallback should succeed");
        let v: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(v["backend"], "duckduckgo_lite");
        assert_eq!(v["results"][0]["url"], "https://owasp.org/top10");

        // Brave backend + blocked_domains filter.
        let brave_tool = WebSearchTool::with_config(WebSearchConfig {
            backend: "brave".to_string(),
            brave_api_key: "secret-token".to_string(),
            brave_endpoint: format!("{base_url}/brave"),
            ..Default::default()
        });
        let raw_b = brave_tool
            .execute(
                &ctx,
                json!({
                    "query": "rust",
                    "blocked_domains": ["spam.invalid"]
                }),
            )
            .await
            .expect("brave search should succeed");
        let vb: Value = serde_json::from_str(&raw_b).unwrap();
        assert_eq!(vb["backend"], "brave");
        assert_eq!(vb["total"], 1);
        assert_eq!(vb["results"][0]["url"], "https://doc.rust-lang.org/book/");

        // Explicitly selecting brave with missing key returns clear error.
        let missing_key = WebSearchTool::with_config(WebSearchConfig {
            backend: "brave".to_string(),
            ..Default::default()
        });
        let err = missing_key
            .execute(&ctx, json!({ "query": "rust" }))
            .await
            .expect_err("missing key must error");
        assert!(err.contains("brave_search_api_key"), "{err}");

        handle.abort();
    }

    #[tokio::test]
    async fn grep_modes_pagination_and_binary_skip() {
        let (_tmp, base, run_dir) = make_workspace();
        std::fs::create_dir_all(&run_dir).unwrap();
        std::fs::write(run_dir.join("a.rs"), "fn main() {}\nfn helper() {}\n").unwrap();
        std::fs::write(run_dir.join("b.txt"), "fn text\n").unwrap();
        std::fs::write(run_dir.join("bin.dat"), b"fn\0binary\0data").unwrap();

        let ctx = Context::background();
        let grep_tool = GrepTool::new(base, run_dir);

        // count mode with glob filter skips bin.dat and b.txt.
        let count_out = grep_tool
            .execute(
                &ctx,
                json!({ "pattern": "^fn ", "glob": "*.rs", "output_mode": "count" }),
            )
            .await
            .unwrap();
        assert_eq!(count_out.trim(), "a.rs: 2");

        // files_with_matches skips binary files.
        let files_out = grep_tool
            .execute(&ctx, json!({ "pattern": "fn" }))
            .await
            .unwrap();
        assert!(files_out.contains("a.rs") && files_out.contains("b.txt"));
        assert!(!files_out.contains("bin.dat"));

        // head_limit pagination reports remaining matches.
        let paged = grep_tool
            .execute(
                &ctx,
                json!({ "pattern": "fn", "output_mode": "content", "head_limit": 1, "offset": 0 }),
            )
            .await
            .unwrap();
        assert!(paged.contains("more result(s)"), "{paged}");

        // Invalid regex returns a clean error.
        let bad = grep_tool
            .execute(&ctx, json!({ "pattern": "[unclosed" }))
            .await
            .expect_err("invalid regex must fail");
        assert!(bad.contains("invalid regex"), "{bad}");
    }
}
