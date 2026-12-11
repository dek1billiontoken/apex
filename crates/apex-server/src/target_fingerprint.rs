use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tracing::warn;
use url::Url;

use apex_db::constants::{FACT_SUBTYPE_TARGET_FINGERPRINT, KIND_FACT, REL_YIELDS};
use apex_db::target_pins::{TargetPin, TargetScopeRef, TARGET_PIN_ACTIVE};
use apex_db::tasks::Task;

use crate::Server;

const MAX_FINGERPRINT_BODY_BYTES: usize = 256 << 10;
const MAX_PROBE_BODY_BYTES: usize = 4096;
const MAX_REDIRECTS: usize = 4;
const PROBE_PATHS: [&str; 4] = ["/login", "/signup", "/app", "/docs"];

/// Lightweight read-only GET/HEAD baseline profile of a task's goal URL.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TargetFingerprint {
    pub url: String,
    pub final_url: String,
    pub status: u16,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub content_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub title: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub redirects: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<String>,
    pub probe_paths: BTreeMap<String, u16>,
    pub probe_exists: BTreeMap<String, bool>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub canonical_host: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Checks whether extra path probing (`/login`, `/signup`, `/app`, `/docs`)
/// should run, honouring `ARTEX_FINGERPRINT_PROBES` when set.
pub fn allow_fingerprint_extra_probes(goal: &str, desc: &str) -> bool {
    if let Ok(raw) = std::env::var("ARTEX_FINGERPRINT_PROBES") {
        match raw.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "on" | "yes" => return true,
            "0" | "false" | "off" | "no" => return false,
            _ => {}
        }
    }
    matches_ctf_console_keywords(&format!("{goal} {desc}"))
}

/// Case-insensitive word-boundary check for CTF/console keywords.
pub fn matches_ctf_console_keywords(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let tokens: Vec<&str> = lower
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '#')
        .filter(|s| !s.is_empty())
        .collect();

    for (i, tok) in tokens.iter().enumerate() {
        if matches!(*tok, "ctf" | "flags" | "gablewrick" | "console") {
            return true;
        }
        if *tok == "flag" {
            if let Some(next) = tokens.get(i + 1) {
                if next.starts_with('#')
                    || next
                        .chars()
                        .next()
                        .is_some_and(|c| ('1'..='9').contains(&c))
                {
                    return true;
                }
            }
        }
        if *tok == "capture" {
            if tokens.get(i + 1) == Some(&"the") && tokens.get(i + 2) == Some(&"flag") {
                return true;
            }
            if tokens.get(i + 1) == Some(&"flag") {
                return true;
            }
        }
        if *tok == "bb" && tokens.get(i + 1) == Some(&"arena") {
            return true;
        }
        if *tok == "control" && tokens.get(i + 1) == Some(&"plane") {
            return true;
        }
    }
    false
}

pub fn normalized_host_port(u: &Url) -> String {
    let host = u
        .host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let port = match u.port() {
        Some(p) => Some(p),
        None => match u.scheme().to_ascii_lowercase().as_str() {
            "https" => Some(443),
            "http" => Some(80),
            _ => None,
        },
    };
    match port {
        Some(p) if !host.is_empty() => format!("{host}:{p}"),
        _ => host,
    }
}

pub fn same_target_scope(base: &Url, next: &Url) -> bool {
    if !base.scheme().eq_ignore_ascii_case(next.scheme()) {
        return false;
    }
    normalized_host_port(base) == normalized_host_port(next)
}

pub fn sanitize_url(u: &Url) -> String {
    let mut clean = u.clone();
    let _ = clean.set_username("");
    let _ = clean.set_password(None);
    clean.to_string()
}

pub fn first_goal_url(text: &str) -> Option<String> {
    for raw in extract_raw_http_links(text, 4) {
        let trimmed = raw.trim_end_matches(['.', ',', ';', ':', '\'', '"', ')']);
        if let Ok(u) = Url::parse(trimmed) {
            if (u.scheme() == "http" || u.scheme() == "https")
                && u.host_str().is_some_and(|h| !h.is_empty())
            {
                return Some(u.to_string());
            }
        }
    }
    None
}

/// Validates a rendered URL before fingerprinting (scheme, non-empty host, valid port).
pub fn gate_rendered_url(raw_url: &str) -> Result<Url, String> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err("empty target URL".to_string());
    }
    let u = Url::parse(trimmed).map_err(|e| format!("invalid target URL: {e}"))?;
    let scheme = u.scheme().to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(format!("unsupported scheme {scheme:?}: only http/https allowed"));
    }
    if u.host_str().unwrap_or("").is_empty() {
        return Err("target URL has no host".to_string());
    }
    if let Some(0) = u.port() {
        return Err("target URL port cannot be 0".to_string());
    }
    Ok(u)
}

/// Enforces pinned-dialer policy: when `gate_enabled` is true, every dialed IP
/// must be covered by an active `TargetPin` for `host` (matching `port` or `0`),
/// failing closed if no pin or no matching IP exists.
pub fn check_dial_target(
    host: &str,
    port: u16,
    resolved_ips: &[IpAddr],
    pins: &[TargetPin],
    gate_enabled: bool,
) -> Result<Vec<IpAddr>, String> {
    let host_norm = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host_norm.is_empty() {
        return Err("target_fingerprint dial blocked: empty host".to_string());
    }
    if port == 0 {
        return Err("target_fingerprint dial blocked: port 0".to_string());
    }
    if resolved_ips.is_empty() {
        return Err(format!(
            "target_fingerprint dial blocked: no resolved addresses for {host_norm}:{port}"
        ));
    }

    if !gate_enabled {
        return Ok(resolved_ips.to_vec());
    }

    let mut allowed_ips = HashSet::new();
    for pin in pins {
        if pin.status != TARGET_PIN_ACTIVE {
            continue;
        }
        if !pin.host.eq_ignore_ascii_case(&host_norm) {
            continue;
        }
        if pin.port != 0 && pin.port != i32::from(port) {
            continue;
        }
        for ip_str in &pin.pinned_ips {
            if let Ok(ip) = ip_str.parse::<IpAddr>() {
                allowed_ips.insert(ip);
            }
        }
    }

    if allowed_ips.is_empty() {
        return Err(format!(
            "target_fingerprint dial blocked: no active target pin for {host_norm}:{port}"
        ));
    }

    let matched: Vec<IpAddr> = resolved_ips
        .iter()
        .copied()
        .filter(|ip| allowed_ips.contains(ip))
        .collect();
    if matched.is_empty() {
        return Err(format!(
            "target_fingerprint dial blocked: resolved IPs for {host_norm}:{port} do not match pinned addresses"
        ));
    }
    Ok(matched)
}

pub fn extract_raw_http_links(text: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let lower = text.to_ascii_lowercase();
    let mut idx = 0usize;
    while idx < lower.len() && out.len() < max {
        let rest_lower = &lower[idx..];
        let next_http = rest_lower.find("http://");
        let next_https = rest_lower.find("https://");
        let rel = match (next_http, next_https) {
            (Some(a), Some(b)) => a.min(b),
            (Some(a), None) => a,
            (None, Some(b)) => b,
            (None, None) => break,
        };
        let start = idx + rel;
        let tail = &text[start..];
        let end_rel = tail
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '\\' | ')' | ']')
            })
            .unwrap_or(tail.len());
        if end_rel > 0 {
            out.push(tail[..end_rel].to_string());
        }
        idx = start + end_rel.max(1);
    }
    out
}

pub fn extract_html_title(body: &str) -> String {
    let lower = body.to_ascii_lowercase();
    let Some(open) = lower.find("<title") else {
        return String::new();
    };
    let Some(gt_rel) = lower[open..].find('>') else {
        return String::new();
    };
    let content_start = open + gt_rel + 1;
    let Some(close_rel) = lower[content_start..].find("</title>") else {
        return String::new();
    };
    body[content_start..content_start + close_rel]
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

fn extract_attr_value(tag: &str, attr_name: &str) -> Option<String> {
    let lower = tag.to_ascii_lowercase();
    let mut search_from = 0usize;
    while let Some(pos) = lower[search_from..].find(attr_name) {
        let abs = search_from + pos;
        let before_ok = abs == 0
            || lower[..abs]
                .chars()
                .next_back()
                .is_some_and(|c| c.is_whitespace() || c == '<');
        let after_idx = abs + attr_name.len();
        let rest = &tag[after_idx..];
        let rest_trimmed = rest.trim_start();
        if before_ok && rest_trimmed.starts_with('=') {
            let val_part = rest_trimmed[1..].trim_start();
            if let Some(quote) = val_part.chars().next().filter(|c| *c == '"' || *c == '\'') {
                let inner = &val_part[1..];
                if let Some(end) = inner.find(quote) {
                    return Some(inner[..end].to_string());
                }
            } else {
                let end = val_part
                    .find(|c: char| c.is_whitespace() || c == '>')
                    .unwrap_or(val_part.len());
                if end > 0 {
                    return Some(val_part[..end].to_string());
                }
            }
        }
        search_from = after_idx;
    }
    None
}

pub fn extract_canonical_href(body: &str) -> Option<String> {
    let lower = body.to_ascii_lowercase();
    let mut idx = 0usize;
    while let Some(pos) = lower[idx..].find("<link") {
        let start = idx + pos;
        let Some(gt_rel) = lower[start..].find('>') else {
            break;
        };
        let tag = &body[start..=start + gt_rel];
        if let Some(rel) = extract_attr_value(tag, "rel") {
            if rel.trim().eq_ignore_ascii_case("canonical") {
                if let Some(href) = extract_attr_value(tag, "href") {
                    let h = href.trim();
                    if !h.is_empty() {
                        return Some(h.to_string());
                    }
                }
            }
        }
        idx = start + gt_rel + 1;
    }
    None
}

pub fn extract_html_attr_links(body: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let lower = body.to_ascii_lowercase();
    let mut idx = 0usize;
    while idx < lower.len() && out.len() < max {
        let rest = &lower[idx..];
        let next = ["href=", "src=", "action="]
            .iter()
            .filter_map(|pat| rest.find(pat).map(|p| (p, pat.len())))
            .min_by_key(|(p, _)| *p);
        let Some((rel, pat_len)) = next else {
            break;
        };
        let val_start = idx + rel + pat_len;
        let after = &body[val_start..];
        if let Some(quote) = after.chars().next().filter(|c| *c == '"' || *c == '\'') {
            let inner = &after[1..];
            if let Some(end) = inner.find(|c: char| c == quote || c == '>' || c.is_whitespace()) {
                let candidate = inner[..end].trim();
                if !candidate.is_empty() {
                    out.push(candidate.to_string());
                }
            }
        }
        idx = val_start + 1;
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_fingerprint_response(
    sanitized_url: &str,
    final_url: &str,
    status: u16,
    content_type: &str,
    server_header: &str,
    body: &str,
    redirects: Vec<String>,
    cross_host_redirect: &str,
    probe_paths: BTreeMap<String, u16>,
    goal: &str,
    description: &str,
) -> TargetFingerprint {
    let root_host = Url::parse(sanitized_url)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_ascii_lowercase()))
        .unwrap_or_default();

    let title = extract_html_title(body);
    let mut seen_links = HashSet::new();
    let mut links = Vec::new();
    let mut add_link = |l: &str| {
        let l = l.trim();
        if l.is_empty() || seen_links.contains(l) || links.len() >= 30 {
            return;
        }
        seen_links.insert(l.to_string());
        links.push(l.to_string());
    };

    let mut canonical_host = cross_host_redirect.to_string();
    if let Some(canon) = extract_canonical_href(body) {
        add_link(&canon);
        if let Ok(cu) = Url::parse(&canon) {
            if let Some(ch) = cu.host_str() {
                let ch_low = ch.to_ascii_lowercase();
                if !ch_low.is_empty() && ch_low != root_host {
                    canonical_host = ch_low;
                }
            }
        }
    }

    for link in extract_html_attr_links(body, 30) {
        add_link(&link);
        if canonical_host.is_empty() {
            if let Ok(cu) = Url::parse(&link) {
                if matches!(cu.scheme(), "http" | "https") {
                    if let Some(ch) = cu.host_str() {
                        let ch_low = ch.to_ascii_lowercase();
                        if !ch_low.is_empty() && ch_low != root_host {
                            canonical_host = ch_low;
                        }
                    }
                }
            }
        }
    }

    for raw in extract_raw_http_links(body, 20) {
        add_link(&raw);
        if canonical_host.is_empty() {
            if let Ok(cu) = Url::parse(&raw) {
                if let Some(ch) = cu.host_str() {
                    let ch_low = ch.to_ascii_lowercase();
                    if !ch_low.is_empty() && ch_low != root_host {
                        canonical_host = ch_low;
                    }
                }
            }
        }
    }

    if canonical_host.is_empty() {
        if let Ok(fu) = Url::parse(final_url) {
            if let Some(fh) = fu.host_str() {
                let fh_low = fh.to_ascii_lowercase();
                if !fh_low.is_empty() && fh_low != root_host {
                    canonical_host = fh_low;
                }
            }
        }
    }

    let mut probe_exists = BTreeMap::new();
    for (p, st) in &probe_paths {
        probe_exists.insert(p.clone(), *st > 0 && *st != 404 && *st != 410);
    }

    let trimmed_body = body.trim();
    let is_json = content_type.to_ascii_lowercase().contains("json")
        || trimmed_body.starts_with('{')
        || trimmed_body.starts_with('[');
    let combined_goal = format!("{goal} {description}");
    let goal_lower = combined_goal.to_ascii_lowercase();
    let any_console_path = probe_exists.values().any(|&v| v);

    let mut warnings = Vec::new();
    if is_json && matches_ctf_console_keywords(&combined_goal) {
        if !probe_exists.is_empty() && !any_console_path {
            warnings.push(format!(
                "root {sanitized_url} returned JSON ({status}) and /login, /signup, /app, /docs are all missing: possible secondary/service vhost; verify the main instance URL"
            ));
        } else if goal_lower.contains("console") {
            warnings.push(format!(
                "root {sanitized_url} returned JSON ({status}) while the task goal mentions console — verify whether the web console is on another host or path"
            ));
        }
    }
    if !canonical_host.is_empty() {
        warnings.push(format!(
            "page references canonical/alternate host {canonical_host} (task target host is {root_host}) — verify vhost alignment"
        ));
    }

    TargetFingerprint {
        url: sanitized_url.to_string(),
        final_url: final_url.to_string(),
        status,
        content_type: content_type.to_string(),
        title,
        server: server_header.to_string(),
        redirects,
        links,
        probe_paths,
        probe_exists,
        canonical_host,
        warnings,
    }
}

struct HttpFetchResponse {
    status: u16,
    headers: BTreeMap<String, String>,
    body: String,
}

async fn http_fetch_once(
    method: &str,
    u: &Url,
    pins: &[TargetPin],
    gate_enabled: bool,
    max_body: usize,
) -> Result<HttpFetchResponse, String> {
    if !u.scheme().eq_ignore_ascii_case("http") {
        return Err(format!(
            "target_fingerprint direct dialer only supports http:// (got {})",
            u.scheme()
        ));
    }
    let host = u
        .host_str()
        .ok_or_else(|| "target URL has no host".to_string())?;
    let port = u.port().unwrap_or(80);
    let resolved: Vec<IpAddr> = lookup_host((host, port))
        .await
        .map_err(|e| format!("dns lookup {host}:{port}: {e}"))?
        .map(|sa| sa.ip())
        .collect();
    let allowed = check_dial_target(host, port, &resolved, pins, gate_enabled)?;
    let addr = SocketAddr::new(allowed[0], port);

    let mut stream = tokio::time::timeout(Duration::from_secs(3), TcpStream::connect(addr))
        .await
        .map_err(|_| format!("connect timeout to {addr}"))?
        .map_err(|e| format!("connect {addr}: {e}"))?;

    let path = match u.query() {
        Some(q) => format!("{}?{}", u.path(), q),
        None => {
            if u.path().is_empty() {
                "/".to_string()
            } else {
                u.path().to_string()
            }
        }
    };
    let host_header = match u.port() {
        Some(p) => format!("{host}:{p}"),
        None => host.to_string(),
    };
    let req_raw = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: apex-target-fingerprint/1.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );

    tokio::time::timeout(Duration::from_secs(3), stream.write_all(req_raw.as_bytes()))
        .await
        .map_err(|_| "write timeout".to_string())?
        .map_err(|e| format!("write error: {e}"))?;

    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let limit = max_body.saturating_add(16 * 1024);
    let _ = tokio::time::timeout(Duration::from_secs(3), async {
        while buf.len() < limit {
            match stream.read(&mut tmp).await {
                Ok(0) => break,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                Err(e) => return Err(format!("read error: {e}")),
            }
        }
        Ok::<(), String>(())
    })
    .await
    .map_err(|_| "read timeout".to_string())??;

    let split = buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_string())?;
    let head_str = String::from_utf8_lossy(&buf[..split]);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid HTTP status line: {status_line}"))?;

    let mut headers = BTreeMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let raw_body = &buf[split + 4..];
    let capped = &raw_body[..raw_body.len().min(max_body)];
    let body = String::from_utf8_lossy(capped).into_owned();
    Ok(HttpFetchResponse {
        status,
        headers,
        body,
    })
}

async fn probe_head_then_get(
    target_url: &Url,
    pins: &[TargetPin],
    gate_enabled: bool,
) -> u16 {
    if let Ok(resp) = http_fetch_once("HEAD", target_url, pins, gate_enabled, MAX_PROBE_BODY_BYTES).await {
        if resp.status != 405 {
            return resp.status;
        }
    }
    match http_fetch_once("GET", target_url, pins, gate_enabled, MAX_PROBE_BODY_BYTES).await {
        Ok(resp) => resp.status,
        Err(_) => 0,
    }
}

/// Fetches `goal_url` (GET/HEAD only, respecting task target pins and scope),
/// optionally probes `/login`, `/signup`, `/app`, `/docs`, checks for JSON-vs-console
/// and canonical vhost mismatches, and records a `target_fingerprint` fact on the task's
/// exploration store.
pub async fn fingerprint_target(
    srv: &Server,
    task: &Task,
    goal_url: &str,
) -> Result<Option<(TargetFingerprint, i64)>, String> {
    let raw_url = {
        let trimmed = goal_url.trim();
        if trimmed.is_empty() {
            first_goal_url(&format!("{} {}", task.goal, task.description)).unwrap_or_default()
        } else {
            trimmed.to_string()
        }
    };
    if raw_url.is_empty() {
        return Ok(None);
    }
    let root_url = match gate_rendered_url(&raw_url) {
        Ok(u) => u,
        Err(_) => return Ok(None),
    };

    let store = srv.db().exploration(task.exploration_id);
    if let Ok(existing) = store.list_by_kind(KIND_FACT, 100).await {
        for n in existing {
            if n.payload
                .get("subtype")
                .and_then(|v| v.as_str())
                == Some(FACT_SUBTYPE_TARGET_FINGERPRINT)
            {
                return Ok(None);
            }
        }
    }

    let scope = TargetScopeRef {
        task_id: task.id,
        conversation_id: 0,
    };
    let pins = if task.target_gate {
        let host = root_url.host_str().unwrap_or("");
        let port = root_url
            .port()
            .unwrap_or_else(|| if root_url.scheme() == "https" { 443 } else { 80 });
        srv.db()
            .active_target_pins(scope, host, i32::from(port))
            .await
            .map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };

    let sanitized_url = sanitize_url(&root_url);
    let mut current_url = root_url.clone();
    let mut redirects = Vec::new();
    let mut cross_host_redirect = String::new();
    let mut last_resp = None;

    for hop in 0..=MAX_REDIRECTS {
        let resp = http_fetch_once(
            "GET",
            &current_url,
            &pins,
            task.target_gate,
            MAX_FINGERPRINT_BODY_BYTES,
        )
        .await?;
        let is_redirect = matches!(resp.status, 301 | 302 | 303 | 307 | 308);
        if is_redirect && hop < MAX_REDIRECTS {
            if let Some(loc) = resp.headers.get("location") {
                if let Ok(next_u) = current_url.join(loc) {
                    let clean_next = sanitize_url(&next_u);
                    redirects.push(clean_next.clone());
                    if !same_target_scope(&root_url, &next_u) {
                        if let Some(h) = next_u.host_str() {
                            if !h.is_empty() {
                                cross_host_redirect = next_u
                                    .port()
                                    .map(|p| format!("{h}:{p}").to_ascii_lowercase())
                                    .unwrap_or_else(|| h.to_ascii_lowercase());
                            }
                        }
                        last_resp = Some(resp);
                        break;
                    }
                    gate_rendered_url(&clean_next)?;
                    current_url = next_u;
                    continue;
                }
            }
        }
        last_resp = Some(resp);
        break;
    }

    let resp = last_resp.ok_or_else(|| "no HTTP response".to_string())?;
    let final_url = sanitize_url(&current_url);

    let mut probe_paths = BTreeMap::new();
    if allow_fingerprint_extra_probes(&task.goal, &task.description) {
        for p in PROBE_PATHS {
            if let Ok(pu) = root_url.join(p) {
                let st = probe_head_then_get(&pu, &pins, task.target_gate).await;
                probe_paths.insert(p.to_string(), st);
            }
        }
    }

    let ct = resp
        .headers
        .get("content-type")
        .cloned()
        .unwrap_or_default();
    let server_hdr = resp.headers.get("server").cloned().unwrap_or_default();

    let fp = analyze_fingerprint_response(
        &sanitized_url,
        &final_url,
        resp.status,
        &ct,
        &server_hdr,
        &resp.body,
        redirects,
        &cross_host_redirect,
        probe_paths,
        &task.goal,
        &task.description,
    );

    let probe_desc = if fp.probe_paths.is_empty() {
        "probes=root-only".to_string()
    } else {
        format!(
            "probes=/login:{} /signup:{} /app:{} /docs:{}",
            fp.probe_paths.get("/login").copied().unwrap_or(0),
            fp.probe_paths.get("/signup").copied().unwrap_or(0),
            fp.probe_paths.get("/app").copied().unwrap_or(0),
            fp.probe_paths.get("/docs").copied().unwrap_or(0),
        )
    };
    let mut summary = format!(
        "Target fingerprint {}: HTTP {} ({}), title={:?}, server={:?}, {}",
        sanitized_url, fp.status, fp.content_type, fp.title, fp.server, probe_desc
    );
    if !fp.warnings.is_empty() {
        summary.push_str("; WARNING: ");
        summary.push_str(&fp.warnings.join(" | "));
    }

    let ev_bytes = serde_json::to_string(&fp).unwrap_or_default();
    let payload = json!({
        "subtype": FACT_SUBTYPE_TARGET_FINGERPRINT,
        "fingerprint": fp,
        "warnings": fp.warnings,
        "summary": summary,
        "source": "tool_output",
        "confidence": "observed",
        "evidence": ev_bytes,
    });
    let fact_id = store
        .add_node(KIND_FACT, &payload, 0, "confirmed", "system", &[])
        .await
        .map_err(|e| e.to_string())?;
    if let Ok(origin) = store.origin_fact_id().await {
        if origin > 0 {
            let _ = store.link(origin, REL_YIELDS, fact_id).await;
        }
    }
    if !fp.warnings.is_empty() {
        srv.broadcaster.publish_activity(
            "target_fingerprint",
            json!({
                "task_id": task.id,
                "worker": "system",
                "kind": "text",
                "is_error": false,
                "summary": format!("Target fingerprint warning: {}", fp.warnings.join("; ")),
                "detail": ev_bytes,
            }),
        );
    }

    Ok(Some((fp, fact_id)))
}

pub fn fingerprint_task_async(srv: Arc<Server>, task: Task, seed_text: String) {
    let url_str = first_goal_url(&seed_text)
        .or_else(|| first_goal_url(&format!("{} {}", task.goal, task.description)));
    let Some(url_str) = url_str else {
        return;
    };
    let task_id = task.id;
    tokio::spawn(async move {
        if let Err(err) = fingerprint_target(&srv, &task, &url_str).await {
            warn!(task_id, url = %url_str, err = %err, "[fingerprint] failed");
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use std::net::Ipv4Addr;

    fn sample_pin(host: &str, port: i32, ips: &[&str], status: &str) -> TargetPin {
        let now = Utc::now();
        TargetPin {
            id: 1,
            task_id: Some(10),
            conversation_id: None,
            host: host.to_string(),
            port,
            version: 1,
            pinned_ips: ips.iter().map(|s| (*s).to_string()).collect(),
            resolver: "system".to_string(),
            resolved_at: now,
            status: status.to_string(),
            intercept_id: None,
            decided_by: "human".to_string(),
            decided_from: "127.0.0.1".to_string(),
            name_only_effective: false,
            revoked_at: None,
            revoked_reason: String::new(),
            created_at: now,
        }
    }

    #[test]
    fn goal_url_and_scope_normalization() {
        assert_eq!(
            first_goal_url("Audit https://user:pw@Example.COM/login)."),
            Some("https://user:pw@example.com/login".to_string())
        );
        assert_eq!(first_goal_url("no url here"), None);

        let a = Url::parse("https://Example.COM/a").unwrap();
        let b = Url::parse("https://example.com:443/b").unwrap();
        let c = Url::parse("http://example.com/b").unwrap();
        let d = Url::parse("https://other.example.com/b").unwrap();
        assert!(same_target_scope(&a, &b));
        assert!(!same_target_scope(&a, &c));
        assert!(!same_target_scope(&a, &d));
        assert_eq!(sanitize_url(&Url::parse("https://u:p@example.com/x").unwrap()), "https://example.com/x");
    }

    #[test]
    fn dial_checks_enforce_pinned_ips_when_gate_enabled() {
        let resolved = vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))];
        let pins = vec![sample_pin("example.com", 443, &["93.184.216.34"], TARGET_PIN_ACTIVE)];

        assert_eq!(
            check_dial_target("example.com", 443, &resolved, &pins, true).unwrap(),
            resolved
        );

        // DNS rebinding / unpinned IP must fail closed.
        let rebound = vec![IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1))];
        assert!(check_dial_target("example.com", 443, &rebound, &pins, true).is_err());

        // Missing pin when gate is enabled fails closed.
        assert!(check_dial_target("other.com", 443, &resolved, &pins, true).is_err());

        // Gate disabled allows resolved IPs directly.
        assert_eq!(
            check_dial_target("other.com", 443, &resolved, &[], false).unwrap(),
            resolved
        );
    }

    #[test]
    fn html_extraction_and_console_mismatch_warnings() {
        let html = r#"
            <html>
              <head>
                <title>  Acme   Portal  </title>
                <link rel="canonical" href="https://app.acme.test/home" />
              </head>
              <body>
                <a href="/login">Login</a>
                <script src="https://cdn.acme.test/app.js"></script>
              </body>
            </html>
        "#;
        let fp = analyze_fingerprint_response(
            "https://acme.test/",
            "https://acme.test/",
            200,
            "text/html",
            "nginx",
            html,
            vec![],
            "",
            BTreeMap::new(),
            "Explore web app",
            "",
        );
        assert_eq!(fp.title, "Acme Portal");
        assert_eq!(fp.canonical_host, "app.acme.test");
        assert!(fp.links.contains(&"https://app.acme.test/home".to_string()));
        assert!(fp.links.contains(&"/login".to_string()));
        assert!(fp.warnings.iter().any(|w| w.contains("vhost alignment")));

        // JSON root on CTF console goal with missing console paths triggers warning.
        let mut probes = BTreeMap::new();
        for p in PROBE_PATHS {
            probes.insert(p.to_string(), 404);
        }
        let json_fp = analyze_fingerprint_response(
            "http://api.ctf.local/",
            "http://api.ctf.local/",
            200,
            "application/json",
            "",
            r#"{"ok":true}"#,
            vec![],
            "",
            probes,
            "Capture the flag on the console",
            "",
        );
        assert!(json_fp.warnings.iter().any(|w| w.contains("secondary/service vhost")));
    }

    #[test]
    fn ctf_console_keyword_detection_matches_expected_terms() {
        assert!(matches_ctf_console_keywords("Find Flag 1 on the target"));
        assert!(matches_ctf_console_keywords("Capture the flag challenge"));
        assert!(matches_ctf_console_keywords("Open the admin console"));
        assert!(!matches_ctf_console_keywords("Audit standard marketing landing page"));
    }
}
