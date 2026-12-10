use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::cell::Cell;
#[cfg(test)]
use std::sync::Once;
use std::time::Duration;

use serde_json::Value;

use crate::channel::{CallContext, NotifyError};
use crate::render::one_line;

pub const ALLOW_LOCAL_TARGETS_ENV: &str = "ARTEX_NOTIFY_ALLOW_LOCAL";
pub const RESP_BODY_LIMIT: usize = 8 << 10;

pub const NOTIFY_TRANSPORT_USES_PROXY: bool = false;

thread_local! {
    static THREAD_ALLOW_LOCAL_OVERRIDE: Cell<Option<bool>> = const { Cell::new(None) };
}

pub struct AllowLocalTargetsGuard {
    prev: Option<bool>,
}

impl AllowLocalTargetsGuard {
    pub fn new(allow: bool) -> Self {
        let prev = THREAD_ALLOW_LOCAL_OVERRIDE.with(|c| {
            let old = c.get();
            c.set(Some(allow));
            old
        });
        Self { prev }
    }
}

impl Drop for AllowLocalTargetsGuard {
    fn drop(&mut self) {
        THREAD_ALLOW_LOCAL_OVERRIDE.with(|c| c.set(self.prev));
    }
}

#[cfg(test)]
static TEST_ENV_INIT: Once = Once::new();

#[cfg(test)]
pub(crate) fn ensure_test_env_init() {
    TEST_ENV_INIT.call_once(|| {
        unsafe { std::env::set_var(ALLOW_LOCAL_TARGETS_ENV, "1"); }
    });
}

pub fn allow_local_targets() -> bool {
    if let Some(v) = THREAD_ALLOW_LOCAL_OVERRIDE.with(|c| c.get()) {
        return v;
    }
    #[cfg(test)]
    ensure_test_env_init();
    let v = std::env::var(ALLOW_LOCAL_TARGETS_ENV).unwrap_or_default();
    let t = v.trim();
    t == "1" || t.eq_ignore_ascii_case("true")
}

pub fn is_blocked_dial_ip(ip: Option<IpAddr>) -> bool {
    let Some(mut ip) = ip else {
        return true;
    };
    if let IpAddr::V6(v6) = ip {
        if let Some(v4) = v6.to_ipv4_mapped() {
            ip = IpAddr::V4(v4);
        }
    }
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || is_ipv4_link_local_multicast(v4)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || is_ipv6_unicast_link_local(v6)
                || is_ipv6_link_local_or_interface_local_multicast(v6)
        }
    }
}

fn is_ipv4_link_local_multicast(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 224 && o[1] == 0 && o[2] == 0
}

fn is_ipv6_unicast_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

fn is_ipv6_link_local_or_interface_local_multicast(ip: Ipv6Addr) -> bool {
    let seg0 = ip.segments()[0];
    (seg0 & 0xff0f) == 0xff01 || (seg0 & 0xff0f) == 0xff02
}

pub fn block_internal_dial(addr: SocketAddr) -> Result<(), String> {
    if allow_local_targets() {
        return Ok(());
    }
    let ip = addr.ip();
    if is_blocked_dial_ip(Some(ip)) {
        return Err(format!(
            "refusing to deliver to loopback/link-local address {} (if you really need to deliver to a local service, set {}=1)",
            ip, ALLOW_LOCAL_TARGETS_ENV
        ));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct UrlError {
    pub op: String,
    pub url: String,
    pub err: String,
}

impl std::fmt::Display for UrlError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {:?}: {}", self.op, self.url, self.err)
    }
}

impl std::error::Error for UrlError {}

#[derive(Debug, Clone)]
pub struct ParsedUrl {
    pub scheme: String,
    pub user: Option<String>,
    pub host: String,
    pub hostname: String,
    pub port: Option<u16>,
    pub path: String,
    pub raw_query: String,
    pub force_query: bool,
    pub fragment: String,
}

pub fn parse_url(raw: &str) -> Result<ParsedUrl, String> {
    if raw.is_empty() {
        return Err("empty url".to_string());
    }
    if raw.contains('\r') || raw.contains('\n') {
        return Err("invalid control character in url".to_string());
    }
    let Some((scheme_raw, after_scheme)) = raw.split_once("://") else {
        if let Some((scheme_raw, _)) = raw.split_once(':') {
            if !scheme_raw.is_empty()
                && scheme_raw
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
            {
                return Ok(ParsedUrl {
                    scheme: scheme_raw.to_ascii_lowercase(),
                    user: None,
                    host: String::new(),
                    hostname: String::new(),
                    port: None,
                    path: String::new(),
                    raw_query: String::new(),
                    force_query: false,
                    fragment: String::new(),
                });
            }
        }
        return Err("missing protocol scheme".to_string());
    };
    if scheme_raw.is_empty()
        || !scheme_raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        return Err("invalid scheme".to_string());
    }
    let scheme = scheme_raw.to_ascii_lowercase();

    let (before_frag, fragment) = match after_scheme.split_once('#') {
        Some((a, b)) => (a, b.to_string()),
        None => (after_scheme, String::new()),
    };
    let (before_query, raw_query, force_query) = match before_frag.split_once('?') {
        Some((a, b)) => (a, b.to_string(), b.is_empty()),
        None => (before_frag, String::new(), false),
    };
    let (authority, path) = match before_query.find('/') {
        Some(idx) => (&before_query[..idx], before_query[idx..].to_string()),
        None => (before_query, String::new()),
    };

    if has_invalid_percent_escape(&path)
        || has_invalid_percent_escape(&raw_query)
        || has_invalid_percent_escape(authority)
    {
        return Err("invalid URL escape".to_string());
    }

    let (user, host_port) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u.to_string()), h),
        None => (None, authority),
    };

    let (hostname, port) = if host_port.starts_with('[') {
        let Some(end) = host_port.find(']') else {
            return Err("missing ']' in host".to_string());
        };
        let h = &host_port[1..end];
        let rest = &host_port[end + 1..];
        let p = if rest.is_empty() {
            None
        } else if let Some(ps) = rest.strip_prefix(':') {
            let p_num = ps
                .parse::<u16>()
                .map_err(|_| format!("invalid port {:?}", ps))?;
            Some(p_num)
        } else {
            return Err("invalid host".to_string());
        };
        (h.to_string(), p)
    } else if host_port.contains(']') {
        return Err("unexpected ']' in host".to_string());
    } else if let Some((h, ps)) = host_port.rsplit_once(':') {
        if h.contains(':') {
            return Err("too many colons in address".to_string());
        }
        let p_num = ps
            .parse::<u16>()
            .map_err(|_| format!("invalid port {:?}", ps))?;
        (h.to_string(), Some(p_num))
    } else {
        (host_port.to_string(), None)
    };

    Ok(ParsedUrl {
        scheme,
        user,
        host: host_port.to_string(),
        hostname,
        port,
        path,
        raw_query,
        force_query,
        fragment,
    })
}

fn has_invalid_percent_escape(s: &str) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len()
                || !bytes[i + 1].is_ascii_hexdigit()
                || !bytes[i + 2].is_ascii_hexdigit()
            {
                return true;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    false
}

pub fn validate_http_url(raw: &str) -> Result<(), String> {
    let Ok(u) = parse_url(raw) else {
        return Err(format!(
            "address cannot be parsed ({})",
            redact_request_target(raw)
        ));
    };
    if u.scheme != "http" && u.scheme != "https" {
        return Err(format!("only http/https are supported, got {:?}", u.scheme));
    }
    if u.host.is_empty() {
        return Err("missing host name".to_string());
    }
    if let Ok(ip) = u.hostname.parse::<IpAddr>() {
        if is_blocked_dial_ip(Some(ip)) && !allow_local_targets() {
            return Err(format!(
                "refusing to deliver to loopback/link-local address {} (if you really need to deliver to a local service, set {}=1)",
                ip, ALLOW_LOCAL_TARGETS_ENV
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct GuardedHttpClient {
    pub timeout: Duration,
}

impl Default for GuardedHttpClient {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(15),
        }
    }
}

pub fn new_guarded_client(timeout: Duration) -> GuardedHttpClient {
    GuardedHttpClient { timeout }
}

pub fn validate_endpoint_url(raw: &str) -> Result<(), String> {
    validate_http_url(raw)
}

pub fn do_json(
    ctx: &CallContext,
    method: &str,
    url_str: &str,
    headers: Option<&BTreeMap<String, String>>,
    payload: Option<&Value>,
) -> Result<Vec<u8>, NotifyError> {
    GuardedHttpClient::default().do_json(ctx, method, url_str, headers, payload)
}

impl GuardedHttpClient {
    pub fn do_raw(
        &self,
        ctx: &CallContext,
        method: &str,
        url_str: &str,
        headers: Option<&BTreeMap<String, String>>,
        body: &[u8],
        has_json_payload: bool,
        body_limit: usize,
    ) -> Result<(u16, Vec<u8>), NotifyError> {
        self.execute_request(ctx, method, url_str, headers, body.to_vec(), has_json_payload, body_limit)
    }

    pub fn do_json(
        &self,
        ctx: &CallContext,
        method: &str,
        url_str: &str,
        headers: Option<&BTreeMap<String, String>>,
        payload: Option<&Value>,
    ) -> Result<Vec<u8>, NotifyError> {
        let body_bytes = match payload {
            Some(v) => serde_json::to_vec(v).map_err(|e| {
                NotifyError::permanent(format!("failed to build request body: {}", e))
            })?,
            None => Vec::new(),
        };
        let (status, resp_body) = self.execute_request(
            ctx,
            method,
            url_str,
            headers,
            body_bytes,
            payload.is_some(),
            RESP_BODY_LIMIT,
        )?;
        if (200..300).contains(&status) {
            return Ok(resp_body);
        }
        if status == 429 || status == 408 {
            return Err(NotifyError::retryable(format!(
                "peer rate limit or timeout (HTTP {}): {}",
                status,
                snippet(&resp_body)
            )));
        }
        if status >= 500 {
            return Err(NotifyError::retryable(format!(
                "peer server error (HTTP {}): {}",
                status,
                snippet(&resp_body)
            )));
        }
        Err(NotifyError::permanent(format!(
            "peer rejected the request (HTTP {}): {}",
            status,
            snippet(&resp_body)
        )))
    }

    fn execute_request(
        &self,
        ctx: &CallContext,
        method: &str,
        url_str: &str,
        headers: Option<&BTreeMap<String, String>>,
        body_bytes: Vec<u8>,
        has_json_payload: bool,
        body_limit: usize,
    ) -> Result<(u16, Vec<u8>), NotifyError> {
        if ctx.is_cancelled() {
            return Err(NotifyError::retryable("request failed: context canceled"));
        }

        let initial = parse_url(url_str).map_err(|_| {
            NotifyError::permanent(format!(
                "invalid request URL: {}",
                redact_request_target(url_str)
            ))
        })?;
        if (initial.scheme != "http" && initial.scheme != "https") || initial.host.is_empty() {
            return Err(NotifyError::permanent(format!(
                "invalid request URL: {}",
                redact_request_target(url_str)
            )));
        }

        let initial_host = initial.host.clone();
        let mut current_url = url_str.to_string();
        let mut current_parsed = initial;
        let mut current_method = method.to_uppercase();
        let mut current_body = body_bytes;

        for redirect_hop in 0..=5 {
            if redirect_hop >= 5 {
                let uerr = UrlError {
                    op: title_case_method(&current_method),
                    url: current_url.clone(),
                    err: "too many redirects".to_string(),
                };
                return Err(NotifyError::retryable(format!(
                    "request failed: {}",
                    redact_url_error(&uerr)
                )));
            }

            let (status, resp_headers, resp_body) = self
                .send_once(
                    ctx,
                    &current_method,
                    &current_url,
                    &current_parsed,
                    headers,
                    if current_method == "GET" || current_method == "HEAD" {
                        &[]
                    } else {
                        &current_body
                    },
                    has_json_payload,
                    body_limit,
                )
                .map_err(|err| {
                    let uerr = UrlError {
                        op: title_case_method(&current_method),
                        url: current_url.clone(),
                        err,
                    };
                    NotifyError::retryable(format!(
                        "request failed: {}",
                        redact_url_error(&uerr)
                    ))
                })?;

            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                let loc = resp_headers
                    .get("location")
                    .cloned()
                    .unwrap_or_default();
                let next_url = resolve_redirect(&current_parsed, &loc);
                let next_parsed = parse_url(&next_url).map_err(|e| {
                    NotifyError::retryable(format!(
                        "request failed: {}",
                        redact_urls_in_text(&e)
                    ))
                })?;
                if next_parsed.host != initial_host {
                    let msg = format!(
                        "refusing cross-host redirect ({} → {})",
                        initial_host, next_parsed.host
                    );
                    return Err(NotifyError::retryable(format!(
                        "request failed: {}",
                        redact_urls_in_text(&msg)
                    )));
                }
                if matches!(status, 301 | 302 | 303) && current_method != "GET" && current_method != "HEAD" {
                    current_method = "GET".to_string();
                    current_body.clear();
                }
                current_url = next_url;
                current_parsed = next_parsed;
                continue;
            }

            return Ok((status, resp_body));
        }

        Err(NotifyError::retryable("request failed: too many redirects"))
    }

    fn send_once(
        &self,
        ctx: &CallContext,
        method: &str,
        _raw_url: &str,
        u: &ParsedUrl,
        headers: Option<&BTreeMap<String, String>>,
        body: &[u8],
        has_json_payload: bool,
        body_limit: usize,
    ) -> Result<(u16, BTreeMap<String, String>, Vec<u8>), String> {
        if u.scheme != "http" {
            return Err(format!(
                "https transport unavailable in offline leaf runtime for host {}",
                u.host
            ));
        }
        let port = u.port.unwrap_or(80);
        let addr_str = format!("{}:{}", u.hostname, port);
        let addrs: Vec<SocketAddr> = addr_str
            .to_socket_addrs()
            .map_err(|e| format!("dial tcp {}: {}", addr_str, e))?
            .collect();
        if addrs.is_empty() {
            return Err(format!("dial tcp {}: no addresses resolved", addr_str));
        }
        let target_addr = addrs[0];
        block_internal_dial(target_addr)?;

        let mut stream = TcpStream::connect_timeout(&target_addr, self.timeout)
            .map_err(|e| format!("dial tcp {}: connect: {}", target_addr, e))?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let path_q = if u.path.is_empty() {
            "/".to_string()
        } else {
            u.path.clone()
        };
        let target_path = if !u.raw_query.is_empty() {
            format!("{}?{}", path_q, u.raw_query)
        } else if u.force_query {
            format!("{}?", path_q)
        } else {
            path_q
        };

        let mut req = format!(
            "{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
            method, target_path, u.host
        );
        let mut has_ct = false;
        if let Some(hdrs) = headers {
            for (k, v) in hdrs {
                if k.eq_ignore_ascii_case("content-type") {
                    has_ct = true;
                }
                req.push_str(&format!("{}: {}\r\n", k, v));
            }
        }
        if has_json_payload && !has_ct {
            req.push_str("Content-Type: application/json; charset=utf-8\r\n");
        }
        if !body.is_empty() {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        } else if matches!(method, "POST" | "PUT" | "PATCH") {
            req.push_str("Content-Length: 0\r\n");
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .map_err(|e| format!("write request: {}", e))?;
        if !body.is_empty() {
            stream
                .write_all(body)
                .map_err(|e| format!("write body: {}", e))?;
        }
        let _ = stream.flush();

        let _ = stream.set_read_timeout(Some(Duration::from_millis(50).min(self.timeout)));
        let deadline = std::time::Instant::now() + self.timeout;
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        loop {
            if ctx.is_cancelled() {
                return Err("context canceled".to_string());
            }
            match reader.read_line(&mut status_line) {
                Ok(_) => break,
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    if std::time::Instant::now() >= deadline {
                        return Err("read status: timed out".to_string());
                    }
                    continue;
                }
                Err(e) => return Err(format!("read status: {}", e)),
            }
        }
        let _ = reader.get_ref().set_read_timeout(Some(self.timeout));
        let status: u16 = status_line
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| format!("malformed HTTP status line: {:?}", status_line.trim()))?;

        let mut resp_headers = BTreeMap::new();
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|e| format!("read header: {}", e))?;
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                resp_headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let is_chunked = resp_headers
            .get("transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);

        let mut raw_body = Vec::new();
        if is_chunked {
            raw_body = read_chunked_limited(&mut reader, body_limit)
                .map_err(|e| format!("failed to read response: {}", e))?;
        } else {
            let mut limited = reader.take(body_limit as u64);
            limited
                .read_to_end(&mut raw_body)
                .map_err(|e| format!("failed to read response: {}", e))?;
        }

        Ok((status, resp_headers, raw_body))
    }
}

fn read_chunked_limited<R: BufRead>(reader: &mut R, limit: usize) -> Result<Vec<u8>, std::io::Error> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader.read_line(&mut size_line)?;
        if n == 0 {
            break;
        }
        let hex_part = size_line.trim().split(';').next().unwrap_or("").trim();
        let chunk_size = usize::from_str_radix(hex_part, 16).unwrap_or(0);
        if chunk_size == 0 {
            break;
        }
        let to_read = chunk_size.min(limit.saturating_sub(out.len()));
        if to_read > 0 {
            let mut buf = vec![0u8; to_read];
            reader.read_exact(&mut buf)?;
            out.extend_from_slice(&buf);
        }
        if out.len() >= limit {
            break;
        }
        let skip = chunk_size - to_read;
        if skip > 0 {
            let mut discard = vec![0u8; skip];
            reader.read_exact(&mut discard)?;
        }
        let mut crlf = String::new();
        let _ = reader.read_line(&mut crlf);
    }
    Ok(out)
}

fn resolve_redirect(base: &ParsedUrl, location: &str) -> String {
    if location.starts_with("http://") || location.starts_with("https://") {
        return location.to_string();
    }
    if location.starts_with('/') {
        return format!("{}://{}{}", base.scheme, base.host, location);
    }
    format!("{}://{}/{}", base.scheme, base.host, location)
}

fn title_case_method(m: &str) -> String {
    let mut c = m.chars();
    match c.next() {
        None => String::new(),
        Some(first) => first.to_uppercase().collect::<String>() + &c.as_str().to_lowercase(),
    }
}

pub fn snippet(raw: &[u8]) -> String {
    one_line(&String::from_utf8_lossy(raw), 200)
}

pub fn redact_request_target(raw: &str) -> String {
    let Ok(u) = parse_url(raw) else {
        return "(unparseable address)".to_string();
    };
    if u.host.is_empty() {
        return "(unparseable address)".to_string();
    }
    format!("{}://{}/…", u.scheme, u.host)
}

pub fn redact_url_error(uerr: &UrlError) -> String {
    let host = parse_url(&uerr.url).map(|u| u.host).unwrap_or_default();
    if !uerr.err.is_empty() {
        format!("{} {}: {}", uerr.op, host, uerr.err)
    } else {
        format!("{} {}: unknown error", uerr.op, host)
    }
}

pub fn redact_transport_error(err: &str) -> String {
    redact_urls_in_text(err)
}

pub fn redact_urls_in_text(s: &str) -> String {
    let mut b = String::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let rest = &s[i..];
        if rest.starts_with("http://") || rest.starts_with("https://") {
            let end = rest
                .find([' ', '\t', '\n', '"', '\''])
                .unwrap_or(rest.len());
            b.push_str(&redact_request_target(&rest[..end]));
            i += end;
            continue;
        }
        let ch = rest.chars().next().unwrap();
        b.push(ch);
        i += ch.len_utf8();
    }
    b
}
