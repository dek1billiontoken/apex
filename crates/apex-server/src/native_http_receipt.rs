//! Port of artex/server/native_http_receipt.go.
//!
//! Go wraps `http.Transport`; reqwest exposes no per-send hook, so the port
//! keeps the observation logic as pure functions over the request/redirect
//! chain. A caller records a receipt once per native send (including egress
//! retries); cached or coalesced responses must not be fed in.

use apex_config::task_user_agents::same_assessment_origin;
use chrono::{DateTime, Utc};
use http::{HeaderMap, Method, StatusCode};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;
use url::Url;

/// The native client's observation. An intermediary may have issued or
/// rewritten the response header; only an independent receiver log can
/// corroborate the ID at that receiver.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct NativeHttpReceipt {
    pub request_id_sha256: String,
    pub method: String,
    pub origin: String,
    pub target_sha256: String,
    pub observed_at: DateTime<Utc>,
}

pub fn receipt_digest(value: &str) -> String {
    hex::encode(Sha256::digest(value.as_bytes()))
}

static PUBLIC_RESPONSE_ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._:+/=-]{0,127}$").unwrap());
static PRIVATE_RESPONSE_ID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(authorization|proxy-authorization|cookie|set-cookie|bearer|basic|(x[-_])?api[-_]?key|(access|refresh|id|session)[-_]?token|token|password|secret|session)[:=]").unwrap()
});

/// One request of a redirect chain, newest first (Go walks
/// `req.Response.Request`).
#[derive(Debug, Clone)]
pub struct RequestHop {
    pub url: Url,
    pub headers: HeaderMap,
}

/// Returns the response's X-Request-ID when it is a public, unambiguous,
/// server-issued value seen on a same-origin chain; empty otherwise.
/// `chain[0]` is the final request.
pub fn native_response_id(
    method: &Method,
    chain: &[RequestHop],
    status: StatusCode,
    resp_headers: &HeaderMap,
    origin: &Url,
) -> String {
    let Some(req) = chain.first() else {
        return String::new();
    };
    if method == Method::CONNECT
        || req.headers.get("Upgrade").is_some_and(|v| !v.is_empty())
        || status == StatusCode::SWITCHING_PROTOCOLS
    {
        return String::new();
    }
    for key in ["Age", "Cache-Status", "X-Cache", "X-Cache-Hits", "X-Cache-Status", "CF-Cache-Status", "X-Proxy-Cache"] {
        if resp_headers.get_all(key).iter().next().is_some() {
            return String::new();
        }
    }
    let values: Vec<_> = resp_headers.get_all("X-Request-ID").iter().collect();
    if values.len() != 1 {
        return String::new();
    }
    let Ok(id) = values[0].to_str() else {
        return String::new();
    };
    if !PUBLIC_RESPONSE_ID.is_match(id)
        || PRIVATE_RESPONSE_ID.is_match(id)
        || id.contains("://")
        || id.contains("...")
    {
        return String::new();
    }
    if matches!(
        id.to_ascii_lowercase().as_str(),
        "unknown" | "null" | "n/a" | "missing" | "unavailable" | "redacted" | "truncated" | "masked"
    ) {
        return String::new();
    }
    for hop in chain {
        if !hop.url.username().is_empty()
            || hop.url.password().is_some()
            || !same_assessment_origin(origin, &hop.url)
            || hop.headers.get_all("X-Request-ID").iter().next().is_some()
        {
            return String::new();
        }
    }
    id.to_string()
}

/// Request target as Go's `URL.RequestURI()`.
fn request_uri(u: &Url) -> String {
    let mut s = u.path().to_string();
    if s.is_empty() {
        s.push('/');
    }
    if let Some(q) = u.query() {
        s.push('?');
        s.push_str(q);
    }
    s
}

/// Per tool invocation observer: call `observe` after every native send.
#[derive(Debug, Default)]
pub struct NativeHttpObserver {
    pub origin: Option<Url>,
    pub receipts: Vec<NativeHttpReceipt>,
}

impl NativeHttpObserver {
    pub fn new(origin: Url) -> Self {
        Self { origin: Some(origin), receipts: Vec::new() }
    }

    pub fn observe(&mut self, method: &Method, chain: &[RequestHop], status: StatusCode, resp_headers: &HeaderMap) {
        let Some(origin) = &self.origin else { return };
        let code = status.as_u16();
        if (300..400).contains(&code) {
            return;
        }
        let id = native_response_id(method, chain, status, resp_headers, origin);
        if id.is_empty() {
            return;
        }
        let u = &chain[0].url;
        let host = match u.port() {
            Some(p) => format!("{}:{p}", u.host_str().unwrap_or("")),
            None => u.host_str().unwrap_or("").to_string(),
        };
        self.receipts.push(NativeHttpReceipt {
            request_id_sha256: receipt_digest(&id),
            method: method.as_str().to_string(),
            origin: format!("{}://{}", u.scheme(), host),
            target_sha256: receipt_digest(&request_uri(u)),
            observed_at: Utc::now(),
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hop(u: &str) -> RequestHop {
        RequestHop { url: Url::parse(u).unwrap(), headers: HeaderMap::new() }
    }
    fn resp(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, v.parse().unwrap());
        }
        h
    }
    const O: &str = "http://127.0.0.1:8000";

    fn id(chain: &[RequestHop], h: &HeaderMap) -> String {
        native_response_id(&Method::GET, chain, StatusCode::OK, h, &Url::parse(O).unwrap())
    }

    #[test]
    fn ambiguous_responses() {
        let c = [hop("http://127.0.0.1:8000/ok")];
        assert_eq!(id(&c, &resp(&[("X-Request-ID", "edge-7")])), "edge-7");
        assert_eq!(id(&c, &resp(&[("X-Request-ID", "edge-1"), ("X-Request-ID", "edge-2")])), "");
        assert_eq!(id(&c, &resp(&[])), "");
        assert_eq!(id(&c, &resp(&[("X-Request-ID", "redacted")])), "");
        assert_eq!(id(&c, &resp(&[("X-Request-ID", "session=credential")])), "");
        assert_eq!(id(&c, &resp(&[("X-Request-ID", "edge-7"), ("Cache-Status", "x; hit")])), "");
        assert_eq!(id(&c, &resp(&[("X-Request-ID", "edge-7"), ("Age", "10")])), "");
        // caller-supplied ID echoed back
        let mut echo = hop("http://127.0.0.1:8000/echo");
        echo.headers.insert("X-Request-ID", "caller-value".parse().unwrap());
        assert_eq!(id(&[echo], &resp(&[("X-Request-ID", "caller-value")])), "");
        // cross-origin hop earlier in the chain
        let foreign = [hop("http://127.0.0.1:8000/ok"), hop("http://127.0.0.1:9000/return"), hop("http://127.0.0.1:8000/to-foreign")];
        assert_eq!(id(&foreign, &resp(&[("X-Request-ID", "edge-7")])), "");
        // same-origin redirect is fine
        let same = [hop("http://127.0.0.1:8000/ok"), hop("http://127.0.0.1:8000/same-origin")];
        assert_eq!(id(&same, &resp(&[("X-Request-ID", "edge-7")])), "edge-7");
        // credentials in URL
        assert_eq!(id(&[hop("http://test:fixture@127.0.0.1:8000/ok")], &resp(&[("X-Request-ID", "edge-7")])), "");
    }

    #[test]
    fn observer_records_digests_only() {
        let mut o = NativeHttpObserver::new(Url::parse(O).unwrap());
        let c = [hop("http://127.0.0.1:8000/one%2Ftwo?q=sensitive")];
        o.observe(&Method::GET, &c, StatusCode::NO_CONTENT, &resp(&[("X-Request-ID", "edge-2")]));
        o.observe(&Method::GET, &c, StatusCode::FOUND, &resp(&[("X-Request-ID", "edge-3")]));
        assert_eq!(o.receipts.len(), 1);
        let r = &o.receipts[0];
        assert_eq!(r.request_id_sha256, receipt_digest("edge-2"));
        assert_eq!(r.target_sha256, receipt_digest("/one%2Ftwo?q=sensitive"));
        assert_eq!(r.origin, O);
        let js = serde_json::to_string(r).unwrap();
        assert!(!js.contains("edge-2") && !js.contains("sensitive"));
    }
}
