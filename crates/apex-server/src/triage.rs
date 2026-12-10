//! Port of artex/server/triage.go: advisory finding-dedup triage client wiring.
//!
//! The endpoint guard is a reduced form of Go's modelURLGuard (server_mgmt.go,
//! not in this agent's scope): http/https only; IP-literal and resolved hosts must
//! be public unless the exact host:port is in ARTEX_LLM_PRIVATE_ENDPOINTS, and even
//! then only loopback/private ranges (never link-local/metadata). Unlike Go there is
//! no dial-time re-check (reqwest has no dial Control hook), so DNS rebinding after
//! validation is not blocked.

use std::collections::HashSet;
use std::net::{IpAddr, ToSocketAddrs};

use apex_agent_exec::layer5::triage::{ApexSystemOneClient, TRIAGE_HTTP_TIMEOUT, set_triage_min_confidence};
use apex_db::DB;
use tracing::{info, warn};
use url::Url;

pub const SETTING_TRIAGE_PROFILE: &str = "triage_profile_id";
pub const SETTING_TRIAGE_MIN_CONFIDENCE: &str = "triage_min_confidence";
pub const LLM_PRIVATE_ENDPOINTS_ENV: &str = "ARTEX_LLM_PRIVATE_ENDPOINTS";

fn norm_host(h: &str) -> String {
    h.trim_matches(['[', ']']).trim_end_matches('.').to_lowercase()
}

fn join_host_port(h: &str, port: u16) -> String {
    if h.contains(':') { format!("[{h}]:{port}") } else { format!("{h}:{port}") }
}

/// parsePrivateModelEndpoints: comma-separated host:port entries.
pub fn parse_private_model_endpoints(raw: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for entry in raw.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        let Some((host, port)) = entry.rsplit_once(':') else { continue };
        let Ok(port) = port.parse::<u16>() else { continue };
        if port == 0 || host.is_empty() {
            continue;
        }
        out.insert(join_host_port(&norm_host(host), port));
    }
    out
}

fn is_metadata(ip: IpAddr) -> bool {
    matches!(ip.to_string().as_str(), "169.254.169.254" | "100.100.100.200" | "fd00:ec2::254")
}

/// Simplified isBlockedModelAddr.
pub fn is_blocked_model_addr(ip: IpAddr, allow_private: bool) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    let (loopback, private, nonpublic) = match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            let shared = o[0] == 100 && (o[1] & 0xc0) == 64;
            let private = a.is_private() || shared;
            (a.is_loopback(), private, a.is_loopback() || private || a.is_link_local() || a.is_unspecified()
                || a.is_multicast() || a.is_broadcast() || a.is_documentation() || o[0] == 0 || o[0] >= 240)
        }
        IpAddr::V6(a) => {
            let s = a.segments();
            let ula = (s[0] & 0xfe00) == 0xfc00;
            let ll = (s[0] & 0xffc0) == 0xfe80;
            (a.is_loopback(), ula, a.is_loopback() || ula || ll || a.is_unspecified() || a.is_multicast())
        }
    };
    if !nonpublic {
        return false;
    }
    if allow_private && !is_metadata(ip) && (loopback || private) {
        return false;
    }
    true
}

/// validateURL (reduced): Ok(()) when baseURL may be dialled.
pub fn validate_model_url(raw: &str, role: &str) -> Result<Url, String> {
    let u = Url::parse(raw.trim()).map_err(|_| format!("invalid {role} URL"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!("{role} URL must use http or https"));
    }
    let host = norm_host(u.host_str().unwrap_or(""));
    let port = u.port_or_known_default().ok_or_else(|| format!("invalid {role} URL"))?;
    if host.is_empty() {
        return Err(format!("invalid {role} URL host"));
    }
    let allow = parse_private_model_endpoints(&std::env::var(LLM_PRIVATE_ENDPOINTS_ENV).unwrap_or_default())
        .contains(&join_host_port(&host, port));
    let addrs: Vec<IpAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => (host.as_str(), port)
            .to_socket_addrs()
            .map_err(|_| format!("{role} URL host does not resolve"))?
            .map(|a| a.ip())
            .collect(),
    };
    if addrs.is_empty() || addrs.iter().any(|ip| is_blocked_model_addr(*ip, allow)) {
        return Err(format!("{role} URL host is not allowed"));
    }
    Ok(u)
}

/// triageHTTPClient: guarded client (no proxy, no redirects), None when refused.
pub fn triage_http_client(base_url: &str) -> Option<reqwest::Client> {
    if let Err(e) = validate_model_url(base_url, "triage") {
        warn!(err = %e, "[triage] base_url refused, dedup stays off");
        return None;
    }
    reqwest::Client::builder()
        .no_proxy()
        .timeout(TRIAGE_HTTP_TIMEOUT)
        .connect_timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()
}

/// triageProfileID: configured profile id, 0 when off or unreadable.
pub fn parse_triage_profile_id(raw: Option<&str>) -> i64 {
    match raw.map(|r| r.trim().parse::<i64>()) {
        Some(Ok(id)) if id >= 0 => id,
        _ => 0,
    }
}

/// Stored threshold for the settings API (0 = default).
pub fn parse_triage_min_confidence(raw: Option<&str>) -> f64 {
    raw.and_then(|r| r.trim().parse::<f64>().ok()).unwrap_or(0.0)
}

pub async fn triage_profile_id(pg: &DB) -> i64 {
    parse_triage_profile_id(pg.get_setting(SETTING_TRIAGE_PROFILE).await.ok().flatten().as_deref())
}

pub async fn triage_min_confidence(pg: &DB) -> f64 {
    parse_triage_min_confidence(pg.get_setting(SETTING_TRIAGE_MIN_CONFIDENCE).await.ok().flatten().as_deref())
}

/// applyTriageThreshold: push the stored threshold if it parses and is in [0,1].
pub async fn apply_triage_threshold(pg: &DB) {
    if let Ok(Some(raw)) = pg.get_setting(SETTING_TRIAGE_MIN_CONFIDENCE).await {
        if let Ok(v) = raw.trim().parse::<f64>() {
            if (0.0..=1.0).contains(&v) {
                set_triage_min_confidence(v);
            }
        }
    }
}

/// triageClient: fail-open; None when triage is off or the profile is unusable.
pub async fn triage_client(pg: &DB) -> Option<ApexSystemOneClient> {
    let id = triage_profile_id(pg).await;
    if id <= 0 {
        return None;
    }
    let p = pg.profile_by_id(id).await.ok().flatten()?;
    if p.base_url.trim().is_empty() || p.model.trim().is_empty() {
        return None;
    }
    triage_http_client(&p.base_url)?;
    info!(profile_id = id, "[triage] initialized triage client");
    Some(ApexSystemOneClient {
        base_url: p.base_url,
        api_key: p.api_key,
        model: p.model,
        timeout: Some(TRIAGE_HTTP_TIMEOUT),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triage_http_client_guard() {
        // SAFETY: test-local env mutation; this is the only test touching this var.
        unsafe { std::env::set_var(LLM_PRIVATE_ENDPOINTS_ENV, "") };
        assert!(triage_http_client("http://127.0.0.1:8099/v1").is_none());
        assert!(triage_http_client("http://169.254.169.254/latest").is_none());
        unsafe { std::env::set_var(LLM_PRIVATE_ENDPOINTS_ENV, "127.0.0.1:8099") };
        assert!(triage_http_client("http://127.0.0.1:8099/v1").is_some());
        unsafe { std::env::set_var(LLM_PRIVATE_ENDPOINTS_ENV, "169.254.169.254:80") };
        assert!(triage_http_client("http://169.254.169.254/latest").is_none());
        unsafe { std::env::remove_var(LLM_PRIVATE_ENDPOINTS_ENV) };
    }

    #[test]
    fn parse_settings() {
        assert_eq!(parse_triage_profile_id(Some(" 7 ")), 7);
        assert_eq!(parse_triage_profile_id(Some("-1")), 0);
        assert_eq!(parse_triage_profile_id(Some("x")), 0);
        assert_eq!(parse_triage_profile_id(None), 0);
        assert_eq!(parse_triage_min_confidence(Some("0.450")), 0.45);
        assert_eq!(parse_triage_min_confidence(Some("bad")), 0.0);
    }
}
