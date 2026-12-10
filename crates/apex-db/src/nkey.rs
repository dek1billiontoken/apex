//! Normalized natural keys (nkey) for asset deduplication and hierarchy encoding.

use regex::Regex;
use std::net::IpAddr;
use std::sync::LazyLock;
use url::Url;

pub fn domain_key(fqdn: &str) -> String {
    fqdn.trim()
        .to_ascii_lowercase()
        .trim_end_matches('.')
        .to_string()
}

pub fn ip_key(ip: &str) -> String {
    ip.trim().to_string()
}

/// RootDomain returns the registrable domain (eTLD+1) for a host and whether the
/// host itself IS that apex.
pub fn root_domain(host: &str) -> (String, bool) {
    let h = domain_key(host);
    if h.is_empty() || h.parse::<IpAddr>().is_ok() {
        return (h, true);
    }
    match psl::domain_str(&h) {
        Some(etld1) if !etld1.is_empty() => (etld1.to_string(), h == etld1),
        _ => (h, true),
    }
}

pub fn port_key(ip_id: i64, proto: &str, port: i32) -> String {
    format!("{ip_id}|{}|{port}", proto.to_ascii_lowercase())
}

pub fn service_key(port_id: i64, svc_name: &str) -> String {
    format!("{port_id}|{}", svc_name.to_ascii_lowercase())
}

pub fn site_key(scheme: &str, host: &str, port: i32) -> String {
    format!(
        "{}|{}|{port}",
        scheme.to_ascii_lowercase(),
        host.to_ascii_lowercase()
    )
}

pub fn endpoint_key(site_id: i64, method: &str, url_template: &str) -> String {
    format!("{site_id}|{}|{url_template}", method.to_ascii_uppercase())
}

pub fn parameter_key(endpoint_id: i64, location: &str, name: &str) -> String {
    format!("{endpoint_id}|{}|{name}", location.to_ascii_lowercase())
}

pub fn normalize_param_name(name: &str) -> String {
    name.trim().to_ascii_lowercase()
}

pub fn tech_key(name: &str, version: &str) -> String {
    format!("{}|{version}", name.to_ascii_lowercase())
}

static RE_NUMERIC: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\d+$").unwrap());
static RE_UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
        .unwrap()
});
static RE_HEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{16,}$").unwrap());
static RE_LONG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]{24,}$").unwrap());

pub fn template_path(path: &str) -> String {
    if path.is_empty() {
        return "/".to_string();
    }
    path.split('/')
        .map(|s| {
            if s.is_empty() {
                ""
            } else if RE_NUMERIC.is_match(s) {
                "{id}"
            } else if RE_UUID.is_match(s) {
                "{uuid}"
            } else if RE_HEX.is_match(s) {
                "{hex}"
            } else if RE_LONG.is_match(s) {
                "{token}"
            } else {
                s
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

pub fn split_url(
    raw: &str,
    _method: &str,
) -> Result<(String, String, i32, String, Vec<String>), url::ParseError> {
    let u = Url::parse(raw)?;
    let scheme = u.scheme().to_ascii_lowercase();
    let host = u
        .host_str()
        .unwrap_or("")
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    let port = match u.port() {
        Some(p) => p as i32,
        None => match scheme.as_str() {
            "https" => 443,
            "http" => 80,
            _ => 0,
        },
    };
    let url_template = template_path(u.path());
    let mut params = Vec::new();
    for (k, _) in u.query_pairs() {
        params.push(k.into_owned());
    }
    Ok((scheme, host, port, url_template, params))
}

pub fn default_port(scheme: &str, p: &str) -> i32 {
    if !p.is_empty() {
        if let Ok(n) = p.parse::<i32>() {
            return n;
        }
    }
    match scheme {
        "https" | "wss" => 443,
        "http" | "ws" => 80,
        "ssh" => 22,
        "ftp" => 21,
        "mysql" => 3306,
        "postgres" | "postgresql" => 5432,
        "redis" => 6379,
        _ => 0,
    }
}
