use crate::error::{DbError, Result};
use crate::nkey::domain_key;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use url::Url;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedScope {
    pub kind: String,
    pub domain: String,
    pub net: String,
    pub value: String,
    pub raw: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeInput {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    pub value: String,
}

pub fn normalize_icp(value: &str) -> String {
    value
        .trim()
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase()
}

pub fn normalize_keyword(value: &str) -> String {
    value
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_lowercase()
}

fn looks_like_ip_address(value: &str) -> bool {
    let value = value.trim();
    if value.contains("://") || value.chars().any(|c| c.is_whitespace()) {
        return false;
    }
    if value.matches(':').count() >= 2 {
        let parts: Vec<&str> = value.split(':').collect();
        let mut valid_segments = 0;
        for part in parts {
            if part.is_empty() {
                if valid_segments > 0 || value.starts_with("::") {
                    return true;
                }
                continue;
            }
            if part.len() > 4 || !part.chars().all(|c| c.is_ascii_hexdigit()) {
                return false;
            }
            valid_segments += 1;
            if valid_segments >= 2 {
                return true;
            }
        }
        return false;
    }
    if !value.contains('.') {
        return false;
    }
    value.chars().all(|c| c == '.' || c.is_ascii_digit())
}

pub fn parse_scope_input(input: &ScopeInput) -> Result<ParsedScope> {
    let kind = input.kind.trim().to_ascii_lowercase();
    let raw = input.value.trim().to_string();
    if kind.is_empty() {
        return parse_auto_scope_line(&raw);
    }
    match kind.as_str() {
        "domain" | "ip" | "cidr" => {
            let rule = parse_scope_line(&raw)?;
            if rule.kind != kind {
                return Err(DbError::InvalidArgument(format!(
                    "{raw:?} is not a valid {kind} scope"
                )));
            }
            Ok(rule)
        }
        "icp" => {
            let value = normalize_icp(&raw);
            if value.is_empty() {
                return Err(DbError::InvalidArgument("ICP must not be empty".into()));
            }
            Ok(ParsedScope {
                kind,
                value,
                raw,
                ..Default::default()
            })
        }
        "keyword" => {
            let value = normalize_keyword(&raw);
            if value.is_empty() {
                return Err(DbError::InvalidArgument(
                    "company keyword must not be empty".into(),
                ));
            }
            Ok(ParsedScope {
                kind,
                value,
                raw,
                ..Default::default()
            })
        }
        _ => Err(DbError::InvalidArgument(format!(
            "unsupported scope kind: {kind}"
        ))),
    }
}

pub fn parse_auto_scope_line(line: &str) -> Result<ParsedScope> {
    let raw = line.trim();
    if raw.is_empty() {
        return Err(DbError::InvalidArgument("empty line".into()));
    }
    if raw.parse::<IpNet>().is_ok() || raw.parse::<IpAddr>().is_ok() {
        return parse_scope_line(raw);
    }
    if let Some(slash) = raw.rfind('/') {
        if slash > 0 {
            let address = raw[..slash].trim();
            if address.parse::<IpAddr>().is_ok() || looks_like_ip_address(address) {
                return Err(DbError::InvalidArgument(format!("invalid CIDR: {raw}")));
            }
        }
    }
    if looks_like_ip_address(raw) {
        return Err(DbError::InvalidArgument(format!("invalid IP: {raw}")));
    }
    let looks_like_domain =
        raw.contains("://") || (raw.contains('.') && !raw.chars().any(|c| c.is_whitespace()));
    if looks_like_domain {
        return parse_scope_line(raw);
    }
    let lower = raw.to_lowercase();
    if !raw.contains('.')
        && !raw.contains('\u{ff0e}')
        && !raw.contains('\u{3002}')
        && (lower.contains("icp") || lower.contains("filing"))
    {
        return parse_scope_input(&ScopeInput {
            kind: "icp".into(),
            value: raw.into(),
        });
    }
    parse_scope_input(&ScopeInput {
        kind: "keyword".into(),
        value: raw.into(),
    })
}

fn scope_hostname(raw: &str) -> Result<(String, bool)> {
    let mut candidate = raw.trim().to_string();
    if candidate.is_empty() {
        return Err(DbError::InvalidArgument("hostname is empty".into()));
    }
    if candidate.starts_with("//") {
        candidate = format!("http:{candidate}");
    } else if !candidate.contains("://") {
        candidate = format!("http://{candidate}");
    }
    let parsed = Url::parse(&candidate)
        .map_err(|e| DbError::InvalidArgument(format!("invalid url: {e}")))?;
    let host_raw = parsed
        .host_str()
        .ok_or_else(|| DbError::InvalidArgument("missing hostname".into()))?;
    let host_trimmed = host_raw
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim()
        .trim_end_matches('.');
    let (host, wildcard) = match host_trimmed.strip_prefix("*.") {
        Some(rest) => (rest, true),
        None => (host_trimmed, false),
    };
    if host.is_empty() {
        return Err(DbError::InvalidArgument("hostname is empty".into()));
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        if wildcard {
            return Err(DbError::InvalidArgument(
                "a wildcard needs a domain, not an IP".into(),
            ));
        }
        return Ok((ip.to_string(), false));
    }
    let ascii = idna::domain_to_ascii(host)
        .map_err(|e| DbError::InvalidArgument(format!("idna error: {e}")))?
        .to_ascii_lowercase();
    if ascii.len() > 253 {
        return Err(DbError::InvalidArgument(
            "domain exceeds 253 characters".into(),
        ));
    }
    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() < 2 {
        return Err(DbError::InvalidArgument(
            "domain needs at least two labels".into(),
        ));
    }
    for label in labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err(DbError::InvalidArgument("invalid domain label".into()));
        }
    }
    Ok((ascii, wildcard))
}

pub fn parse_scope_line(line: &str) -> Result<ParsedScope> {
    let raw = line.trim().to_string();
    if raw.is_empty() {
        return Err(DbError::InvalidArgument("empty line".into()));
    }
    if let Ok(ipnet) = raw.parse::<IpNet>() {
        let prefix = ipnet.prefix_len();
        match ipnet {
            IpNet::V4(_) if prefix < 16 => {
                return Err(DbError::InvalidArgument(format!(
                    "network too broad (IPv4 requires >= /16): {raw}"
                )));
            }
            IpNet::V6(_) if prefix < 32 => {
                return Err(DbError::InvalidArgument(format!(
                    "network too broad (IPv6 requires >= /32): {raw}"
                )));
            }
            _ => {}
        }
        return Ok(ParsedScope {
            kind: "cidr".into(),
            net: ipnet.trunc().to_string(),
            raw,
            ..Default::default()
        });
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        let net = match ip {
            IpAddr::V4(_) => format!("{ip}/32"),
            IpAddr::V6(_) => format!("{ip}/128"),
        };
        return Ok(ParsedScope {
            kind: "ip".into(),
            net,
            raw,
            ..Default::default()
        });
    }
    let (host, wildcard) = scope_hostname(&raw).map_err(|_| {
        DbError::InvalidArgument(format!("not recognizable as a valid domain/IP/CIDR: {raw}"))
    })?;
    if wildcard {
        let root = psl::domain_str(&host);
        if root != Some(host.as_str()) {
            return Err(DbError::InvalidArgument(format!(
                "a wildcard is only supported on a registrable domain such as *.example.com: {raw}"
            )));
        }
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        let net = match ip {
            IpAddr::V4(_) => format!("{ip}/32"),
            IpAddr::V6(_) => format!("{ip}/128"),
        };
        return Ok(ParsedScope {
            kind: "ip".into(),
            net,
            raw,
            ..Default::default()
        });
    }
    if looks_like_ip_address(&host) {
        return Err(DbError::InvalidArgument(format!("invalid IP: {raw}")));
    }
    if raw.contains('-') && raw.matches('.').count() >= 6 {
        return Err(DbError::InvalidArgument(format!(
            "express IP ranges as CIDR (e.g. 1.2.3.0/24): {raw}"
        )));
    }
    let d = domain_key(&host);
    if let Some(suf) = psl::suffix_str(&d) {
        if suf == d {
            return Err(DbError::InvalidArgument(format!(
                "a bare TLD cannot be used as a scope: {raw}"
            )));
        }
    }
    Ok(ParsedScope {
        kind: "domain".into(),
        domain: d,
        raw,
        ..Default::default()
    })
}
