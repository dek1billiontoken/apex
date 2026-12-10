use std::io::BufRead;
use std::net::IpAddr;

use serde_json::Value;

use crate::core::{
    extract_url_host, go_quote, ApexAssetInputItem, FACT_SOURCE_THIRD_PARTY_INTEL,
    FACT_SOURCE_TOOL_OUTPUT,
};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApexBbotEvent {
    pub event_type: String,
    pub scope_distance: i32,
    pub host: String,
    pub url: String,
    pub port: i32,
    pub module: String,
    pub module_sequence: String,
    pub source: String,
    pub quoted: String,
}

#[derive(Debug, Clone, Default)]
pub struct ApexBbotIngest {
    pub in_scope: Vec<ApexBbotEvent>,
    pub intel: Vec<ApexBbotEvent>,
    pub skipped: usize,
}

pub fn is_valid_bbot_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'>' | b'-'))
}

pub fn bbot_token(s: &str) -> String {
    if is_valid_bbot_token(s) {
        s.to_string()
    } else {
        String::new()
    }
}

pub fn is_valid_bbot_host(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-'))
}

pub fn parse_bbot_jsonl<R: BufRead>(reader: R) -> anyhow::Result<ApexBbotIngest> {
    let mut out = ApexBbotIngest::default();
    for line_res in reader.lines() {
        let line = line_res?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Ok(v) = serde_json::from_str::<Value>(trimmed) else {
            out.skipped += 1;
            continue;
        };
        let Some(obj) = v.as_object() else {
            out.skipped += 1;
            continue;
        };
        let scope_dist = obj
            .get("scope_distance")
            .and_then(|x| x.as_i64())
            .map(|x| x as i32);
        let mut ev = bbot_typed(obj, scope_dist);
        if scope_dist == Some(0) {
            ev.source = FACT_SOURCE_TOOL_OUTPUT.to_string();
            out.in_scope.push(ev);
        } else {
            ev.source = FACT_SOURCE_THIRD_PARTY_INTEL.to_string();
            out.intel.push(ev);
        }
    }
    Ok(out)
}

fn bbot_typed(obj: &serde_json::Map<String, Value>, scope_dist: Option<i32>) -> ApexBbotEvent {
    let event_type = bbot_token(obj.get("type").and_then(|v| v.as_str()).unwrap_or(""));
    let module = bbot_token(obj.get("module").and_then(|v| v.as_str()).unwrap_or(""));
    let module_sequence = bbot_token(
        obj.get("module_sequence")
            .and_then(|v| v.as_str())
            .unwrap_or(""),
    );
    let quoted = bbot_quote(obj.get("data"), obj.get("data_json"));
    let raw_host = obj
        .get("host")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let host_clean = raw_host.trim_end_matches('.').to_string();
    let host = if host_clean.parse::<IpAddr>().is_ok() || is_valid_bbot_host(&host_clean) {
        host_clean
    } else {
        String::new()
    };

    let raw_port = obj.get("port").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
    let port = if (1..=65535).contains(&raw_port) {
        raw_port
    } else {
        0
    };

    let raw_url = obj
        .get("url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let url = sanitize_bbot_url(raw_url, &host);

    ApexBbotEvent {
        event_type,
        scope_distance: scope_dist.unwrap_or(-1),
        host,
        url,
        port,
        module,
        module_sequence,
        source: String::new(),
        quoted,
    }
}

fn sanitize_bbot_url(raw_url: &str, expected_host: &str) -> String {
    if expected_host.is_empty() || raw_url.is_empty() {
        return String::new();
    }
    let (scheme, rest) = if let Some(r) = raw_url.strip_prefix("http://") {
        ("http://", r)
    } else if let Some(r) = raw_url.strip_prefix("https://") {
        ("https://", r)
    } else {
        return String::new();
    };
    let Some(uhost) = extract_url_host(raw_url) else {
        return String::new();
    };
    if !uhost.eq_ignore_ascii_case(expected_host) {
        return String::new();
    }
    // Strip userinfo if present
    let (auth, tail) = match rest.find(['/', '?', '#']) {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let clean_auth = auth.rsplit('@').next().unwrap_or(auth);
    format!("{}{}{}", scheme, clean_auth, tail)
}

pub fn bbot_quote(data: Option<&Value>, data_json: Option<&Value>) -> String {
    let pick = match data {
        Some(v) if !v.is_null() => Some(v),
        _ => match data_json {
            Some(v) if !v.is_null() => Some(v),
            _ => None,
        },
    };
    let Some(val) = pick else {
        return String::new();
    };
    if let Some(s) = val.as_str() {
        return go_quote(s);
    }
    go_quote(&val.to_string())
}

impl ApexBbotIngest {
    pub fn asset_items(&self) -> Vec<ApexAssetInputItem> {
        let mut items = Vec::new();
        for ev in &self.in_scope {
            if ev.host.is_empty() {
                continue;
            }
            let is_ip = ev.host.parse::<IpAddr>().is_ok();
            match ev.event_type.as_str() {
                "DNS_NAME" if !is_ip => {
                    items.push(ApexAssetInputItem {
                        item_type: "subdomain".to_string(),
                        domain: ev.host.clone(),
                        ..Default::default()
                    });
                }
                "IP_ADDRESS" if is_ip => {
                    items.push(ApexAssetInputItem {
                        item_type: "ip".to_string(),
                        ip: ev.host.clone(),
                        ..Default::default()
                    });
                }
                "OPEN_TCP_PORT" if ev.port > 0 => {
                    let mut item = ApexAssetInputItem {
                        item_type: "service".to_string(),
                        port: ev.port,
                        ..Default::default()
                    };
                    if is_ip {
                        item.ip = ev.host.clone();
                    } else {
                        item.domain = ev.host.clone();
                    }
                    items.push(item);
                }
                "URL" if !ev.url.is_empty() => {
                    items.push(ApexAssetInputItem {
                        item_type: "service".to_string(),
                        url: ev.url.clone(),
                        ..Default::default()
                    });
                }
                _ => {}
            }
        }
        items
    }
}
