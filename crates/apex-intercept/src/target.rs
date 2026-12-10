use idna;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr};
use url::Url;

pub const TARGET_DOMAIN: &str = "domain";
pub const TARGET_IP: &str = "ip";
pub const TARGET_CIDR: &str = "cidr";

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Target {
    pub kind: String,
    pub host: String,
    pub port: i32,
}

impl std::fmt::Display for Target {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.port > 0 {
            if self.host.contains(':') && !self.host.starts_with('[') && self.kind == TARGET_IP {
                write!(f, "[{}]:{}", self.host, self.port)
            } else {
                write!(f, "{}:{}", self.host, self.port)
            }
        } else {
            write!(f, "{}", self.host)
        }
    }
}

pub fn normalize_target(raw: &str) -> Option<Target> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }

    if let Some(scheme_idx) = s.find("://") {
        if scheme_idx > 0 && s[..scheme_idx].chars().all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c)) {
            if let Ok(u) = Url::parse(s) {
                let host = u.host_str()?;
                let port = u.port().map(|p| p as i32).unwrap_or(0);
                let (kind, norm_host) = normalize_host(host, true)?;
                return Some(Target {
                    kind,
                    host: norm_host,
                    port,
                });
            }
        }
    }

    if s.contains('/') {
        if let Ok(net) = s.parse::<IpNet>() {
            let masked = net.trunc();
            return Some(Target {
                kind: TARGET_CIDR.to_string(),
                host: masked.to_string(),
                port: 0,
            });
        }
    }

    // [IPv6] or [IPv6]:port
    if s.starts_with('[') {
        if let Some(close) = s.find(']') {
            let inner = &s[1..close];
            let rest = &s[close + 1..];
            let port = if let Some(p_str) = rest.strip_prefix(':') {
                p_str.parse::<u16>().ok().filter(|&p| p > 0)? as i32
            } else if rest.is_empty() {
                0
            } else {
                return None;
            };
            let (kind, norm_host) = normalize_host(inner, false)?;
            return Some(Target {
                kind,
                host: norm_host,
                port,
            });
        }
    }

    // Check bare IP first (including IPv6)
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(Target {
            kind: TARGET_IP.to_string(),
            host: unmap_ip(ip).to_string(),
            port: 0,
        });
    }

    // host:port (single colon)
    if let Some(colon) = s.rfind(':') {
        let host_part = &s[..colon];
        let port_part = &s[colon + 1..];
        if !host_part.contains(':') {
            if let Ok(p) = port_part.parse::<u16>() {
                if p > 0 {
                    let (kind, norm_host) = normalize_host(host_part, true)?;
                    return Some(Target {
                        kind,
                        host: norm_host,
                        port: p as i32,
                    });
                }
            }
            return None;
        }
    }

    let (kind, norm_host) = normalize_host(s, true)?;
    Some(Target {
        kind,
        host: norm_host,
        port: 0,
    })
}

pub fn normalize_host(raw: &str, allow_ipv4_forms: bool) -> Option<(String, String)> {
    let mut h = raw.trim().trim_matches(|c| c == '[' || c == ']');
    if let Some(zone) = h.find('%') {
        // Strip IPv6 zone only if prefix parses as IPv6
        if h[..zone].parse::<IpAddr>().is_ok() {
            h = &h[..zone];
        }
    }
    if h.is_empty() {
        return None;
    }
    if let Ok(ip) = h.parse::<IpAddr>() {
        return Some((TARGET_IP.to_string(), unmap_ip(ip).to_string()));
    }
    if allow_ipv4_forms {
        if let Some(ip4) = parse_inet_aton(h) {
            return Some((TARGET_IP.to_string(), ip4.to_string()));
        }
    }
    let clean = h.trim_end_matches('.');
    if clean.is_empty() || clean.contains('/') || clean.contains(':') || clean.contains(char::is_whitespace) {
        return None;
    }
    let ascii = idna::domain_to_ascii(&clean.to_ascii_lowercase()).ok()?;
    let ascii = ascii.trim_end_matches('.').to_string();
    if ascii.is_empty() {
        return None;
    }
    if let Ok(ip) = ascii.parse::<IpAddr>() {
        return Some((TARGET_IP.to_string(), unmap_ip(ip).to_string()));
    }
    Some((TARGET_DOMAIN.to_string(), ascii))
}

pub fn valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let mut has_alpha = false;
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
        for b in label.bytes() {
            if b.is_ascii_alphabetic() {
                has_alpha = true;
            } else if !b.is_ascii_digit() && b != b'-' && b != b'_' {
                return false;
            }
        }
    }
    has_alpha
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn parse_inet_aton(s: &str) -> Option<Ipv4Addr> {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.is_empty() || parts.len() > 4 {
        return None;
    }
    let mut vals = Vec::with_capacity(parts.len());
    for p in &parts {
        if p.is_empty() {
            return None;
        }
        let v = if let Some(hex) = p.strip_prefix("0x").or_else(|| p.strip_prefix("0X")) {
            if hex.is_empty() {
                return None;
            }
            u64::from_str_radix(hex, 16).ok()?
        } else if p.starts_with('0') && p.len() > 1 {
            u64::from_str_radix(&p[1..], 8).ok()?
        } else {
            p.parse::<u64>().ok()?
        };
        vals.push(v);
    }
    match vals.len() {
        1 => {
            if vals[0] > u32::MAX as u64 {
                return None;
            }
            Some(Ipv4Addr::from(vals[0] as u32))
        }
        2 => {
            if vals[0] > 0xff || vals[1] > 0x00ff_ffff {
                return None;
            }
            Some(Ipv4Addr::from(((vals[0] as u32) << 24) | (vals[1] as u32)))
        }
        3 => {
            if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
                return None;
            }
            Some(Ipv4Addr::from(
                ((vals[0] as u32) << 24) | ((vals[1] as u32) << 16) | (vals[2] as u32),
            ))
        }
        4 => {
            if vals.iter().any(|&v| v > 0xff) {
                return None;
            }
            Some(Ipv4Addr::new(
                vals[0] as u8,
                vals[1] as u8,
                vals[2] as u8,
                vals[3] as u8,
            ))
        }
        _ => None,
    }
}
