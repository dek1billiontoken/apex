use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use thiserror::Error;

/// Remote MCP endpoints are configured by the operator, and persistence tools
/// that change them need operator approval. This guard is not a privilege
/// boundary: it is the same defence-in-depth default that notify/ uses for
/// webhook delivery, so a configured URL cannot silently reach loopback,
/// link-local or the cloud metadata endpoint. A local MCP server is a legitimate
/// setup, hence the explicit opt-out rather than a hardcoded allowance. The
/// opt-out covers loopback only: metadata and link-local addresses stay refused.
pub const ALLOW_LOCAL_TARGETS_ENV: &str = "ARTEX_MCP_ALLOW_LOCAL";

#[derive(Debug, Error)]
#[error("{0}")]
pub struct SsrfError(pub String);

pub fn allow_local_targets() -> bool {
    match std::env::var(ALLOW_LOCAL_TARGETS_ENV) {
        Ok(v) => {
            let trimmed = v.trim();
            trimmed == "1" || trimmed.eq_ignore_ascii_case("true")
        }
        Err(_) => false,
    }
}

fn is_nat64_well_known(v6: Ipv6Addr) -> bool {
    // 64:ff9b::/96 -> first 96 bits (6 segments) are 0x0064, 0xff9b, 0, 0, 0, 0
    let s = v6.segments();
    s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0
}

fn is_nat64_local(v6: Ipv6Addr) -> bool {
    // 64:ff9b:1::/48 -> first 48 bits (3 segments) are 0x0064, 0xff9b, 0x0001
    let s = v6.segments();
    s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001
}

fn is_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4 == Ipv4Addr::new(100, 100, 100, 200) || v4 == Ipv4Addr::new(168, 63, 129, 16)
        }
        IpAddr::V6(v6) => {
            // fd00:ec2::254
            let target = Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254);
            v6 == target
        }
    }
}

fn is_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback()
            } else {
                v6.is_loopback()
            }
        }
    }
}

/// Checks whether an IP address is blocked from being dialed by default.
/// RFC1918 ranges are intentionally allowed: LAN MCP servers are a normal deployment,
/// while loopback, link-local (including 169.254.169.254), unspecified and multicast
/// are the sensitive addresses the default should refuse.
pub fn is_blocked_dial_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => {
            // IPv4-mapped IPv6 must be converted back or it bypasses the IPv4 checks.
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_blocked_dial_ip(IpAddr::V4(v4));
            }
            if is_nat64_well_known(v6) {
                let o = v6.octets();
                let embedded = Ipv4Addr::new(o[12], o[13], o[14], o[15]);
                return is_blocked_dial_ip(IpAddr::V4(embedded));
            }
            if is_nat64_local(v6) {
                return true;
            }
            if is_metadata_ip(IpAddr::V6(v6)) {
                return true;
            }
            v6.is_loopback()
                || v6.is_unicast_link_local()
                || v6.is_unspecified()
                || v6.is_multicast()
        }
        IpAddr::V4(v4) => {
            if is_metadata_ip(IpAddr::V4(v4)) {
                return true;
            }
            v4.is_loopback() || v4.is_link_local() || v4.is_unspecified() || v4.is_multicast()
        }
    }
}

/// Applies the guard to one dialled IP. `ARTEX_MCP_ALLOW_LOCAL` lets a local
/// MCP server through: it exempts loopback (127.0.0.0/8, ::1 and their
/// IPv4-mapped forms) and nothing else.
pub fn dial_allowed(ip: IpAddr, allow_local: bool) -> bool {
    if allow_local && is_loopback_ip(ip) {
        return true;
    }
    !is_blocked_dial_ip(ip)
}

/// Validates a target socket address against the SSRF dial guard.
pub fn block_internal_dial(addr: SocketAddr) -> Result<(), SsrfError> {
    let ip = addr.ip();
    if !dial_allowed(ip, allow_local_targets()) {
        return Err(SsrfError(format!(
            "mcp: refusing to dial loopback/link-local address {} (set {}=1 for a local MCP server)",
            ip, ALLOW_LOCAL_TARGETS_ENV
        )));
    }
    Ok(())
}

/// Validates a host string (literal IP or resolved via DNS) before dialing.
pub async fn resolve_and_check_host(host: &str, port: u16) -> Result<Vec<SocketAddr>, SsrfError> {
    let allow_local = allow_local_targets();
    if let Ok(ip) = host.parse::<IpAddr>() {
        let sa = SocketAddr::new(ip, port);
        if !dial_allowed(ip, allow_local) {
            return Err(SsrfError(format!(
                "mcp: refusing to dial loopback/link-local address {} (set {}=1 for a local MCP server)",
                ip, ALLOW_LOCAL_TARGETS_ENV
            )));
        }
        return Ok(vec![sa]);
    }
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| SsrfError(format!("cannot resolve mcp target host {host:?}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(SsrfError(format!("no addresses resolved for {host:?}")));
    }
    for sa in &addrs {
        if !dial_allowed(sa.ip(), allow_local) {
            return Err(SsrfError(format!(
                "mcp: refusing to dial loopback/link-local address {} (set {}=1 for a local MCP server)",
                sa.ip(), ALLOW_LOCAL_TARGETS_ENV
            )));
        }
    }
    Ok(addrs)
}

/// Reqwest DNS resolver that enforces the SSRF dial guard on all resolved IPs.
#[derive(Debug, Default)]
pub struct SsrfGuardResolver;

impl Resolve for SsrfGuardResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_string();
        Box::pin(async move {
            let allow_local = allow_local_targets();
            if let Ok(ip) = host.parse::<IpAddr>() {
                if !dial_allowed(ip, allow_local) {
                    return Err(Box::new(SsrfError(format!(
                        "mcp: refusing to dial loopback/link-local address {} (set {}=1 for a local MCP server)",
                        ip, ALLOW_LOCAL_TARGETS_ENV
                    ))) as Box<dyn std::error::Error + Send + Sync>);
                }
                let addrs: Addrs = Box::new(std::iter::once(SocketAddr::new(ip, 0)));
                return Ok(addrs);
            }
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await
                .map_err(|e| Box::new(SsrfError(format!("dns lookup failed for {host:?}: {e}")))
                    as Box<dyn std::error::Error + Send + Sync>)?
                .collect();
            for sa in &addrs {
                if !dial_allowed(sa.ip(), allow_local) {
                    return Err(Box::new(SsrfError(format!(
                        "mcp: refusing to dial loopback/link-local address {} (set {}=1 for a local MCP server)",
                        sa.ip(), ALLOW_LOCAL_TARGETS_ENV
                    ))) as Box<dyn std::error::Error + Send + Sync>);
                }
            }
            let iter: Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

pub fn new_ssrf_resolver() -> Arc<SsrfGuardResolver> {
    Arc::new(SsrfGuardResolver)
}
