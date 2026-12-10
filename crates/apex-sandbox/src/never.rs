use std::net::{Ipv4Addr, Ipv6Addr};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};

use crate::kube::DEFAULT_PROXY_DENIED_CIDRS;

/// CIDRs never reachable through a task's proxy, whatever its scope, in both backends.
pub const NEVER_CIDRS: &[&str] = &[
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "168.63.129.16/32",
    "100.100.100.200/32",
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "fe80::/10",
    "fd00:ec2::254/128",
    "fd20:ce::254/128",
];

/// NAT64 well-known prefix (RFC 6052): 64:ff9b::/96.
pub fn nat64_wkp() -> Ipv6Net {
    Ipv6Net::new(Ipv6Addr::new(0x0064, 0xff9b, 0, 0, 0, 0, 0, 0), 96).unwrap()
}

/// Returns the NAT64 form of the IPv4 prefix `p`: its address in the low 32 bits
/// of `64:ff9b::/96`, and a prefix length 96 bits longer.
pub fn nat64_prefix(p: Ipv4Net) -> IpNet {
    let p = p.trunc();
    let v4 = p.addr().octets();
    let segs = [
        0x0064u16,
        0xff9b,
        0,
        0,
        0,
        0,
        u16::from_be_bytes([v4[0], v4[1]]),
        u16::from_be_bytes([v4[2], v4[3]]),
    ];
    let v6 = Ipv6Addr::from(segs);
    IpNet::V6(Ipv6Net::new(v6, 96 + p.prefix_len()).unwrap())
}

pub fn must_parse_prefixes(raw: &[&str]) -> Vec<IpNet> {
    raw.iter()
        .map(|s| s.parse::<IpNet>().expect("valid CIDR").trunc())
        .collect()
}

pub fn prefix_contains_prefix(outer: IpNet, inner: IpNet) -> bool {
    outer.prefix_len() <= inner.prefix_len() && outer.contains(&inner.addr())
}

/// Returns `(never, denied)`:
/// `denied` is the IPv4 ranges the proxy cannot reach without a scope.
/// `never` is `never` with the NAT64 form of each denied range appended.
pub fn with_nat64_never(
    mut never: Vec<IpNet>,
    extra_denied: &[IpNet],
) -> (Vec<IpNet>, Vec<IpNet>) {
    let mut denied = must_parse_prefixes(DEFAULT_PROXY_DENIED_CIDRS);
    for p in never.iter().copied().chain(extra_denied.iter().copied()) {
        if let IpNet::V4(_) = p {
            if !denied.iter().any(|&d| prefix_contains_prefix(d, p)) {
                denied.push(p.trunc());
            }
        }
    }
    for &p in &denied {
        if let IpNet::V4(v4) = p {
            never.push(nat64_prefix(v4));
        }
    }
    (never, denied)
}

/// Comma-joined form of `ps` for `APEX_NEVER_CIDRS`.
pub fn join_prefixes(ps: &[IpNet]) -> String {
    ps.iter()
        .map(|p| p.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

pub fn unmap_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                std::net::IpAddr::V4(v4)
            } else {
                std::net::IpAddr::V6(v6)
            }
        }
        v4 => v4,
    }
}

pub fn is_v4_in_v6(ip: std::net::IpAddr) -> bool {
    matches!(ip, std::net::IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some())
}

pub fn nat64_embedded_v4(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let wkp = nat64_wkp();
    if wkp.contains(&v6) {
        let o = v6.octets();
        Some(Ipv4Addr::new(o[12], o[13], o[14], o[15]))
    } else {
        None
    }
}
