use crate::db::target_key;
use crate::intercept::Interceptor;
use crate::target::normalize_target;
use ipnet::IpNet;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug, Clone, Default)]
pub struct Exemptions {
    pub derived: HashSet<String>,
    pub stored: HashSet<String>,
    pub digest: String,
}

pub fn validate_exemption_host(host: &str) -> Result<(), String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err("exemption host cannot be empty".to_string());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if voids_exemption_ip(ip) {
            return Err(format!("address {} cannot be exempt", ip));
        }
        return Ok(());
    }
    if let Ok(net) = trimmed.parse::<IpNet>() {
        if voids_exemption_ip(net.addr()) {
            return Err(format!("CIDR {} cannot be exempt", net));
        }
        return Ok(());
    }
    Ok(())
}

pub fn voids_exemption(ip_str: &str) -> bool {
    match ip_str.trim().parse::<IpAddr>() {
        Ok(ip) => voids_exemption_ip(ip),
        Err(_) => true,
    }
}

pub fn voids_exemption_ip(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

impl Interceptor {
    pub fn set_derived_exemptions(&self, f: Option<Arc<dyn Fn() -> Vec<String> + Send + Sync>>) {
        let mut g = self.inner.write().unwrap();
        g.derived_exempt = f;
    }

    pub(crate) async fn load_exemptions(&self) -> Result<Exemptions, String> {
        let (list, digest) = self.targets.exemptions().await?;
        let mut stored = HashSet::with_capacity(list.len());
        for e in list {
            stored.insert(target_key(&e.host, e.port));
        }
        let mut derived = HashSet::new();
        let derived_fn = {
            let g = self.inner.read().unwrap();
            g.derived_exempt.clone()
        };
        if let Some(f) = derived_fn {
            for raw in f() {
                if let Some(t) = normalize_target(&raw) {
                    derived.insert(target_key(&t.host, t.port));
                    if t.port != 0 {
                        derived.insert(target_key(&t.host, 0));
                    }
                }
            }
        }
        Ok(Exemptions {
            derived,
            stored,
            digest,
        })
    }
}
