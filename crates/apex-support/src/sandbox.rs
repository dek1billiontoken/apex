use crate::llm::Context;
use std::net::IpAddr;
use url::Url;

#[derive(Debug, Clone, Default)]
pub struct EgressPolicy {
    pub allowed_domains: Vec<String>,
    pub deny_private_ips: bool,
}

impl EgressPolicy {
    pub fn allows_domain(&self, host: &str) -> bool {
        if self.allowed_domains.is_empty() {
            return true;
        }
        let h = host.trim().to_ascii_lowercase();
        self.allowed_domains.iter().any(|d| {
            let dl = d.trim().to_ascii_lowercase();
            h == dl || h.ends_with(&format!(".{}", dl))
        })
    }

    pub fn check_url(&self, _ctx: &Context, raw_url: &str) -> Result<(), String> {
        let u = Url::parse(raw_url).map_err(|e| e.to_string())?;
        let host = u.host_str().ok_or_else(|| "missing host".to_string())?;
        if !self.allows_domain(host) {
            return Err(format!("sandbox egress denied: domain {:?} is not in the task scope", host));
        }
        Ok(())
    }

    pub async fn resolve_and_check(&self, _ctx: &Context, host: &str) -> Result<IpAddr, String> {
        if !self.allows_domain(host) {
            return Err(format!("sandbox egress denied: domain {:?}", host));
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            return Ok(ip);
        }
        let addrs = tokio::net::lookup_host((host, 0))
            .await
            .map_err(|e| e.to_string())?;
        addrs
            .map(|addr| addr.ip())
            .next()
            .ok_or_else(|| format!("no addresses resolved for {}", host))
    }
}

pub fn mode_required() -> bool {
    let val = std::env::var("APEX_SANDBOX_MODE")
        .or_else(|_| std::env::var("ARTEX_SANDBOX_MODE"))
        .unwrap_or_default();
    matches!(val.trim().to_ascii_lowercase().as_str(), "required" | "1" | "true")
}
