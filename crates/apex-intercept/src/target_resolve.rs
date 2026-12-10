use crate::context::InterceptContext;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct ResolveAnswer {
    pub ips: Vec<String>,
    pub at: DateTime<Utc>,
}

#[async_trait]
pub trait HostResolver: Send + Sync {
    fn name(&self) -> &str;
    async fn lookup_ip(&self, ctx: &InterceptContext, host: &str) -> Result<Vec<IpAddr>, String>;
}

pub struct SystemResolver;

#[async_trait]
impl HostResolver for SystemResolver {
    fn name(&self) -> &str {
        "system"
    }

    async fn lookup_ip(&self, _ctx: &InterceptContext, host: &str) -> Result<Vec<IpAddr>, String> {
        let addr_str = format!("{}:0", host);
        let addrs: Vec<IpAddr> = tokio::net::lookup_host(&addr_str)
            .await
            .map_err(|e| e.to_string())?
            .map(|sa| match sa.ip() {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
                v4 => v4,
            })
            .collect();
        if addrs.is_empty() {
            return Err(format!("no addresses found for {}", host));
        }
        Ok(addrs)
    }
}

struct CacheEntry {
    answer: ResolveAnswer,
    expires_at: Instant,
}

pub struct ResolveCache {
    resolver: Arc<dyn HostResolver>,
    ttl: Duration,
    cache: Mutex<HashMap<String, CacheEntry>>,
}

impl ResolveCache {
    pub fn new(resolver: Arc<dyn HostResolver>) -> Self {
        Self {
            resolver,
            ttl: Duration::from_secs(30),
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn name(&self) -> &str {
        self.resolver.name()
    }

    pub async fn lookup(
        &self,
        ctx: &InterceptContext,
        host: &str,
        fresh: bool,
    ) -> Result<ResolveAnswer, String> {
        if !fresh {
            let g = self.cache.lock().unwrap();
            if let Some(entry) = g.get(host) {
                if Instant::now() < entry.expires_at {
                    return Ok(entry.answer.clone());
                }
            }
        }
        let addrs = self.resolver.lookup_ip(ctx, host).await?;
        let mut ips: Vec<String> = addrs.into_iter().map(|ip| ip.to_string()).collect();
        ips.sort();
        ips.dedup();
        let ans = ResolveAnswer {
            ips,
            at: Utc::now(),
        };
        let mut g = self.cache.lock().unwrap();
        g.insert(
            host.to_string(),
            CacheEntry {
                answer: ans.clone(),
                expires_at: Instant::now() + self.ttl,
            },
        );
        Ok(ans)
    }
}

pub fn subset(a: &[String], b: &[String]) -> bool {
    if a.is_empty() {
        return false;
    }
    a.iter().all(|x| b.iter().any(|y| y == x))
}
