use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::future::Future;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

use ipnet::{IpNet, Ipv6Net};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use url::Url;

use crate::never::{NEVER_CIDRS, must_parse_prefixes, nat64_embedded_v4, unmap_ip};

pub static DEFAULT_DENIED_PREFIXES: LazyLock<Vec<IpNet>> = LazyLock::new(|| {
    must_parse_prefixes(&[
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "100.100.100.200/32", // Alibaba Cloud metadata
        "127.0.0.0/8",
        "168.63.129.16/32", // Azure wireserver / metadata
        "169.254.0.0/16",   // AWS/GCP/Azure link-local & 169.254.169.254 metadata
        "172.16.0.0/12",
        "192.168.0.0/16",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "fd00:ec2::254/128", // AWS IPv6 IMDS
        "ff00::/8",
        "2001::/23",     // IETF Protocol Assignments
        "2001:db8::/32", // IPv6 documentation (RFC 3849)
        "3fff::/20",     // IPv6 documentation (RFC 9637)
        "2002::/16",     // 6to4
    ])
});

static IPV6_GLOBAL_UNICAST: LazyLock<Ipv6Net> =
    LazyLock::new(|| "2000::/3".parse().expect("valid 2000::/3"));

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressLogEntry {
    pub task_id: String,
    pub ts: String,
    pub host: String,
    pub port: u16,
    pub resolved_ip: String,
    pub protocol: String,
    pub decision: String,
    pub bytes: i64,
}

pub struct EgressLogger {
    inner: Mutex<EgressLoggerInner>,
    task_id: String,
}

struct EgressLoggerInner {
    stdout: Option<Box<dyn Write + Send>>,
    file: Option<File>,
}

impl EgressLogger {
    pub fn new(
        task_id: impl Into<String>,
        log_path: &str,
        stdout: Option<Box<dyn Write + Send>>,
    ) -> Arc<Self> {
        let task_id = task_id.into();
        let file = if !log_path.trim().is_empty() {
            if let Some(parent) = Path::new(log_path).parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            OpenOptions::new()
                .create(true)
                .append(true)
                .write(true)
                .open(log_path)
                .ok()
        } else {
            None
        };
        let stdout_box = stdout.or_else(|| Some(Box::new(std::io::stdout())));
        Arc::new(Self {
            inner: Mutex::new(EgressLoggerInner {
                stdout: stdout_box,
                file,
            }),
            task_id,
        })
    }

    pub fn close(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.file = None;
        }
    }

    pub fn log(&self, mut entry: EgressLogEntry) {
        if entry.task_id.is_empty() {
            entry.task_id = self.task_id.clone();
        }
        if entry.ts.is_empty() {
            entry.ts = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true);
        }
        let Ok(mut raw) = serde_json::to_vec(&entry) else {
            return;
        };
        raw.push(b'\n');
        if let Ok(mut g) = self.inner.lock() {
            if let Some(ref mut out) = g.stdout {
                let _ = out.write_all(&raw);
                let _ = out.flush();
            }
            if let Some(ref mut f) = g.file {
                let _ = f.write_all(&raw);
                let _ = f.flush();
            }
        }
    }
}

const EGRESS_SCOPE_HINT: &str = " (approve target in Task Scope; target-gate approval only clears the tool gate and does not widen worker egress)";

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
pub type ResolverFn =
    Arc<dyn Fn(&str) -> BoxFuture<'static, Result<Vec<IpAddr>, String>> + Send + Sync>;
pub type DialerFn =
    Arc<dyn Fn(SocketAddr) -> BoxFuture<'static, Result<TcpStream, String>> + Send + Sync>;
pub type ReloadFn =
    Arc<dyn Fn() -> BoxFuture<'static, Result<Arc<EgressPolicy>, String>> + Send + Sync>;

#[derive(Clone)]
pub struct EgressPolicy {
    pub task_id: String,
    pub domains: Vec<String>,
    pub cidrs: Vec<IpNet>,
    pub resolver: Option<ResolverFn>,
    pub dialer: Option<DialerFn>,
    pub logger: Option<Arc<EgressLogger>>,
    pub never: Vec<IpNet>,
    domain_set: HashSet<String>,
    pub reload: Option<ReloadFn>,
}

/// Checks the common runner hard denies without resolving a name.
pub fn is_never_allowed_ip(addr: IpAddr) -> bool {
    let addr = unmap_ip(addr);
    for prefix in NEVER_CIDRS {
        if let Ok(net) = prefix.parse::<IpNet>() {
            if net.contains(&addr) {
                return true;
            }
        }
    }
    if let IpAddr::V6(v6) = addr {
        if let Some(v4) = nat64_embedded_v4(v6) {
            return is_default_denied_addr(IpAddr::V4(v4));
        }
    }
    false
}

pub fn parse_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

pub fn is_default_denied_addr(addr: IpAddr) -> bool {
    let addr = unmap_ip(addr);
    match addr {
        IpAddr::V6(v6) => {
            if !IPV6_GLOBAL_UNICAST.contains(&v6) {
                return true;
            }
            for pfx in DEFAULT_DENIED_PREFIXES.iter() {
                if pfx.contains(&IpAddr::V6(v6)) {
                    return true;
                }
            }
            false
        }
        IpAddr::V4(v4) => {
            let b = v4.octets();
            match b[0] {
                0 | 10 | 127 => true,
                100 => (b[1] >= 64 && b[1] <= 127) || (b[1] == 100 && b[2] == 100 && b[3] == 200),
                168 => b[1] == 63 && b[2] == 129 && b[3] == 16,
                169 => b[1] == 254,
                172 => b[1] >= 16 && b[1] <= 31,
                192 => b[1] == 168,
                _ => b[0] >= 224,
            }
        }
    }
}

impl EgressPolicy {
    pub fn new(
        task_id: impl Into<String>,
        domains: &[String],
        cidrs: &[String],
        logger: Option<Arc<EgressLogger>>,
    ) -> Result<Self, String> {
        let mut norm_domains = Vec::with_capacity(domains.len());
        let mut domain_set = HashSet::with_capacity(domains.len());
        for d in domains {
            let mut s = d.trim().to_ascii_lowercase();
            s = s.strip_prefix("*.").unwrap_or(&s).to_string();
            s = s.strip_prefix('.').unwrap_or(&s).to_string();
            s = s.strip_suffix('.').unwrap_or(&s).to_string();
            if !s.is_empty() {
                domain_set.insert(s.clone());
                norm_domains.push(s);
            }
        }

        let mut parsed_cidrs = Vec::with_capacity(cidrs.len());
        for raw in cidrs {
            let raw = raw.trim();
            if raw.is_empty() {
                continue;
            }
            if raw.contains('/') {
                let pfx: IpNet = raw
                    .parse()
                    .map_err(|e| format!("invalid scope CIDR {raw:?}: {e}"))?;
                parsed_cidrs.push(pfx.trunc());
            } else {
                let addr: IpAddr = raw
                    .parse()
                    .map_err(|e| format!("invalid scope IP {raw:?}: {e}"))?;
                let addr = unmap_ip(addr);
                let len = match addr {
                    IpAddr::V4(_) => 32,
                    IpAddr::V6(_) => 128,
                };
                parsed_cidrs.push(IpNet::new(addr, len).unwrap());
            }
        }

        Ok(Self {
            task_id: task_id.into(),
            domains: norm_domains,
            cidrs: parsed_cidrs,
            resolver: None,
            dialer: None,
            logger,
            never: Vec::new(),
            domain_set,
            reload: None,
        })
    }

    pub fn host_in_scope(&self, host: &str) -> bool {
        if let Ok(addr) = host.parse::<IpAddr>() {
            return self.ip_in_scope_cidr(addr);
        }
        self.domain_allowed(host)
    }

    pub fn domain_allowed(&self, host: &str) -> bool {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return false;
        }
        let mut rem = h.as_str();
        loop {
            if self.domain_set.contains(rem) {
                return true;
            }
            match rem.find('.') {
                Some(dot) if dot + 1 < rem.len() => rem = &rem[dot + 1..],
                _ => break,
            }
        }
        for suffix in &self.domains {
            if h == *suffix
                || (h.len() > suffix.len()
                    && h.as_bytes()[h.len() - suffix.len() - 1] == b'.'
                    && h.ends_with(suffix.as_str()))
            {
                return true;
            }
        }
        false
    }

    pub async fn allows_domain(&self, host: &str) -> bool {
        match self.current().await {
            Ok(cur) => cur.domain_allowed(host),
            Err(_) => false,
        }
    }

    async fn current(&self) -> Result<EgressPolicy, String> {
        let Some(ref reload) = self.reload else {
            return Ok(self.clone());
        };
        let fresh = reload().await?;
        let mut cur = (*fresh).clone();
        cur.reload = None;
        let mut merged_never = fresh.never.clone();
        merged_never.extend_from_slice(&self.never);
        cur.never = merged_never;
        if self.resolver.is_some() {
            cur.resolver = self.resolver.clone();
        }
        if self.dialer.is_some() {
            cur.dialer = self.dialer.clone();
        }
        if self.logger.is_some() {
            cur.logger = self.logger.clone();
        }
        Ok(cur)
    }

    pub fn in_never(&self, addr: IpAddr) -> bool {
        let addr = unmap_ip(addr);
        self.never.iter().any(|pfx| pfx.contains(&addr))
    }

    pub fn ip_in_scope_cidr(&self, addr: IpAddr) -> bool {
        let addr = unmap_ip(addr);
        if self.in_never(addr) {
            return false;
        }
        if let IpAddr::V6(v6) = addr {
            if let Some(v4) = nat64_embedded_v4(v6) {
                let v4_ip = IpAddr::V4(v4);
                if self.in_never(v4_ip) || is_default_denied_addr(v4_ip) {
                    return false;
                }
            }
        }
        self.cidrs.iter().any(|pfx| pfx.contains(&addr))
    }

    async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        if let Some(ref res) = self.resolver {
            return res(host).await;
        }
        let addrs = tokio::net::lookup_host((host, 0))
            .await
            .map_err(|e| e.to_string())?;
        Ok(addrs.map(|sa| unmap_ip(sa.ip())).collect())
    }

    pub async fn resolve_and_check(&self, host: &str) -> Result<IpAddr, String> {
        if self.reload.is_some() {
            let cur = self.current().await?;
            return Box::pin(cur.resolve_and_check(host)).await;
        }
        let h = host.trim();
        let h = h.strip_prefix('[').unwrap_or(h);
        let h = h.strip_suffix(']').unwrap_or(h);
        if h.is_empty() {
            return Err("egress denied: empty host".to_string());
        }

        if let Ok(addr) = h.parse::<IpAddr>() {
            let addr = unmap_ip(addr);
            if !self.ip_in_scope_cidr(addr) {
                return Err(format!(
                    "egress denied: IP {addr} is not in task scope CIDRs{EGRESS_SCOPE_HINT}"
                ));
            }
            return Ok(addr);
        }

        if !self.domain_allowed(h) {
            return Err(format!(
                "egress denied: domain {h:?} is not in task scope{EGRESS_SCOPE_HINT}"
            ));
        }

        let addrs = self
            .resolve(h)
            .await
            .map_err(|e| format!("egress denied: dns lookup failed for {h:?}: {e}"))?;
        if addrs.is_empty() {
            return Err(format!(
                "egress denied: dns lookup failed for {h:?}: no addresses"
            ));
        }

        let mut fallback_v6: Option<IpAddr> = None;
        for raw_addr in &addrs {
            let addr = unmap_ip(*raw_addr);
            let allowed = self.ip_in_scope_cidr(addr)
                || (!is_default_denied_addr(*raw_addr) && !self.in_never(addr));
            if !allowed {
                continue;
            }
            if addr.is_ipv4() {
                return Ok(addr);
            }
            if fallback_v6.is_none() {
                fallback_v6 = Some(addr);
            }
        }
        if let Some(v6) = fallback_v6 {
            return Ok(v6);
        }
        Err(format!(
            "egress denied: {h:?} resolved only to disallowed/private/non-public address {}",
            unmap_ip(addrs[0])
        ))
    }

    pub async fn dial_pinned(
        &self,
        host: &str,
        port: u16,
        protocol: &str,
    ) -> Result<(TcpStream, IpAddr), String> {
        if port == 0 {
            self.log_decision(host, port, "", protocol, "deny", 0);
            return Err(format!("egress denied: invalid port {port}"));
        }
        let addr = match self.resolve_and_check(host).await {
            Ok(a) => a,
            Err(e) => {
                self.log_decision(host, port, "", protocol, "deny", 0);
                return Err(e);
            }
        };
        let target = SocketAddr::new(addr, port);
        let stream_res = if let Some(ref dialer) = self.dialer {
            dialer(target).await
        } else {
            tokio::time::timeout(Duration::from_secs(15), TcpStream::connect(target))
                .await
                .map_err(|_| "connect timeout".to_string())
                .and_then(|r| r.map_err(|e| e.to_string()))
        };
        match stream_res {
            Ok(s) => Ok((s, addr)),
            Err(e) => {
                self.log_decision(host, port, &addr.to_string(), protocol, "error", 0);
                Err(e)
            }
        }
    }

    pub fn log_decision(
        &self,
        host: &str,
        port: u16,
        ip: &str,
        protocol: &str,
        decision: &str,
        bytes: i64,
    ) {
        if let Some(ref logger) = self.logger {
            logger.log(EgressLogEntry {
                task_id: self.task_id.clone(),
                ts: String::new(),
                host: host.to_string(),
                port,
                resolved_ip: ip.to_string(),
                protocol: protocol.to_string(),
                decision: decision.to_string(),
                bytes,
            });
        }
    }

    pub async fn check_url(&self, raw_url: &str) -> Result<(), String> {
        if self.reload.is_some() {
            let cur = self.current().await?;
            return Box::pin(cur.check_url(raw_url)).await;
        }
        let raw_url = raw_url.trim();
        if raw_url.is_empty() {
            return Err("egress denied: empty URL".to_string());
        }
        let u = Url::parse(raw_url)
            .map_err(|e| format!("egress denied: invalid URL {raw_url:?}: {e}"))?;
        let scheme = u.scheme().to_ascii_lowercase();
        match scheme.as_str() {
            "http" | "https" | "ws" | "wss" => {}
            _ => {
                return Err(format!(
                    "egress denied: scheme {scheme:?} is not allowed in sandbox mode"
                ));
            }
        }
        let host = u.host_str().unwrap_or("").trim();
        let host_clean = host.trim_matches(&['[', ']'][..]);
        if host_clean.is_empty() {
            return Err(format!("egress denied: URL {raw_url:?} has no host"));
        }
        if let Ok(addr) = host_clean.parse::<IpAddr>() {
            let addr = unmap_ip(addr);
            if !self.ip_in_scope_cidr(addr) {
                return Err(format!(
                    "egress denied: IP {addr} is not in task scope CIDRs{EGRESS_SCOPE_HINT}"
                ));
            }
            return Ok(());
        }
        if !self.domain_allowed(host_clean) {
            return Err(format!(
                "egress denied: domain {host_clean:?} is not in task scope{EGRESS_SCOPE_HINT}"
            ));
        }
        let addrs = self
            .resolve(host_clean)
            .await
            .map_err(|e| format!("egress denied: dns lookup failed for {host_clean:?}: {e}"))?;
        if addrs.is_empty() {
            return Err(format!(
                "egress denied: dns lookup for {host_clean:?} returned no addresses"
            ));
        }
        for raw_addr in addrs {
            let addr = unmap_ip(raw_addr);
            let allowed_by_scope = self.ip_in_scope_cidr(addr);
            if !allowed_by_scope && (is_default_denied_addr(raw_addr) || self.in_never(addr)) {
                return Err(format!(
                    "egress denied: {host_clean:?} resolved to disallowed/private/non-public address {addr}"
                ));
            }
        }
        Ok(())
    }
}

pub fn ipv4_from_slice(b: &[u8]) -> Option<IpAddr> {
    if b.len() == 4 {
        Some(IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3])))
    } else if b.len() == 16 {
        let arr: [u8; 16] = b.try_into().ok()?;
        Some(IpAddr::V6(Ipv6Addr::from(arr)))
    } else {
        None
    }
}
