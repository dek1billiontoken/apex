use apex_support::db::{AssetStore, UpsertHTTPServiceReq, UpsertIPReq, UpsertSubdomainReq};
use apex_support::intercept;
use apex_support::llm::Context;
use apex_support::sandbox::EgressPolicy;
use parking_lot::Mutex;
use regex::Regex;
use reqwest::redirect::Policy;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio_util_cancel::CancelHandle;
use tracing::{info, warn};
use url::Url;

pub const DNS_RESOLVERS_ENV: &str = "APEX_DNS_RESOLVERS";
pub const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";
pub const COOLDOWN: Duration = Duration::from_secs(5 * 60);
pub const HTTP_TIMEOUT: Duration = Duration::from_secs(12);
pub const QUEUE_SIZE: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobKind {
    Dns,
    Http,
}

#[derive(Clone)]
struct Job {
    kind: JobKind,
    id: i64,
    arg: String,
    ctx: Context,
}

pub type ProxyFn = Arc<dyn Fn() -> String + Send + Sync>;
pub type SandboxPolicyFn = Arc<dyn Fn(&Context) -> Option<Arc<EgressPolicy>> + Send + Sync>;

pub struct Engine {
    as_store: Arc<AssetStore>,
    resolvers: Vec<String>,
    proxy: Option<ProxyFn>,
    sandbox_policy: Mutex<Option<SandboxPolicyFn>>,
    tx: mpsc::Sender<Job>,
    cool: Mutex<HashMap<(JobKind, i64), Instant>>,
    cancel: CancelHandle,
}

mod tokio_util_cancel {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tokio::sync::Notify;

    #[derive(Clone, Default)]
    pub struct CancelHandle {
        closed: Arc<AtomicBool>,
        notify: Arc<Notify>,
    }

    impl CancelHandle {
        pub fn close(&self) {
            if !self.closed.swap(true, Ordering::SeqCst) {
                self.notify.notify_waiters();
            }
        }

        pub fn is_closed(&self) -> bool {
            self.closed.load(Ordering::SeqCst)
        }

        pub async fn closed(&self) {
            while !self.is_closed() {
                self.notify.notified().await;
            }
        }
    }
}

impl Engine {
    pub fn new(as_store: Arc<AssetStore>, proxy: Option<ProxyFn>, workers: usize) -> Arc<Self> {
        let workers = if workers == 0 { 4 } else { workers };
        let setting = std::env::var(DNS_RESOLVERS_ENV)
            .or_else(|_| std::env::var("ARTEX_DNS_RESOLVERS"))
            .unwrap_or_default();
        let resolvers = new_resolver_list(&setting, |p| std::fs::read_to_string(p));
        let (tx, rx) = mpsc::channel::<Job>(QUEUE_SIZE);
        let rx = Arc::new(tokio::sync::Mutex::new(rx));

        let engine = Arc::new(Self {
            as_store,
            resolvers,
            proxy,
            sandbox_policy: Mutex::new(None),
            tx,
            cool: Mutex::new(HashMap::new()),
            cancel: CancelHandle::default(),
        });

        for _ in 0..workers {
            let eng = Arc::clone(&engine);
            let rx_c = Arc::clone(&rx);
            tokio::spawn(async move {
                eng.worker(rx_c).await;
            });
        }
        engine
    }

    pub fn set_sandbox_policy(&self, policy: SandboxPolicyFn) {
        *self.sandbox_policy.lock() = Some(policy);
    }

    pub fn resolve_domain(&self, ctx: Context, id: i64, host: &str) {
        self.enqueue(Job {
            kind: JobKind::Dns,
            id,
            arg: host.to_string(),
            ctx,
        });
    }

    pub fn probe_site(&self, ctx: Context, id: i64, raw_url: &str) {
        self.enqueue(Job {
            kind: JobKind::Http,
            id,
            arg: raw_url.to_string(),
            ctx,
        });
    }

    fn enqueue(&self, j: Job) {
        if j.id <= 0 || j.arg.is_empty() {
            return;
        }
        if self.tx.try_send(j).is_err() {
            warn!("[enrich] enrich queue full or closed, dropping job");
        }
    }

    pub fn close(&self) {
        self.cancel.close();
    }

    async fn worker(&self, rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Job>>>) {
        loop {
            let job_opt = tokio::select! {
                _ = self.cancel.closed() => return,
                j = async {
                    let mut g = rx.lock().await;
                    g.recv().await
                } => j,
            };
            let Some(j) = job_opt else {
                return;
            };
            if self.on_cooldown(j.kind, j.id) {
                continue;
            }
            match j.kind {
                JobKind::Dns => {
                    if let Err(err) = self.lookup_allowed(&j.ctx, &j.arg) {
                        info!(host = %j.arg, err = %err, "[enrich] DNS lookup refused");
                    } else {
                        self.do_dns(&j.arg).await;
                    }
                }
                JobKind::Http => {
                    self.do_http(&j.ctx, &j.arg).await;
                }
            }
        }
    }

    fn on_cooldown(&self, kind: JobKind, id: i64) -> bool {
        let mut g = self.cool.lock();
        if let Some(t) = g.get(&(kind, id)) {
            if t.elapsed() < COOLDOWN {
                return true;
            }
        }
        g.insert((kind, id), Instant::now());
        false
    }

    pub fn lookup_allowed(&self, ctx: &Context, host: &str) -> Result<(), String> {
        intercept::lookup_allowed(ctx, host)?;
        if let Some(ref pf) = *self.sandbox_policy.lock() {
            if let Some(policy) = pf(ctx) {
                if !policy.allows_domain(host) {
                    return Err(format!(
                        "sandbox egress denied: domain {:?} is not in the task scope",
                        host
                    ));
                }
            }
        }
        Ok(())
    }

    async fn do_dns(&self, host: &str) {
        if self.resolvers.is_empty() {
            return;
        }
        if let Ok(addrs) = tokio::net::lookup_host((host, 0)).await {
            let mut seen = Vec::new();
            for addr in addrs {
                let ip = addr.ip().to_string();
                if !seen.contains(&ip) {
                    seen.push(ip.clone());
                    let _ = self.as_store.upsert_ip(UpsertIPReq {
                        ip: ip.clone(),
                        bound_domains: vec![host.to_string()],
                    });
                    let rtype = if addr.is_ipv4() { "A" } else { "AAAA" };
                    let _ = self.as_store.upsert_subdomain(UpsertSubdomainReq {
                        domain: host.to_string(),
                        record_type: rtype.to_string(),
                        record_value: vec![ip],
                    });
                }
            }
        }
    }

    async fn do_http(&self, ctx: &Context, raw_url: &str) {
        let host = host_of(raw_url);
        if host.is_empty() {
            return;
        }
        let policy_opt = self
            .sandbox_policy
            .lock()
            .as_ref()
            .and_then(|pf| pf(ctx));
        if let Some(ref policy) = policy_opt {
            if let Err(err) = policy.check_url(ctx, raw_url) {
                warn!(url = %raw_url, err = %err, "[enrich] HTTP probe blocked by sandbox egress policy");
                return;
            }
        }

        let mut builder = reqwest::Client::builder()
            .danger_accept_invalid_certs(true)
            .timeout(HTTP_TIMEOUT)
            .redirect(Policy::none());

        if !intercept::gate_on(ctx) && policy_opt.is_none() {
            if let Some(ref pfn) = self.proxy {
                let p = pfn();
                if !p.is_empty() {
                    if let Ok(proxy) = reqwest::Proxy::all(&p) {
                        builder = builder.proxy(proxy);
                    }
                }
            }
        }

        let Ok(client) = builder.build() else {
            return;
        };
        let mut headers = reqwest::header::HeaderMap::new();
        intercept::apply_assessment_user_agent(&mut headers);
        let Ok(resp) = client.get(raw_url).headers(headers).send().await else {
            return;
        };
        let status = resp.status().as_u16();
        let Ok(bytes) = resp.bytes().await else {
            return;
        };
        let capped = &bytes[..bytes.len().min(1 << 20)];
        let title = extract_title(capped);
        let _ = self.as_store.upsert_http_service(UpsertHTTPServiceReq {
            url: raw_url.to_string(),
            status_code: Some(status),
            content_length: Some(capped.len() as i64),
            page_title: title,
        });
    }
}

pub fn new_resolver_list<F>(setting: &str, read_file: F) -> Vec<String>
where
    F: FnOnce(&str) -> std::io::Result<String>,
{
    match resolve_resolver_list(setting, read_file) {
        Ok((list, false)) => {
            if list.is_empty() {
                warn!(
                    "[enrich] DNS enrichment disabled: no resolver configured; set {} or provide /etc/resolv.conf",
                    DNS_RESOLVERS_ENV
                );
            } else {
                info!(resolvers = %list.join(","), "[enrich] DNS enrichment resolvers");
            }
            list
        }
        Ok((_, true)) => {
            info!("[enrich] DNS enrichment disabled by {}", DNS_RESOLVERS_ENV);
            Vec::new()
        }
        Err(err) => {
            warn!(err = %err, "[enrich] DNS enrichment disabled: invalid {}", DNS_RESOLVERS_ENV);
            Vec::new()
        }
    }
}

pub fn resolve_resolver_list<F>(
    setting: &str,
    read_file: F,
) -> Result<(Vec<String>, bool), String>
where
    F: FnOnce(&str) -> std::io::Result<String>,
{
    let raw = setting.trim();
    match raw.to_ascii_lowercase().as_str() {
        "off" | "none" | "disabled" => return Ok((Vec::new(), true)),
        "" => return Ok((system_resolvers(read_file), false)),
        _ => {}
    }
    let mut resolvers = Vec::new();
    for part in raw.split(',') {
        if part.trim().is_empty() {
            continue;
        }
        let r = normalize_resolver(part)?;
        if !resolvers.contains(&r) {
            resolvers.push(r);
        }
    }
    Ok((resolvers, false))
}

pub fn system_resolvers<F>(read_file: F) -> Vec<String>
where
    F: FnOnce(&str) -> std::io::Result<String>,
{
    let Ok(raw) = read_file(RESOLV_CONF_PATH) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for line in raw.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 2 || fields[0] != "nameserver" {
            continue;
        }
        if let Ok(r) = normalize_resolver(fields[1]) {
            if !out.contains(&r) {
                out.push(r);
            }
        }
    }
    out
}

pub fn normalize_resolver(entry: &str) -> Result<String, String> {
    let mut s = entry.trim();
    if s.starts_with("tcp:") {
        return Err(format!("{:?}: only UDP resolvers are supported", entry));
    }
    if let Some(rest) = s.strip_prefix("udp:") {
        s = rest;
    }
    if s.is_empty() {
        return Err("empty resolver".to_string());
    }
    if s.contains("://") {
        return Err(format!("{:?}: want host:port, not a URL", entry));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        let sa = SocketAddr::new(ip, 53);
        return Ok(format!("udp:{}", sa));
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        if sa.port() == 0 {
            return Err(format!("{:?}: invalid port \"0\"", entry));
        }
        return Ok(format!("udp:{}", sa));
    }
    let (host, port_s) = s
        .rsplit_once(':')
        .ok_or_else(|| format!("{:?}: want an IP, IP:port or host:port", entry))?;
    if host.is_empty() || port_s.is_empty() {
        return Err(format!("{:?}: want an IP, IP:port or host:port", entry));
    }
    let port: u16 = port_s
        .parse()
        .map_err(|_| format!("{:?}: invalid port {:?}", entry, port_s))?;
    if port == 0 {
        return Err(format!("{:?}: invalid port {:?}", entry, port_s));
    }
    Ok(format!("udp:{}:{}", host, port))
}

fn title_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?is)<title[^>]*>(.*?)</title>").unwrap())
}

pub fn extract_title(body: &[u8]) -> String {
    let s = String::from_utf8_lossy(body);
    let Some(caps) = title_re().captures(&s) else {
        return String::new();
    };
    let raw = caps.get(1).map(|m| m.as_str()).unwrap_or("");
    raw.replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#39;", "'")
        .trim()
        .to_string()
}

pub fn host_of(raw_url: &str) -> String {
    Url::parse(raw_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_string))
        .unwrap_or_default()
}
