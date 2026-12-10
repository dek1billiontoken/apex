use crate::checkpoint::{detect_stream_bot_checkpoint, BotCheckpoint};
use apex_intercept::context::InterceptContext;
use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, NaiveDateTime, Utc};
use http::{HeaderMap, Method, StatusCode};
use rand::Rng;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, Mutex, Once, OnceLock, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, ReadBuf};
use tokio::sync::{watch, Notify, OwnedSemaphorePermit, Semaphore};
use url::Url;

pub const MAX_JITTER: Duration = Duration::from_millis(250);
pub const MAX_SHARED_BODY: usize = 2 << 20;

#[derive(Debug, Error, Clone)]
pub enum EgressError {
    #[error("{0}")]
    BotCheckpoint(#[from] BotCheckpoint),
    #[error("egress: context cancelled")]
    Cancelled,
    #[error("egress: deadline exceeded")]
    DeadlineExceeded,
    #[error("egress: response not shared")]
    NotShared,
    #[error("{0}")]
    Transport(String),
}

#[derive(Clone, Default)]
pub struct EgressContext {
    pub intercept: InterceptContext,
    pub cancel: Option<watch::Receiver<bool>>,
    pub deadline: Option<Instant>,
}

impl EgressContext {
    pub fn from_intercept(intercept: InterceptContext) -> Self {
        Self {
            intercept,
            cancel: None,
            deadline: None,
        }
    }

    pub fn with_deadline(mut self, deadline: Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    pub fn with_timeout(mut self, dur: Duration) -> Self {
        self.deadline = Some(Instant::now() + dur);
        self
    }

    pub fn with_cancel(mut self, cancel: watch::Receiver<bool>) -> Self {
        self.cancel = Some(cancel);
        self
    }

    pub fn check_err(&self) -> Result<(), EgressError> {
        if let Some(rx) = &self.cancel {
            if *rx.borrow() {
                return Err(EgressError::Cancelled);
            }
        }
        if let Some(dl) = self.deadline {
            if Instant::now() >= dl {
                return Err(EgressError::DeadlineExceeded);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    pub name: String,
    pub rps: f64,
    pub burst: usize,
    pub max_per_host: usize,
    pub max_global: usize,
    pub jitter: f64,
    pub cache_ttl: Duration,
    pub max_retries: usize,
    pub base_delay: Duration,
    pub max_delay: Duration,
    pub user_agent: String,
}

impl Default for Profile {
    fn default() -> Self {
        Self {
            name: "off".to_string(),
            rps: 0.0,
            burst: 0,
            max_per_host: 0,
            max_global: 0,
            jitter: 0.0,
            cache_ttl: Duration::ZERO,
            max_retries: 0,
            base_delay: Duration::ZERO,
            max_delay: Duration::ZERO,
            user_agent: String::new(),
        }
    }
}

pub fn profiles() -> HashMap<String, Profile> {
    let mut m = HashMap::new();
    m.insert(
        "quiet".to_string(),
        Profile {
            name: "quiet".to_string(),
            rps: 2.0,
            burst: 4,
            max_per_host: 1,
            max_global: 8,
            jitter: 0.5,
            cache_ttl: Duration::from_secs(60),
            max_retries: 3,
            base_delay: Duration::from_secs(2),
            max_delay: Duration::from_secs(60),
            user_agent: String::new(),
        },
    );
    m.insert(
        "balanced".to_string(),
        Profile {
            name: "balanced".to_string(),
            rps: 5.0,
            burst: 10,
            max_per_host: 2,
            max_global: 16,
            jitter: 0.2,
            cache_ttl: Duration::from_secs(30),
            max_retries: 3,
            base_delay: Duration::from_secs(1),
            max_delay: Duration::from_secs(30),
            user_agent: String::new(),
        },
    );
    m.insert(
        "aggressive".to_string(),
        Profile {
            name: "aggressive".to_string(),
            rps: 20.0,
            burst: 40,
            max_per_host: 4,
            max_global: 32,
            jitter: 0.1,
            cache_ttl: Duration::from_secs(10),
            max_retries: 2,
            base_delay: Duration::from_millis(500),
            max_delay: Duration::from_secs(10),
            user_agent: String::new(),
        },
    );
    m
}

pub fn profile_by_name(name: &str) -> (Profile, bool) {
    let key = name.trim().to_ascii_lowercase();
    if key == "off" {
        return (
            Profile {
                name: "off".to_string(),
                ..Default::default()
            },
            true,
        );
    }
    let map = profiles();
    let Some(mut p) = map.get(&key).cloned() else {
        return (
            Profile {
                name: "off".to_string(),
                ..Default::default()
            },
            false,
        );
    };
    let ua_raw = std::env::var("APEX_TARGET_USER_AGENT")
        .or_else(|_| std::env::var("ARTEX_TARGET_USER_AGENT"))
        .unwrap_or_default();
    let ua = ua_raw.trim().to_string();
    if ua.chars().any(|c| c.is_control()) {
        tracing::warn!("[egress] APEX_TARGET_USER_AGENT contains a control character, ignored");
    } else {
        p.user_agent = ua;
    }
    (p, true)
}

pub fn profile_from_env() -> Profile {
    let name = std::env::var("APEX_NOISE_PROFILE")
        .or_else(|_| std::env::var("ARTEX_NOISE_PROFILE"))
        .unwrap_or_default();
    let trimmed = name.trim();
    let (p, ok) = profile_by_name(trimmed);
    if !ok && !trimmed.is_empty() {
        tracing::warn!(profile = trimmed, "[egress] unknown noise profile, using off");
    }
    p
}

static CURRENT: OnceLock<RwLock<Arc<Governor>>> = OnceLock::new();
static REPORTER_ONCE: Once = Once::new();

fn current_lock() -> &'static RwLock<Arc<Governor>> {
    CURRENT.get_or_init(|| {
        let g = Governor::new(profile_from_env());
        tracing::info!(profile = %g.p.name, "[egress] noise profile active");
        start_reporter();
        RwLock::new(g)
    })
}

pub fn current() -> Arc<Governor> {
    current_lock().read().unwrap().clone()
}

pub fn current_profile() -> Profile {
    current().p.clone()
}

pub fn set_profile(p: Profile) -> Arc<Governor> {
    let g = Governor::new(p);
    let mut guard = current_lock().write().unwrap();
    *guard = g.clone();
    tracing::info!(profile = %g.p.name, "[egress] noise profile active");
    start_reporter();
    g
}

fn start_reporter() {
    REPORTER_ONCE.call_once(|| {
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(60));
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    for line in current().report() {
                        tracing::info!("{line}");
                    }
                }
            });
        }
    });
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HostNoise {
    pub host: String,
    pub rpm: usize,
    pub peak_rpm: usize,
    pub peak_inflight: usize,
    pub inflight: usize,
    pub duplicates_avoided: usize,
}

pub struct HostState {
    slots: Arc<Semaphore>,
    inner: Mutex<HostInner>,
}

struct HostInner {
    tokens: f64,
    last: Instant,
    not_before: Option<Instant>,
    sent: usize,
    dupes: usize,
    inflight: usize,
    peak_inflight: usize,
    peak_rpm: usize,
}

impl HostState {
    pub(crate) fn record_wait_sent(&self) {
        let mut g = self.inner.lock().unwrap();
        g.sent += 1;
    }
}

struct Flight {
    notify: Notify,
    state: Mutex<Option<FlightOutcome>>,
}

#[derive(Clone)]
struct FlightOutcome {
    stored: Option<StoredResponse>,
    err: Option<EgressError>,
    exp: Option<Instant>,
}

#[derive(Clone)]
struct StoredResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

pub struct Governor {
    p: Profile,
    global: Arc<Semaphore>,
    hosts: Mutex<HashMap<String, Arc<HostState>>>,
    flights: Mutex<HashMap<String, Arc<Flight>>>,
}

pub struct ReleaseGuard {
    state: Mutex<Option<ReleaseInner>>,
}

struct ReleaseInner {
    host: Arc<HostState>,
    _global_permit: OwnedSemaphorePermit,
    _host_permit: OwnedSemaphorePermit,
}

impl ReleaseGuard {
    pub fn release(&self) {
        let mut g = self.state.lock().unwrap();
        if let Some(inner) = g.take() {
            let mut hi = inner.host.inner.lock().unwrap();
            if hi.inflight > 0 {
                hi.inflight -= 1;
            }
            drop(hi);
            drop(inner);
        }
    }
}

impl Drop for ReleaseGuard {
    fn drop(&mut self) {
        self.release();
    }
}

impl Governor {
    pub fn new(p: Profile) -> Arc<Self> {
        Arc::new(Self {
            global: Arc::new(Semaphore::new(p.max_global.max(1))),
            hosts: Mutex::new(HashMap::new()),
            flights: Mutex::new(HashMap::new()),
            p,
        })
    }

    pub fn off(&self) -> bool {
        self.p.rps <= 0.0
    }

    pub fn profile(&self) -> Profile {
        self.p.clone()
    }

    pub(crate) fn host(&self, key: &str) -> Arc<HostState> {
        let mut g = self.hosts.lock().unwrap();
        if let Some(h) = g.get(key) {
            return h.clone();
        }
        let h = Arc::new(HostState {
            slots: Arc::new(Semaphore::new(self.p.max_per_host.max(1))),
            inner: Mutex::new(HostInner {
                tokens: self.p.burst as f64,
                last: Instant::now(),
                not_before: None,
                sent: 0,
                dupes: 0,
                inflight: 0,
                peak_inflight: 0,
                peak_rpm: 0,
            }),
        });
        g.insert(key.to_string(), h.clone());
        h
    }

    pub(crate) fn jitter_bound(&self) -> Duration {
        if self.p.rps <= 0.0 || self.p.jitter <= 0.0 {
            return Duration::ZERO;
        }
        let secs = self.p.jitter / self.p.rps;
        Duration::from_secs_f64(secs).min(MAX_JITTER)
    }

    pub(crate) fn jitter(&self) -> Duration {
        let bound = self.jitter_bound();
        if bound.is_zero() {
            return Duration::ZERO;
        }
        let max_nanos = bound.as_nanos().min(u64::MAX as u128) as u64;
        let n = rand::thread_rng().gen_range(0..=max_nanos);
        Duration::from_nanos(n)
    }

    pub(crate) fn reserve(&self, h: &HostState) -> Duration {
        let mut inner = h.inner.lock().unwrap();
        let now = Instant::now();
        let elapsed = now.duration_since(inner.last).as_secs_f64();
        inner.tokens = (self.p.burst as f64).min(inner.tokens + elapsed * self.p.rps) - 1.0;
        inner.last = now;
        let token_wait = if inner.tokens < 0.0 && self.p.rps > 0.0 {
            Duration::from_secs_f64(-inner.tokens / self.p.rps)
        } else {
            Duration::ZERO
        };
        let backoff_wait = inner
            .not_before
            .and_then(|nb| nb.checked_duration_since(now))
            .unwrap_or(Duration::ZERO);
        token_wait.max(backoff_wait)
    }

    pub async fn acquire(&self, ctx: &EgressContext, key: &str) -> Result<Arc<ReleaseGuard>, EgressError> {
        ctx.check_err()?;
        let h = self.host(key);
        let host_permit = acquire_semaphore_with_ctx(ctx, h.slots.clone()).await?;
        let delay = self.reserve(&h) + self.jitter();
        sleep_with_cancel(ctx, delay).await?;
        let global_permit = acquire_semaphore_with_ctx(ctx, self.global.clone()).await?;

        {
            let mut inner = h.inner.lock().unwrap();
            inner.sent += 1;
            inner.inflight += 1;
            inner.peak_inflight = inner.peak_inflight.max(inner.inflight);
        }
        Ok(Arc::new(ReleaseGuard {
            state: Mutex::new(Some(ReleaseInner {
                host: h,
                _global_permit: global_permit,
                _host_permit: host_permit,
            })),
        }))
    }

    pub fn set_not_before_for_test(&self, key: &str, until: Instant) {
        let h = self.host(key);
        let mut inner = h.inner.lock().unwrap();
        inner.not_before = Some(until);
    }

    pub fn backoff(&self, headers: &HeaderMap, attempt: usize) -> (Duration, bool) {
        if let Some(val) = headers.get("retry-after").and_then(|v| v.to_str().ok()) {
            let v = val.trim();
            if let Ok(n) = v.parse::<i64>() {
                if n >= 0 {
                    let max_sec = self.p.max_delay.as_secs() as i64;
                    if n > max_sec {
                        return (Duration::ZERO, false);
                    }
                    return (Duration::from_secs(n as u64), true);
                }
            }
            if let Some(dt) = parse_http_date(v) {
                let now = Utc::now();
                if dt <= now {
                    return (Duration::ZERO, true);
                }
                let diff = (dt - now).to_std().unwrap_or(Duration::ZERO);
                return (diff, diff <= self.p.max_delay);
            }
        }
        let shift = attempt.min(30) as u32;
        let d = self.p.base_delay.checked_mul(1u32 << shift).unwrap_or(self.p.max_delay);
        let d = if d.is_zero() || d > self.p.max_delay {
            self.p.max_delay
        } else {
            d
        };
        (d, true)
    }

    pub fn report(&self) -> Vec<String> {
        let hosts = self.hosts.lock().unwrap();
        let mut out = Vec::new();
        for (key, h) in hosts.iter() {
            let mut inner = h.inner.lock().unwrap();
            if inner.sent == 0 && inner.dupes == 0 {
                continue;
            }
            inner.peak_rpm = inner.peak_rpm.max(inner.sent);
            out.push(format!(
                "[egress] noise profile={} host={} rpm={} peak_rpm={} peak_inflight={} duplicates_avoided={}",
                self.p.name, key, inner.sent, inner.peak_rpm, inner.peak_inflight, inner.dupes
            ));
            inner.sent = 0;
            inner.dupes = 0;
            inner.peak_inflight = inner.inflight;
        }
        out.sort();
        out
    }

    pub fn snapshot(&self) -> Vec<HostNoise> {
        let hosts = self.hosts.lock().unwrap();
        let mut out = Vec::new();
        for (key, h) in hosts.iter() {
            let inner = h.inner.lock().unwrap();
            if inner.sent == 0 && inner.dupes == 0 && inner.inflight == 0 && inner.peak_rpm == 0 {
                continue;
            }
            out.push(HostNoise {
                host: key.clone(),
                rpm: inner.sent,
                peak_rpm: inner.peak_rpm.max(inner.sent),
                peak_inflight: inner.peak_inflight,
                inflight: inner.inflight,
                duplicates_avoided: inner.dupes,
            });
        }
        out.sort_by(|a, b| a.host.cmp(&b.host));
        out
    }

    pub fn transport(&self, namespace: impl Into<String>, base: Arc<dyn RoundTripper>) -> Arc<dyn RoundTripper>
    where
        Self: Sized,
    {
        if self.off() {
            return base;
        }
        // Build a matching Arc wrapper around current profile state? Better: take &Arc<Self> in transport_arc
        Arc::new(GovernedTransport {
            g: Arc::new(Governor {
                p: self.p.clone(),
                global: self.global.clone(),
                hosts: Mutex::new(HashMap::new()),
                flights: Mutex::new(HashMap::new()),
            }),
            namespace: namespace.into(),
            base,
        })
    }

    pub fn transport_arc(
        self: &Arc<Self>,
        namespace: impl Into<String>,
        base: Arc<dyn RoundTripper>,
    ) -> Arc<dyn RoundTripper> {
        if self.off() {
            return base;
        }
        Arc::new(GovernedTransport {
            g: self.clone(),
            namespace: namespace.into(),
            base,
        })
    }

    async fn share<F, Fut>(
        &self,
        ctx: &EgressContext,
        host: &str,
        key: &str,
        fn_call: F,
    ) -> Result<StoredResponse, EgressError>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = (Option<StoredResponse>, Duration, Option<EgressError>)>,
    {
        let existing = {
            let mut flights = self.flights.lock().unwrap();
            let mut found = flights.get(key).cloned();
            if let Some(f) = &found {
                let expired = {
                    let st = f.state.lock().unwrap();
                    st.as_ref()
                        .and_then(|o| o.exp)
                        .is_some_and(|exp| Instant::now() > exp)
                };
                if expired {
                    found = None;
                }
            }
            if found.is_none() {
                let now = Instant::now();
                flights.retain(|_, o| {
                    let st = o.state.lock().unwrap();
                    !st.as_ref()
                        .and_then(|res| res.exp)
                        .is_some_and(|exp| now > exp)
                });
                let f = Arc::new(Flight {
                    notify: Notify::new(),
                    state: Mutex::new(None),
                });
                flights.insert(key.to_string(), f.clone());
                (f, true)
            } else {
                (found.unwrap(), false)
            }
        };

        let (flight, is_leader) = existing;
        if !is_leader {
            loop {
                let notified = flight.notify.notified();
                enum FlightWaitAction<T> {
                    Rerun,
                    Return(Result<T, EgressError>),
                }
                let action = {
                    let st = flight.state.lock().unwrap();
                    st.as_ref().map(|outcome| {
                        if matches!(
                            outcome.err,
                            Some(EgressError::NotShared)
                                | Some(EgressError::Cancelled)
                                | Some(EgressError::DeadlineExceeded)
                        ) {
                            FlightWaitAction::Rerun
                        } else {
                            let h = self.host(host);
                            h.inner.lock().unwrap().dupes += 1;
                            FlightWaitAction::Return(match (&outcome.stored, &outcome.err) {
                                (_, Some(e)) => Err(e.clone()),
                                (Some(v), None) => Ok(v.clone()),
                                (None, None) => Err(EgressError::NotShared),
                            })
                        }
                    })
                };
                if let Some(act) = action {
                    match act {
                        FlightWaitAction::Rerun => {
                            let (val, _ttl, err) = fn_call().await;
                            return match (val, err) {
                                (_, Some(e)) => Err(e),
                                (Some(v), None) => Ok(v),
                                (None, None) => Err(EgressError::NotShared),
                            };
                        }
                        FlightWaitAction::Return(res) => return res,
                    }
                }
                wait_notified_with_ctx(ctx, notified).await?;
            }
        }

        let (val, ttl, err) = fn_call().await;
        let exp = if err.is_none() && !ttl.is_zero() {
            Some(Instant::now() + ttl)
        } else {
            let mut flights = self.flights.lock().unwrap();
            if let Some(cur) = flights.get(key) {
                if Arc::ptr_eq(cur, &flight) {
                    flights.remove(key);
                }
            }
            None
        };
        {
            let mut st = flight.state.lock().unwrap();
            *st = Some(FlightOutcome {
                stored: val.clone(),
                err: err.clone(),
                exp,
            });
        }
        flight.notify.notify_waiters();

        match (val, err) {
            (_, Some(e)) => Err(e),
            (Some(v), None) => Ok(v),
            (None, None) => Err(EgressError::NotShared),
        }
    }
}

fn parse_http_date(s: &str) -> Option<DateTime<Utc>> {
    if let Ok(dt) = DateTime::parse_from_rfc2822(s) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%a, %d %b %Y %H:%M:%S GMT",
        "%A, %d-%b-%y %H:%M:%S GMT",
        "%a %b %e %H:%M:%S %Y",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(s, fmt) {
            return Some(DateTime::from_naive_utc_and_offset(naive, Utc));
        }
    }
    None
}

async fn acquire_semaphore_with_ctx(
    ctx: &EgressContext,
    sem: Arc<Semaphore>,
) -> Result<OwnedSemaphorePermit, EgressError> {
    ctx.check_err()?;
    let fut = sem.acquire_owned();
    tokio::pin!(fut);

    if let Some(dl) = ctx.deadline {
        let now = Instant::now();
        if now >= dl {
            return Err(EgressError::DeadlineExceeded);
        }
        let sleep_dl = tokio::time::sleep(dl - now);
        tokio::pin!(sleep_dl);
        if let Some(mut rx) = ctx.cancel.clone() {
            tokio::select! {
                res = &mut fut => res.map_err(|_| EgressError::Cancelled),
                _ = &mut sleep_dl => Err(EgressError::DeadlineExceeded),
                _ = rx.changed() => Err(EgressError::Cancelled),
            }
        } else {
            tokio::select! {
                res = &mut fut => res.map_err(|_| EgressError::Cancelled),
                _ = &mut sleep_dl => Err(EgressError::DeadlineExceeded),
            }
        }
    } else if let Some(mut rx) = ctx.cancel.clone() {
        tokio::select! {
            res = &mut fut => res.map_err(|_| EgressError::Cancelled),
            _ = rx.changed() => Err(EgressError::Cancelled),
        }
    } else {
        fut.await.map_err(|_| EgressError::Cancelled)
    }
}

async fn wait_notified_with_ctx(
    ctx: &EgressContext,
    notified: tokio::sync::futures::Notified<'_>,
) -> Result<(), EgressError> {
    ctx.check_err()?;
    tokio::pin!(notified);
    if let Some(dl) = ctx.deadline {
        let now = Instant::now();
        if now >= dl {
            return Err(EgressError::DeadlineExceeded);
        }
        let sleep_dl = tokio::time::sleep(dl - now);
        tokio::pin!(sleep_dl);
        if let Some(mut rx) = ctx.cancel.clone() {
            tokio::select! {
                _ = &mut notified => Ok(()),
                _ = &mut sleep_dl => Err(EgressError::DeadlineExceeded),
                _ = rx.changed() => Err(EgressError::Cancelled),
            }
        } else {
            tokio::select! {
                _ = &mut notified => Ok(()),
                _ = &mut sleep_dl => Err(EgressError::DeadlineExceeded),
            }
        }
    } else if let Some(mut rx) = ctx.cancel.clone() {
        tokio::select! {
            _ = &mut notified => Ok(()),
            _ = rx.changed() => Err(EgressError::Cancelled),
        }
    } else {
        notified.await;
        Ok(())
    }
}

pub(crate) async fn sleep_with_cancel(ctx: &EgressContext, d: Duration) -> Result<(), EgressError> {
    ctx.check_err()?;
    if d.is_zero() {
        return Ok(());
    }
    let target = Instant::now() + d;
    let effective_dl = match ctx.deadline {
        Some(dl) if dl <= target => Some((dl, true)),
        _ => None,
    };
    let dur = match effective_dl {
        Some((dl, _)) => dl.saturating_duration_since(Instant::now()),
        None => d,
    };
    let sleep_fut = tokio::time::sleep(dur);
    tokio::pin!(sleep_fut);
    if let Some(mut rx) = ctx.cancel.clone() {
        tokio::select! {
            _ = &mut sleep_fut => {
                if effective_dl.is_some() {
                    Err(EgressError::DeadlineExceeded)
                } else {
                    Ok(())
                }
            }
            _ = rx.changed() => Err(EgressError::Cancelled),
        }
    } else {
        sleep_fut.await;
        if effective_dl.is_some() {
            Err(EgressError::DeadlineExceeded)
        } else {
            Ok(())
        }
    }
}

/// HostKey groups equivalent DNS names and IP literals into one pacing bucket.
/// It does not resolve DNS: distinct virtual hosts keep independent budgets.
pub fn host_key(u: &Url) -> String {
    let raw_host = u.host_str().unwrap_or("");
    let port = u.port();
    let h = normalize_host_for_key(raw_host);
    let scheme = u.scheme().to_ascii_lowercase();
    match port {
        None => h,
        Some(80) if scheme == "http" => h,
        Some(443) if scheme == "https" => h,
        Some(p) => {
            if h.contains(':') {
                format!("[{h}]:{p}")
            } else {
                format!("{h}:{p}")
            }
        }
    }
}

fn normalize_host_for_key(raw_host: &str) -> String {
    let stripped = raw_host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw_host);
    let decoded = stripped.replace("%25", "%");
    if let Some((ip_part, zone)) = decoded.split_once('%') {
        if let Ok(ip6) = Ipv6Addr::from_str(ip_part) {
            return format!("{}%{}", ip6, zone);
        }
    }
    if let Ok(ip) = IpAddr::from_str(&decoded) {
        return unmap_ip(ip).to_string();
    }
    let lower = decoded.to_ascii_lowercase();
    let trimmed = lower.trim_end_matches('.');
    if let Ok(ascii) = idna::domain_to_ascii(trimmed) {
        ascii.trim_end_matches('.').to_string()
    } else {
        trimmed.to_string()
    }
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                IpAddr::V4(v4)
            } else {
                IpAddr::V6(v6)
            }
        }
    }
}

fn task_key(ctx: &InterceptContext) -> String {
    if let Some(scope) = &ctx.target_scope {
        if !scope.task_id.is_empty() {
            return format!("task:{}", scope.task_id);
        }
        if scope.conversation_id != 0 {
            return format!("conv:{}", scope.conversation_id);
        }
    }
    String::new()
}

pub async fn do_governed<T, F, Fut>(
    g: &Governor,
    ctx: &EgressContext,
    u: &Url,
    fn_call: F,
) -> Result<T, EgressError>
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<T, EgressError>>,
{
    if g.off() {
        return fn_call().await;
    }
    let release = g.acquire(ctx, &host_key(u)).await?;
    let res = fn_call().await;
    release.release();
    res
}

pub struct EgressRequest {
    pub method: Method,
    pub url: Url,
    pub headers: HeaderMap,
    pub body: Option<Bytes>,
}

impl EgressRequest {
    pub fn new(method: Method, url: Url) -> Self {
        Self {
            method,
            url,
            headers: HeaderMap::new(),
            body: None,
        }
    }

    pub fn clone_req(&self) -> Self {
        Self {
            method: self.method.clone(),
            url: self.url.clone(),
            headers: self.headers.clone(),
            body: self.body.clone(),
        }
    }
}

pub enum EgressBody {
    Empty,
    Bytes {
        data: Bytes,
        pos: usize,
        release: Option<Arc<ReleaseGuard>>,
    },
    Reader {
        reader: Pin<Box<dyn AsyncRead + Send>>,
        release: Option<Arc<ReleaseGuard>>,
    },
}

impl EgressBody {
    pub fn from_bytes(data: Bytes) -> Self {
        Self::Bytes {
            data,
            pos: 0,
            release: None,
        }
    }

    pub fn from_reader(reader: impl AsyncRead + Send + 'static) -> Self {
        Self::Reader {
            reader: Box::pin(reader),
            release: None,
        }
    }

    pub fn attach_release(&mut self, rel: Arc<ReleaseGuard>) {
        match self {
            EgressBody::Empty => {
                // Convert Empty into a 0-byte Bytes so drop releases the guard
                *self = EgressBody::Bytes {
                    data: Bytes::new(),
                    pos: 0,
                    release: Some(rel),
                };
            }
            EgressBody::Bytes { release, .. } => *release = Some(rel),
            EgressBody::Reader { release, .. } => *release = Some(rel),
        }
    }

    pub async fn read_all(mut self) -> std::io::Result<Bytes> {
        let mut out = Vec::new();
        self.read_to_end(&mut out).await?;
        Ok(Bytes::from(out))
    }

    pub fn close(mut self) {
        if let EgressBody::Bytes { release, .. } | EgressBody::Reader { release, .. } = &mut self {
            if let Some(r) = release.take() {
                r.release();
            }
        }
    }
}

impl Drop for EgressBody {
    fn drop(&mut self) {
        if let EgressBody::Bytes { release, .. } | EgressBody::Reader { release, .. } = self {
            if let Some(r) = release.take() {
                r.release();
            }
        }
    }
}

impl AsyncRead for EgressBody {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match &mut *self {
            EgressBody::Empty => Poll::Ready(Ok(())),
            EgressBody::Bytes { data, pos, .. } => {
                if *pos >= data.len() {
                    return Poll::Ready(Ok(()));
                }
                let avail = &data[*pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                *pos += n;
                Poll::Ready(Ok(()))
            }
            EgressBody::Reader { reader, .. } => reader.as_mut().poll_read(cx, buf),
        }
    }
}

pub struct EgressResponse {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: EgressBody,
    pub content_length: Option<u64>,
}

#[async_trait]
pub trait RoundTripper: Send + Sync {
    async fn round_trip(
        &self,
        ctx: &EgressContext,
        req: EgressRequest,
    ) -> Result<EgressResponse, EgressError>;
}

pub struct ReqwestRoundTripper {
    client: reqwest::Client,
}

impl ReqwestRoundTripper {
    pub fn new(client: reqwest::Client) -> Arc<Self> {
        Arc::new(Self { client })
    }
}

impl Default for ReqwestRoundTripper {
    fn default() -> Self {
        Self {
            client: reqwest::Client::new(),
        }
    }
}

#[async_trait]
impl RoundTripper for ReqwestRoundTripper {
    async fn round_trip(
        &self,
        _ctx: &EgressContext,
        req: EgressRequest,
    ) -> Result<EgressResponse, EgressError> {
        let mut builder = self.client.request(req.method, req.url);
        builder = builder.headers(req.headers);
        if let Some(b) = req.body {
            builder = builder.body(b);
        }
        let resp = builder
            .send()
            .await
            .map_err(|e| EgressError::Transport(e.to_string()))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let content_length = resp.content_length();
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| EgressError::Transport(e.to_string()))?;
        Ok(EgressResponse {
            status,
            headers,
            body: EgressBody::from_bytes(bytes),
            content_length,
        })
    }
}

pub struct DynamicTransport {
    namespace: String,
    base: Arc<dyn RoundTripper>,
}

pub fn dynamic(namespace: impl Into<String>, base: Arc<dyn RoundTripper>) -> Arc<dyn RoundTripper> {
    Arc::new(DynamicTransport {
        namespace: namespace.into(),
        base,
    })
}

#[async_trait]
impl RoundTripper for DynamicTransport {
    async fn round_trip(
        &self,
        ctx: &EgressContext,
        req: EgressRequest,
    ) -> Result<EgressResponse, EgressError> {
        let tr = current().transport_arc(self.namespace.clone(), self.base.clone());
        tr.round_trip(ctx, req).await
    }
}

struct GovernedTransport {
    g: Arc<Governor>,
    namespace: String,
    base: Arc<dyn RoundTripper>,
}

#[async_trait]
impl RoundTripper for GovernedTransport {
    async fn round_trip(
        &self,
        ctx: &EgressContext,
        mut req: EgressRequest,
    ) -> Result<EgressResponse, EgressError> {
        if !self.g.p.user_agent.is_empty() && !req.headers.contains_key(http::header::USER_AGENT) {
            if let Ok(val) = http::HeaderValue::from_str(&self.g.p.user_agent) {
                req.headers.insert(http::header::USER_AGENT, val);
            }
        }
        let task = task_key(&ctx.intercept);
        let has_body = req.body.as_ref().is_some_and(|b| !b.is_empty());
        if task.is_empty() || req.method != Method::GET || has_body {
            return self.send(ctx, req).await;
        }
        let mut hdr_pairs: Vec<(String, String)> = req
            .headers
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    v.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect();
        hdr_pairs.sort();
        let hdr_str = hdr_pairs
            .into_iter()
            .map(|(k, v)| format!("{k}:{v}\n"))
            .collect::<String>();
        let key = format!(
            "{}\x00{}\x00GET {}\x00{}",
            self.namespace, task, req.url, hdr_str
        );

        let own: Arc<Mutex<Option<EgressResponse>>> = Arc::new(Mutex::new(None));
        let req_ref = &req;
        let own_ref = &own;
        let res = self
            .g
            .share(ctx, &host_key(&req.url), &key, || async move {
                let mut resp = match self.send(ctx, req_ref.clone_req()).await {
                    Ok(r) => r,
                    Err(e) => return (None, Duration::ZERO, Some(e)),
                };
                // Read up to MAX_SHARED_BODY + 1
                let mut buf = Vec::new();
                let mut chunk = [0u8; 8192];
                let mut read_err = false;
                while buf.len() <= MAX_SHARED_BODY {
                    let want = (MAX_SHARED_BODY + 1 - buf.len()).min(chunk.len());
                    match resp.body.read(&mut chunk[..want]).await {
                        Ok(0) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        Err(_) => {
                            read_err = true;
                            break;
                        }
                    }
                }
                if read_err || buf.len() > MAX_SHARED_BODY {
                    let prefix = Bytes::from(buf);
                    let remaining_body = std::mem::replace(&mut resp.body, EgressBody::Empty);
                    let combined = PrefixedBody {
                        prefix,
                        pos: 0,
                        rest: remaining_body,
                    };
                    resp.body = EgressBody::from_reader(combined);
                    *own_ref.lock().unwrap() = Some(resp);
                    return (None, Duration::ZERO, Some(EgressError::NotShared));
                }
                resp.body.close();
                let ttl = if resp.status == StatusCode::TOO_MANY_REQUESTS || resp.status.is_server_error() {
                    Duration::ZERO
                } else {
                    self.g.p.cache_ttl
                };
                (
                    Some(StoredResponse {
                        status: resp.status,
                        headers: resp.headers,
                        body: Bytes::from(buf),
                    }),
                    ttl,
                    None,
                )
            })
            .await;

        if let Some(resp) = own.lock().unwrap().take() {
            return Ok(resp);
        }
        let stored = res?;
        let len = stored.body.len() as u64;
        Ok(EgressResponse {
            status: stored.status,
            headers: stored.headers,
            body: EgressBody::from_bytes(stored.body),
            content_length: Some(len),
        })
    }
}

struct PrefixedBody {
    prefix: Bytes,
    pos: usize,
    rest: EgressBody,
}

impl AsyncRead for PrefixedBody {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.rest).poll_read(cx, buf)
    }
}

impl GovernedTransport {
    async fn send(
        &self,
        ctx: &EgressContext,
        req: EgressRequest,
    ) -> Result<EgressResponse, EgressError> {
        let host = host_key(&req.url);
        let has_body = req.body.as_ref().is_some_and(|b| !b.is_empty());
        let idempotent = matches!(req.method, Method::GET | Method::HEAD | Method::OPTIONS);

        for attempt in 0.. {
            let release = self.g.acquire(ctx, &host).await?;
            let mut resp = match self.base.round_trip(ctx, req.clone_req()).await {
                Ok(r) => r,
                Err(e) => {
                    release.release();
                    return Err(e);
                }
            };
            resp.body.attach_release(release.clone());

            let orig_body = std::mem::replace(&mut resp.body, EgressBody::Empty);
            let (checkpoint, checked_body) =
                detect_stream_bot_checkpoint(resp.status.as_u16(), &resp.headers, orig_body).await;
            resp.body = EgressBody::from_reader(checked_body);
            resp.body.attach_release(release.clone());

            if let Some(cp) = checkpoint {
                resp.body.close();
                return Err(EgressError::BotCheckpoint(cp));
            }
            if resp.status != StatusCode::TOO_MANY_REQUESTS
                && resp.status != StatusCode::SERVICE_UNAVAILABLE
            {
                return Ok(resp);
            }
            let (d, ok) = self.g.backoff(&resp.headers, attempt);
            {
                let h = self.g.host(&host);
                let mut inner = h.inner.lock().unwrap();
                let until = Instant::now() + d.min(self.g.p.max_delay);
                if inner.not_before.is_none_or(|prev| until > prev) {
                    inner.not_before = Some(until);
                }
            }
            if !ok || !idempotent || has_body || attempt >= self.g.p.max_retries {
                return Ok(resp);
            }
            let mut discard = [0u8; 4096];
            let mut total = 0usize;
            while total < (64 << 10) {
                match resp.body.read(&mut discard).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
            resp.body.close();
        }
        unreachable!()
    }
}

pub fn unused_ipv4_helper() -> Ipv4Addr {
    Ipv4Addr::LOCALHOST
}
