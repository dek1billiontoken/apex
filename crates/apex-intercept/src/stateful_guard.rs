use crate::context::InterceptContext;
use crate::target_extract::{extract_targets, TargetList};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};
use url::Url;

pub const STATEFUL_GUARD_ENV: &str = "APEX_STATEFUL_GUARD";
pub const STATEFUL_LEASE_TTL_ENV: &str = "APEX_STATEFUL_LEASE_TTL_S";
pub const DEFAULT_STATEFUL_LEASE_TTL: Duration = Duration::from_secs(900);
const MAX_STATEFUL_LEASE_TTL_SECONDS: u64 = 86400;
pub const DEFAULT_LEASE_WAIT: Duration = Duration::from_secs(120);
pub const MAX_LEASE_WAIT: Duration = Duration::from_secs(300);

pub fn stateful_guard_enabled() -> bool {
    let val = std::env::var(STATEFUL_GUARD_ENV)
        .or_else(|_| std::env::var("ARTEX_STATEFUL_GUARD"))
        .unwrap_or_default();
    !matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "0" | "false" | "off" | "no"
    )
}

pub fn stateful_lease_ttl() -> Duration {
    let raw = std::env::var(STATEFUL_LEASE_TTL_ENV)
        .or_else(|_| std::env::var("ARTEX_STATEFUL_LEASE_TTL_S"))
        .unwrap_or_default();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return DEFAULT_STATEFUL_LEASE_TTL;
    }
    match trimmed.parse::<u64>() {
        Ok(secs) if secs > 0 && secs <= MAX_STATEFUL_LEASE_TTL_SECONDS => Duration::from_secs(secs),
        _ => DEFAULT_STATEFUL_LEASE_TTL,
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LeaseStatus {
    pub host: String,
    pub holder_intent_id: i64,
    pub acquired_at: DateTime<Utc>,
    pub age_seconds: i64,
    pub last_heartbeat: DateTime<Utc>,
    pub last_heartbeat_age_seconds: i64,
    pub ttl_seconds: i64,
    pub stale: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct WaitLeaseResult {
    pub acquired: bool,
    pub host: String,
    pub holder_intent_id: i64,
    #[serde(rename = "waited_s")]
    pub waited_seconds: i64,
    #[serde(rename = "last_heartbeat_age_s")]
    pub last_heartbeat_age_seconds: i64,
    #[serde(rename = "ttl_s")]
    pub ttl_seconds: i64,
    pub stale: bool,
}

#[derive(Debug, Clone)]
struct MutationLease {
    intent_id: i64,
    acquired_at: DateTime<Utc>,
    last_beat: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct StatefulActor {
    pub task_id: String,
    pub intent_id: i64,
}

type ClockFn = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

struct GuardInner {
    leases: HashMap<String, MutationLease>,
    baselines: HashSet<String>,
    now: Option<ClockFn>,
}

pub struct StatefulTargetGuard {
    inner: Mutex<GuardInner>,
}

impl Default for StatefulTargetGuard {
    fn default() -> Self {
        Self::new()
    }
}

impl StatefulTargetGuard {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(GuardInner {
                leases: HashMap::new(),
                baselines: HashSet::new(),
                now: None,
            }),
        }
    }

    pub fn set_clock(&self, f: ClockFn) {
        let mut g = self.inner.lock().unwrap();
        g.now = Some(f);
    }

    fn clock_now(inner: &GuardInner) -> DateTime<Utc> {
        match &inner.now {
            Some(f) => f(),
            None => Utc::now(),
        }
    }

    pub fn effective_ttl(&self) -> Duration {
        stateful_lease_ttl()
    }

    pub fn record_baseline(&self, task_id: &str, host: &str) {
        if task_id.is_empty() || host.trim().is_empty() {
            return;
        }
        let mut g = self.inner.lock().unwrap();
        g.baselines.insert(canonical_guard_key(task_id, host));
    }

    pub fn has_baseline(&self, task_id: &str, host: &str) -> bool {
        if task_id.is_empty() || host.trim().is_empty() {
            return false;
        }
        let g = self.inner.lock().unwrap();
        g.baselines.contains(&canonical_guard_key(task_id, host))
    }

    pub fn acquire_mutation_lease(&self, task_id: &str, host: &str, intent_id: i64) -> (bool, i64) {
        let (ok, st) = self.acquire_mutation_lease_status(task_id, host, intent_id);
        (ok, st.holder_intent_id)
    }

    pub fn acquire_mutation_lease_status(
        &self,
        task_id: &str,
        host: &str,
        intent_id: i64,
    ) -> (bool, LeaseStatus) {
        if task_id.is_empty() || host.trim().is_empty() || intent_id <= 0 {
            return (true, LeaseStatus::default());
        }
        let chost = canonical_host(host);
        let key = format!("{}\x00{}", task_id, chost);
        let mut g = self.inner.lock().unwrap();
        let now = Self::clock_now(&g);
        let ttl = stateful_lease_ttl();

        if let Some(entry) = g.leases.get_mut(&key) {
            if entry.intent_id != 0 {
                if entry.intent_id == intent_id {
                    entry.last_beat = now;
                    let st = build_lease_status(&chost, entry, now, ttl);
                    return (true, st);
                }
                let beat_age = non_neg_duration(now, entry.last_beat);
                if beat_age < ttl {
                    let st = build_lease_status(&chost, entry, now, ttl);
                    return (false, st);
                }
                let held_age = non_neg_duration(now, entry.acquired_at);
                tracing::warn!(
                    task_id = task_id,
                    host = %chost,
                    old_holder_intent_id = entry.intent_id,
                    new_holder_intent_id = intent_id,
                    held_age_s = held_age.as_secs(),
                    last_heartbeat_age_s = beat_age.as_secs(),
                    ttl_s = ttl.as_secs(),
                    "[stateful-guard] taking over stale mutation lease"
                );
            }
        }

        let entry = MutationLease {
            intent_id,
            acquired_at: now,
            last_beat: now,
        };
        let st = build_lease_status(&chost, &entry, now, ttl);
        g.leases.insert(key, entry);
        (true, st)
    }

    pub async fn wait_for_mutation_lease(
        &self,
        task_id: &str,
        host: &str,
        intent_id: i64,
        max_wait: Duration,
        poll_interval: Duration,
    ) -> WaitLeaseResult {
        let chost = canonical_host(host);
        let max_wait = if max_wait.is_zero() {
            DEFAULT_LEASE_WAIT
        } else if max_wait > MAX_LEASE_WAIT {
            MAX_LEASE_WAIT
        } else {
            max_wait
        };
        let poll_interval = if poll_interval.is_zero() {
            Duration::from_millis(250)
        } else {
            poll_interval
        };
        if !stateful_guard_enabled() || task_id.is_empty() || chost.is_empty() {
            return WaitLeaseResult {
                acquired: true,
                host: chost,
                holder_intent_id: intent_id,
                ttl_seconds: self.effective_ttl().as_secs() as i64,
                ..Default::default()
            };
        }

        let start_wall = Instant::now();
        let start_clock = {
            let g = self.inner.lock().unwrap();
            Self::clock_now(&g)
        };
        let elapsed_seconds = || -> i64 {
            let wall_s = start_wall.elapsed().as_secs() as i64;
            let now_clk = {
                let g = self.inner.lock().unwrap();
                Self::clock_now(&g)
            };
            let clk_s = non_neg_duration(now_clk, start_clock).as_secs() as i64;
            wall_s.max(clk_s)
        };

        let try_once = || -> (WaitLeaseResult, bool) {
            if intent_id > 0 {
                let (ok, st) = self.acquire_mutation_lease_status(task_id, &chost, intent_id);
                return (
                    WaitLeaseResult {
                        acquired: ok,
                        host: chost.clone(),
                        holder_intent_id: st.holder_intent_id,
                        waited_seconds: elapsed_seconds(),
                        last_heartbeat_age_seconds: st.last_heartbeat_age_seconds,
                        ttl_seconds: st.ttl_seconds,
                        stale: st.stale,
                    },
                    ok,
                );
            }
            let sts = self.lease_statuses(task_id, &chost);
            let ttl_s = self.effective_ttl().as_secs() as i64;
            if let Some(st) = sts.first() {
                (
                    WaitLeaseResult {
                        acquired: st.stale,
                        host: chost.clone(),
                        holder_intent_id: st.holder_intent_id,
                        waited_seconds: elapsed_seconds(),
                        last_heartbeat_age_seconds: st.last_heartbeat_age_seconds,
                        ttl_seconds: st.ttl_seconds,
                        stale: st.stale,
                    },
                    st.stale,
                )
            } else {
                (
                    WaitLeaseResult {
                        acquired: true,
                        host: chost.clone(),
                        waited_seconds: elapsed_seconds(),
                        ttl_seconds: ttl_s,
                        ..Default::default()
                    },
                    true,
                )
            }
        };

        loop {
            let (res, done) = try_once();
            if done {
                return res;
            }
            let elapsed = start_wall.elapsed();
            if elapsed >= max_wait {
                return res;
            }
            let step = (max_wait - elapsed).min(poll_interval);
            tokio::time::sleep(step).await;
        }
    }

    pub fn heartbeat(&self, task_id: &str, intent_id: i64) {
        if task_id.is_empty() || intent_id <= 0 {
            return;
        }
        let prefix = format!("{}\x00", task_id);
        let mut g = self.inner.lock().unwrap();
        let now = Self::clock_now(&g);
        for (k, entry) in g.leases.iter_mut() {
            if k.starts_with(&prefix) && entry.intent_id == intent_id {
                entry.last_beat = now;
            }
        }
    }

    pub fn lease_statuses(&self, task_id: &str, host_filter: &str) -> Vec<LeaseStatus> {
        if task_id.is_empty() {
            return Vec::new();
        }
        let prefix = format!("{}\x00", task_id);
        let filter = canonical_host(host_filter);
        let g = self.inner.lock().unwrap();
        let now = Self::clock_now(&g);
        let ttl = stateful_lease_ttl();
        let mut out = Vec::new();
        for (k, entry) in &g.leases {
            if !k.starts_with(&prefix) || entry.intent_id <= 0 {
                continue;
            }
            let host = &k[prefix.len()..];
            if !filter.is_empty() && host != filter {
                continue;
            }
            out.push(build_lease_status(host, entry, now, ttl));
        }
        out.sort_by(|a, b| a.host.cmp(&b.host));
        out
    }

    pub fn release_intent(&self, task_id: &str, intent_id: i64) {
        if task_id.is_empty() || intent_id <= 0 {
            return;
        }
        let prefix = format!("{}\x00", task_id);
        let mut g = self.inner.lock().unwrap();
        g.leases
            .retain(|k, entry| !(k.starts_with(&prefix) && entry.intent_id == intent_id));
    }
}

pub fn touch_stateful_heartbeat(ctx: &InterceptContext) {
    if !stateful_guard_enabled() {
        return;
    }
    let Some(g) = &ctx.stateful_guard else { return };
    let Some(actor) = &ctx.stateful_actor else { return };
    if actor.task_id.is_empty() {
        return;
    }
    g.heartbeat(&actor.task_id, actor.intent_id);
}

fn canonical_host(host: &str) -> String {
    host.trim().to_ascii_lowercase().trim_end_matches('.').to_string()
}

fn canonical_guard_key(task_id: &str, host: &str) -> String {
    format!("{}\x00{}", task_id, canonical_host(host))
}

fn non_neg_duration(later: DateTime<Utc>, earlier: DateTime<Utc>) -> Duration {
    (later - earlier).to_std().unwrap_or(Duration::ZERO)
}

fn build_lease_status(host: &str, entry: &MutationLease, now: DateTime<Utc>, ttl: Duration) -> LeaseStatus {
    let held_age = non_neg_duration(now, entry.acquired_at);
    let beat_age = non_neg_duration(now, entry.last_beat);
    LeaseStatus {
        host: canonical_host(host),
        holder_intent_id: entry.intent_id,
        acquired_at: entry.acquired_at,
        age_seconds: held_age.as_secs() as i64,
        last_heartbeat: entry.last_beat,
        last_heartbeat_age_seconds: beat_age.as_secs() as i64,
        ttl_seconds: ttl.as_secs() as i64,
        stale: beat_age >= ttl,
    }
}

static MUTATING_METHOD_FLAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|\s)(?:-X|--request|--method)\s*=*\s*\\?["']?(?i:POST|PUT|PATCH|DELETE)\b"#).unwrap()
});
static MUTATING_BODY_FLAG_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?:^|\s)(?:-d|-F|--data[\w-]*|--json|--form[\w-]*|--upload-file|--post-data|--post-file)(?:[\s=@'"{\\]|$)"#).unwrap()
});
static CURL_ATTACHED_BODY_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bcurl\b[^;&|]*\s-[dFT]").unwrap());
static MUTATING_SCRIPT_CALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:\.(?:post|put|patch|delete)\s*\(|http\.Post|method\s*[=:]\s*["'](?:POST|PUT|PATCH|DELETE)["']|urlopen\s*\([^)]*data\s*=)"#).unwrap()
});
static SCRIPT_URL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"(?i)https?://[^\s"'<>\\)\]]+"#).unwrap());

fn is_mutating_http_method(method: &str) -> bool {
    matches!(
        method.trim().to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH" | "DELETE"
    )
}

pub fn classify_http_action(
    tool_name: &str,
    input: &[u8],
    rendered_text: &str,
    explicit_method: &str,
) -> (Vec<String>, bool) {
    let mut seen = HashSet::new();
    let mut hosts = Vec::new();
    let mut add_host = |h: &str| {
        let ch = canonical_host(h);
        if !ch.is_empty() && seen.insert(ch.clone()) {
            hosts.push(ch);
        }
    };

    if !input.is_empty() {
        for t in extract_targets(tool_name, input) {
            add_host(&t.host);
        }
    }
    if !rendered_text.is_empty() {
        let mut tl = TargetList::default();
        tl.scan(rendered_text);
        for t in &tl.targets {
            add_host(&t.host);
        }
        for m in SCRIPT_URL_RE.find_iter(rendered_text).take(16) {
            if let Ok(u) = Url::parse(m.as_str()) {
                if let Some(h) = u.host_str() {
                    add_host(h);
                }
            }
        }
    }

    if !explicit_method.is_empty() {
        return (hosts, is_mutating_http_method(explicit_method));
    }

    let mutating = if tool_name == "WebFetch" {
        #[derive(serde::Deserialize, Default)]
        struct Wf {
            #[serde(default)]
            method: String,
        }
        let wf: Wf = serde_json::from_slice(input).unwrap_or_default();
        is_mutating_http_method(&wf.method)
    } else {
        let text_owned;
        let text = if !rendered_text.is_empty() {
            rendered_text
        } else {
            text_owned = String::from_utf8_lossy(input).into_owned();
            &text_owned
        };
        MUTATING_METHOD_FLAG_RE.is_match(text)
            || MUTATING_BODY_FLAG_RE.is_match(text)
            || CURL_ATTACHED_BODY_RE.is_match(text)
            || MUTATING_SCRIPT_CALL_RE.is_match(text)
    };

    (hosts, mutating)
}

pub fn check_stateful_tool(
    ctx: &InterceptContext,
    tool_name: &str,
    input: &[u8],
    rendered_text: &str,
    explicit_method: &str,
) -> Result<(), String> {
    if !stateful_guard_enabled() {
        return Ok(());
    }
    let Some(g) = &ctx.stateful_guard else { return Ok(()) };
    let Some(actor) = &ctx.stateful_actor else { return Ok(()) };
    if actor.task_id.is_empty() {
        return Ok(());
    }
    g.heartbeat(&actor.task_id, actor.intent_id);
    let (hosts, mutating) = classify_http_action(tool_name, input, rendered_text, explicit_method);
    if hosts.is_empty() || !mutating {
        return Ok(());
    }
    for h in &hosts {
        if !g.has_baseline(&actor.task_id, h) {
            return Err(format!(
                "pre-mutation baseline required for host {}: perform a read-only GET baseline before mutating state",
                h
            ));
        }
    }
    for h in &hosts {
        let (acquired, st) = g.acquire_mutation_lease_status(&actor.task_id, h, actor.intent_id);
        if !acquired {
            return Err(format!(
                "mutation lease for host {} is held by intent #{} (held {}s, last heartbeat {}s ago, ttl {}s); call lease_status or wait_for_lease (never sleep in Bash), do read-only work on this host, or report blocked if it remains stuck",
                h, st.holder_intent_id, st.age_seconds, st.last_heartbeat_age_seconds, st.ttl_seconds
            ));
        }
    }
    Ok(())
}

pub fn record_stateful_read_only(
    ctx: &InterceptContext,
    tool_name: &str,
    input: &[u8],
    rendered_text: &str,
    explicit_method: &str,
) {
    if !stateful_guard_enabled() {
        return;
    }
    let Some(g) = &ctx.stateful_guard else { return };
    let Some(actor) = &ctx.stateful_actor else { return };
    if actor.task_id.is_empty() {
        return;
    }
    g.heartbeat(&actor.task_id, actor.intent_id);
    let (hosts, mutating) = classify_http_action(tool_name, input, rendered_text, explicit_method);
    if mutating || hosts.is_empty() {
        return;
    }
    for h in &hosts {
        g.record_baseline(&actor.task_id, h);
    }
}
