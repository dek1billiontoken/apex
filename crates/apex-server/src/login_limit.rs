use axum::http::HeaderMap;
use ipnet::IpNet;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

/// Login attempts are limited per client IP, never per account: a per-account
/// lockout would let anyone lock the admin out by failing on purpose.
pub const LOGIN_MAX_ATTEMPTS: usize = 10;
pub const LOGIN_WINDOW: Duration = Duration::from_secs(60);
pub const LOGIN_BASE_BLOCK: Duration = Duration::from_secs(60);
pub const LOGIN_MAX_BLOCK: Duration = Duration::from_secs(15 * 60);
pub const LOGIN_SWEEP_EVERY: Duration = Duration::from_secs(60);
pub const LOGIN_MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone)]
struct LoginEntry {
    attempts: usize,
    window_start: Instant,
    blocked_until: Option<Instant>,
    block: Duration,
    last_seen: Instant,
}

/// Counts login attempts per IP. Past `LOGIN_MAX_ATTEMPTS` in one `LOGIN_WINDOW`,
/// the IP is blocked for `LOGIN_BASE_BLOCK`; every attempt while blocked, and
/// every later block, doubles the block up to `LOGIN_MAX_BLOCK`.
pub struct LoginLimiter {
    entries: Mutex<HashMap<String, LoginEntry>>,
    last_sweep: Mutex<Instant>,
    max_entries: usize,
}

impl Default for LoginLimiter {
    fn default() -> Self {
        Self::new()
    }
}

impl LoginLimiter {
    pub fn new() -> Self {
        Self::with_max_entries(LOGIN_MAX_ENTRIES)
    }

    pub fn with_max_entries(max_entries: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            last_sweep: Mutex::new(Instant::now()),
            max_entries: max_entries.max(1),
        }
    }

    /// Records one attempt from `ip` at the current wall/monotonic instant.
    /// Returns `None` when the attempt may proceed, or `Some(wait)` when blocked.
    pub fn allow(&self, ip: &str) -> Option<Duration> {
        self.allow_at(ip, Instant::now())
    }

    /// Deterministic variant of `allow` accepting an explicit `now` instant.
    pub fn allow_at(&self, ip: &str, now: Instant) -> Option<Duration> {
        self.sweep(now);
        let mut guard = self.entries.lock();
        if !guard.contains_key(ip) && guard.len() >= self.max_entries {
            evict_oldest(&mut guard, now);
        }
        let e = guard.entry(ip.to_string()).or_insert_with(|| LoginEntry {
            attempts: 0,
            window_start: now,
            blocked_until: None,
            block: Duration::ZERO,
            last_seen: now,
        });
        e.last_seen = now;
        if let Some(until) = e.blocked_until {
            if now < until {
                e.block = (e.block * 2).min(LOGIN_MAX_BLOCK);
                e.blocked_until = Some(now + e.block);
                return Some(e.block);
            }
        }
        if now.saturating_duration_since(e.window_start) >= LOGIN_WINDOW {
            e.attempts = 0;
            e.window_start = now;
        }
        if e.attempts >= LOGIN_MAX_ATTEMPTS {
            e.block = if e.block.is_zero() {
                LOGIN_BASE_BLOCK
            } else {
                (e.block * 2).min(LOGIN_MAX_BLOCK)
            };
            e.blocked_until = Some(now + e.block);
            e.attempts = 0;
            e.window_start = now;
            return Some(e.block);
        }
        e.attempts += 1;
        None
    }

    /// Forgets `ip` after a successful login.
    pub fn reset(&self, ip: &str) {
        self.entries.lock().remove(ip);
    }

    pub fn len(&self) -> usize {
        self.entries.lock().len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.lock().is_empty()
    }

    fn sweep(&self, now: Instant) {
        let mut last = self.last_sweep.lock();
        if now.saturating_duration_since(*last) < LOGIN_SWEEP_EVERY {
            return;
        }
        *last = now;
        let mut guard = self.entries.lock();
        guard.retain(|_, e| now.saturating_duration_since(e.last_seen) < LOGIN_MAX_BLOCK);
    }
}

/// Drops the least recently seen entry that is not inside an active block.
/// When every entry is blocked, drops the one whose block ends soonest.
fn evict_oldest(entries: &mut HashMap<String, LoginEntry>, now: Instant) {
    let mut oldest: Option<(String, Instant)> = None;
    for (ip, e) in entries.iter() {
        if e.blocked_until.map(|u| now < u).unwrap_or(false) {
            continue;
        }
        if oldest.as_ref().map(|(_, t)| e.last_seen < *t).unwrap_or(true) {
            oldest = Some((ip.clone(), e.last_seen));
        }
    }
    if oldest.is_none() {
        for (ip, e) in entries.iter() {
            if let Some(u) = e.blocked_until {
                if oldest.as_ref().map(|(_, t)| u < *t).unwrap_or(true) {
                    oldest = Some((ip.clone(), u));
                }
            }
        }
    }
    if let Some((ip, _)) = oldest {
        entries.remove(&ip);
    }
}

/// Parses comma-separated CIDRs or bare IP addresses into `IpNet` prefixes.
pub fn parse_trusted_proxies(raw: &str) -> Result<Vec<IpNet>, String> {
    let mut out = Vec::new();
    for part in raw.split(',') {
        let f = part.trim();
        if f.is_empty() {
            continue;
        }
        if let Ok(net) = f.parse::<IpNet>() {
            out.push(net.trunc());
            continue;
        }
        if let Ok(ip) = f.parse::<IpAddr>() {
            let ip = unmap_ip(ip);
            out.push(IpNet::from(ip));
            continue;
        }
        return Err(format!("{f:?} is not a CIDR or an IP address"));
    }
    Ok(out)
}

fn unmap_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

pub fn is_trusted_ip(ip: IpAddr, trusted: &[IpNet]) -> bool {
    let ip = unmap_ip(ip);
    trusted.iter().any(|net| net.contains(&ip))
}

/// Extracts the client IP for rate limiting: uses the TCP peer unless the peer
/// is in `trusted`, in which case `X-Forwarded-For` is walked from the right
/// past trusted hops to the first untrusted hop.
pub fn client_ip(headers: &HeaderMap, peer: Option<SocketAddr>, trusted: &[IpNet]) -> String {
    let peer_ip = match peer {
        Some(sa) => sa.ip(),
        None => return String::new(),
    };
    if !is_trusted_ip(peer_ip, trusted) {
        return unmap_ip(peer_ip).to_string();
    }
    let mut chosen = peer_ip;
    let joined: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    if !joined.is_empty() {
        let combined = joined.join(",");
        for raw in combined.split(',').rev() {
            let trimmed = raw.trim();
            if let Ok(hop) = trimmed.parse::<IpAddr>() {
                chosen = hop;
                if !is_trusted_ip(hop, trusted) {
                    break;
                }
            } else {
                break;
            }
        }
    }
    unmap_ip(chosen).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    #[test]
    fn allows_up_to_max_then_exponential_backoff_to_cap() {
        let lim = LoginLimiter::new();
        let t0 = Instant::now();
        for _ in 0..LOGIN_MAX_ATTEMPTS {
            assert_eq!(lim.allow_at("203.0.113.10", t0), None);
        }
        // 11th triggers base block (60s).
        assert_eq!(lim.allow_at("203.0.113.10", t0), Some(LOGIN_BASE_BLOCK));
        // Attempt during block doubles to 120s, 240s, 480s, 900s (cap).
        assert_eq!(
            lim.allow_at("203.0.113.10", t0 + Duration::from_secs(1)),
            Some(Duration::from_secs(120))
        );
        assert_eq!(
            lim.allow_at("203.0.113.10", t0 + Duration::from_secs(2)),
            Some(Duration::from_secs(240))
        );
        assert_eq!(
            lim.allow_at("203.0.113.10", t0 + Duration::from_secs(3)),
            Some(Duration::from_secs(480))
        );
        assert_eq!(
            lim.allow_at("203.0.113.10", t0 + Duration::from_secs(4)),
            Some(LOGIN_MAX_BLOCK)
        );
        // Capped at LOGIN_MAX_BLOCK.
        assert_eq!(
            lim.allow_at("203.0.113.10", t0 + Duration::from_secs(5)),
            Some(LOGIN_MAX_BLOCK)
        );
    }

    #[test]
    fn window_expiry_resets_attempts_and_reset_clears_ip() {
        let lim = LoginLimiter::new();
        let t0 = Instant::now();
        for _ in 0..LOGIN_MAX_ATTEMPTS {
            assert_eq!(lim.allow_at("198.51.100.1", t0), None);
        }
        // After window passes, attempts reset without blocking.
        let t1 = t0 + LOGIN_WINDOW + Duration::from_secs(1);
        assert_eq!(lim.allow_at("198.51.100.1", t1), None);
        assert_eq!(lim.len(), 1);
        lim.reset("198.51.100.1");
        assert!(lim.is_empty());
    }

    #[test]
    fn sweep_drops_idle_entries_and_eviction_preserves_active_block() {
        let lim = LoginLimiter::with_max_entries(2);
        let t0 = Instant::now();
        // Block IP A.
        for _ in 0..=LOGIN_MAX_ATTEMPTS {
            lim.allow_at("10.0.0.1", t0);
        }
        // Touch IP B (not blocked).
        assert_eq!(lim.allow_at("10.0.0.2", t0 + Duration::from_secs(1)), None);
        // Inserting IP C should evict unblocked IP B, keeping blocked IP A.
        assert_eq!(lim.allow_at("10.0.0.3", t0 + Duration::from_secs(2)), None);
        assert_eq!(lim.len(), 2);
        // IP A is still blocked.
        assert!(lim.allow_at("10.0.0.1", t0 + Duration::from_secs(3)).is_some());

        // Sweeping after LOGIN_MAX_BLOCK idle removes stale entries.
        let t_idle = t0 + LOGIN_MAX_BLOCK + Duration::from_secs(65);
        assert_eq!(lim.allow_at("10.0.0.4", t_idle), None);
        assert_eq!(lim.len(), 1);
    }

    #[test]
    fn trusted_proxies_and_xff_resolution() {
        let trusted = parse_trusted_proxies("10.0.0.0/8, 127.0.0.1").unwrap();
        assert!(parse_trusted_proxies("not-an-ip").is_err());

        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 198.51.100.9, 10.1.2.3"),
        );

        let trusted_peer: SocketAddr = "10.0.0.5:4321".parse().unwrap();
        assert_eq!(client_ip(&headers, Some(trusted_peer), &trusted), "198.51.100.9");

        // Untrusted peer must ignore X-Forwarded-For.
        let untrusted_peer: SocketAddr = "203.0.113.7:4321".parse().unwrap();
        assert_eq!(client_ip(&headers, Some(untrusted_peer), &trusted), "203.0.113.7");
    }
}
