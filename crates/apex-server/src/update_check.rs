//! Port of artex/server/update_check.go.
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const UPDATE_CHECK_URL: &str = "https://api.github.com/repos/BaaRai/ARTEX/releases/latest";
pub const UPDATE_CHECK_INTERVAL: Duration = Duration::from_secs(24 * 3600);

pub fn update_check_enabled() -> bool {
    matches!(
        std::env::var("ARTEX_UPDATE_CHECK").unwrap_or_default().trim().to_lowercase().as_str(),
        "1" | "true" | "on" | "yes"
    )
}

pub type FetchFn = Arc<
    dyn Fn() -> futures::future::BoxFuture<'static, Result<String, String>> + Send + Sync,
>;

struct State {
    checked_at: Option<Instant>,
    tag: String,
}

/// Caches the last check (time + latest tag). A failed check also stamps the time.
pub struct UpdateCheck {
    pub enabled: bool,
    fetch: FetchFn,
    state: tokio::sync::Mutex<State>,
}

impl UpdateCheck {
    pub fn new(enabled: bool, fetch: FetchFn) -> Self {
        Self { enabled, fetch, state: tokio::sync::Mutex::new(State { checked_at: None, tag: String::new() }) }
    }

    pub fn from_env() -> Self {
        Self::new(update_check_enabled(), Arc::new(|| Box::pin(fetch_latest_release())))
    }

    /// Returns the latest release tag when newer than current, fetching at most
    /// once per UPDATE_CHECK_INTERVAL; "" otherwise.
    pub async fn newer_version(&self, now: Instant, current: &str) -> String {
        if !self.enabled {
            return String::new();
        }
        let mut st = self.state.lock().await;
        let due = match st.checked_at {
            None => true,
            Some(t) => now.saturating_duration_since(t) >= UPDATE_CHECK_INTERVAL,
        };
        if due {
            st.checked_at = Some(now);
            st.tag = (self.fetch)().await.unwrap_or_default();
        }
        if !st.tag.is_empty() && version_less(current, &st.tag) {
            return st.tag.clone();
        }
        String::new()
    }
}

/// Sends only a generic User-Agent: no cookies, no host or user identifiers.
pub async fn fetch_latest_release() -> Result<String, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(UPDATE_CHECK_URL)
        .header("User-Agent", "artex-update-check")
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if resp.status() != reqwest::StatusCode::OK {
        return Err(format!("update check: {}", resp.status()));
    }
    #[derive(serde::Deserialize)]
    struct Body {
        #[serde(default)]
        tag_name: String,
    }
    let b: Body = resp.json().await.map_err(|e| e.to_string())?;
    Ok(b.tag_name)
}

pub fn version_less(a: &str, b: &str) -> bool {
    match (parse_version(a), parse_version(b)) {
        (Some(pa), Some(pb)) => pa < pb,
        _ => false,
    }
}

fn parse_version(s: &str) -> Option<[i64; 3]> {
    let s = s.trim();
    let mut s = s.strip_prefix('v').unwrap_or(s);
    if let Some(i) = s.find(['-', '+']) {
        s = &s[..i];
    }
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() > 3 {
        return None;
    }
    let mut out = [0i64; 3];
    for (i, p) in parts.iter().enumerate() {
        // Go's strconv.Atoi accepts a leading sign; i64::parse does too.
        out[i] = p.parse().ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn counting(res: Result<String, String>) -> (FetchFn, Arc<AtomicUsize>) {
        let n = Arc::new(AtomicUsize::new(0));
        let n2 = n.clone();
        let f: FetchFn = Arc::new(move || {
            n2.fetch_add(1, Ordering::SeqCst);
            let r = res.clone();
            Box::pin(async move { r })
        });
        (f, n)
    }

    #[tokio::test]
    async fn update_check_off_by_default() {
        let (f, n) = counting(Ok("v9.9.9".into()));
        let u = UpdateCheck::new(false, f);
        assert_eq!(u.newer_version(Instant::now(), "2.0.0").await, "");
        assert_eq!(n.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn update_check_once_per_24h() {
        let (f, n) = counting(Ok("v2.3.0".into()));
        let u = UpdateCheck::new(true, f);
        let t0 = Instant::now();
        assert_eq!(u.newer_version(t0, "2.2.0").await, "v2.3.0");
        assert_eq!(u.newer_version(t0 + Duration::from_secs(3600), "2.2.0").await, "v2.3.0");
        assert_eq!(n.load(Ordering::SeqCst), 1);
        u.newer_version(t0 + UPDATE_CHECK_INTERVAL, "2.2.0").await;
        assert_eq!(n.load(Ordering::SeqCst), 2);
        assert_eq!(u.newer_version(t0 + UPDATE_CHECK_INTERVAL, "2.3.0").await, "");
    }

    #[tokio::test]
    async fn update_check_failure_shows_nothing_and_waits() {
        let (f, n) = counting(Err("down".into()));
        let u = UpdateCheck::new(true, f);
        let t0 = Instant::now();
        assert_eq!(u.newer_version(t0, "2.2.0").await, "");
        assert_eq!(u.newer_version(t0 + Duration::from_secs(60), "2.2.0").await, "");
        assert_eq!(n.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn version_less_cases() {
        for (a, b, want) in [
            ("2.2.0", "v2.3.0", true),
            ("v2.2.0", "v2.2.0", false),
            ("2.10.0", "v2.9.0", false),
            ("2.2.0-3-gabc123-dirty", "v2.2.1", true),
            ("dev", "v9.0.0", false),
            ("2.2.0", "not-a-tag", false),
        ] {
            assert_eq!(version_less(a, b), want, "{a} {b}");
        }
    }
}
