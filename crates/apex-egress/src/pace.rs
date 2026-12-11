use crate::egress::{current, sleep_with_cancel, EgressContext, EgressError, Governor};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use url::Url;

/// PaceUser is the user and password of the marker userinfo.
pub const PACE_USER: &str = "apex-pace";
const LEGACY_PACE_USER: &str = "artex-pace";

/// MarkProxyURL returns raw with the marker userinfo. raw is returned unchanged
/// when it does not parse or already carries a userinfo.
pub fn mark_proxy_url(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let Ok(mut u) = Url::parse(raw) else {
        return raw.to_string();
    };
    if !u.has_host() || !u.username().is_empty() || u.password().is_some() {
        return raw.to_string();
    }
    let _ = u.set_username(PACE_USER);
    let _ = u.set_password(Some(PACE_USER));
    let out = u.to_string();
    // Go's url.String keeps an empty path; the url crate normalizes it to "/".
    let authority = raw.split_once("://").map_or(raw, |(_, rest)| rest);
    if !authority.contains(['/', '?', '#']) {
        if let Some(trimmed) = out.strip_suffix('/') {
            return trimmed.to_string();
        }
    }
    out
}

/// IsPaceMarker reports whether a Proxy-Authorization value is Basic
/// credentials for PaceUser.
pub fn is_pace_marker(proxy_authorization: &str) -> bool {
    let trimmed = proxy_authorization.trim();
    let Some((scheme, enc)) = trimmed.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("Basic") {
        return false;
    }
    let Ok(dec) = STANDARD.decode(enc.trim()) else {
        return false;
    };
    let Ok(s) = std::str::from_utf8(&dec) else {
        return false;
    };
    let user = s.split(':').next().unwrap_or("");
    user == PACE_USER || user == LEGACY_PACE_USER
}

/// Wait paces one request to host_key under the current profile.
pub async fn wait(ctx: &EgressContext, host_key: &str) -> Result<(), EgressError> {
    current().wait(ctx, host_key).await
}

impl Governor {
    /// Wait takes a token of the host's bucket plus the jitter, as a governed request
    /// does, and counts the request in the host's noise counter.
    pub async fn wait(&self, ctx: &EgressContext, host_key: &str) -> Result<(), EgressError> {
        if self.off() {
            return Ok(());
        }
        let h = self.host(host_key);
        let delay = self.reserve(&h) + self.jitter();
        let res = sleep_with_cancel(ctx, delay).await;
        h.record_wait_sent();
        res
    }
}
