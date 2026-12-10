//! Port of artex/server/noise.go.

use apex_db::DB;
use apex_egress::Profile;
use serde_json::{Value, json};
use tracing::warn;

/// Go manager.go settingNoiseProfile.
pub const SETTING_NOISE_PROFILE: &str = "noise_profile";

/// Pure part of startupNoiseProfile: stored value (if valid) else env profile.
pub fn resolve_startup_noise_profile(stored: Option<&str>) -> Profile {
    if let Some(v) = stored {
        let (p, valid) = apex_egress::profile_by_name(v);
        if valid {
            return p;
        }
        warn!("[egress] stored {SETTING_NOISE_PROFILE}={v:?} is not off, quiet, balanced or aggressive; using ARTEX_NOISE_PROFILE");
    }
    apex_egress::profile_from_env()
}

/// startupNoiseProfile: the stored noise_profile setting when valid, else ARTEX_NOISE_PROFILE.
pub async fn startup_noise_profile(pg: &DB) -> Profile {
    let stored = match pg.get_setting(SETTING_NOISE_PROFILE).await {
        Ok(v) => v,
        Err(e) => {
            warn!("[egress] read {SETTING_NOISE_PROFILE} setting: {e}; using ARTEX_NOISE_PROFILE");
            None
        }
    };
    resolve_startup_noise_profile(stored.as_deref())
}

/// noiseStatus body: current profile name and the governor's per-host counters.
pub fn noise_status_body() -> Value {
    let g = apex_egress::current();
    json!({"profile": g.profile().name, "hosts": serde_json::to_value(g.snapshot()).unwrap_or(Value::Null)})
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_valid_profile_wins_invalid_falls_back() {
        assert_eq!(resolve_startup_noise_profile(Some("balanced")).name, "balanced");
        let env = apex_egress::profile_from_env().name;
        assert_eq!(resolve_startup_noise_profile(Some("loud")).name, env);
        assert_eq!(resolve_startup_noise_profile(None).name, env);
    }
}
