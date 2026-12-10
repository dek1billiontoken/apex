//! Port of artex/server/llmretry.go: server-side resolution of the LLM retry policy.

use std::time::Duration;

use apex_agent_core::provider::RetryConfig;
use apex_db::DB;
use apex_db::config::LLMProfile;
use apex_db::llmretry::{LLMRetryPolicy, RetryOverride};

/// Go engine.go: extra reruns after a model_error finish, and backoff before each.
pub const MODEL_ERROR_RETRIES: i32 = 2;
pub const MODEL_ERROR_RETRY_BACKOFF: Duration = Duration::from_secs(3);
/// Go engine.go defaultEmptyTurnNudges.
pub const DEFAULT_EMPTY_TURN_NUDGES: i32 = 2;

/// retryPolicy: the global policy; no DB yields the zero policy.
pub async fn retry_policy(pg: Option<&DB>) -> LLMRetryPolicy {
    match pg {
        Some(pg) => pg.llm_retry_policy().await,
        None => LLMRetryPolicy::default(),
    }
}

/// resolveRetry layers one profile's override on top of the global policy, field by field.
pub fn resolve_retry(o: RetryOverride, pol: LLMRetryPolicy) -> RetryConfig {
    let connect = o.connect.or(pol.connect);
    let empty = o.empty.or(pol.empty);
    let stream = o.stream.or(pol.stream);
    RetryConfig {
        connect_attempts: connect.attempts,
        connect_interval: connect.interval(),
        empty_attempts: empty.attempts,
        empty_interval: empty.interval(),
        stream_attempts: stream.attempts,
        stream_interval: stream.interval(),
    }
}

/// applyProfileRetry: retry config for a profile read from the DB (None = leave unchanged).
pub fn profile_retry(p: Option<&LLMProfile>, pol: LLMRetryPolicy) -> Option<RetryConfig> {
    p.map(|p| resolve_retry(p.retry, pol))
}

/// Breaker parameters pushed into the circuit-breaker registry (applyRetryPolicy).
pub fn breaker_params(pol: &LLMRetryPolicy) -> (i32, Duration) {
    (pol.breaker.attempts, pol.breaker.interval())
}

/// modelErrorRetryPolicy (layer 5) from a policy; None = no DB.
pub fn model_error_retry_policy(pol: Option<&LLMRetryPolicy>) -> (i32, Duration) {
    let (mut retries, mut backoff) = (MODEL_ERROR_RETRIES, MODEL_ERROR_RETRY_BACKOFF);
    let Some(pol) = pol else { return (retries, backoff) };
    let rule = pol.intent;
    if rule.attempts != 0 {
        retries = rule.attempts.max(0);
    }
    let d = rule.interval();
    if d > Duration::ZERO {
        backoff = d;
    }
    (retries, backoff)
}

/// emptyTurnNudgeLimit: 0 = default, negative = disabled, >0 = that value.
pub fn empty_turn_nudge_limit(pol: Option<&LLMRetryPolicy>) -> i32 {
    let Some(pol) = pol else { return DEFAULT_EMPTY_TURN_NUDGES };
    match pol.empty.attempts {
        0 => DEFAULT_EMPTY_TURN_NUDGES,
        n if n < 0 => 0,
        n => n,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_db::llmretry::RetryRule;

    fn rule(attempts: i32, interval_ms: i32) -> RetryRule {
        RetryRule { attempts, interval_ms }
    }

    #[test]
    fn resolve_retry_unconfigured() {
        assert_eq!(resolve_retry(RetryOverride::default(), LLMRetryPolicy::default()), RetryConfig::default());
    }

    #[test]
    fn resolve_retry_from_global() {
        let pol = LLMRetryPolicy { connect: rule(5, 2000), empty: rule(-1, 0), stream: rule(4, 1500), ..Default::default() };
        let want = RetryConfig {
            connect_attempts: 5,
            connect_interval: Duration::from_secs(2),
            empty_attempts: -1,
            empty_interval: Duration::ZERO,
            stream_attempts: 4,
            stream_interval: Duration::from_millis(1500),
        };
        assert_eq!(resolve_retry(RetryOverride::default(), pol), want);
    }

    #[test]
    fn resolve_retry_profile_overrides_per_field() {
        let pol = LLMRetryPolicy { connect: rule(5, 2000), stream: rule(4, 1500), ..Default::default() };
        let over = RetryOverride { connect: rule(1, 0), stream: rule(0, 250), ..Default::default() };
        let got = resolve_retry(over, pol);
        assert_eq!((got.connect_attempts, got.connect_interval), (1, Duration::from_secs(2)));
        assert_eq!((got.stream_attempts, got.stream_interval), (4, Duration::from_millis(250)));
    }

    #[test]
    fn retry_rule_clamp() {
        let r = rule(1000, 999_999_999).clamped();
        assert_eq!(r, rule(20, 3_600_000));
        assert_eq!(rule(-5, -1).clamped(), rule(-1, 0));
    }

    #[test]
    fn intent_and_nudge_policies() {
        assert_eq!(model_error_retry_policy(None), (2, Duration::from_secs(3)));
        let pol = LLMRetryPolicy { intent: rule(-1, 500), empty: rule(-1, 0), ..Default::default() };
        assert_eq!(model_error_retry_policy(Some(&pol)), (0, Duration::from_millis(500)));
        assert_eq!(empty_turn_nudge_limit(Some(&pol)), 0);
        assert_eq!(empty_turn_nudge_limit(None), 2);
        let pol = LLMRetryPolicy { empty: rule(5, 0), ..Default::default() };
        assert_eq!(empty_turn_nudge_limit(Some(&pol)), 5);
    }
}
