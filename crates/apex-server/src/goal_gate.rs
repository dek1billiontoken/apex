//! Ambiguity gate for task goals (port of artex server/goal_gate.go).
//!
//! A task goal must name a concrete target and be long enough to carry a
//! testable objective before any token is spent. A goal that is deliberately
//! target-less (pure analysis over provided material) opts out with the literal
//! marker `[targetless]`.

use regex::Regex;
use std::sync::LazyLock;

/// Minimum goal length in bytes, as in the Go gate (`len(g)`).
pub const GOAL_MIN_LEN: usize = 80;

const TOO_SHORT: &str = "goal is too short to carry a testable objective (min 80 chars): name the target and what counts as success; add the literal marker [targetless] only for genuinely target-less analysis tasks";
const NO_TARGET: &str = "goal names no target: include the URL/host/IP/path under test (or the literal marker [targetless] for target-less analysis tasks) so workers cannot be dispatched against an unrelated asset";

// `(?-u:\b)` keeps Go's ASCII word boundaries; `[0-9]` replaces Go's ASCII `\d`.
static TARGETLESS_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[targetless\]").unwrap());
static URL_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)(?-u:\b)https?://\S+").unwrap());
static DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?-u:\b)[a-z0-9][a-z0-9-]{1,61}\.[a-z]{2,}(:[0-9]+)?(/\S*)?(?-u:\b)").unwrap()
});
static IPV4_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u:\b)[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(:[0-9]+)?(?-u:\b)").unwrap()
});
static LOCALHOST_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(?-u:\b)localhost:[0-9]+(?-u:\b)").unwrap());
static PATH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(^|\s)/[a-z0-9_-]+(/[a-z0-9_.-]+)+").unwrap());

/// Returns a descriptive error when the goal is too ambiguous to dispatch
/// workers against. Order: explicit opt-out, length floor, then target presence
/// (URL, domain, IPv4, `localhost:port`, or absolute path).
pub fn goal_gate_check(goal: &str) -> Result<(), &'static str> {
    let g = goal.trim();
    if TARGETLESS_RE.is_match(g) {
        return Ok(());
    }
    if g.len() < GOAL_MIN_LEN {
        return Err(TOO_SHORT);
    }
    if URL_RE.is_match(g)
        || DOMAIN_RE.is_match(g)
        || IPV4_RE.is_match(g)
        || LOCALHOST_RE.is_match(g)
        || PATH_RE.is_match(g)
    {
        return Ok(());
    }
    Err(NO_TARGET)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_goals_that_name_a_target() {
        let good = [
            format!(
                "Audit {} at https://example.com/app every module for injection issues and record one finding per issue with evidence.",
                "x ".repeat(60)
            ),
            format!(
                "{}the api at target.example.org for unauthenticated data exposure, one record proof, then stop.",
                "probe ".repeat(25)
            ),
            format!(
                "{}10.0.0.5 and map every listening service before any test.",
                "recon ".repeat(25)
            ),
            format!(
                "{}localhost:3000 health endpoints respond identically before and after config reload.",
                "verify ".repeat(25)
            ),
            format!(
                "{}the module at /app/data/core for hardcoded secrets and report each hit.",
                "review ".repeat(25)
            ),
            format!(
                "[targetless] {}the attached material into a prioritized hypothesis list.",
                "summarize ".repeat(20)
            ),
            "[targetless] analyze nothing".to_string(),
        ];
        for g in &good {
            assert_eq!(goal_gate_check(g), Ok(()), "goal: {g:?}");
        }
    }

    #[test]
    fn rejects_ambiguous_goals() {
        let bad = [
            "do a thorough security review of everything and report anything interesting that comes up during the exploration phase of this audit, thanks. ".repeat(2),
            "audit the site".to_string(),
            "find bugs".to_string(),
        ];
        for g in &bad {
            assert!(goal_gate_check(g).is_err(), "goal: {g:?}");
        }
    }

    #[test]
    fn length_error_comes_before_target_error() {
        assert_eq!(goal_gate_check("audit the site"), Err(TOO_SHORT));
        let long_no_target =
            "do a thorough review of everything and report what you find, carefully ".repeat(2);
        assert_eq!(goal_gate_check(&long_no_target), Err(NO_TARGET));
    }

    #[test]
    fn targetless_marker_is_case_sensitive_and_exact() {
        // Go matches the literal marker only; a different case does not opt out.
        assert!(goal_gate_check("[TARGETLESS] analyze nothing").is_err());
    }
}
