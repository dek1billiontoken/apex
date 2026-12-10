//! Active-SLAM coverage mode: task modes, built-in coverage profiles and the
//! pure frontier summary helpers. Port of the pure part of ARTEX
//! `db/coverage_frontier.go`; the `AssetStore` methods that read and write the
//! `coverage_frontier` table (migration 0030) are not ported yet.

use std::collections::{BTreeMap, HashSet};
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::coverage_ledger::{
    CoverageEntry, MAX_COVERAGE_RISK_AREA, OUTCOME_NEEDS_FOLLOW_UP, OUTCOME_NO_ISSUE_FOUND,
    OUTCOME_NOT_APPLICABLE, OUTCOME_REPORTED, OUTCOME_RULED_OUT, norm_risk_area,
};

/// Existential reachability: stop once goals are proven (default).
pub const TASK_MODE_GOAL: &str = "goal";
/// Active-SLAM coverage: drive uncovered frontier cells to zero.
pub const TASK_MODE_COVERAGE: &str = "coverage";

pub const FRONTIER_STATE_UNTESTED: &str = "untested";
pub const FRONTIER_STATE_RUNNING: &str = "running";
pub const FRONTIER_STATE_VERIFIED_CLEAN: &str = "verified_clean";
pub const FRONTIER_STATE_VULNERABLE: &str = "vulnerable";
pub const FRONTIER_STATE_WAIVED: &str = "waived";
pub const FRONTIER_STATE_OUT_OF_SCOPE: &str = "out_of_scope";

pub const MAX_FRONTIER_CELLS_PER_TASK: usize = 2000;
pub const MAX_COVERAGE_RISK_CLASSES: usize = 32;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FrontierError {
    #[error("invalid task_mode: must be goal or coverage")]
    TaskModeInvalid,
    #[error("unknown coverage_profile: {0:?} (valid: {1})")]
    CoverageProfileInvalid(String, String),
    #[error("coverage risk class {0:?} exceeds max length {1}")]
    RiskClassTooLong(String, usize),
}

const COVERAGE_PROFILES: &[(&str, &[&str])] = &[
    (
        "auth_access",
        &[
            "authn_bypass",
            "session_mgmt",
            "idor_bola",
            "privilege_escalation",
            "csrf_cors",
        ],
    ),
    (
        "recon_surface",
        &[
            "subdomain_asset",
            "port_service",
            "route_discovery",
            "js_static_secrets",
            "misconfig",
        ],
    ),
    (
        "web_api",
        &[
            "route_discovery",
            "authn_authz",
            "idor_bola",
            "injection",
            "ssrf",
            "business_logic",
            "misconfig",
        ],
    ),
];

/// Sorted list of built-in coverage profile names.
pub fn coverage_profile_names() -> Vec<String> {
    let mut out: Vec<String> = COVERAGE_PROFILES
        .iter()
        .map(|(k, _)| k.to_string())
        .collect();
    out.sort();
    out
}

/// Copy of the risk classes for a built-in profile.
pub fn coverage_profile_classes(profile: &str) -> Option<Vec<String>> {
    let p = profile.trim().to_lowercase();
    COVERAGE_PROFILES
        .iter()
        .find(|(k, _)| *k == p)
        .map(|(_, cls)| cls.iter().map(|c| c.to_string()).collect())
}

/// Validates task_mode, coverage_profile, and custom risk_classes. In coverage
/// mode with neither profile nor classes given, it defaults to the curated
/// "web_api" profile so the frontier is never empty.
pub fn normalize_task_mode_and_coverage(
    mode: &str,
    profile: &str,
    classes: &[String],
) -> Result<(String, String, Vec<String>), FrontierError> {
    let mut m = mode.trim().to_lowercase();
    if m.is_empty() {
        m = TASK_MODE_GOAL.to_string();
    }
    if m != TASK_MODE_GOAL && m != TASK_MODE_COVERAGE {
        return Err(FrontierError::TaskModeInvalid);
    }
    let mut p = profile.trim().to_lowercase();
    let mut merged: Vec<String> = Vec::new();
    if !p.is_empty() {
        match coverage_profile_classes(&p) {
            Some(preset) => merged.extend(preset),
            None => {
                return Err(FrontierError::CoverageProfileInvalid(
                    p,
                    coverage_profile_names().join(", "),
                ));
            }
        }
    }
    for raw in classes {
        let c = norm_risk_area(raw);
        if c.is_empty() {
            continue;
        }
        if c.chars().count() > MAX_COVERAGE_RISK_AREA {
            return Err(FrontierError::RiskClassTooLong(c, MAX_COVERAGE_RISK_AREA));
        }
        merged.push(c);
    }
    if m == TASK_MODE_COVERAGE && merged.is_empty() {
        p = "web_api".to_string();
        merged = coverage_profile_classes(&p).unwrap_or_default();
    }
    // Deduplicate while preserving order, up to MAX_COVERAGE_RISK_CLASSES.
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for c in merged {
        if !seen.insert(c.clone()) {
            continue;
        }
        out.push(c);
        if out.len() == MAX_COVERAGE_RISK_CLASSES {
            break;
        }
    }
    Ok((m, p, out))
}

/// Uniquely identifies a cell inside a task's coverage frontier.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FrontierKey {
    pub surface: String,
    pub risk_area: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actor: String,
}

fn is_zero(v: &i64) -> bool {
    *v == 0
}

/// One row in coverage_frontier.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FrontierCell {
    pub surface: String,
    pub risk_area: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actor: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub asset_id: i64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub intent_id: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub evidence: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub waiver_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub waived_by: String,
    pub updated_at: DateTime<Utc>,
}

impl fmt::Display for FrontierCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} @ {}", self.risk_area, self.surface)?;
        if !self.actor.is_empty() {
            write!(f, " [actor={}]", self.actor)?;
        }
        Ok(())
    }
}

/// Summarizes a task's Active-SLAM frontier.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CoverageFrontierReport {
    pub task_mode: String,
    #[serde(
        rename = "coverage_profile",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub profile: String,
    #[serde(rename = "coverage_risk_classes")]
    pub risk_classes: Vec<String>,
    pub counts_by_state: BTreeMap<String, usize>,
    pub open_count: usize,
    pub total_count: usize,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub capped: bool,
    pub top_uncovered: Vec<FrontierCell>,
}

/// Maps a record_coverage outcome (with evidence/reason) to its frontier state.
pub fn frontier_state_for_outcome(e: &CoverageEntry) -> &'static str {
    let o = e.outcome.trim().to_lowercase();
    match o.as_str() {
        OUTCOME_REPORTED => FRONTIER_STATE_VULNERABLE,
        OUTCOME_NO_ISSUE_FOUND if !e.evidence.trim().is_empty() => FRONTIER_STATE_VERIFIED_CLEAN,
        OUTCOME_RULED_OUT | OUTCOME_NOT_APPLICABLE if !e.reason.trim().is_empty() => {
            FRONTIER_STATE_OUT_OF_SCOPE
        }
        OUTCOME_NEEDS_FOLLOW_UP => FRONTIER_STATE_UNTESTED,
        _ => FRONTIER_STATE_UNTESTED,
    }
}

/// Computes a deterministic report from a list of frontier cells.
pub fn build_frontier_summary(
    mode: &str,
    profile: &str,
    risk_classes: &[String],
    cells: &[FrontierCell],
    top_n: usize,
) -> CoverageFrontierReport {
    let mode = if mode.is_empty() {
        TASK_MODE_GOAL
    } else {
        mode
    };
    let mut counts = BTreeMap::new();
    let mut open: Vec<FrontierCell> = Vec::new();
    for c in cells {
        *counts.entry(c.state.clone()).or_insert(0) += 1;
        if c.state == FRONTIER_STATE_UNTESTED || c.state == FRONTIER_STATE_RUNNING {
            open.push(c.clone());
        }
    }
    // Untested before running, then risk_area -> surface -> actor.
    open.sort_by(|a, b| {
        let ra = a.state != FRONTIER_STATE_UNTESTED;
        let rb = b.state != FRONTIER_STATE_UNTESTED;
        ra.cmp(&rb)
            .then_with(|| a.risk_area.cmp(&b.risk_area))
            .then_with(|| a.surface.cmp(&b.surface))
            .then_with(|| a.actor.cmp(&b.actor))
    });
    let top_n = if top_n == 0 { 10 } else { top_n };
    let open_count = open.len();
    open.truncate(top_n);
    CoverageFrontierReport {
        task_mode: mode.to_string(),
        profile: profile.to_string(),
        risk_classes: risk_classes.to_vec(),
        counts_by_state: counts,
        open_count,
        total_count: cells.len(),
        capped: cells.len() >= MAX_FRONTIER_CELLS_PER_TASK,
        top_uncovered: open,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_defaults_and_errors() {
        let (m, p, c) = normalize_task_mode_and_coverage("", "", &[]).unwrap();
        assert_eq!((m.as_str(), p.as_str(), c.len()), ("goal", "", 0));
        let (m, p, c) = normalize_task_mode_and_coverage("Coverage", "", &[]).unwrap();
        assert_eq!((m.as_str(), p.as_str()), ("coverage", "web_api"));
        assert_eq!(c.len(), 7);
        assert_eq!(
            normalize_task_mode_and_coverage("x", "", &[]),
            Err(FrontierError::TaskModeInvalid)
        );
        assert!(normalize_task_mode_and_coverage("goal", "nope", &[]).is_err());
        assert_eq!(
            coverage_profile_names(),
            vec!["auth_access", "recon_surface", "web_api"]
        );
    }

    #[test]
    fn summary_orders_open_cells() {
        let cell = |s: &str, r: &str, st: &str| FrontierCell {
            surface: s.into(),
            risk_area: r.into(),
            state: st.into(),
            ..Default::default()
        };
        let cells = vec![
            cell("/b", "ssrf", FRONTIER_STATE_RUNNING),
            cell("/a", "xss", FRONTIER_STATE_UNTESTED),
            cell("/a", "idor", FRONTIER_STATE_UNTESTED),
            cell("/c", "x", FRONTIER_STATE_WAIVED),
        ];
        let r = build_frontier_summary("", "", &[], &cells, 0);
        assert_eq!(r.task_mode, "goal");
        assert_eq!(r.open_count, 3);
        assert_eq!(r.total_count, 4);
        assert_eq!(r.top_uncovered[0].risk_area, "idor");
        assert_eq!(r.top_uncovered[2].state, FRONTIER_STATE_RUNNING);
        assert_eq!(r.top_uncovered[0].to_string(), "idor @ /a");
    }
}
