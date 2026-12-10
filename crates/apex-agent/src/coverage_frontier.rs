use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::coverage_ledger::{
    CoverageEntry, OUTCOME_NEEDS_FOLLOW_UP, OUTCOME_NOT_APPLICABLE, OUTCOME_NO_ISSUE_FOUND,
    OUTCOME_REPORTED, OUTCOME_RULED_OUT, PLANNER_WRAPUP_MAX_GAPS,
};
use crate::data_envelope::DataEnvelope;

pub const COVERAGE_FRONTIER_FIELD: &str = "coverage_frontier";
pub const PLANNER_FRONTIER_TOP_UNCOVERED: usize = 10;
pub const PLANNER_FRONTIER_GATE_PREVIEW: usize = 5;

// Task execution modes (matching db.TaskMode* in Go).
pub const TASK_MODE_GOAL: &str = "goal";
pub const TASK_MODE_COVERAGE: &str = "coverage";

// Frontier cell states (matching db.FrontierState* in Go).
pub const FRONTIER_STATE_UNTESTED: &str = "untested";
pub const FRONTIER_STATE_RUNNING: &str = "running";
pub const FRONTIER_STATE_VERIFIED_CLEAN: &str = "verified_clean";
pub const FRONTIER_STATE_VULNERABLE: &str = "vulnerable";
pub const FRONTIER_STATE_WAIVED: &str = "waived";
pub const FRONTIER_STATE_OUT_OF_SCOPE: &str = "out_of_scope";

/// Ordered frontier states used when rendering the state breakdown summary.
const FRONTIER_STATE_ORDER: &[&str] = &[
    FRONTIER_STATE_UNTESTED,
    FRONTIER_STATE_RUNNING,
    FRONTIER_STATE_VERIFIED_CLEAN,
    FRONTIER_STATE_VULNERABLE,
    FRONTIER_STATE_OUT_OF_SCOPE,
    FRONTIER_STATE_WAIVED,
];

/// Uniquely identifies a cell inside a task's coverage frontier.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, Default)]
pub struct FrontierKey {
    pub surface: String,
    pub risk_area: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actor: String,
}

/// One row in a task's coverage frontier.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct FrontierCell {
    pub surface: String,
    pub risk_area: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actor: String,
    pub state: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub asset_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub intent_id: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub evidence: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub waiver_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub waived_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

impl fmt::Display for FrontierCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.actor.is_empty() {
            write!(f, "{} @ {}", self.risk_area, self.surface)
        } else {
            write!(
                f,
                "{} @ {} [actor={}]",
                self.risk_area, self.surface, self.actor
            )
        }
    }
}

/// Summarizes a task's Active-SLAM coverage frontier.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct CoverageFrontierReport {
    pub task_mode: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub coverage_profile: String,
    #[serde(default)]
    pub coverage_risk_classes: Vec<String>,
    #[serde(default)]
    pub counts_by_state: HashMap<String, usize>,
    pub open_count: usize,
    pub total_count: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub capped: bool,
    #[serde(default)]
    pub top_uncovered: Vec<FrontierCell>,
}

/// Maps a `record_coverage` outcome (with evidence/reason) to its corresponding
/// `coverage_frontier` state.
pub fn frontier_state_for_outcome(e: &CoverageEntry) -> &'static str {
    match e.outcome.trim().to_ascii_lowercase().as_str() {
        OUTCOME_REPORTED => FRONTIER_STATE_VULNERABLE,
        OUTCOME_NO_ISSUE_FOUND => {
            if !e.evidence.trim().is_empty() {
                FRONTIER_STATE_VERIFIED_CLEAN
            } else {
                FRONTIER_STATE_UNTESTED
            }
        }
        OUTCOME_RULED_OUT | OUTCOME_NOT_APPLICABLE => {
            if !e.reason.trim().is_empty() {
                FRONTIER_STATE_OUT_OF_SCOPE
            } else {
                FRONTIER_STATE_UNTESTED
            }
        }
        OUTCOME_NEEDS_FOLLOW_UP => FRONTIER_STATE_UNTESTED,
        _ => FRONTIER_STATE_UNTESTED,
    }
}

/// Computes a deterministic `CoverageFrontierReport` from a list of frontier
/// cells (pure function matching Go's `db.BuildFrontierSummary`).
pub fn build_frontier_summary(
    mode: &str,
    profile: &str,
    risk_classes: &[String],
    cells: &[FrontierCell],
    top_n: usize,
) -> CoverageFrontierReport {
    let resolved_mode = if mode.is_empty() {
        TASK_MODE_GOAL.to_string()
    } else {
        mode.to_string()
    };
    let mut counts: HashMap<String, usize> = HashMap::new();
    let mut open: Vec<FrontierCell> = Vec::new();
    for c in cells {
        *counts.entry(c.state.clone()).or_insert(0) += 1;
        if c.state == FRONTIER_STATE_UNTESTED || c.state == FRONTIER_STATE_RUNNING {
            open.push(c.clone());
        }
    }
    open.sort_by(|a, b| {
        // Prioritize untested before running, then deterministic risk_area -> surface -> actor.
        let a_untested = a.state == FRONTIER_STATE_UNTESTED;
        let b_untested = b.state == FRONTIER_STATE_UNTESTED;
        b_untested
            .cmp(&a_untested)
            .then_with(|| a.risk_area.cmp(&b.risk_area))
            .then_with(|| a.surface.cmp(&b.surface))
            .then_with(|| a.actor.cmp(&b.actor))
    });
    let limit = if top_n == 0 {
        PLANNER_FRONTIER_TOP_UNCOVERED
    } else {
        top_n
    };
    let open_count = open.len();
    if open.len() > limit {
        open.truncate(limit);
    }
    CoverageFrontierReport {
        task_mode: resolved_mode,
        coverage_profile: profile.to_string(),
        coverage_risk_classes: risk_classes.to_vec(),
        counts_by_state: counts,
        open_count,
        total_count: cells.len(),
        capped: false,
        top_uncovered: open,
    }
}

/// Renders the planner's Active-SLAM frontier block when the task is in
/// coverage mode. In goal mode (or when `rep` is `None`) it returns `""`.
pub fn render_coverage_frontier(
    rep: Option<&CoverageFrontierReport>,
    wrapup: bool,
    env: &DataEnvelope,
) -> String {
    let Some(rep) = rep else {
        return String::new();
    };
    if rep.task_mode != TASK_MODE_COVERAGE {
        return String::new();
    }
    let mut state_parts: Vec<String> = Vec::new();
    for &st in FRONTIER_STATE_ORDER {
        if let Some(&n) = rep.counts_by_state.get(st) {
            if n > 0 {
                state_parts.push(format!("{st} {n}"));
            }
        }
    }
    let state_summary = if state_parts.is_empty() {
        "empty".to_string()
    } else {
        state_parts.join(", ")
    };

    let mut b = String::new();
    if wrapup {
        b.push_str(&format!(
            "\n\n[Coverage frontier (coverage mode, wrap-up): {} uncovered blind spot(s) remaining out of {} total ({}).]\n",
            rep.open_count, rep.total_count, state_summary
        ));
    } else {
        b.push_str(&format!(
            "\n\n[Coverage frontier (coverage mode): open {} / total {} ({}); task completion requires 0 uncovered cells or operator waiver]",
            rep.open_count, rep.total_count, state_summary
        ));
        if !rep.coverage_risk_classes.is_empty() {
            b.push_str(&format!(
                " risk_classes=[{}]",
                rep.coverage_risk_classes.join(", ")
            ));
        }
    }
    if rep.top_uncovered.is_empty() {
        return b;
    }
    let lines: Vec<String> = rep
        .top_uncovered
        .iter()
        .map(|c| format!("- {c}"))
        .collect();
    b.push_str(
        "\nTop uncovered blind spots (dispatch intents targeting these and record outcomes via record_coverage):\n",
    );
    b.push_str(&env.wrap(COVERAGE_FRONTIER_FIELD, &lines.join("\n")));
    if rep.open_count > rep.top_uncovered.len() {
        let rem = rep.open_count - rep.top_uncovered.len();
        b.push_str(&format!("\n- and {rem} more uncovered cells"));
    }
    b
}

/// Returns a non-empty refusal message when the task is in coverage mode and
/// still has uncovered frontier cells. In goal mode (or when 0 open cells
/// remain), returns `""`.
pub fn coverage_frontier_blocker_from_report(rep: Option<&CoverageFrontierReport>) -> String {
    let Some(rep) = rep else {
        return String::new();
    };
    if rep.task_mode != TASK_MODE_COVERAGE || rep.open_count == 0 {
        return String::new();
    }
    let preview: Vec<String> = rep.top_uncovered.iter().map(|c| c.to_string()).collect();
    let mut detail = preview.join("; ");
    if rep.open_count > preview.len() {
        let rem = rep.open_count - preview.len();
        detail.push_str(&format!(" (+{rem} more)"));
    }
    format!(
        "coverage mode requires 0 uncovered frontier cells ({} remaining: {}); cover them via record_coverage or have an operator waive them",
        rep.open_count, detail
    )
}

/// Returns the number of uncovered frontier cells of a coverage-mode task, and
/// 0 in goal mode (or when `rep` is `None`).
pub fn coverage_frontier_open_from_report(rep: Option<&CoverageFrontierReport>) -> usize {
    match rep {
        Some(r) if r.task_mode == TASK_MODE_COVERAGE => r.open_count,
        _ => 0,
    }
}

/// Callback type for loading a task's `CoverageFrontierReport` (matching Go's
/// `ToolSet.frontierSummaryFn`).
pub type FrontierSummaryFn =
    Arc<dyn Fn(i64, usize) -> Result<Option<CoverageFrontierReport>, String> + Send + Sync>;

/// Helper bundling the frontier loader state previously held on Go's `ToolSet`.
#[derive(Clone, Default)]
pub struct CoverageFrontierContext {
    pub task_id: i64,
    pub coverage_disabled: bool,
    pub frontier_summary_fn: Option<FrontierSummaryFn>,
}

impl CoverageFrontierContext {
    pub fn load_coverage_frontier(
        &self,
        top_n: usize,
    ) -> Result<Option<CoverageFrontierReport>, String> {
        if let Some(ref f) = self.frontier_summary_fn {
            return f(self.task_id, top_n);
        }
        Ok(None)
    }

    /// Returns the planner's Active-SLAM frontier block when the task is in
    /// coverage mode. In goal mode or when coverage is disabled it returns `""`.
    pub fn coverage_frontier_block(&self, wrapup: bool, env: &DataEnvelope) -> String {
        if self.coverage_disabled {
            return String::new();
        }
        let limit = if wrapup {
            PLANNER_WRAPUP_MAX_GAPS
        } else {
            PLANNER_FRONTIER_TOP_UNCOVERED
        };
        let Ok(Some(rep)) = self.load_coverage_frontier(limit) else {
            return String::new();
        };
        if rep.task_mode != TASK_MODE_COVERAGE {
            return String::new();
        }
        render_coverage_frontier(Some(&rep), wrapup, env)
    }

    /// Returns a non-empty refusal message when the task is in coverage mode
    /// and still has uncovered frontier cells.
    pub fn coverage_frontier_blocker(&self) -> Result<String, String> {
        let rep = self.load_coverage_frontier(PLANNER_FRONTIER_GATE_PREVIEW)?;
        Ok(coverage_frontier_blocker_from_report(rep.as_ref()))
    }

    /// Returns the number of uncovered frontier cells of a coverage-mode task,
    /// and 0 in goal mode.
    pub fn coverage_frontier_open(&self) -> Result<usize, String> {
        let rep = self.load_coverage_frontier(1)?;
        Ok(coverage_frontier_open_from_report(rep.as_ref()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::data_envelope::new_data_envelope;

    #[test]
    fn test_render_coverage_frontier_envelope() {
        let env = new_data_envelope();
        let rep = build_frontier_summary(
            TASK_MODE_COVERAGE,
            "web_api",
            &["idor_bola".to_string()],
            &[FrontierCell {
                surface: "https://api.example.com/orders".to_string(),
                risk_area: "idor_bola".to_string(),
                state: FRONTIER_STATE_UNTESTED.to_string(),
                actor: "user_a".to_string(),
                ..Default::default()
            }],
            5,
        );
        let got = render_coverage_frontier(Some(&rep), false, &env);
        assert!(
            got.contains("open 1 / total 1"),
            "missing open/total summary: {got}"
        );
        assert!(
            got.contains(&format!("field={COVERAGE_FRONTIER_FIELD}")),
            "missing envelope field: {got}"
        );
        assert!(
            got.contains("idor_bola @ https://api.example.com/orders [actor=user_a]"),
            "missing formatted cell: {got}"
        );
        assert!(got.contains("risk_classes=[idor_bola]"));

        // Goal mode renders empty.
        let goal_rep = build_frontier_summary(TASK_MODE_GOAL, "", &[], &[], 5);
        assert_eq!(render_coverage_frontier(Some(&goal_rep), false, &env), "");
    }

    #[test]
    fn test_render_coverage_frontier_wrapup_and_overflow() {
        let env = new_data_envelope();
        let cells = vec![
            FrontierCell {
                surface: "https://api.example.com/a".to_string(),
                risk_area: "injection".to_string(),
                state: FRONTIER_STATE_UNTESTED.to_string(),
                ..Default::default()
            },
            FrontierCell {
                surface: "https://api.example.com/b".to_string(),
                risk_area: "idor_bola".to_string(),
                state: FRONTIER_STATE_RUNNING.to_string(),
                ..Default::default()
            },
            FrontierCell {
                surface: "https://api.example.com/c".to_string(),
                risk_area: "ssrf".to_string(),
                state: FRONTIER_STATE_VERIFIED_CLEAN.to_string(),
                ..Default::default()
            },
        ];
        let rep = build_frontier_summary(TASK_MODE_COVERAGE, "web_api", &[], &cells, 1);
        assert_eq!(rep.open_count, 2);
        assert_eq!(rep.total_count, 3);
        assert_eq!(rep.top_uncovered.len(), 1);
        // Untested is prioritized ahead of running.
        assert_eq!(rep.top_uncovered[0].state, FRONTIER_STATE_UNTESTED);

        let wrapup = render_coverage_frontier(Some(&rep), true, &env);
        assert!(wrapup.contains("wrap-up): 2 uncovered blind spot(s) remaining out of 3 total"));
        assert!(wrapup.contains("untested 1, running 1, verified_clean 1"));
        assert!(wrapup.contains("- and 1 more uncovered cells"));
    }

    #[test]
    fn test_coverage_frontier_blocker_and_open_counts() {
        let open_rep = build_frontier_summary(
            TASK_MODE_COVERAGE,
            "web_api",
            &["idor_bola".to_string(), "injection".to_string()],
            &[
                FrontierCell {
                    surface: "https://api.example.com/users".to_string(),
                    risk_area: "idor_bola".to_string(),
                    state: FRONTIER_STATE_UNTESTED.to_string(),
                    ..Default::default()
                },
                FrontierCell {
                    surface: "https://api.example.com/search".to_string(),
                    risk_area: "injection".to_string(),
                    state: FRONTIER_STATE_UNTESTED.to_string(),
                    ..Default::default()
                },
            ],
            1,
        );
        let ctx = CoverageFrontierContext {
            task_id: 42,
            coverage_disabled: false,
            frontier_summary_fn: Some(Arc::new(move |_, _| Ok(Some(open_rep.clone())))),
        };
        let blocker = ctx.coverage_frontier_blocker().unwrap();
        assert!(blocker.contains("coverage mode requires 0 uncovered frontier cells (2 remaining:"));
        assert!(blocker.contains("(+1 more)"));
        assert_eq!(ctx.coverage_frontier_open().unwrap(), 2);

        // Closed frontier (verified_clean + waived) unblocks.
        let closed_rep = build_frontier_summary(
            TASK_MODE_COVERAGE,
            "web_api",
            &["idor_bola".to_string(), "injection".to_string()],
            &[
                FrontierCell {
                    surface: "https://api.example.com/users".to_string(),
                    risk_area: "idor_bola".to_string(),
                    state: FRONTIER_STATE_VERIFIED_CLEAN.to_string(),
                    ..Default::default()
                },
                FrontierCell {
                    surface: "https://api.example.com/search".to_string(),
                    risk_area: "injection".to_string(),
                    state: FRONTIER_STATE_WAIVED.to_string(),
                    ..Default::default()
                },
            ],
            5,
        );
        let closed_ctx = CoverageFrontierContext {
            task_id: 42,
            coverage_disabled: false,
            frontier_summary_fn: Some(Arc::new(move |_, _| Ok(Some(closed_rep.clone())))),
        };
        assert_eq!(closed_ctx.coverage_frontier_blocker().unwrap(), "");
        assert_eq!(closed_ctx.coverage_frontier_open().unwrap(), 0);

        // Goal mode is never blocked.
        let goal_rep = build_frontier_summary(
            TASK_MODE_GOAL,
            "",
            &[],
            &[FrontierCell {
                surface: "/x".to_string(),
                risk_area: "sqli".to_string(),
                state: FRONTIER_STATE_UNTESTED.to_string(),
                ..Default::default()
            }],
            5,
        );
        let goal_ctx = CoverageFrontierContext {
            task_id: 42,
            coverage_disabled: false,
            frontier_summary_fn: Some(Arc::new(move |_, _| Ok(Some(goal_rep.clone())))),
        };
        assert_eq!(goal_ctx.coverage_frontier_blocker().unwrap(), "");
        assert_eq!(goal_ctx.coverage_frontier_open().unwrap(), 0);

        // Unreadable frontier propagates error.
        let err_ctx = CoverageFrontierContext {
            task_id: 42,
            coverage_disabled: false,
            frontier_summary_fn: Some(Arc::new(|_, _| Err("frontier unavailable".to_string()))),
        };
        assert_eq!(
            err_ctx.coverage_frontier_open().unwrap_err(),
            "frontier unavailable"
        );
        assert_eq!(
            err_ctx.coverage_frontier_blocker().unwrap_err(),
            "frontier unavailable"
        );
    }

    #[test]
    fn test_frontier_state_for_outcome() {
        assert_eq!(
            frontier_state_for_outcome(&CoverageEntry {
                outcome: OUTCOME_REPORTED.to_string(),
                ..Default::default()
            }),
            FRONTIER_STATE_VULNERABLE
        );
        assert_eq!(
            frontier_state_for_outcome(&CoverageEntry {
                outcome: OUTCOME_NO_ISSUE_FOUND.to_string(),
                evidence: "HTTP 403".to_string(),
                ..Default::default()
            }),
            FRONTIER_STATE_VERIFIED_CLEAN
        );
        assert_eq!(
            frontier_state_for_outcome(&CoverageEntry {
                outcome: OUTCOME_NO_ISSUE_FOUND.to_string(),
                ..Default::default()
            }),
            FRONTIER_STATE_UNTESTED
        );
        assert_eq!(
            frontier_state_for_outcome(&CoverageEntry {
                outcome: OUTCOME_RULED_OUT.to_string(),
                reason: "static asset".to_string(),
                ..Default::default()
            }),
            FRONTIER_STATE_OUT_OF_SCOPE
        );
        assert_eq!(
            frontier_state_for_outcome(&CoverageEntry {
                outcome: OUTCOME_NEEDS_FOLLOW_UP.to_string(),
                ..Default::default()
            }),
            FRONTIER_STATE_UNTESTED
        );
    }
}
