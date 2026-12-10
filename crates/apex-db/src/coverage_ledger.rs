use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::assets::AssetStore;
use crate::coverage_frontier::{norm_coverage_actor, sync_frontier_from_entry_tx};
use crate::error::{DbError, Result};

pub const OUTCOME_REPORTED: &str = "reported";
pub const OUTCOME_NO_ISSUE_FOUND: &str = "no_issue_found";
pub const OUTCOME_RULED_OUT: &str = "ruled_out";
pub const OUTCOME_NOT_APPLICABLE: &str = "not_applicable";
pub const OUTCOME_NEEDS_FOLLOW_UP: &str = "needs_follow_up";

pub const GAP_NEEDS_FOLLOW_UP: &str = "needs_follow_up";
pub const GAP_UNRECORDED_RISK_CLASS: &str = "unrecorded_risk_class";
pub const GAP_MISSING_EVIDENCE: &str = "missing_evidence";
pub const GAP_MISSING_REASON: &str = "missing_reason";

pub const END_REASON_BUDGET: &str = "budget";

pub(crate) const MAX_COVERAGE_SURFACE: usize = 200;
pub(crate) const MAX_COVERAGE_RISK_AREA: usize = 64;
const MAX_COVERAGE_EVIDENCE: usize = 500;
const MAX_COVERAGE_REASON: usize = 500;
pub const MAX_COVERAGE_ROWS_PER_TASK: i64 = 2000;

pub fn valid_coverage_outcome(o: &str) -> bool {
    matches!(
        o,
        OUTCOME_REPORTED
            | OUTCOME_NO_ISSUE_FOUND
            | OUTCOME_RULED_OUT
            | OUTCOME_NOT_APPLICABLE
            | OUTCOME_NEEDS_FOLLOW_UP
    )
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageEntry {
    pub surface: String,
    pub risk_area: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub actor: String,
    pub outcome: String,
    pub evidence: String,
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub worker: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub intent_id: i64,
    pub updated_at: DateTime<Utc>,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoverageGap {
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub surface: String,
    pub risk_area: String,
}

impl fmt::Display for CoverageGap {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.surface.is_empty() {
            write!(f, "{} {}", self.kind, self.risk_area)
        } else {
            write!(f, "{} {} {}", self.kind, self.surface, self.risk_area)
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct CoverageCompleteness {
    pub complete: bool,
    pub state: String,
    pub caveat: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageLedger {
    pub entries: Vec<CoverageEntry>,
    pub gaps: Vec<CoverageGap>,
    pub unexamined: Vec<String>,
    pub findings_by_class: HashMap<String, i64>,
    pub completeness: Option<CoverageCompleteness>,
}

pub(crate) fn norm_risk_area(s: &str) -> String {
    normalize_coverage_field(s).to_lowercase()
}

pub fn normalize_coverage_field(s: &str) -> String {
    let mapped: String = s
        .chars()
        .map(|c| {
            if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
                ' '
            } else {
                c
            }
        })
        .collect();
    mapped.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn normalize_coverage_entry(mut e: CoverageEntry) -> Result<CoverageEntry> {
    e.surface = normalize_coverage_field(&e.surface);
    e.risk_area = norm_risk_area(&e.risk_area);
    e.evidence = normalize_coverage_field(&e.evidence);
    e.reason = normalize_coverage_field(&e.reason);
    e.actor = norm_coverage_actor(&e.actor)?;

    if e.surface.is_empty() || e.risk_area.is_empty() {
        return Err(DbError::InvalidArgument(
            "task, surface and risk_area are required".to_string(),
        ));
    }
    if !valid_coverage_outcome(&e.outcome) {
        return Err(DbError::InvalidArgument(
            "outcome must be one of reported, no_issue_found, ruled_out, not_applicable, needs_follow_up"
                .to_string(),
        ));
    }
    for (name, val, max) in [
        ("surface", &e.surface, MAX_COVERAGE_SURFACE),
        ("risk_area", &e.risk_area, MAX_COVERAGE_RISK_AREA),
        ("evidence", &e.evidence, MAX_COVERAGE_EVIDENCE),
        ("reason", &e.reason, MAX_COVERAGE_REASON),
    ] {
        if val.chars().count() > max {
            return Err(DbError::InvalidArgument(format!(
                "{name} too long (max {max})"
            )));
        }
    }
    Ok(e)
}

pub fn build_coverage_ledger(
    entries: Vec<CoverageEntry>,
    mandatory: &[String],
    c: CoverageCompleteness,
) -> CoverageLedger {
    let mut gaps = Vec::new();
    let mut seen = HashSet::new();

    for e in &entries {
        seen.insert(norm_risk_area(&e.risk_area));
        if e.outcome == OUTCOME_NEEDS_FOLLOW_UP {
            gaps.push(CoverageGap {
                kind: GAP_NEEDS_FOLLOW_UP.to_string(),
                surface: e.surface.clone(),
                risk_area: e.risk_area.clone(),
            });
        } else if e.outcome == OUTCOME_NO_ISSUE_FOUND && e.evidence.trim().is_empty() {
            gaps.push(CoverageGap {
                kind: GAP_MISSING_EVIDENCE.to_string(),
                surface: e.surface.clone(),
                risk_area: e.risk_area.clone(),
            });
        } else if (e.outcome == OUTCOME_RULED_OUT || e.outcome == OUTCOME_NOT_APPLICABLE)
            && e.reason.trim().is_empty()
        {
            gaps.push(CoverageGap {
                kind: GAP_MISSING_REASON.to_string(),
                surface: e.surface.clone(),
                risk_area: e.risk_area.clone(),
            });
        }
    }

    let mut unexamined_set = BTreeSet::new();
    for m in mandatory {
        let norm = norm_risk_area(m);
        if !norm.is_empty() && !seen.contains(&norm) {
            unexamined_set.insert(norm);
        }
    }
    let unexamined: Vec<String> = unexamined_set.into_iter().collect();
    let mut all_gaps: Vec<CoverageGap> = unexamined
        .iter()
        .map(|m| CoverageGap {
            kind: GAP_UNRECORDED_RISK_CLASS.to_string(),
            surface: String::new(),
            risk_area: m.clone(),
        })
        .collect();
    all_gaps.extend(gaps);

    CoverageLedger {
        entries,
        gaps: all_gaps,
        unexamined,
        findings_by_class: HashMap::new(),
        completeness: Some(c),
    }
}

pub fn coverage_completeness_for(
    status: &str,
    paused: bool,
    budget: bool,
    past_deadline: bool,
) -> CoverageCompleteness {
    let state = if budget {
        "budget"
    } else if status == "timeout" || (status == "done" && past_deadline) {
        "timeout"
    } else if status == "failed" {
        "aborted"
    } else if paused || status == "paused" {
        "paused"
    } else if status != "done" {
        "in_progress"
    } else {
        "complete"
    };

    if state == "complete" {
        CoverageCompleteness {
            complete: true,
            state: state.to_string(),
            caveat: "Run ended normally. Classes listed as unexamined were not tested and are not clean.".to_string(),
        }
    } else {
        CoverageCompleteness {
            complete: false,
            state: state.to_string(),
            caveat: format!(
                "Incomplete scan ({state}): the absence of a finding does not mean the target is clean; unexamined classes and open gaps were not covered."
            ),
        }
    }
}

impl<'a> AssetStore<'a> {
    pub async fn record_coverage(&self, task_id: i64, entry: CoverageEntry) -> Result<()> {
        if task_id <= 0 {
            return Err(DbError::InvalidArgument(
                "task, surface and risk_area are required".to_string(),
            ));
        }
        let e = normalize_coverage_entry(entry)?;
        let mut tx = self.db.pool.begin().await?;
        sqlx::query("SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE")
            .bind(task_id)
            .execute(&mut *tx)
            .await?;

        let row = sqlx::query(
            "SELECT EXISTS (SELECT 1 FROM coverage_ledger WHERE task_id=$1 AND surface=$2 AND risk_area=$3),
             (SELECT COUNT(*) FROM coverage_ledger WHERE task_id=$1)",
        )
        .bind(task_id)
        .bind(&e.surface)
        .bind(&e.risk_area)
        .fetch_one(&mut *tx)
        .await?;
        let exists: bool = row.try_get(0)?;
        let current: i64 = row.try_get(1)?;
        if !exists && current >= MAX_COVERAGE_ROWS_PER_TASK {
            return Err(DbError::InvalidArgument(format!(
                "coverage ledger full for this task (max {MAX_COVERAGE_ROWS_PER_TASK} entries): update an existing surface and risk_area instead"
            )));
        }

        let intent_id = (e.intent_id > 0).then_some(e.intent_id);
        sqlx::query(
            "INSERT INTO coverage_ledger_history(task_id, surface, risk_area, actor, outcome, evidence, reason, worker, intent_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)",
        )
        .bind(task_id)
        .bind(&e.surface)
        .bind(&e.risk_area)
        .bind(&e.actor)
        .bind(&e.outcome)
        .bind(&e.evidence)
        .bind(&e.reason)
        .bind(&e.worker)
        .bind(intent_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO coverage_ledger(task_id, surface, risk_area, actor, outcome, evidence, reason, worker, intent_id)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)
             ON CONFLICT (task_id, surface, risk_area) DO UPDATE SET actor=EXCLUDED.actor, outcome=EXCLUDED.outcome, evidence=EXCLUDED.evidence,
               reason=EXCLUDED.reason, worker=EXCLUDED.worker, intent_id=EXCLUDED.intent_id, updated_at=now()",
        )
        .bind(task_id)
        .bind(&e.surface)
        .bind(&e.risk_area)
        .bind(&e.actor)
        .bind(&e.outcome)
        .bind(&e.evidence)
        .bind(&e.reason)
        .bind(&e.worker)
        .bind(intent_id)
        .execute(&mut *tx)
        .await?;

        sync_frontier_from_entry_tx(&mut tx, task_id, &e).await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn coverage_entry_count(&self, task_id: i64) -> Result<i64> {
        let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM coverage_ledger WHERE task_id=$1")
            .bind(task_id)
            .fetch_one(&self.db.pool)
            .await?;
        Ok(n)
    }

    pub async fn coverage_ledger(&self, task_id: i64) -> Result<CoverageLedger> {
        let rows = sqlx::query(
            "SELECT surface, risk_area, COALESCE(actor,''), outcome, evidence, reason, worker, COALESCE(intent_id,0), updated_at
             FROM coverage_ledger WHERE task_id=$1 ORDER BY risk_area, surface",
        )
        .bind(task_id)
        .fetch_all(&self.db.pool)
        .await?;

        let mut entries = Vec::with_capacity(rows.len());
        for r in rows {
            entries.push(CoverageEntry {
                surface: r.try_get(0)?,
                risk_area: r.try_get(1)?,
                actor: r.try_get(2)?,
                outcome: r.try_get(3)?,
                evidence: r.try_get(4)?,
                reason: r.try_get(5)?,
                worker: r.try_get(6)?,
                intent_id: r.try_get(7)?,
                updated_at: r.try_get(8)?,
            });
        }

        let classes: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT lower(btrim(n.payload->>'vulnclass')) FROM exploration_nodes n
             JOIN tasks t ON t.exploration_id=n.exploration_id
             WHERE t.id=$1 AND n.kind='goal' AND COALESCE(btrim(n.payload->>'vulnclass'),'')<>'' ORDER BY 1",
        )
        .bind(task_id)
        .fetch_all(&self.db.pool)
        .await?;

        let frows = sqlx::query(
            "SELECT lower(btrim(vulnclass)), COUNT(*) FROM findings WHERE task_id=$1 AND btrim(vulnclass)<>'' GROUP BY 1",
        )
        .bind(task_id)
        .fetch_all(&self.db.pool)
        .await?;
        let mut by_class = HashMap::with_capacity(frows.len());
        for r in frows {
            let c: String = r.try_get(0)?;
            let n: i64 = r.try_get(1)?;
            by_class.insert(c, n);
        }

        let trow = sqlx::query(
            "SELECT t.status, COALESCE(t.paused,false), COALESCE(t.end_reason='budget', false),
             COALESCE(t.deadline_at IS NOT NULL AND t.completed_at IS NOT NULL AND t.completed_at >= t.deadline_at, false)
             FROM tasks t WHERE t.id=$1",
        )
        .bind(task_id)
        .fetch_one(&self.db.pool)
        .await?;

        let status: String = trow.try_get(0)?;
        let paused: bool = trow.try_get(1)?;
        let budget: bool = trow.try_get(2)?;
        let past_deadline: bool = trow.try_get(3)?;

        let mut ledger = build_coverage_ledger(
            entries,
            &classes,
            coverage_completeness_for(&status, paused, budget, past_deadline),
        );
        ledger.findings_by_class = by_class;
        Ok(ledger)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_coverage_entry() {
        assert!(valid_coverage_outcome(OUTCOME_REPORTED));
        assert!(!valid_coverage_outcome("bogus"));

        let e = normalize_coverage_entry(CoverageEntry {
            surface: "  /api/users\n ".to_string(),
            risk_area: "  IDOR ".to_string(),
            outcome: OUTCOME_NO_ISSUE_FOUND.to_string(),
            evidence: "GET /api/users/2 -> 403".to_string(),
            reason: "enforced ownership check".to_string(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(e.surface, "/api/users");
        assert_eq!(e.risk_area, "idor");
    }

    #[test]
    fn test_coverage_completeness_for() {
        let incomplete = coverage_completeness_for("done", false, true, false);
        assert!(!incomplete.complete);
        let complete = coverage_completeness_for("done", false, false, false);
        assert!(complete.complete);
    }
}
