use std::collections::{HashMap, HashSet};
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Row, Transaction};

use crate::assets::{Asset, AssetStore};
use crate::coverage_ledger::{
    norm_risk_area, normalize_coverage_field, CoverageEntry, MAX_COVERAGE_RISK_AREA,
    MAX_COVERAGE_SURFACE, OUTCOME_NEEDS_FOLLOW_UP, OUTCOME_NOT_APPLICABLE, OUTCOME_NO_ISSUE_FOUND,
    OUTCOME_REPORTED, OUTCOME_RULED_OUT,
};
use crate::error::{DbError, Result};
use crate::task_scope::cov_target_cte;

/// Task execution modes.
pub const TASK_MODE_GOAL: &str = "goal";
pub const TASK_MODE_COVERAGE: &str = "coverage";

/// Frontier cell states.
pub const FRONTIER_STATE_UNTESTED: &str = "untested";
pub const FRONTIER_STATE_RUNNING: &str = "running";
pub const FRONTIER_STATE_VERIFIED_CLEAN: &str = "verified_clean";
pub const FRONTIER_STATE_VULNERABLE: &str = "vulnerable";
pub const FRONTIER_STATE_WAIVED: &str = "waived";
pub const FRONTIER_STATE_OUT_OF_SCOPE: &str = "out_of_scope";

/// Limits bounding coverage frontier memory and DB growth per task.
pub const MAX_FRONTIER_CELLS_PER_TASK: usize = 2000;
pub const MAX_COVERAGE_RISK_CLASSES: usize = 32;
const MAX_COVERAGE_ACTOR: usize = 128;
const MAX_WAIVER_REASON: usize = 500;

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

/// Returns the sorted list of built-in coverage profile names.
pub fn coverage_profile_names() -> Vec<&'static str> {
    let mut out: Vec<&'static str> = COVERAGE_PROFILES.iter().map(|(k, _)| *k).collect();
    out.sort_unstable();
    out
}

/// Returns a copy of the risk classes for a built-in profile.
pub fn coverage_profile_classes(profile: &str) -> Option<Vec<String>> {
    let key = profile.trim().to_ascii_lowercase();
    COVERAGE_PROFILES
        .iter()
        .find(|(k, _)| *k == key)
        .map(|(_, cls)| cls.iter().map(|s| (*s).to_string()).collect())
}

/// Validates `task_mode`, `coverage_profile`, and custom `risk_classes`.
/// In coverage mode with neither profile nor classes given, it defaults to the
/// curated `"web_api"` profile so the frontier is never empty.
pub fn normalize_task_mode_and_coverage(
    mode: &str,
    profile: &str,
    classes: &[String],
) -> Result<(String, String, Vec<String>)> {
    let mut m = mode.trim().to_ascii_lowercase();
    if m.is_empty() {
        m = TASK_MODE_GOAL.to_string();
    }
    if m != TASK_MODE_GOAL && m != TASK_MODE_COVERAGE {
        return Err(DbError::TaskModeInvalid);
    }

    let mut p = profile.trim().to_ascii_lowercase();
    let mut merged: Vec<String> = Vec::new();
    if !p.is_empty() {
        let Some(preset) = coverage_profile_classes(&p) else {
            return Err(DbError::CoverageProfileInvalid(format!(
                "{p:?} (valid: {})",
                coverage_profile_names().join(", ")
            )));
        };
        merged.extend(preset);
    }

    for raw in classes {
        let c = norm_risk_area(raw);
        if c.is_empty() {
            continue;
        }
        if c.chars().count() > MAX_COVERAGE_RISK_AREA {
            return Err(DbError::InvalidArgument(format!(
                "coverage risk class {c:?} exceeds max length {MAX_COVERAGE_RISK_AREA}"
            )));
        }
        merged.push(c);
    }

    if m == TASK_MODE_COVERAGE && merged.is_empty() {
        p = "web_api".to_string();
        if let Some(preset) = coverage_profile_classes(&p) {
            merged.extend(preset);
        }
    }

    // Deduplicate while preserving order, up to MAX_COVERAGE_RISK_CLASSES.
    let mut seen: HashSet<String> = HashSet::with_capacity(merged.len());
    let mut out: Vec<String> = Vec::with_capacity(merged.len().min(MAX_COVERAGE_RISK_CLASSES));
    for c in merged {
        if seen.insert(c.clone()) {
            out.push(c);
            if out.len() == MAX_COVERAGE_RISK_CLASSES {
                break;
            }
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

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

/// One row in `coverage_frontier`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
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
    pub updated_at: DateTime<Utc>,
}

impl fmt::Display for FrontierCell {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.actor.is_empty() {
            write!(f, "{} @ {}", self.risk_area, self.surface)
        } else {
            write!(f, "{} @ {} [actor={}]", self.risk_area, self.surface, self.actor)
        }
    }
}

/// Summarizes a task's Active-SLAM frontier.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
    pub counts_by_state: HashMap<String, usize>,
    pub open_count: usize,
    pub total_count: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub capped: bool,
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

/// Computes a deterministic `CoverageFrontierReport` from a list of frontier cells
/// (pure function for unit tests and DB aggregation).
pub fn build_frontier_summary(
    mode: &str,
    profile: &str,
    risk_classes: Vec<String>,
    cells: Vec<FrontierCell>,
    top_n: usize,
) -> CoverageFrontierReport {
    let task_mode = if mode.is_empty() {
        TASK_MODE_GOAL.to_string()
    } else {
        mode.to_string()
    };

    let total_count = cells.len();
    let mut counts_by_state: HashMap<String, usize> = HashMap::new();
    let mut open: Vec<FrontierCell> = Vec::new();
    for c in cells {
        *counts_by_state.entry(c.state.clone()).or_insert(0) += 1;
        if c.state == FRONTIER_STATE_UNTESTED || c.state == FRONTIER_STATE_RUNNING {
            open.push(c);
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

    let limit = if top_n == 0 { 10 } else { top_n };
    let open_count = open.len();
    open.truncate(limit);

    CoverageFrontierReport {
        task_mode,
        profile: profile.to_string(),
        risk_classes,
        counts_by_state,
        open_count,
        total_count,
        capped: total_count >= MAX_FRONTIER_CELLS_PER_TASK,
        top_uncovered: open,
    }
}

pub(crate) fn norm_coverage_actor(actor: &str) -> Result<String> {
    let a = normalize_coverage_field(actor);
    if a.chars().count() > MAX_COVERAGE_ACTOR {
        return Err(DbError::InvalidArgument(format!(
            "actor too long (max {MAX_COVERAGE_ACTOR})"
        )));
    }
    Ok(a)
}

#[derive(Debug, Clone, Default)]
pub struct FrontierSurface {
    pub surface: String,
    pub asset_id: i64,
}

fn null_id(id: i64) -> Option<i64> {
    (id > 0).then_some(id)
}

/// Updates (or inserts in coverage mode) the matching `coverage_frontier` cell
/// inside `record_coverage`'s transaction. Waived cells stay waived unless a
/// vulnerability is reported.
pub(crate) async fn sync_frontier_from_entry_tx(
    tx: &mut Transaction<'_, Postgres>,
    task_id: i64,
    e: &CoverageEntry,
) -> Result<()> {
    let mode_opt: Option<String> =
        sqlx::query_scalar("SELECT COALESCE(task_mode,'goal') FROM tasks WHERE id=$1")
            .bind(task_id)
            .fetch_optional(&mut **tx)
            .await?;
    let Some(mode) = mode_opt else {
        return Ok(());
    };

    let next_state = frontier_state_for_outcome(e);
    let intent_id = null_id(e.intent_id);

    let res = sqlx::query(
        "UPDATE coverage_frontier
         SET state = CASE
               WHEN state = 'waived' AND $5 <> 'vulnerable' THEN state
               ELSE $5
             END,
             intent_id = COALESCE($6, intent_id),
             evidence = CASE WHEN $7 <> '' THEN $7 ELSE evidence END,
             updated_at = now()
         WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND actor=$4",
    )
    .bind(task_id)
    .bind(&e.surface)
    .bind(&e.risk_area)
    .bind(&e.actor)
    .bind(next_state)
    .bind(intent_id)
    .bind(&e.evidence)
    .execute(&mut **tx)
    .await?;

    if res.rows_affected() > 0 {
        return Ok(());
    }

    // If actor-specific entry had no actor-specific cell, also advance an actor-agnostic cell if present.
    if !e.actor.is_empty() {
        let res2 = sqlx::query(
            "UPDATE coverage_frontier
             SET state = CASE
                   WHEN state = 'waived' AND $4 <> 'vulnerable' THEN state
                   ELSE $4
                 END,
                 intent_id = COALESCE($5, intent_id),
                 evidence = CASE WHEN $6 <> '' THEN $6 ELSE evidence END,
                 updated_at = now()
             WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND actor=''",
        )
        .bind(task_id)
        .bind(&e.surface)
        .bind(&e.risk_area)
        .bind(next_state)
        .bind(intent_id)
        .bind(&e.evidence)
        .execute(&mut **tx)
        .await?;
        if res2.rows_affected() > 0 {
            return Ok(());
        }
    }

    if mode != TASK_MODE_COVERAGE {
        return Ok(());
    }

    let current: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1")
            .bind(task_id)
            .fetch_one(&mut **tx)
            .await?;
    if current as usize >= MAX_FRONTIER_CELLS_PER_TASK {
        return Ok(());
    }

    sqlx::query(
        "INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, state, intent_id, evidence)
         VALUES ($1,$2,$3,$4,$5,$6,$7)
         ON CONFLICT (task_id, surface, risk_area, actor) DO NOTHING",
    )
    .bind(task_id)
    .bind(&e.surface)
    .bind(&e.risk_area)
    .bind(&e.actor)
    .bind(next_state)
    .bind(intent_id)
    .bind(&e.evidence)
    .execute(&mut **tx)
    .await?;

    Ok(())
}

impl<'a> AssetStore<'a> {
    /// Returns a task's `task_mode`, `coverage_profile`, and `coverage_risk_classes`.
    /// Missing rows default safely to goal mode.
    pub async fn task_coverage_config(&self, task_id: i64) -> Result<(String, String, Vec<String>)> {
        if task_id <= 0 {
            return Ok((TASK_MODE_GOAL.to_string(), String::new(), Vec::new()));
        }
        let row = sqlx::query(
            "SELECT COALESCE(task_mode,'goal'), COALESCE(coverage_profile,''), COALESCE(coverage_risk_classes,'[]'::jsonb)
             FROM tasks WHERE id=$1",
        )
        .bind(task_id)
        .fetch_optional(&self.db.pool)
        .await?;

        let Some(row) = row else {
            return Ok((TASK_MODE_GOAL.to_string(), String::new(), Vec::new()));
        };

        let mut mode: String = row.try_get(0)?;
        let profile: String = row.try_get(1)?;
        let raw_classes: serde_json::Value = row.try_get(2)?;
        let classes: Vec<String> = serde_json::from_value(raw_classes).unwrap_or_default();
        if mode.is_empty() {
            mode = TASK_MODE_GOAL.to_string();
        }
        Ok((mode, profile, classes))
    }

    /// Inserts untested frontier cells for `surfaces x risk_areas` up to
    /// `MAX_FRONTIER_CELLS_PER_TASK`. Existing cells are preserved untouched.
    pub async fn seed_coverage_frontier(
        &self,
        task_id: i64,
        surfaces: &[FrontierSurface],
        risk_areas: &[String],
        actor: &str,
    ) -> Result<(usize, bool)> {
        if task_id <= 0 || surfaces.is_empty() || risk_areas.is_empty() {
            return Ok((0, false));
        }
        let norm_actor = norm_coverage_actor(actor)?;
        let mut tx = self.db.pool.begin().await?;

        sqlx::query("SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE")
            .bind(task_id)
            .execute(&mut *tx)
            .await?;

        let current: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM coverage_frontier WHERE task_id=$1")
                .bind(task_id)
                .fetch_one(&mut *tx)
                .await?;
        let current = current.max(0) as usize;
        if current >= MAX_FRONTIER_CELLS_PER_TASK {
            tx.commit().await?;
            return Ok((0, true));
        }

        let mut added = 0usize;
        let mut capped = false;
        'outer: for sf in surfaces {
            let surf = normalize_coverage_field(&sf.surface);
            if surf.is_empty() || surf.chars().count() > MAX_COVERAGE_SURFACE {
                continue;
            }
            for ra in risk_areas {
                let risk = norm_risk_area(ra);
                if risk.is_empty() || risk.chars().count() > MAX_COVERAGE_RISK_AREA {
                    continue;
                }
                if current + added >= MAX_FRONTIER_CELLS_PER_TASK {
                    capped = true;
                    break 'outer;
                }
                let res = sqlx::query(
                    "INSERT INTO coverage_frontier(task_id, surface, risk_area, actor, state, asset_id)
                     VALUES ($1,$2,$3,$4,'untested',$5)
                     ON CONFLICT (task_id, surface, risk_area, actor) DO NOTHING",
                )
                .bind(task_id)
                .bind(&surf)
                .bind(&risk)
                .bind(&norm_actor)
                .bind(null_id(sf.asset_id))
                .execute(&mut *tx)
                .await?;
                if res.rows_affected() > 0 {
                    added += 1;
                }
            }
        }

        tx.commit().await?;
        Ok((added, capped))
    }

    /// Materializes frontier cells for a coverage-mode task from its declared
    /// in-scope assets x effective risk classes (configured classes union goal
    /// `vulnclass`). No-op in goal mode.
    pub async fn refresh_frontier_from_task_assets(&self, task_id: i64) -> Result<(usize, bool)> {
        if task_id <= 0 {
            return Ok((0, false));
        }
        let (mode, _, configured) = self.task_coverage_config(task_id).await?;
        if mode != TASK_MODE_COVERAGE {
            return Ok((0, false));
        }

        let goal_classes: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT lower(btrim(n.payload->>'vulnclass')) FROM exploration_nodes n
             JOIN tasks t ON t.exploration_id=n.exploration_id
             WHERE t.id=$1 AND n.kind='goal' AND COALESCE(btrim(n.payload->>'vulnclass'),'')<>'' ORDER BY 1",
        )
        .bind(task_id)
        .fetch_all(&self.db.pool)
        .await
        .unwrap_or_default();

        let mut combined = configured;
        combined.extend(goal_classes);
        let (_, _, risk_areas) =
            normalize_task_mode_and_coverage(TASK_MODE_COVERAGE, "", &combined)?;
        if risk_areas.is_empty() {
            return Ok((0, false));
        }

        let exp_id: i64 =
            sqlx::query_scalar("SELECT COALESCE(exploration_id,0) FROM tasks WHERE id=$1")
                .bind(task_id)
                .fetch_one(&self.db.pool)
                .await?;

        let sql = format!(
            "WITH {} SELECT id, label FROM target WHERE label <> '' ORDER BY id",
            cov_target_cte()
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(task_id)
            .bind(exp_id)
            .fetch_all(&self.db.pool)
            .await?;

        let mut surfaces = Vec::with_capacity(rows.len());
        for r in rows {
            surfaces.push(FrontierSurface {
                asset_id: r.try_get(0)?,
                surface: r.try_get(1)?,
            });
        }
        self.seed_coverage_frontier(task_id, &surfaces, &risk_areas, "")
            .await
    }

    /// Seeds explicit surfaces (for example newly discovered assets from a worker
    /// run) when the task is in coverage mode.
    pub async fn seed_frontier_surfaces(
        &self,
        task_id: i64,
        assets: &[Asset],
    ) -> Result<(usize, bool)> {
        if task_id <= 0 || assets.is_empty() {
            return Ok((0, false));
        }
        let (mode, _, configured) = self.task_coverage_config(task_id).await?;
        if mode != TASK_MODE_COVERAGE || configured.is_empty() {
            return Ok((0, false));
        }

        let mut surfaces = Vec::with_capacity(assets.len());
        for a in assets {
            let label = if !a.url.trim().is_empty() {
                a.url.trim()
            } else if !a.domain.trim().is_empty() {
                a.domain.trim()
            } else if !a.ip.trim().is_empty() {
                a.ip.trim()
            } else {
                continue;
            };
            surfaces.push(FrontierSurface {
                surface: label.to_string(),
                asset_id: a.id,
            });
        }
        self.seed_coverage_frontier(task_id, &surfaces, &configured, "")
            .await
    }

    /// Marks one or more open frontier cells as waived by an operator.
    /// A non-empty reason is required.
    pub async fn waive_frontier_cells(
        &self,
        task_id: i64,
        keys: &[FrontierKey],
        reason: &str,
        waived_by: &str,
    ) -> Result<usize> {
        if task_id <= 0 {
            return Err(DbError::InvalidArgument(
                "valid task_id is required".to_string(),
            ));
        }
        let reason = normalize_coverage_field(reason);
        if reason.is_empty() {
            return Err(DbError::WaiverReasonRequired);
        }
        if reason.chars().count() > MAX_WAIVER_REASON {
            return Err(DbError::FrontierInvalidInput(format!(
                "waiver reason too long (max {MAX_WAIVER_REASON})"
            )));
        }
        if keys.is_empty() {
            return Err(DbError::FrontierInvalidInput(
                "at least one frontier cell is required".to_string(),
            ));
        }
        let waived_by = normalize_coverage_field(waived_by);

        let mut tx = self.db.pool.begin().await?;
        sqlx::query("SELECT 1 FROM tasks WHERE id=$1 FOR UPDATE")
            .bind(task_id)
            .execute(&mut *tx)
            .await?;

        let mut updated = 0usize;
        for k in keys {
            let surf = normalize_coverage_field(&k.surface);
            let risk = norm_risk_area(&k.risk_area);
            let actor = norm_coverage_actor(&k.actor)
                .map_err(|e| DbError::FrontierInvalidInput(e.to_string()))?;
            if surf.is_empty() || risk.is_empty() {
                return Err(DbError::FrontierInvalidInput(
                    "surface and risk_area are required for each cell".to_string(),
                ));
            }
            let res = sqlx::query(
                "UPDATE coverage_frontier
                 SET state='waived', waiver_reason=$5, waived_by=$6, updated_at=now()
                 WHERE task_id=$1 AND surface=$2 AND risk_area=$3 AND actor=$4 AND state IN ('untested','running')",
            )
            .bind(task_id)
            .bind(&surf)
            .bind(&risk)
            .bind(&actor)
            .bind(&reason)
            .bind(&waived_by)
            .execute(&mut *tx)
            .await?;
            updated += res.rows_affected() as usize;
        }

        tx.commit().await?;
        Ok(updated)
    }

    /// Returns the task's Active-SLAM frontier report.
    pub async fn coverage_frontier_summary(
        &self,
        task_id: i64,
        top_n: usize,
    ) -> Result<CoverageFrontierReport> {
        if task_id <= 0 {
            return Ok(build_frontier_summary(
                TASK_MODE_GOAL,
                "",
                Vec::new(),
                Vec::new(),
                top_n,
            ));
        }
        let (mode, profile, classes) = self.task_coverage_config(task_id).await?;
        let rows = sqlx::query(
            "SELECT surface, risk_area, COALESCE(actor,''), state, COALESCE(asset_id,0), COALESCE(intent_id,0),
                    COALESCE(evidence,''), COALESCE(waiver_reason,''), COALESCE(waived_by,''), updated_at
             FROM coverage_frontier WHERE task_id=$1 ORDER BY risk_area, surface, actor",
        )
        .bind(task_id)
        .fetch_all(&self.db.pool)
        .await?;

        let mut cells = Vec::with_capacity(rows.len());
        for r in rows {
            cells.push(FrontierCell {
                surface: r.try_get(0)?,
                risk_area: r.try_get(1)?,
                actor: r.try_get(2)?,
                state: r.try_get(3)?,
                asset_id: r.try_get(4)?,
                intent_id: r.try_get(5)?,
                evidence: r.try_get(6)?,
                waiver_reason: r.try_get(7)?,
                waived_by: r.try_get(8)?,
                updated_at: r.try_get(9)?,
            });
        }
        Ok(build_frontier_summary(&mode, &profile, classes, cells, top_n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalize_task_mode_and_coverage() {
        let (mode, profile, classes) = normalize_task_mode_and_coverage("", "", &[]).unwrap();
        assert_eq!(mode, TASK_MODE_GOAL);
        assert!(profile.is_empty());
        assert!(classes.is_empty());

        // Coverage mode with no profile/classes defaults to web_api.
        let (mode, profile, classes) =
            normalize_task_mode_and_coverage("coverage", "", &[]).unwrap();
        assert_eq!(mode, TASK_MODE_COVERAGE);
        assert_eq!(profile, "web_api");
        assert!(!classes.is_empty());

        // Built-in profile + custom class deduplicates and lowercases.
        let (mode, profile, classes) = normalize_task_mode_and_coverage(
            "COVERAGE",
            "auth_access",
            &["IDOR_BOLA".to_string(), " Custom_Check ".to_string()],
        )
        .unwrap();
        assert_eq!(mode, TASK_MODE_COVERAGE);
        assert_eq!(profile, "auth_access");
        assert!(classes.iter().any(|c| c == "custom_check"));
        assert_eq!(classes.iter().filter(|c| *c == "idor_bola").count(), 1);

        // Invalid mode and unknown profile fail cleanly.
        let err = normalize_task_mode_and_coverage("exhaustive", "", &[]).unwrap_err();
        assert!(matches!(err, DbError::TaskModeInvalid));

        let err =
            normalize_task_mode_and_coverage("coverage", "nonexistent_profile", &[]).unwrap_err();
        assert!(matches!(err, DbError::CoverageProfileInvalid(_)));
    }

    #[test]
    fn test_normalize_task_mode_caps_risk_classes_and_validates_length() {
        let too_long = "a".repeat(MAX_COVERAGE_RISK_AREA + 1);
        assert!(normalize_task_mode_and_coverage("coverage", "", &[too_long]).is_err());

        let many: Vec<String> = (0..50).map(|i| format!("class_{i}")).collect();
        let (_, _, out) = normalize_task_mode_and_coverage("coverage", "", &many).unwrap();
        assert_eq!(out.len(), MAX_COVERAGE_RISK_CLASSES);
        assert_eq!(out[0], "class_0");
        assert_eq!(out[MAX_COVERAGE_RISK_CLASSES - 1], "class_31");
    }

    #[test]
    fn test_coverage_profile_helpers() {
        assert_eq!(
            coverage_profile_names(),
            vec!["auth_access", "recon_surface", "web_api"]
        );
        assert!(coverage_profile_classes("WEB_API").is_some());
        assert!(coverage_profile_classes("unknown").is_none());
    }

    #[test]
    fn test_frontier_state_for_outcome() {
        let cases = [
            (
                "reported",
                CoverageEntry {
                    outcome: OUTCOME_REPORTED.to_string(),
                    ..Default::default()
                },
                FRONTIER_STATE_VULNERABLE,
            ),
            (
                "clean with evidence",
                CoverageEntry {
                    outcome: OUTCOME_NO_ISSUE_FOUND.to_string(),
                    evidence: "fact#10".to_string(),
                    ..Default::default()
                },
                FRONTIER_STATE_VERIFIED_CLEAN,
            ),
            (
                "clean missing evidence stays untested",
                CoverageEntry {
                    outcome: OUTCOME_NO_ISSUE_FOUND.to_string(),
                    ..Default::default()
                },
                FRONTIER_STATE_UNTESTED,
            ),
            (
                "ruled_out with reason",
                CoverageEntry {
                    outcome: OUTCOME_RULED_OUT.to_string(),
                    reason: "static asset".to_string(),
                    ..Default::default()
                },
                FRONTIER_STATE_OUT_OF_SCOPE,
            ),
            (
                "ruled_out missing reason stays untested",
                CoverageEntry {
                    outcome: OUTCOME_RULED_OUT.to_string(),
                    ..Default::default()
                },
                FRONTIER_STATE_UNTESTED,
            ),
            (
                "not_applicable with reason",
                CoverageEntry {
                    outcome: OUTCOME_NOT_APPLICABLE.to_string(),
                    reason: "no SQL".to_string(),
                    ..Default::default()
                },
                FRONTIER_STATE_OUT_OF_SCOPE,
            ),
            (
                "needs_follow_up stays untested",
                CoverageEntry {
                    outcome: OUTCOME_NEEDS_FOLLOW_UP.to_string(),
                    ..Default::default()
                },
                FRONTIER_STATE_UNTESTED,
            ),
        ];

        for (name, entry, want) in cases {
            assert_eq!(
                frontier_state_for_outcome(&entry),
                want,
                "case {name} failed"
            );
        }
    }

    #[test]
    fn test_build_frontier_summary_deterministic_priority() {
        let cells = vec![
            FrontierCell {
                surface: "/b".to_string(),
                risk_area: "xss".to_string(),
                state: FRONTIER_STATE_RUNNING.to_string(),
                ..Default::default()
            },
            FrontierCell {
                surface: "/a".to_string(),
                risk_area: "sqli".to_string(),
                state: FRONTIER_STATE_VERIFIED_CLEAN.to_string(),
                ..Default::default()
            },
            FrontierCell {
                surface: "/z".to_string(),
                risk_area: "idor".to_string(),
                state: FRONTIER_STATE_UNTESTED.to_string(),
                actor: "user_a".to_string(),
                ..Default::default()
            },
            FrontierCell {
                surface: "/a".to_string(),
                risk_area: "idor".to_string(),
                state: FRONTIER_STATE_UNTESTED.to_string(),
                ..Default::default()
            },
            FrontierCell {
                surface: "/c".to_string(),
                risk_area: "ssrf".to_string(),
                state: FRONTIER_STATE_WAIVED.to_string(),
                ..Default::default()
            },
        ];

        let rep = build_frontier_summary(
            TASK_MODE_COVERAGE,
            "web_api",
            vec!["idor".to_string(), "sqli".to_string(), "xss".to_string()],
            cells,
            2,
        );
        assert_eq!(rep.open_count, 3);
        assert_eq!(rep.total_count, 5);
        assert!(!rep.capped);
        assert_eq!(rep.top_uncovered.len(), 2);
        // Untested must rank ahead of running, ordered by risk_area -> surface -> actor.
        assert_eq!(rep.top_uncovered[0].surface, "/a");
        assert_eq!(rep.top_uncovered[1].surface, "/z");
        assert!(rep.top_uncovered[1].to_string().contains("[actor=user_a]"));
        assert_eq!(rep.top_uncovered[0].to_string(), "idor @ /a");
    }

    #[test]
    fn test_norm_coverage_actor() {
        assert_eq!(norm_coverage_actor("  admin\nuser  ").unwrap(), "admin user");
        let too_long = "x".repeat(MAX_COVERAGE_ACTOR + 1);
        assert!(norm_coverage_actor(&too_long).is_err());
    }
}
