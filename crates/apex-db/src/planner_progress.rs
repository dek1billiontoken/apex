use std::collections::HashSet;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;

use crate::constants::{KIND_FACT, KIND_INTENT};
use crate::error::{DbError, Result};
use crate::exploration::ExplorationStore;
use crate::intent_schedule::INTENT_READY_SQL;

pub const MAX_PLANNING_FAILURES: i32 = 3;

pub fn planning_retry_delay(failures: i32) -> Option<Duration> {
    match failures {
        1 => Some(Duration::seconds(30)),
        2 => Some(Duration::minutes(5)),
        3 => Some(Duration::minutes(30)),
        _ => None,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlanningSnapshot {
    pub open_goals: i64,
    pub ready: i64,
    pub running: i64,
    pub done: i64,
    pub fingerprint: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PlanningProgress {
    pub state: String,
    pub reason: String,
    pub fingerprint: String,
    pub failures: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_check: Option<DateTime<Utc>>,
}

impl<'a> ExplorationStore<'a> {
    pub async fn planning_snapshot(&self) -> Result<PlanningSnapshot> {
        let sql = format!(
            "SELECT
                count(*) FILTER(WHERE kind='goal' AND state='open'),
                count(*) FILTER(WHERE kind='intent' AND state='open' AND {INTENT_READY_SQL}),
                count(*) FILTER(WHERE kind='intent' AND state='running'),
                count(*) FILTER(WHERE kind='intent' AND state='done'),
                md5(COALESCE(string_agg(id::text||':'||kind||':'||state||':'||md5(payload::text)||':'||COALESCE(blocked_reason,''),'|' ORDER BY id)
                    FILTER(WHERE COALESCE(origin,'')<>'planner' OR (kind='intent' AND state<>'open')),'')
                  ||COALESCE((SELECT goal||description||COALESCE(active_llm_profile_id::text,'')||llm_chain_revision::text FROM tasks WHERE exploration_id=$1),'')
                  ||COALESCE((SELECT jsonb_agg(to_jsonb(c) ORDER BY c.id)::text FROM task_constraints c WHERE exploration_id=$1),'')
                  ||COALESCE((SELECT jsonb_agg(jsonb_build_array(c.id,c.domain,c.username,c.source,c.note) ORDER BY c.id)::text FROM task_credentials c JOIN tasks t ON t.id=c.task_id WHERE t.exploration_id=$1),'')
                  ||'|scope:'||COALESCE((SELECT jsonb_agg(jsonb_build_array(sc.id,sc.kind,sc.company_id,sc.domain,sc.net::text,sc.value,sc.source,sc.expanded) ORDER BY sc.id)::text FROM task_scope sc JOIN tasks t ON t.id=sc.task_id WHERE t.exploration_id=$1 AND sc.source<>'agent'),'')
                  ||'|assets:'||COALESCE((SELECT count(*)::text FROM tasks t JOIN assets a ON a.task_ids @> ARRAY[t.id] WHERE t.exploration_id=$1),'')
                  ||'|links:'||COALESCE((SELECT count(*)::text||':'||COALESCE(max(l.updated_at)::text,'') FROM task_asset_links l JOIN tasks t ON t.id=l.task_id WHERE t.exploration_id=$1),''))
                FROM exploration_nodes WHERE exploration_id=$1 AND kind IN ('goal','intent','fact','finding','hint')"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(self.exp_id)
            .fetch_one(&self.db.pool)
            .await?;
        Ok(PlanningSnapshot {
            open_goals: row.try_get(0)?,
            ready: row.try_get(1)?,
            running: row.try_get(2)?,
            done: row.try_get(3)?,
            fingerprint: row.try_get(4)?,
        })
    }

    pub async fn planning_progress(&self) -> Result<PlanningProgress> {
        let row = sqlx::query(
            "SELECT state,reason,fingerprint,failures,next_check_at FROM planner_progress WHERE exploration_id=$1",
        )
        .bind(self.exp_id)
        .fetch_optional(&self.db.pool)
        .await?;

        let Some(row) = row else {
            return Ok(PlanningProgress::default());
        };
        Ok(PlanningProgress {
            state: row.try_get(0)?,
            reason: row.try_get(1)?,
            fingerprint: row.try_get(2)?,
            failures: row.try_get(3)?,
            next_check: row.try_get(4)?,
        })
    }

    pub async fn reset_planning_progress(&self) -> Result<()> {
        sqlx::query("DELETE FROM planner_progress WHERE exploration_id=$1")
            .bind(self.exp_id)
            .execute(&self.db.pool)
            .await?;
        Ok(())
    }

    pub async fn save_planning_progress(
        &self,
        snapshot: &PlanningSnapshot,
        state: &str,
        reason: &str,
        next: Option<DateTime<Utc>>,
    ) -> Result<()> {
        if state == "retrying" {
            return Err(DbError::InvalidArgument(
                "a retrying round is recorded by record_planning_retry".to_string(),
            ));
        }
        if !matches!(state, "active" | "waiting" | "stalled" | "needs_attention") {
            return Err(DbError::InvalidArgument(
                "invalid planning progress state".to_string(),
            ));
        }
        self.upsert_planning_progress(snapshot, state, reason, next)
            .await?;
        sqlx::query(
            "UPDATE planner_progress SET state='needs_attention',next_check_at=NULL WHERE exploration_id=$1 AND state='stalled' AND failures>=$2",
        )
        .bind(self.exp_id)
        .bind(MAX_PLANNING_FAILURES)
        .execute(&self.db.pool)
        .await?;
        Ok(())
    }

    pub async fn record_planning_retry(
        &self,
        snapshot: &PlanningSnapshot,
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<()> {
        let failures = self
            .upsert_planning_progress(snapshot, "retrying", reason, None)
            .await?;
        if let Some(delay) = planning_retry_delay(failures) {
            sqlx::query(
                "UPDATE planner_progress SET next_check_at=$2 WHERE exploration_id=$1",
            )
            .bind(self.exp_id)
            .bind(now + delay)
            .execute(&self.db.pool)
            .await?;
        } else {
            sqlx::query(
                "UPDATE planner_progress SET state='needs_attention',next_check_at=NULL WHERE exploration_id=$1",
            )
            .bind(self.exp_id)
            .execute(&self.db.pool)
            .await?;
        }
        Ok(())
    }

    async fn upsert_planning_progress(
        &self,
        snapshot: &PlanningSnapshot,
        state: &str,
        reason: &str,
        next: Option<DateTime<Utc>>,
    ) -> Result<i32> {
        let failures: i32 = sqlx::query_scalar(
            "INSERT INTO planner_progress(exploration_id,state,reason,fingerprint,failures,next_check_at)
             VALUES($1,$2,$3,$4,CASE WHEN $2 IN ('stalled','needs_attention','retrying') THEN 1 ELSE 0 END,$5)
             ON CONFLICT(exploration_id) DO UPDATE SET state=EXCLUDED.state,reason=EXCLUDED.reason,fingerprint=EXCLUDED.fingerprint,
             failures=CASE WHEN EXCLUDED.state IN ('stalled','needs_attention','retrying') THEN
                CASE WHEN planner_progress.fingerprint=EXCLUDED.fingerprint THEN planner_progress.failures+1 ELSE 1 END ELSE 0 END,
             next_check_at=EXCLUDED.next_check_at,updated_at=now()
             RETURNING failures",
        )
        .bind(self.exp_id)
        .bind(state)
        .bind(reason)
        .bind(&snapshot.fingerprint)
        .bind(next)
        .fetch_one(&self.db.pool)
        .await?;
        Ok(failures)
    }

    pub async fn planning_allowed(&self, now: DateTime<Utc>) -> Result<bool> {
        let p = self.planning_progress().await?;
        if p.state.is_empty() || p.state == "active" {
            return Ok(true);
        }
        let snap = self.planning_snapshot().await?;
        if snap.fingerprint != p.fingerprint || snap.ready > 0 || snap.running > 0 {
            return Ok(true);
        }
        Ok(p.next_check.is_some_and(|nc| now >= nc))
    }

    pub async fn validate_planning_wait(
        &self,
        ids: &[i64],
        reason: &str,
        now: DateTime<Utc>,
    ) -> Result<DateTime<Utc>> {
        if reason.trim().is_empty() || ids.is_empty() || ids.len() > 32 {
            return Err(DbError::InvalidArgument(
                "waiting needs a reason and 1..32 prerequisite node IDs".to_string(),
            ));
        }
        let mut next = now + Duration::minutes(10);
        let mut seen = HashSet::new();

        for &id in ids {
            if id <= 0 || !seen.insert(id) {
                return Err(DbError::InvalidArgument(format!(
                    "invalid or duplicate prerequisite {id}"
                )));
            }
            let row = sqlx::query(
                "SELECT kind,state,COALESCE(blocked_reason,''),payload FROM exploration_nodes WHERE exploration_id=$1 AND id=$2",
            )
            .bind(self.exp_id)
            .bind(id)
            .fetch_optional(&self.db.pool)
            .await?;

            let Some(row) = row else {
                return Err(DbError::InvalidArgument(format!(
                    "prerequisite {id} not available in this task"
                )));
            };
            let kind: String = row.try_get(0)?;
            let state: String = row.try_get(1)?;
            let blocked: String = row.try_get(2)?;
            let payload: Value = row.try_get(3)?;

            if kind == KIND_INTENT && state == "paused" {
                continue;
            }
            if kind == KIND_INTENT && state == "blocked" && !blocked.trim().is_empty() {
                continue;
            }
            if kind == KIND_INTENT && state == "open" {
                let not_before = payload
                    .get("not_before")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let not_before_unix = payload.get("not_before_unix").and_then(|v| v.as_i64());
                let due = DateTime::parse_from_rfc3339(not_before)
                    .map_err(|_| {
                        DbError::InvalidArgument(format!(
                            "intent {id} is not valid future work"
                        ))
                    })?
                    .with_timezone(&Utc);
                let mut expected = due.timestamp();
                if due.timestamp_subsec_nanos() != 0 {
                    expected += 1;
                }
                if not_before_unix != Some(expected) {
                    return Err(DbError::InvalidArgument(format!(
                        "intent {id} is not valid future work"
                    )));
                }
                let scheduled = DateTime::<Utc>::from_timestamp(expected, 0).unwrap_or(due);
                if scheduled <= now {
                    return Err(DbError::InvalidArgument(format!(
                        "intent {id} is not valid future work"
                    )));
                }
                if scheduled < next {
                    next = scheduled;
                }
                continue;
            }
            if kind == KIND_FACT && state == "confirmed" {
                let outcome = payload.get("outcome").and_then(|v| v.as_str()).unwrap_or("");
                let revisit = payload
                    .get("revisit_condition")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let evidence = payload
                    .get("evidence")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if outcome == "blocked"
                    && !revisit.trim().is_empty()
                    && !evidence.trim().is_empty()
                {
                    continue;
                }
            }
            return Err(DbError::InvalidArgument(format!(
                "node {id} is not a scheduled, paused, or evidenced blocked prerequisite"
            )));
        }
        Ok(next)
    }
}
