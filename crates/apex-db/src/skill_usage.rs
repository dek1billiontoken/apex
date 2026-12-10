use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;
use crate::task_archive_aggregate_stats::merge_archived_skill_stats;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SkillUsage {
    pub skill: String,
    pub agent_key: String,
    pub task_id: i64,
    pub exploration_id: i64,
    pub intent_id: i64,
    pub session_id: String,
    pub args_len: i32,
    pub found: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SkillStat {
    pub skill: String,
    pub calls: i64,
    pub tasks: i64,
    pub agents: Vec<String>,
    pub last_used: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SkillCall {
    pub ts: DateTime<Utc>,
    pub agent_key: String,
    pub task_id: i64,
    pub session_id: String,
    pub args_len: i32,
}

pub(crate) fn null_if_zero(v: i64) -> Option<i64> {
    if v > 0 { Some(v) } else { None }
}

impl DB {
    pub async fn insert_skill_usage(&self, u: &SkillUsage) -> Result<()> {
        sqlx::query(
            "INSERT INTO skill_usage(skill, agent_key, task_id, exploration_id, intent_id, session_id, args_len, found)
             VALUES ($1, NULLIF($2,''), $3, $4, $5, NULLIF($6,''), $7, $8)",
        )
        .bind(&u.skill)
        .bind(&u.agent_key)
        .bind(null_if_zero(u.task_id))
        .bind(null_if_zero(u.exploration_id))
        .bind(null_if_zero(u.intent_id))
        .bind(&u.session_id)
        .bind(u.args_len)
        .bind(u.found)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn skill_stats(&self) -> Result<Vec<SkillStat>> {
        let rows = sqlx::query(
            "SELECT skill, COUNT(*) AS calls,
                    COUNT(DISTINCT task_id) AS tasks,
                    COALESCE(STRING_AGG(DISTINCT agent_key, ','), '') AS agents,
                    MAX(ts) AS last_used
             FROM skill_usage
             WHERE found
             GROUP BY skill
             ORDER BY COUNT(*) DESC, skill",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let agents_str: String = r.try_get(3)?;
            let agents = if agents_str.is_empty() {
                Vec::new()
            } else {
                agents_str.split(',').map(String::from).collect()
            };
            out.push(SkillStat {
                skill: r.try_get(0)?,
                calls: r.try_get(1)?,
                tasks: r.try_get(2)?,
                agents,
                last_used: r.try_get(4)?,
            });
        }
        let archived = self.archived_task_aggregates().await?;
        Ok(merge_archived_skill_stats(out, &archived, false))
    }

    pub async fn missing_skill_stats(&self, mut limit: usize) -> Result<Vec<SkillStat>> {
        if limit == 0 || limit > 200 {
            limit = 20;
        }
        let rows = sqlx::query(
            "SELECT skill, COUNT(*) AS calls,
                    COALESCE(STRING_AGG(DISTINCT agent_key, ','), '') AS agents,
                    MAX(ts) AS last_used
             FROM skill_usage
             WHERE NOT found
             GROUP BY skill
             ORDER BY COUNT(*) DESC, skill",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let agents_str: String = r.try_get(2)?;
            let agents = if agents_str.is_empty() {
                Vec::new()
            } else {
                agents_str.split(',').map(String::from).collect()
            };
            out.push(SkillStat {
                skill: r.try_get(0)?,
                calls: r.try_get(1)?,
                tasks: 0,
                agents,
                last_used: r.try_get(3)?,
            });
        }
        let archived = self.archived_task_aggregates().await?;
        let mut merged = merge_archived_skill_stats(out, &archived, true);
        if merged.len() > limit {
            merged.truncate(limit);
        }
        Ok(merged)
    }

    pub async fn recent_skill_calls(&self, skill: &str, mut limit: i64) -> Result<Vec<SkillCall>> {
        if limit <= 0 || limit > 200 {
            limit = 50;
        }
        let rows = sqlx::query(
            "SELECT ts, COALESCE(agent_key,''), COALESCE(task_id,0), COALESCE(session_id,''), args_len
             FROM skill_usage
             WHERE skill = $1 AND found
             ORDER BY ts DESC
             LIMIT $2",
        )
        .bind(skill)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(SkillCall {
                ts: r.try_get(0)?,
                agent_key: r.try_get(1)?,
                task_id: r.try_get(2)?,
                session_id: r.try_get(3)?,
                args_len: r.try_get(4)?,
            });
        }
        Ok(out)
    }

    pub async fn skill_calls_by_task(&self, task_id: i64) -> Result<Vec<SkillStat>> {
        let rows = sqlx::query(
            "SELECT skill, COUNT(*) AS calls, MAX(ts) AS last_used
             FROM skill_usage
             WHERE task_id = $1 AND found
             GROUP BY skill
             ORDER BY COUNT(*) DESC, skill",
        )
        .bind(task_id)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(SkillStat {
                skill: r.try_get(0)?,
                calls: r.try_get(1)?,
                tasks: 0,
                agents: Vec::new(),
                last_used: r.try_get(2)?,
            });
        }
        Ok(out)
    }
}
