use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskOutcomeFindings {
    pub total: i64,
    pub confirmed: i64,
    pub open: i64,
    pub false_positive: i64,
    pub duplicate: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskOutcomeRetests {
    pub reproduced: i64,
    pub fixed: i64,
    pub inconclusive: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskOutcomeTokens {
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskOutcome {
    pub task_id: i64,
    pub status: String,
    pub category_id: i64,
    pub company_id: i64,
    pub findings: TaskOutcomeFindings,
    pub retests: TaskOutcomeRetests,
    pub tokens: TaskOutcomeTokens,
    pub tool_calls: i64,
    pub skill_misses: i64,
    pub wall_seconds: i64,
}

impl DB {
    pub async fn task_outcome(&self, task_id: i64) -> Result<TaskOutcome> {
        let r = sqlx::query(
            "SELECT t.id, t.status,
		       COALESCE(t.category_id,0), COALESCE(t.company_id,0),
		       COALESCE(f.total,0), COALESCE(f.confirmed,0), COALESCE(f.open,0),
		       COALESCE(f.false_positive,0), COALESCE(f.duplicate,0),
		       COALESCE(f.critical,0), COALESCE(f.high,0),
		       COALESCE(f.medium,0), COALESCE(f.low,0),
		       COALESCE(r.reproduced,0), COALESCE(r.fixed,0), COALESCE(r.inconclusive,0),
		       COALESCE(a.input_tokens,0)::bigint, COALESCE(a.output_tokens,0)::bigint,
		       COALESCE(a.cache_read_tokens,0)::bigint, COALESCE(a.cache_write_tokens,0)::bigint,
		       COALESCE(tu.calls,0), COALESCE(su.misses,0),
		       GREATEST(0, EXTRACT(EPOCH FROM
		           (COALESCE(t.completed_at, now()) - COALESCE(t.first_run_at, t.created_at)))::bigint)
		FROM tasks t
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS total,
			       COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed')) AS confirmed,
			       COUNT(*) FILTER (WHERE status IN ('pending','in_progress'))       AS open,
			       COUNT(*) FILTER (WHERE status='false_positive')                   AS false_positive,
			       COUNT(*) FILTER (WHERE status='duplicate')                        AS duplicate,
			       COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed') AND severity='critical') AS critical,
			       COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed') AND severity='high')     AS high,
			       COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed') AND severity='medium')   AS medium,
			       COUNT(*) FILTER (WHERE status IN ('confirmed','resolved','fixed') AND severity='low')      AS low
			FROM findings
			WHERE task_id=t.id
		) f ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) FILTER (WHERE fr.verdict='reproduced')   AS reproduced,
			       COUNT(*) FILTER (WHERE fr.verdict='fixed')        AS fixed,
			       COUNT(*) FILTER (WHERE fr.verdict='inconclusive') AS inconclusive
			FROM finding_retests fr
			JOIN findings f2 ON f2.id=fr.finding_id
			WHERE f2.task_id=t.id
		) r ON true
		LEFT JOIN LATERAL (
			SELECT SUM(input_tokens) AS input_tokens,
			       SUM(output_tokens) AS output_tokens,
			       SUM(cache_read_tokens) AS cache_read_tokens,
			       SUM(cache_write_tokens) AS cache_write_tokens
			FROM activity
			WHERE exploration_id=t.exploration_id AND kind='result'
		) a ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS calls FROM tool_usage WHERE task_id=t.id
		) tu ON true
		LEFT JOIN LATERAL (
			SELECT COUNT(*) AS misses FROM skill_usage WHERE task_id=t.id AND NOT found
		) su ON true
		WHERE t.id=$1 AND t.deleted_at IS NULL",
        )
        .bind(task_id)
        .fetch_one(&self.pool)
        .await?;

        Ok(TaskOutcome {
            task_id: r.try_get(0)?,
            status: r.try_get(1)?,
            category_id: r.try_get(2)?,
            company_id: r.try_get(3)?,
            findings: TaskOutcomeFindings {
                total: r.try_get(4)?,
                confirmed: r.try_get(5)?,
                open: r.try_get(6)?,
                false_positive: r.try_get(7)?,
                duplicate: r.try_get(8)?,
                critical: r.try_get(9)?,
                high: r.try_get(10)?,
                medium: r.try_get(11)?,
                low: r.try_get(12)?,
            },
            retests: TaskOutcomeRetests {
                reproduced: r.try_get(13)?,
                fixed: r.try_get(14)?,
                inconclusive: r.try_get(15)?,
            },
            tokens: TaskOutcomeTokens {
                input_tokens: r.try_get(16)?,
                output_tokens: r.try_get(17)?,
                cache_read_tokens: r.try_get(18)?,
                cache_write_tokens: r.try_get(19)?,
            },
            tool_calls: r.try_get(20)?,
            skill_misses: r.try_get(21)?,
            wall_seconds: r.try_get(22)?,
        })
    }
}
