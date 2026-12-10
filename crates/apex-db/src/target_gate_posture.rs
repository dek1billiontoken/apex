use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::{DbError, Result};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TargetGatePosture {
    pub ungated_unfinished_tasks: i64,
    pub explicit_opt_out_tasks: i64,
    pub observed_at: DateTime<Utc>,
}

impl DB {
    pub async fn get_target_gate_posture(&self) -> Result<TargetGatePosture> {
        let row = sqlx::query(
            "SELECT COUNT(*)::bigint, COUNT(*) FILTER (WHERE target_gate_opt_out)::bigint, CURRENT_TIMESTAMP
             FROM tasks
             WHERE deleted_at IS NULL
               AND status NOT IN ('done', 'failed', 'timeout')
               AND target_gate = false",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| DbError::Other(format!("get target-gate posture: {e}")))?;

        Ok(TargetGatePosture {
            ungated_unfinished_tasks: row.try_get(0)?,
            explicit_opt_out_tasks: row.try_get(1)?,
            observed_at: row.try_get(2)?,
        })
    }
}
