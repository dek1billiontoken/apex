use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;
use crate::skill_usage::null_if_zero;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ToolUsage {
    pub tool_key: String,
    pub agent_key: String,
    pub task_id: i64,
    pub exploration_id: i64,
    pub intent_id: i64,
    pub session_id: String,
}

impl DB {
    pub async fn insert_tool_usage(&self, u: &ToolUsage) -> Result<()> {
        sqlx::query(
            "INSERT INTO tool_usage(tool_key, agent_key, task_id, exploration_id, intent_id, session_id)
             VALUES ($1, NULLIF($2,''), $3, $4, $5, NULLIF($6,''))",
        )
        .bind(&u.tool_key)
        .bind(&u.agent_key)
        .bind(null_if_zero(u.task_id))
        .bind(null_if_zero(u.exploration_id))
        .bind(null_if_zero(u.intent_id))
        .bind(&u.session_id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn tool_usage_counts(&self) -> Result<HashMap<String, i64>> {
        let rows = sqlx::query(
            "SELECT tool_key, COUNT(*) FROM tool_usage GROUP BY tool_key",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out: HashMap<String, i64> = HashMap::with_capacity(rows.len());
        for r in rows {
            out.insert(r.try_get(0)?, r.try_get(1)?);
        }

        let archived = self.archived_task_aggregates().await?;
        for aggregate in archived {
            for (key, calls) in aggregate.tools {
                *out.entry(key).or_insert(0) += calls;
            }
        }
        Ok(out)
    }
}
