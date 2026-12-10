use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptPendingSummary {
    pub total: i64,
    pub agents: Vec<InterceptPendingAgent>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptPendingAgent {
    pub agent_name: String,
    pub count: i64,
}

impl DB {
    pub async fn task_intercept_pending_summary(
        &self,
        task_id: &str,
    ) -> Result<InterceptPendingSummary> {
        let rows = sqlx::query(
            "SELECT agent_name, COUNT(*)
             FROM intercept_pending
             WHERE task_id=$1 AND status='pending'
             GROUP BY agent_name
             ORDER BY agent_name",
        )
        .bind(task_id)
        .fetch_all(&self.pool)
        .await?;

        let mut result = InterceptPendingSummary::default();
        for r in rows {
            let agent = InterceptPendingAgent {
                agent_name: r.try_get(0)?,
                count: r.try_get(1)?,
            };
            result.total += agent.count;
            result.agents.push(agent);
        }
        Ok(result)
    }
}
