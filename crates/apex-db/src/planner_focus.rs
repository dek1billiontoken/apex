use sqlx::Row;

use crate::error::Result;
use crate::exploration::{ExplorationStore, NODE_COLS, Node, scan_nodes};

impl<'a> ExplorationStore<'a> {
    pub async fn planning_goals(&self, mut limit: i64) -> Result<Vec<Node>> {
        if limit <= 0 || limit > 1000 {
            limit = 100;
        }
        let sql = format!(
            "SELECT {NODE_COLS} FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal' ORDER BY (state='open') DESC,id DESC LIMIT $2"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(self.exp_id)
            .bind(limit)
            .fetch_all(&self.db.pool)
            .await?;
        scan_nodes(&rows)
    }

    pub async fn planning_goal_counts(&self) -> Result<(i64, i64)> {
        let row = sqlx::query(
            "SELECT count(*),count(*) FILTER(WHERE state='open') FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal'",
        )
        .bind(self.exp_id)
        .fetch_one(&self.db.pool)
        .await?;
        Ok((row.try_get(0)?, row.try_get(1)?))
    }

    pub async fn planning_continuations(
        &self,
        before: i64,
        mut limit: i64,
        q: &str,
    ) -> Result<(Vec<Node>, i64, bool)> {
        if limit <= 0 {
            limit = 10;
        }
        if limit > 50 {
            limit = 50;
        }
        let q = q.trim();
        let where_clause = "exploration_id=$1 AND kind='fact' AND state='confirmed'
 AND ((COALESCE(payload->>'outcome','') NOT IN ('verified','negative') AND length(btrim(COALESCE(payload->>'checkpoint','')))>0)
 OR (payload->>'outcome'='blocked' AND length(btrim(COALESCE(payload->>'revisit_condition','')))>0))
 AND ($2='' OR payload::text ILIKE '%'||$2||'%')";

        let count_sql = format!("SELECT count(*) FROM exploration_nodes WHERE {where_clause}");
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count_sql.as_str()))
            .bind(self.exp_id)
            .bind(q)
            .fetch_one(&self.db.pool)
            .await?;

        let data_sql = format!(
            "SELECT {NODE_COLS} FROM exploration_nodes WHERE {where_clause} AND ($3<=0 OR id<$3) ORDER BY id DESC LIMIT $4"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(data_sql.as_str()))
            .bind(self.exp_id)
            .bind(q)
            .bind(before)
            .bind(limit + 1)
            .fetch_all(&self.db.pool)
            .await?;

        let mut nodes = scan_nodes(&rows)?;
        let more = (nodes.len() as i64) > limit;
        if more {
            nodes.truncate(limit as usize);
        }
        Ok((nodes, total, more))
    }
}
