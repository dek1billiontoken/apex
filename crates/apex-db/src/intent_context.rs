use crate::error::Result;
use crate::exploration::ExplorationStore;

impl<'a> ExplorationStore<'a> {
    pub async fn intent_reference_ids(
        &self,
        intent: i64,
        before: i64,
        mut limit: i64,
    ) -> Result<(Vec<i64>, i64, bool)> {
        if limit <= 0 {
            limit = 16;
        }
        if limit > 50 {
            limit = 50;
        }
        let where_clause = "exploration_id=$1 AND dst_id=$2 AND rel='derived_from'";
        let count_sql = format!("SELECT count(*) FROM exploration_edges WHERE {where_clause}");
        let total: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(count_sql.as_str()))
            .bind(self.exp_id)
            .bind(intent)
            .fetch_one(&self.db.pool)
            .await?;

        let data_sql = format!(
            "SELECT src_id FROM exploration_edges WHERE {where_clause} AND ($3<=0 OR src_id<$3) ORDER BY src_id DESC LIMIT $4"
        );
        let mut ids: Vec<i64> = sqlx::query_scalar(sqlx::AssertSqlSafe(data_sql.as_str()))
            .bind(self.exp_id)
            .bind(intent)
            .bind(before)
            .bind(limit + 1)
            .fetch_all(&self.db.pool)
            .await?;

        let more = (ids.len() as i64) > limit;
        if more {
            ids.truncate(limit as usize);
        }
        Ok((ids, total, more))
    }
}
