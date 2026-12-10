use crate::error::{DbError, Result};
use crate::exploration::ExplorationStore;

impl<'a> ExplorationStore<'a> {
    pub async fn discard_open_intent(&self, id: i64) -> Result<()> {
        let mut tx = self.db.pool.begin().await?;
        sqlx::query("DELETE FROM activity WHERE exploration_id=$1 AND node_id=$2")
            .bind(self.exp_id)
            .bind(id)
            .execute(&mut *tx)
            .await?;
        let res = sqlx::query(
            "DELETE FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='open'",
        )
        .bind(id)
        .bind(self.exp_id)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() != 1 {
            return Err(DbError::Conflict(format!(
                "open intent {id} was not available for admission rollback"
            )));
        }
        tx.commit().await?;
        Ok(())
    }
}
