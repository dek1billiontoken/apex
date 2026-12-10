use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::error::{DbError, Result};
use crate::exploration::ExplorationStore;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Constraint {
    pub id: i64,
    pub kind: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub origin: String,
    pub created_at: DateTime<Utc>,
}

impl<'a> ExplorationStore<'a> {
    pub async fn list_constraints(&self) -> Result<Vec<Constraint>> {
        let rows = sqlx::query(
            "SELECT id, kind, text, COALESCE(origin,''), created_at
             FROM task_constraints WHERE exploration_id=$1
             ORDER BY (kind='deny'), id",
        )
        .bind(self.exp_id)
        .fetch_all(&self.db.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(Constraint {
                id: r.try_get(0)?,
                kind: r.try_get(1)?,
                text: r.try_get(2)?,
                origin: r.try_get(3)?,
                created_at: r.try_get(4)?,
            });
        }
        Ok(out)
    }

    pub async fn add_constraint(&self, kind: &str, text: &str, origin: &str) -> Result<i64> {
        if kind != "allow" && kind != "deny" {
            return Err(DbError::InvalidArgument(
                "kind must be allow or deny".to_string(),
            ));
        }
        let origin = if origin.is_empty() { "system" } else { origin };
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO task_constraints(exploration_id, kind, text, origin)
             VALUES ($1, $2, $3, $4) RETURNING id",
        )
        .bind(self.exp_id)
        .bind(kind)
        .bind(text)
        .bind(origin)
        .fetch_one(&self.db.pool)
        .await?;
        Ok(id)
    }

    pub async fn update_constraint(&self, id: i64, kind: &str, text: &str) -> Result<()> {
        if kind != "allow" && kind != "deny" {
            return Err(DbError::InvalidArgument(
                "kind must be allow or deny".to_string(),
            ));
        }
        let res = sqlx::query(
            "UPDATE task_constraints SET kind=$1, text=$2, updated_at=now()
             WHERE id=$3 AND exploration_id=$4",
        )
        .bind(kind)
        .bind(text)
        .bind(id)
        .bind(self.exp_id)
        .execute(&self.db.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound("constraint does not exist".to_string()));
        }
        Ok(())
    }

    pub async fn delete_constraint(&self, id: i64) -> Result<()> {
        let res = sqlx::query(
            "DELETE FROM task_constraints WHERE id=$1 AND exploration_id=$2",
        )
        .bind(id)
        .bind(self.exp_id)
        .execute(&self.db.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound("constraint does not exist".to_string()));
        }
        Ok(())
    }
}
