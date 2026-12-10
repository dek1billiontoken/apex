use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DBLog {
    pub id: i64,
    pub created_at: DateTime<Utc>,
    pub level: String,
    pub tag: String,
    pub text: String,
}

impl DB {
    pub async fn insert_log(&self, level: &str, tag: &str, text: &str) -> Result<i64> {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO server_logs(level,tag,text) VALUES($1,$2,$3) RETURNING id",
        )
        .bind(level)
        .bind(tag)
        .bind(text)
        .fetch_one(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn recent_logs(&self, limit: i64) -> Result<Vec<DBLog>> {
        let rows = sqlx::query(
            "SELECT id, created_at, level, tag, text
             FROM server_logs
             ORDER BY id DESC
             LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let mut out: Vec<DBLog> = rows
            .into_iter()
            .map(|r| {
                Ok(DBLog {
                    id: r.try_get(0)?,
                    created_at: r.try_get(1)?,
                    level: r.try_get(2)?,
                    tag: r.try_get(3)?,
                    text: r.try_get(4)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        out.reverse();
        Ok(out)
    }

    pub async fn list_logs_before(&self, before_id: i64, limit: i64) -> Result<Vec<DBLog>> {
        let rows = sqlx::query(
            "SELECT id, created_at, level, tag, text
             FROM server_logs
             WHERE id < $1
             ORDER BY id DESC
             LIMIT $2",
        )
        .bind(before_id)
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let mut out: Vec<DBLog> = rows
            .into_iter()
            .map(|r| {
                Ok(DBLog {
                    id: r.try_get(0)?,
                    created_at: r.try_get(1)?,
                    level: r.try_get(2)?,
                    tag: r.try_get(3)?,
                    text: r.try_get(4)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        out.reverse();
        Ok(out)
    }
}
