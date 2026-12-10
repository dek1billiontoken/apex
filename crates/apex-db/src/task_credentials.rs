use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::{DbError, Result};
use crate::secrets::{COL_CRED_PASS, open_secret, seal_secret};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskCredential {
    pub id: i64,
    pub task_id: i64,
    pub domain: String,
    pub username: String,
    pub password: String,
    pub source: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct TaskCredentialInput {
    pub domain: String,
    pub username: String,
    pub password: String,
    pub source: String,
    pub note: String,
}

impl TaskCredentialInput {
    pub fn normalize(mut self) -> Result<Self> {
        self.domain = self.domain.trim().to_string();
        self.username = self.username.trim().to_string();
        self.password = self.password.trim().to_string();
        self.note = self.note.trim().to_string();
        if self.source != "agent" {
            self.source = "user".to_string();
        }
        if self.domain.is_empty() || self.username.is_empty() {
            return Err(DbError::TaskCredentialInvalid);
        }
        if self.password.is_empty() && self.source == "agent" {
            return Err(DbError::InvalidArgument(
                "agent-recorded credentials need the password that was set".to_string(),
            ));
        }
        Ok(self)
    }
}

impl DB {
    pub async fn upsert_task_credential(
        &self,
        task_id: i64,
        inp: TaskCredentialInput,
    ) -> Result<TaskCredential> {
        let inp = inp.normalize()?;
        let pass = seal_secret(&COL_CRED_PASS, &inp.password)?;
        let row = sqlx::query(
            "INSERT INTO task_credentials (task_id, domain, username, password, source, note)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (task_id, domain, username) DO UPDATE
SET password = EXCLUDED.password,
    source   = EXCLUDED.source,
    note     = CASE WHEN EXCLUDED.note = '' THEN task_credentials.note ELSE EXCLUDED.note END,
    updated_at = now()
RETURNING id, task_id, domain, username, password, source, note, created_at, updated_at",
        )
        .bind(task_id)
        .bind(&inp.domain)
        .bind(&inp.username)
        .bind(&pass)
        .bind(&inp.source)
        .bind(&inp.note)
        .fetch_one(&self.pool)
        .await?;

        Ok(TaskCredential {
            id: row.try_get(0)?,
            task_id: row.try_get(1)?,
            domain: row.try_get(2)?,
            username: row.try_get(3)?,
            password: inp.password,
            source: row.try_get(5)?,
            note: row.try_get(6)?,
            created_at: row.try_get(7)?,
            updated_at: row.try_get(8)?,
        })
    }

    pub async fn task_credentials(&self, task_id: i64) -> Result<Vec<TaskCredential>> {
        let rows = sqlx::query(
            "SELECT id, task_id, domain, username, password, source, note, created_at, updated_at
FROM task_credentials WHERE task_id = $1 ORDER BY id",
        )
        .bind(task_id)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for row in rows {
            let sealed_pass: String = row.try_get(4)?;
            let password = open_secret(&COL_CRED_PASS, &sealed_pass)?;
            out.push(TaskCredential {
                id: row.try_get(0)?,
                task_id: row.try_get(1)?,
                domain: row.try_get(2)?,
                username: row.try_get(3)?,
                password,
                source: row.try_get(5)?,
                note: row.try_get(6)?,
                created_at: row.try_get(7)?,
                updated_at: row.try_get(8)?,
            });
        }
        Ok(out)
    }

    pub async fn delete_task_credential(&self, task_id: i64, id: i64) -> Result<()> {
        let res = sqlx::query("DELETE FROM task_credentials WHERE id = $1 AND task_id = $2")
            .bind(id)
            .bind(task_id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound("credential not found".to_string()));
        }
        Ok(())
    }
}
