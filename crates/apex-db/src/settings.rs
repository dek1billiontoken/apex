use sqlx::Row;

use crate::db::DB;
use crate::error::Result;
use crate::secrets::{open_secret, seal_secret, secret_setting};

impl DB {
    pub async fn get_setting(&self, key: &str) -> Result<Option<String>> {
        let row = sqlx::query("SELECT value FROM settings WHERE key=$1")
            .bind(key)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        let mut value: String = row.try_get(0)?;
        if let Some(c) = secret_setting(key) {
            value = open_secret(&c, &value)?;
        }
        Ok(Some(value))
    }

    pub async fn set_setting(&self, key: &str, value: &str) -> Result<()> {
        let sealed = seal_setting(key, value)?;
        sqlx::query(
            "INSERT INTO settings(key, value) VALUES ($1, $2)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
        )
        .bind(key)
        .bind(&sealed)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn insert_setting_if_absent(&self, key: &str, value: &str) -> Result<bool> {
        let sealed = seal_setting(key, value)?;
        let res = sqlx::query(
            "INSERT INTO settings(key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING",
        )
        .bind(key)
        .bind(&sealed)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn rotate_password(
        &self,
        hash_key: &str,
        hash: &str,
        version_key: &str,
        revoke_user: &str,
    ) -> Result<i64> {
        let mut tx = self.pool.begin().await?;
        let sealed = seal_setting(hash_key, hash)?;
        sqlx::query(
            "INSERT INTO settings(key, value) VALUES ($1, $2)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
        )
        .bind(hash_key)
        .bind(&sealed)
        .execute(&mut *tx)
        .await?;

        let raw: String = sqlx::query_scalar(
            "INSERT INTO settings(key, value) VALUES ($1, '1')
             ON CONFLICT (key) DO UPDATE
             SET value = (settings.value::bigint + 1)::text, updated_at = now()
             RETURNING value",
        )
        .bind(version_key)
        .fetch_one(&mut *tx)
        .await?;

        let n: i64 = raw
            .parse()
            .map_err(|e| crate::error::DbError::Other(format!("parse password version: {e}")))?;
        revoke_sessions_of(&mut tx, revoke_user).await?;
        tx.commit().await?;
        Ok(n)
    }

    pub async fn insert_password(
        &self,
        hash_key: &str,
        hash: &str,
        version_key: &str,
        revoke_user: &str,
    ) -> Result<(i64, bool)> {
        let mut tx = self.pool.begin().await?;
        let sealed = seal_setting(hash_key, hash)?;
        let res = sqlx::query(
            "INSERT INTO settings(key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING",
        )
        .bind(hash_key)
        .bind(&sealed)
        .execute(&mut *tx)
        .await?;

        if res.rows_affected() == 0 {
            return Ok((0, false));
        }

        let raw: String = sqlx::query_scalar(
            "INSERT INTO settings(key, value) VALUES ($1, '1')
             ON CONFLICT (key) DO UPDATE
             SET value = (settings.value::bigint + 1)::text, updated_at = now()
             RETURNING value",
        )
        .bind(version_key)
        .fetch_one(&mut *tx)
        .await?;

        let version: i64 = raw
            .parse()
            .map_err(|e| crate::error::DbError::Other(format!("parse password version: {e}")))?;
        revoke_sessions_of(&mut tx, revoke_user).await?;
        tx.commit().await?;
        Ok((version, true))
    }

    pub async fn get_bool(&self, key: &str, def: bool) -> bool {
        match self.get_setting(key).await {
            Ok(Some(v)) => v == "true" || v == "1",
            _ => def,
        }
    }

    pub async fn set_bool(&self, key: &str, val: bool) -> Result<()> {
        self.set_setting(key, if val { "true" } else { "false" })
            .await
    }
}

pub(crate) fn seal_setting(key: &str, value: &str) -> Result<String> {
    if let Some(c) = secret_setting(key) {
        return seal_secret(&c, value);
    }
    Ok(value.to_string())
}

pub(crate) async fn revoke_sessions_of(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    username: &str,
) -> Result<()> {
    if username.is_empty() {
        return Ok(());
    }
    sqlx::query(
        "UPDATE user_sessions SET revoked_at=now()
         WHERE revoked_at IS NULL AND user_id IN (SELECT id FROM users WHERE lower(username)=lower($1))",
    )
    .bind(username)
    .execute(&mut **tx)
    .await
    .map_err(|e| crate::error::DbError::Other(format!("revoke sessions: {e}")))?;
    Ok(())
}
