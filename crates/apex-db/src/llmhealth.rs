use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LLMHealth {
    pub profile_id: i64,
    pub fails: i32,
    pub trips: i32,
    pub open_until: Option<DateTime<Utc>>,
    pub last_error: String,
    pub last_at: DateTime<Utc>,
}

impl DB {
    pub async fn load_llm_health(&self) -> Result<Vec<LLMHealth>> {
        let rows = sqlx::query(
            "SELECT profile_id, fails, trips, open_until, COALESCE(last_error,''), last_at
             FROM llm_profile_health
             WHERE open_until IS NOT NULL AND open_until > now()",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(LLMHealth {
                profile_id: r.try_get(0)?,
                fails: r.try_get(1)?,
                trips: r.try_get(2)?,
                open_until: r.try_get(3)?,
                last_error: r.try_get(4)?,
                last_at: r.try_get(5)?,
            });
        }
        Ok(out)
    }

    pub async fn save_llm_health(&self, h: &LLMHealth) -> Result<()> {
        sqlx::query(
            "INSERT INTO llm_profile_health(profile_id,fails,trips,open_until,last_error,last_at)
             VALUES ($1,$2,$3,$4,$5,now())
             ON CONFLICT (profile_id) DO UPDATE SET
               fails=EXCLUDED.fails, trips=EXCLUDED.trips, open_until=EXCLUDED.open_until,
               last_error=EXCLUDED.last_error, last_at=now()",
        )
        .bind(h.profile_id)
        .bind(h.fails)
        .bind(h.trips)
        .bind(h.open_until)
        .bind(&h.last_error)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn clear_llm_health(&self, profile_id: i64) -> Result<()> {
        sqlx::query("DELETE FROM llm_profile_health WHERE profile_id=$1")
            .bind(profile_id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }
}
