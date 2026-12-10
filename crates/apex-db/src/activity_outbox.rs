use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::error::Result;
use crate::exploration::{Activity, ExplorationStore};

pub const ACTIVITY_OUTBOX_MAX_ATTEMPTS: i32 = 5;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ActivityOutboxPayload {
    #[serde(flatten)]
    activity: Activity,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    detail: String,
}

pub fn marshal_activity(a: &Activity) -> Result<String> {
    let payload = ActivityOutboxPayload {
        activity: a.clone(),
        detail: a.detail.clone(),
    };
    Ok(serde_json::to_string(&payload)?)
}

pub fn unmarshal_activity(raw: &str) -> Result<Activity> {
    let payload: ActivityOutboxPayload = serde_json::from_str(raw)?;
    let mut a = payload.activity;
    a.detail = payload.detail;
    Ok(a)
}

impl<'a> ExplorationStore<'a> {
    pub async fn enqueue_activity(&self, a: &Activity, cause: &str) -> Result<()> {
        let raw = marshal_activity(a)?;
        sqlx::query(
            "INSERT INTO activity_outbox (exploration_id, payload, last_error) VALUES ($1, $2::jsonb, $3)",
        )
        .bind(self.exp_id)
        .bind(raw)
        .bind(cause)
        .execute(&self.db.pool)
        .await?;
        Ok(())
    }

    pub async fn flush_activity_outbox(&self) -> Result<usize> {
        let rows = sqlx::query(
            "SELECT id, payload::text, attempts FROM activity_outbox WHERE exploration_id=$1 ORDER BY id",
        )
        .bind(self.exp_id)
        .fetch_all(&self.db.pool)
        .await?;

        let mut stored = 0usize;
        for r in rows {
            let id: i64 = r.try_get(0)?;
            let payload_str: String = r.try_get(1)?;
            let attempts: i32 = r.try_get(2)?;

            let Ok(a) = unmarshal_activity(&payload_str) else {
                sqlx::query("DELETE FROM activity_outbox WHERE id=$1")
                    .bind(id)
                    .execute(&self.db.pool)
                    .await?;
                continue;
            };

            let mut tx = self.db.pool.begin().await?;
            match self.append_activity_tx(&mut tx, &a).await {
                Ok(_) => {
                    sqlx::query("DELETE FROM activity_outbox WHERE id=$1")
                        .bind(id)
                        .execute(&mut *tx)
                        .await?;
                    tx.commit().await?;
                    stored += 1;
                }
                Err(err) => {
                    let _ = tx.rollback().await;
                    let next = attempts + 1;
                    if next >= ACTIVITY_OUTBOX_MAX_ATTEMPTS {
                        sqlx::query("DELETE FROM activity_outbox WHERE id=$1")
                            .bind(id)
                            .execute(&self.db.pool)
                            .await?;
                    } else {
                        sqlx::query(
                            "UPDATE activity_outbox SET attempts=$2, last_error=$3 WHERE id=$1",
                        )
                        .bind(id)
                        .bind(next)
                        .bind(err.to_string())
                        .execute(&self.db.pool)
                        .await?;
                    }
                }
            }
        }
        Ok(stored)
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_activity_roundtrip() {
        let act = Activity {
            kind: "tool".to_string(),
            summary: "scanned endpoint".to_string(),
            detail: "200 OK".to_string(),
            ..Default::default()
        };
        let raw = marshal_activity(&act).unwrap();
        let decoded = unmarshal_activity(&raw).unwrap();
        assert_eq!(decoded.kind, "tool");
        assert_eq!(decoded.summary, "scanned endpoint");
        assert_eq!(decoded.detail, "200 OK");
    }
}
