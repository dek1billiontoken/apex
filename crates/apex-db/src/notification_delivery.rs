use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};

use crate::db::DB;
use crate::error::{DbError, Result};
use crate::notification::{
    NOTIFY_MODE_REALTIME, NOTIFY_STATE_FAILED, NOTIFY_STATE_PENDING, NOTIFY_STATE_SENDING,
    NOTIFY_STATE_SENT, NOTIFY_STATE_SKIPPED, NotificationChannel,
};
use crate::secrets::{COL_NOTIF_CONFIG, open_secret};

pub const MAX_NOTIFY_ATTEMPTS: i32 = 3;
pub const MAX_DIGEST_BATCH_SIZE: i64 = 500;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NotificationDelivery {
    pub id: i64,
    pub event_id: i64,
    pub channel_id: i64,
    pub state: String,
    pub attempts: i32,
    pub next_attempt_at: DateTime<Utc>,
    pub last_error: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub batch_id: Option<i64>,
    pub created_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sent_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Value::is_null")]
    pub snapshot: Value,
    #[serde(skip)]
    pub channel: Option<NotificationChannel>,
    pub finding_id: i64,
    pub event_kind: String,
    pub channel_name: String,
    pub channel_kind: String,
}

#[derive(Debug, Clone, Default)]
pub struct NotificationDeliveryFilter {
    pub channel_id: i64,
    pub state: String,
    pub event_kind: String,
}

const JOINED_DELIVERY_QUERY: &str = "
SELECT d.id, d.event_id, d.channel_id, d.state, d.attempts, d.next_attempt_at,
       COALESCE(d.last_error,''), d.batch_id, d.created_at, d.sent_at,
       e.snapshot, e.kind, e.finding_id,
       c.id, c.name, c.kind, c.enabled, c.config::text, c.mode, c.filter, c.rate_per_min
FROM notification_deliveries d
JOIN notification_events e ON e.id = d.event_id
JOIN notification_channels c ON c.id = d.channel_id";

fn scan_notification_delivery(row: &PgRow) -> Result<NotificationDelivery> {
    let ch_cfg_raw: String = row.try_get(17)?;
    let ch_cfg = open_secret(&COL_NOTIF_CONFIG, &ch_cfg_raw)?;
    let ch_config: Value = serde_json::from_str(&ch_cfg)?;
    let ch_enabled: bool = row.try_get(16)?;
    let ch_name: String = row.try_get(14)?;
    let ch_kind: String = row.try_get(15)?;

    let channel = NotificationChannel {
        id: row.try_get(13)?,
        name: ch_name.clone(),
        kind: ch_kind.clone(),
        enabled: Some(ch_enabled),
        config: ch_config,
        mode: row.try_get(18)?,
        filter: row.try_get(19)?,
        rate_per_min: row.try_get(20)?,
        ..Default::default()
    };

    Ok(NotificationDelivery {
        id: row.try_get(0)?,
        event_id: row.try_get(1)?,
        channel_id: row.try_get(2)?,
        state: row.try_get(3)?,
        attempts: row.try_get(4)?,
        next_attempt_at: row.try_get(5)?,
        last_error: row.try_get(6)?,
        batch_id: row.try_get(7)?,
        created_at: row.try_get(8)?,
        sent_at: row.try_get(9)?,
        snapshot: row.try_get(10)?,
        event_kind: row.try_get(11)?,
        finding_id: row.try_get(12)?,
        channel_name: ch_name,
        channel_kind: ch_kind,
        channel: Some(channel),
    })
}

pub fn truncate_notify_error(msg: &str) -> String {
    const MAX: usize = 500;
    if msg.len() <= MAX {
        return msg.to_string();
    }
    let mut cut = MAX;
    while cut > 0 && !msg.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}…", &msg[..cut])
}

async fn load_deliveries_tx(
    tx: &mut PgConnection,
    ids: &[i64],
) -> Result<Vec<NotificationDelivery>> {
    let sql = format!("{JOINED_DELIVERY_QUERY} WHERE d.id = ANY($1::bigint[]) ORDER BY d.id");
    let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(ids).fetch_all(tx).await?;
    rows.iter().map(scan_notification_delivery).collect()
}

impl DB {
    pub async fn claim_realtime_deliveries(
        &self,
        channel_id: i64,
        limit: i64,
        lease: Duration,
    ) -> Result<Vec<NotificationDelivery>> {
        if limit <= 0 {
            return Ok(Vec::new());
        }
        let mut tx = self.pool.begin().await?;
        let ids: Vec<i64> = sqlx::query_scalar(
            "SELECT dd.id FROM notification_deliveries dd
             JOIN notification_channels c ON c.id = dd.channel_id
             WHERE dd.channel_id = $1 AND dd.state IN ($2,$3) AND dd.next_attempt_at <= now()
               AND c.enabled AND c.mode = $4
             ORDER BY dd.next_attempt_at, dd.id
             FOR UPDATE OF dd SKIP LOCKED
             LIMIT $5",
        )
        .bind(channel_id)
        .bind(NOTIFY_STATE_PENDING)
        .bind(NOTIFY_STATE_SENDING)
        .bind(NOTIFY_MODE_REALTIME)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;

        if ids.is_empty() {
            tx.commit().await?;
            return Ok(Vec::new());
        }

        sqlx::query(
            "UPDATE notification_deliveries
             SET state=$1, attempts=attempts+1, next_attempt_at=now()+make_interval(secs => $2)
             WHERE id = ANY($3::bigint[])",
        )
        .bind(NOTIFY_STATE_SENDING)
        .bind(lease.as_secs_f64())
        .bind(&ids)
        .execute(&mut *tx)
        .await?;

        let out = load_deliveries_tx(&mut tx, &ids).await?;
        tx.commit().await?;
        Ok(out)
    }

    pub async fn digest_batch_due(
        &self,
        channel_id: i64,
        min_age: Duration,
    ) -> Result<bool> {
        let due: bool = sqlx::query_scalar(
            "SELECT EXISTS (
               SELECT 1 FROM notification_deliveries d
               JOIN notification_channels c ON c.id = d.channel_id
               WHERE d.channel_id = $1 AND d.state IN ($2,$3) AND c.enabled
               GROUP BY d.channel_id
               HAVING min(d.created_at) <= now() - make_interval(secs => $4)
             )",
        )
        .bind(channel_id)
        .bind(NOTIFY_STATE_PENDING)
        .bind(NOTIFY_STATE_SENDING)
        .bind(min_age.as_secs() as i64)
        .fetch_one(&self.pool)
        .await?;
        Ok(due)
    }

    pub async fn claim_digest_batch(
        &self,
        channel_id: i64,
        mut limit: i64,
        lease: Duration,
    ) -> Result<Vec<NotificationDelivery>> {
        if limit <= 0 {
            return Ok(Vec::new());
        }
        if limit > MAX_DIGEST_BATCH_SIZE {
            limit = MAX_DIGEST_BATCH_SIZE;
        }
        let mut tx = self.pool.begin().await?;
        let ids: Vec<i64> = sqlx::query_scalar(
            "SELECT dd.id FROM notification_deliveries dd
             JOIN notification_channels c ON c.id = dd.channel_id
             WHERE dd.channel_id = $1 AND dd.state IN ($2,$3) AND dd.next_attempt_at <= now() AND c.enabled
             ORDER BY dd.id
             FOR UPDATE OF dd SKIP LOCKED
             LIMIT $4",
        )
        .bind(channel_id)
        .bind(NOTIFY_STATE_PENDING)
        .bind(NOTIFY_STATE_SENDING)
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;

        if ids.is_empty() {
            tx.commit().await?;
            return Ok(Vec::new());
        }

        sqlx::query(
            "UPDATE notification_deliveries
             SET state=$1, attempts=attempts+1, next_attempt_at=now()+make_interval(secs => $2)
             WHERE id = ANY($3::bigint[])",
        )
        .bind(NOTIFY_STATE_SENDING)
        .bind(lease.as_secs_f64())
        .bind(&ids)
        .execute(&mut *tx)
        .await?;

        let batch_id = *ids.iter().min().unwrap_or(&ids[0]);
        sqlx::query(
            "UPDATE notification_deliveries SET batch_id = COALESCE(batch_id, $1)
             WHERE id = ANY($2::bigint[])",
        )
        .bind(batch_id)
        .bind(&ids)
        .execute(&mut *tx)
        .await?;

        let out = load_deliveries_tx(&mut tx, &ids).await?;
        tx.commit().await?;
        Ok(out)
    }

    pub async fn mark_deliveries_sent(&self, ids: &[i64]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        sqlx::query(
            "UPDATE notification_deliveries
             SET state=$1, sent_at=now(), last_error='' WHERE id = ANY($2::bigint[])",
        )
        .bind(NOTIFY_STATE_SENT)
        .bind(ids)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn reschedule_deliveries(
        &self,
        ids: &[i64],
        delay: Duration,
        err_msg: &str,
    ) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        sqlx::query(
            "UPDATE notification_deliveries
             SET state=$1, next_attempt_at=now()+make_interval(secs => $2), last_error=$3
             WHERE id = ANY($4::bigint[])",
        )
        .bind(NOTIFY_STATE_PENDING)
        .bind(delay.as_secs_f64())
        .bind(truncate_notify_error(err_msg))
        .bind(ids)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn defer_deliveries(&self, ids: &[i64], reason: &str) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        sqlx::query(
            "UPDATE notification_deliveries
             SET state=$1, attempts=GREATEST(attempts-1, 0), next_attempt_at=now(), last_error=$2
             WHERE id = ANY($3::bigint[])",
        )
        .bind(NOTIFY_STATE_PENDING)
        .bind(truncate_notify_error(reason))
        .bind(ids)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn fail_deliveries(&self, ids: &[i64], err_msg: &str) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        sqlx::query(
            "UPDATE notification_deliveries SET state=$1, last_error=$2 WHERE id = ANY($3::bigint[])",
        )
        .bind(NOTIFY_STATE_FAILED)
        .bind(truncate_notify_error(err_msg))
        .bind(ids)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn retry_notification_delivery(&self, id: i64) -> Result<()> {
        let res = sqlx::query(
            "UPDATE notification_deliveries
             SET state=$2, attempts=0, next_attempt_at=now(), last_error=''
             WHERE id=$1 AND state IN ($3,$4)",
        )
        .bind(id)
        .bind(NOTIFY_STATE_PENDING)
        .bind(NOTIFY_STATE_FAILED)
        .bind(NOTIFY_STATE_SKIPPED)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(format!(
                "delivery {id} does not exist or its current state does not allow resending"
            )));
        }
        Ok(())
    }

    pub async fn list_notification_deliveries(
        &self,
        f: &NotificationDeliveryFilter,
        mut page: i64,
        mut page_size: i64,
    ) -> Result<(Vec<NotificationDelivery>, i64)> {
        if page < 1 {
            page = 1;
        }
        if page_size <= 0 || page_size > 200 {
            page_size = 50;
        }

        enum Arg {
            I64(i64),
            Text(String),
        }
        let mut conds: Vec<String> = Vec::new();
        let mut args: Vec<Arg> = Vec::new();
        if f.channel_id > 0 {
            args.push(Arg::I64(f.channel_id));
            conds.push(format!("d.channel_id=${}", args.len()));
        }
        if !f.state.is_empty() {
            args.push(Arg::Text(f.state.clone()));
            conds.push(format!("d.state=${}", args.len()));
        }
        if !f.event_kind.is_empty() {
            args.push(Arg::Text(f.event_kind.clone()));
            conds.push(format!("e.kind=${}", args.len()));
        }
        let where_clause = if conds.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conds.join(" AND "))
        };

        let count_sql = format!(
            "SELECT count(*) FROM notification_deliveries d JOIN notification_events e ON e.id = d.event_id{where_clause}"
        );
        let mut cq = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql.as_str()));
        for a in &args {
            cq = match a {
                Arg::I64(v) => cq.bind(*v),
                Arg::Text(s) => cq.bind(s.as_str()),
            };
        }
        let total = cq.fetch_one(&self.pool).await?;

        let limit_idx = args.len() + 1;
        let offset_idx = args.len() + 2;
        let sql = format!(
            "{JOINED_DELIVERY_QUERY}{where_clause} ORDER BY d.id DESC LIMIT ${limit_idx} OFFSET ${offset_idx}"
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()));
        for a in &args {
            q = match a {
                Arg::I64(v) => q.bind(*v),
                Arg::Text(s) => q.bind(s.as_str()),
            };
        }
        let rows = q
            .bind(page_size)
            .bind((page - 1) * page_size)
            .fetch_all(&self.pool)
            .await?;

        let out = rows
            .iter()
            .map(scan_notification_delivery)
            .collect::<Result<Vec<_>>>()?;
        Ok((out, total))
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_truncate_notify_error() {
        assert_eq!(truncate_notify_error("short"), "short");
        let long = "a".repeat(600);
        let truncated = truncate_notify_error(&long);
        assert!(truncated.ends_with('…'));
        assert_eq!(truncated.chars().count(), 501);
    }
}
