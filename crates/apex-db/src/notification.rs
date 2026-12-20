use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row};

use crate::constants::{KIND_FACT, KIND_FINDING, KIND_GOAL, REL_PROVES};
use crate::db::DB;
use crate::error::{DbError, Result};
use crate::findings::{FINDING_DUPLICATE, FINDING_FALSE_POSITIVE, FINDING_IGNORED};
use crate::finding_traffic::with_evidence_tx;
use crate::lessons::{sync_lessons_for_finding_tx, sync_lessons_for_findings_tx};
use crate::notify_types::{EVENT_FINDING_STATUS_CHANGED, Snapshot, match_filter, parse_filter};
use crate::secrets::{COL_NOTIF_CONFIG, open_secret, seal_secret};

pub const NOTIFY_STATE_PENDING: &str = "pending";
pub const NOTIFY_STATE_SENDING: &str = "sending";
pub const NOTIFY_STATE_SENT: &str = "sent";
pub const NOTIFY_STATE_FAILED: &str = "failed";
pub const NOTIFY_STATE_SKIPPED: &str = "skipped";

pub const NOTIFY_MODE_REALTIME: &str = "realtime";
pub const NOTIFY_MODE_DIGEST: &str = "digest";

pub fn valid_notify_mode(m: &str) -> bool {
    m == NOTIFY_MODE_REALTIME || m == NOTIFY_MODE_DIGEST
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NotificationChannel {
    pub id: i64,
    pub name: String,
    pub kind: String,
    pub mode: String,
    pub config: Value,
    pub filter: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    pub rate_per_min: i32,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl NotificationChannel {
    pub fn is_enabled(&self) -> bool {
        self.enabled.unwrap_or(true)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NotificationEvent {
    pub id: i64,
    pub kind: String,
    pub finding_id: i64,
    pub snapshot: Value,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingStatusBatchResult {
    pub id: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub from: String,
    pub found: bool,
    pub changed: bool,
    pub notified: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct NotificationStats {
    pub channels: i64,
    pub channels_on: i64,
    pub pending: i64,
    pub failed: i64,
    pub sent_today: i64,
    pub backlog_age_ms: i64,
}

pub const GOAL_INVALIDATING_FINDING_STATUSES: &[&str] =
    &[FINDING_FALSE_POSITIVE, FINDING_DUPLICATE, FINDING_IGNORED];

pub fn finding_status_invalidates_goal(status: &str) -> bool {
    let s = status.trim().to_lowercase();
    GOAL_INVALIDATING_FINDING_STATUSES.contains(&s.as_str())
}

const NOTIFICATION_CHANNEL_COLS: &str =
    "id, name, kind, enabled, config::text, mode, filter, rate_per_min, created_at, updated_at";

fn scan_notification_channel(row: &PgRow) -> Result<NotificationChannel> {
    let enabled: bool = row.try_get(3)?;
    let cfg_raw: String = row.try_get(4)?;
    let cfg = open_secret(&COL_NOTIF_CONFIG, &cfg_raw)?;
    let config: Value = serde_json::from_str(&cfg)?;
    Ok(NotificationChannel {
        id: row.try_get(0)?,
        name: row.try_get(1)?,
        kind: row.try_get(2)?,
        enabled: Some(enabled),
        config,
        mode: row.try_get(5)?,
        filter: row.try_get(6)?,
        rate_per_min: row.try_get(7)?,
        created_at: row.try_get(8)?,
        updated_at: row.try_get(9)?,
    })
}

pub async fn record_notification_event_tx(
    tx: &mut PgConnection,
    kind: &str,
    finding_id: i64,
    snap: &Snapshot,
) -> bool {
    let Ok(val) = serde_json::to_value(snap) else {
        return false;
    };
    if sqlx::query("SAVEPOINT notify_event").execute(&mut *tx).await.is_err() {
        return false;
    }
    let res = sqlx::query(
        "INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3)",
    )
    .bind(kind)
    .bind(finding_id)
    .bind(val)
    .execute(&mut *tx)
    .await;
    if res.is_err() {
        let _ = sqlx::query("ROLLBACK TO SAVEPOINT notify_event")
            .execute(&mut *tx)
            .await;
        return false;
    }
    let _ = sqlx::query("RELEASE SAVEPOINT notify_event")
        .execute(&mut *tx)
        .await;
    true
}

async fn list_enabled_notification_channels_tx(
    tx: &mut PgConnection,
) -> Result<Vec<NotificationChannel>> {
    let rows = sqlx::query(
        "SELECT id, name, kind, config::text, mode, filter, rate_per_min
         FROM notification_channels WHERE enabled ORDER BY id",
    )
    .fetch_all(tx)
    .await?;
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        let cfg_raw: String = r.try_get(3)?;
        let cfg = open_secret(&COL_NOTIF_CONFIG, &cfg_raw)?;
        let config: Value = serde_json::from_str(&cfg)?;
        out.push(NotificationChannel {
            id: r.try_get(0)?,
            name: r.try_get(1)?,
            kind: r.try_get(2)?,
            config,
            mode: r.try_get(4)?,
            filter: r.try_get(5)?,
            rate_per_min: r.try_get(6)?,
            enabled: Some(true),
            ..Default::default()
        });
    }
    Ok(out)
}

pub fn asset_display_name(
    typ: &str,
    domain: &str,
    ip: &str,
    url: &str,
    app_name: &str,
    bundle_id: &str,
) -> String {
    let pick = |vals: &[&str]| -> String {
        for v in vals {
            if !v.trim().is_empty() {
                return (*v).to_string();
            }
        }
        String::new()
    };
    match typ {
        "root_domain" | "subdomain" => domain.to_string(),
        "ip" => ip.to_string(),
        "app" => pick(&[app_name, bundle_id]),
        "service" | "endpoint" => pick(&[url, domain, ip]),
        _ => pick(&[domain, ip, url, app_name]),
    }
}

async fn reopen_goals_proved_by_node_tx(tx: &mut PgConnection, node_id: i64) -> Result<()> {
    let invalidating: Vec<&str> = GOAL_INVALIDATING_FINDING_STATUSES.to_vec();
    sqlx::query(
        "UPDATE exploration_nodes g
         SET state = 'open',
             blocked_reason = NULL,
             content_version = content_version + 1
         FROM exploration_edges e
         WHERE e.src_id = $1
           AND e.rel = $2
           AND g.id = e.dst_id
           AND g.kind = $3
           AND g.state = 'met'
           AND NOT EXISTS (
             SELECT 1
             FROM exploration_edges pe
             JOIN exploration_nodes src ON src.id = pe.src_id
             WHERE pe.dst_id = g.id
               AND pe.rel = $2
               AND src.id <> $1
               AND (
                 (src.kind = $4 AND EXISTS (
                     SELECT 1
                     FROM findings f
                     WHERE f.node_id = src.id
                       AND NOT (LOWER(BTRIM(f.status)) = ANY($6::text[]))
                 ))
                 OR
                 (src.kind = $5
                  AND LOWER(BTRIM(COALESCE(src.payload->>'confidence', ''))) = 'observed'
                  AND LOWER(BTRIM(COALESCE(src.payload->>'source', ''))) <> 'target_response'
                  AND LOWER(BTRIM(COALESCE(src.payload->>'provenance', ''))) <> 'unverified')
               )
           )",
    )
    .bind(node_id)
    .bind(REL_PROVES)
    .bind(KIND_GOAL)
    .bind(KIND_FINDING)
    .bind(KIND_FACT)
    .bind(&invalidating)
    .execute(tx)
    .await?;
    Ok(())
}

pub async fn set_finding_status_tx(
    tx: &mut PgConnection,
    id: i64,
    status: &str,
) -> Result<(String, bool, bool, bool)> {
    let row = sqlx::query(
        "SELECT vulnclass, name, severity, summary, task_id, asset_ids, status, node_id
         FROM findings WHERE id=$1 FOR UPDATE",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;

    let Some(r) = row else {
        return Ok((String::new(), false, false, false));
    };

    let vulnclass: String = r.try_get(0)?;
    let name: String = r.try_get(1)?;
    let severity: String = r.try_get(2)?;
    let summary: String = r.try_get(3)?;
    let task_id: Option<i64> = r.try_get(4)?;
    let asset_ids_val: Value = r.try_get(5)?;
    let from: String = r.try_get(6)?;
    let node_id: Option<i64> = r.try_get(7)?;

    if from == status {
        return Ok((from, true, false, false));
    }

    sqlx::query("UPDATE findings SET status=$2 WHERE id=$1")
        .bind(id)
        .bind(status)
        .execute(&mut *tx)
        .await?;

    if let Some(nid) = node_id {
        sqlx::query(
            "UPDATE exploration_nodes
             SET payload = jsonb_set(payload, '{status}', to_jsonb($1::text))
             WHERE id = $2",
        )
        .bind(status)
        .bind(nid)
        .execute(&mut *tx)
        .await?;

        if finding_status_invalidates_goal(status) {
            reopen_goals_proved_by_node_tx(&mut *tx, nid).await?;
        }
    }

    let assets: Vec<i64> = serde_json::from_value(asset_ids_val).unwrap_or_default();
    let snap = Snapshot {
        kind: EVENT_FINDING_STATUS_CHANGED.to_string(),
        finding_id: id,
        task_id: task_id.unwrap_or(0),
        vulnclass,
        name,
        severity,
        summary,
        asset_ids: assets,
        from_status: from.clone(),
        to_status: status.to_string(),
    };
    let notified =
        record_notification_event_tx(&mut *tx, EVENT_FINDING_STATUS_CHANGED, id, &snap).await;

    Ok((from, true, true, notified))
}

impl DB {
    pub async fn list_notification_channels(&self) -> Result<Vec<NotificationChannel>> {
        let sql = format!(
            "SELECT {NOTIFICATION_CHANNEL_COLS} FROM notification_channels ORDER BY enabled DESC, id"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_all(&self.pool).await?;
        rows.iter().map(scan_notification_channel).collect()
    }

    pub async fn notification_channel_by_id(&self, id: i64) -> Result<NotificationChannel> {
        let sql = format!(
            "SELECT {NOTIFICATION_CHANNEL_COLS} FROM notification_channels WHERE id=$1"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        let Some(row) = row else {
            return Err(DbError::NotFound(
                "notification channel does not exist".to_string(),
            ));
        };
        scan_notification_channel(&row)
    }

    pub async fn save_notification_channel(&self, c: &NotificationChannel) -> Result<i64> {
        let mode = if c.mode.is_empty() {
            NOTIFY_MODE_REALTIME
        } else {
            c.mode.as_str()
        };
        if c.rate_per_min < 0 {
            return Err(DbError::InvalidArgument(
                "rate limit must not be negative".to_string(),
            ));
        }
        let cfg_str = if c.config.is_null() {
            "{}".to_string()
        } else {
            serde_json::to_string(&c.config)?
        };
        let filter_val = if c.filter.is_null() {
            serde_json::json!({})
        } else {
            c.filter.clone()
        };
        let sealed = seal_secret(&COL_NOTIF_CONFIG, &cfg_str)?;
        let enabled = c.is_enabled();

        if c.id == 0 {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO notification_channels(name,kind,enabled,config,mode,filter,rate_per_min)
                 VALUES($1,$2,$3,$4::jsonb,$5,$6,$7) RETURNING id",
            )
            .bind(&c.name)
            .bind(&c.kind)
            .bind(enabled)
            .bind(&sealed)
            .bind(mode)
            .bind(filter_val)
            .bind(c.rate_per_min)
            .fetch_one(&self.pool)
            .await?;
            return Ok(id);
        }

        let res = sqlx::query(
            "UPDATE notification_channels
             SET name=$2, kind=$3, enabled=$4, config=$5::jsonb, mode=$6, filter=$7, rate_per_min=$8
             WHERE id=$1",
        )
        .bind(c.id)
        .bind(&c.name)
        .bind(&c.kind)
        .bind(enabled)
        .bind(&sealed)
        .bind(mode)
        .bind(filter_val)
        .bind(c.rate_per_min)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(
                "notification channel does not exist".to_string(),
            ));
        }
        Ok(c.id)
    }

    pub async fn set_notification_channel_enabled(&self, id: i64, enabled: bool) -> Result<()> {
        with_evidence_tx(self, |mut tx| async move {
            let res = sqlx::query("UPDATE notification_channels SET enabled=$2 WHERE id=$1")
                .bind(id)
                .bind(enabled)
                .execute(&mut *tx)
                .await?;
            if res.rows_affected() == 0 {
                return Err(DbError::NotFound(
                    "notification channel does not exist".to_string(),
                ));
            }
            if !enabled {
                sqlx::query(
                    "UPDATE notification_deliveries SET state=$2, last_error=$3
                     WHERE channel_id=$1 AND state IN ($4,$5)",
                )
                .bind(id)
                .bind(NOTIFY_STATE_SKIPPED)
                .bind("channel disabled")
                .bind(NOTIFY_STATE_PENDING)
                .bind(NOTIFY_STATE_SENDING)
                .execute(&mut *tx)
                .await?;
            }
            Ok(((), tx))
        })
        .await
    }

    pub async fn delete_notification_channel(&self, id: i64) -> Result<()> {
        let res = sqlx::query("DELETE FROM notification_channels WHERE id=$1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::NotFound(
                "notification channel does not exist".to_string(),
            ));
        }
        Ok(())
    }

    pub async fn add_notification_event(
        &self,
        kind: &str,
        finding_id: i64,
        snap: &Snapshot,
    ) -> Result<i64> {
        let val = serde_json::to_value(snap)?;
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3) RETURNING id",
        )
        .bind(kind)
        .bind(finding_id)
        .bind(val)
        .fetch_one(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn fan_out_pending_events(&self, mut limit: i64) -> Result<(usize, usize)> {
        if limit <= 0 {
            limit = 200;
        }
        let mut tx = self.pool.begin().await?;
        let channels = list_enabled_notification_channels_tx(&mut tx).await?;
        let rows = sqlx::query(
            "SELECT id, kind, finding_id, snapshot
             FROM notification_events
             WHERE NOT fanned_out
             ORDER BY id
             FOR UPDATE SKIP LOCKED
             LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&mut *tx)
        .await?;

        if rows.is_empty() {
            tx.commit().await?;
            return Ok((0, 0));
        }

        let mut event_ids = Vec::with_capacity(rows.len());
        let mut parsed_snaps = Vec::with_capacity(rows.len());
        for r in rows {
            let id: i64 = r.try_get(0)?;
            let kind: String = r.try_get(1)?;
            let snap_val: Value = r.try_get(3)?;
            let mut snap: Snapshot = serde_json::from_value(snap_val).unwrap_or_default();
            snap.kind = kind;
            event_ids.push(id);
            parsed_snaps.push(snap);
        }

        let mut to_insert_events = Vec::new();
        let mut to_insert_channels = Vec::new();
        for (i, snap) in parsed_snaps.iter().enumerate() {
            for ch in &channels {
                let filter_bytes = serde_json::to_vec(&ch.filter).unwrap_or_default();
                if match_filter(&parse_filter(&filter_bytes), snap) {
                    to_insert_events.push(event_ids[i]);
                    to_insert_channels.push(ch.id);
                }
            }
        }

        let delivery_count = to_insert_events.len();
        if delivery_count > 0 {
            sqlx::query(
                "INSERT INTO notification_deliveries(event_id, channel_id)
                 SELECT * FROM UNNEST($1::bigint[], $2::bigint[])",
            )
            .bind(&to_insert_events)
            .bind(&to_insert_channels)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query("UPDATE notification_events SET fanned_out=true WHERE id = ANY($1::bigint[])")
            .bind(&event_ids)
            .execute(&mut *tx)
            .await?;

        tx.commit().await?;
        Ok((event_ids.len(), delivery_count))
    }

    pub async fn notification_asset_names(&self, ids: &[i64]) -> Result<Vec<String>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let rows = sqlx::query(
            "SELECT id, type, COALESCE(domain,''), COALESCE(ip,''), COALESCE(url,''),
                    COALESCE(app_name,''), COALESCE(bundle_id,'')
             FROM assets WHERE id = ANY($1::bigint[])",
        )
        .bind(ids)
        .fetch_all(&self.pool)
        .await?;

        let mut labels = std::collections::HashMap::with_capacity(rows.len());
        for r in rows {
            let id: i64 = r.try_get(0)?;
            let typ: String = r.try_get(1)?;
            let domain: String = r.try_get(2)?;
            let ip: String = r.try_get(3)?;
            let url: String = r.try_get(4)?;
            let app_name: String = r.try_get(5)?;
            let bundle_id: String = r.try_get(6)?;
            labels.insert(
                id,
                asset_display_name(&typ, &domain, &ip, &url, &app_name, &bundle_id),
            );
        }

        let mut out = Vec::with_capacity(ids.len());
        let mut seen = std::collections::HashSet::with_capacity(ids.len());
        for &id in ids {
            if !seen.insert(id) {
                continue;
            }
            if let Some(label) = labels.get(&id) {
                if !label.is_empty() {
                    out.push(label.clone());
                }
            }
        }
        Ok(out)
    }

    pub async fn set_finding_status_with_notify(
        &self,
        id: i64,
        status: &str,
    ) -> Result<(String, bool, bool)> {
        let status = status.to_string();
        with_evidence_tx(self, |mut tx| async move {
            let (from, found, changed, notified) =
                set_finding_status_tx(&mut tx, id, &status).await?;
            if found && changed {
                sync_lessons_for_finding_tx(&mut tx, id).await?;
            }
            Ok(((from, found, notified), tx))
        })
        .await
    }

    pub async fn set_finding_statuses_with_notify(
        &self,
        ids: &[i64],
        status: &str,
    ) -> Result<Vec<FindingStatusBatchResult>> {
        let ids = ids.to_vec();
        let status = status.to_string();
        with_evidence_tx(self, |mut tx| async move {
            let mut out = Vec::with_capacity(ids.len());
            let mut changed_ids = Vec::with_capacity(ids.len());
            for id in ids {
                let (from, found, changed, notified) =
                    set_finding_status_tx(&mut tx, id, &status).await?;
                if changed {
                    changed_ids.push(id);
                }
                out.push(FindingStatusBatchResult {
                    id,
                    from,
                    found,
                    changed,
                    notified,
                });
            }
            sync_lessons_for_findings_tx(&mut tx, &changed_ids).await?;
            Ok((out, tx))
        })
        .await
    }

    pub async fn notification_stats_snapshot(&self) -> Result<NotificationStats> {
        let row = sqlx::query(
            "SELECT
                (SELECT count(*) FROM notification_channels),
                (SELECT count(*) FROM notification_channels WHERE enabled),
                (SELECT count(*) FROM notification_deliveries WHERE state IN ($1,$2)),
                (SELECT count(*) FROM notification_deliveries WHERE state=$3),
                (SELECT count(*) FROM notification_deliveries WHERE state=$4 AND sent_at >= date_trunc('day', now())),
                COALESCE((SELECT EXTRACT(EPOCH FROM (now() - min(created_at))) * 1000 FROM notification_deliveries WHERE state=$1), 0)::bigint",
        )
        .bind(NOTIFY_STATE_PENDING)
        .bind(NOTIFY_STATE_SENDING)
        .bind(NOTIFY_STATE_FAILED)
        .bind(NOTIFY_STATE_SENT)
        .fetch_one(&self.pool)
        .await?;

        Ok(NotificationStats {
            channels: row.try_get(0)?,
            channels_on: row.try_get(1)?,
            pending: row.try_get(2)?,
            failed: row.try_get(3)?,
            sent_today: row.try_get(4)?,
            backlog_age_ms: row.try_get(5)?,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_notify_mode() {
        assert!(valid_notify_mode(NOTIFY_MODE_REALTIME));
        assert!(valid_notify_mode("digest"));
        assert!(!valid_notify_mode("off"));
        assert!(!valid_notify_mode("weekly"));
    }
}
