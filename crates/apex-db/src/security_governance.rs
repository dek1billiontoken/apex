//! Persistence for APEX Security Governance:
//! - Global Emergency Stop state & monotonic `token_epoch`
//! - Two-Person Approval records for high-risk intercepts
//! - Transactional SHA-256 hash-chained `security_audit_events`

use chrono::{DateTime, SecondsFormat, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use sqlx::Row;
use uuid::Uuid;

use crate::db::DB;
use crate::error::{DbError, Result};

pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// Advisory lock key serializing hash-chain appends so concurrent writes form a
/// strictly linear, tamper-evident SHA-256 chain.
const AUDIT_CHAIN_LOCK_KEY: i64 = 0x5A50_4558_4155_4454;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmergencyStopRecord {
    pub active: bool,
    pub reason: String,
    pub activated_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activated_at: Option<DateTime<Utc>>,
    pub token_epoch: i64,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TwoPersonApproval {
    pub intercept_pending_id: i64,
    pub mode: String, // "single" | "two_person"
    pub first_approver: String,
    pub first_approver_ip: String,
    pub first_approved_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_approver: Option<String>,
    pub second_approver_ip: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub second_approved_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SecurityAuditEventRow {
    pub seq: i64,
    pub event_id: String,
    pub trace_id: String,
    pub span_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<i64>,
    pub actor: String,
    pub event_type: String,
    pub tool_name: String,
    pub action: String,
    pub risk_level: String,
    pub summary: String,
    pub payload_json: Value,
    pub prev_hash: String,
    pub event_hash: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct SecurityAuditFilter {
    pub task_id: Option<i64>,
    pub trace_id: Option<String>,
    pub event_type: Option<String>,
    pub actor: Option<String>,
    pub limit: i64,
}

#[derive(Debug, Clone, Default)]
pub struct NewSecurityAuditRow {
    pub trace_id: String,
    pub span_id: String,
    pub task_id: Option<i64>,
    pub actor: String,
    pub event_type: String,
    pub tool_name: String,
    pub action: String,
    pub risk_level: String,
    pub summary: String,
    pub payload_json: Value,
}

fn canonicalize_json(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            let mut sorted = Map::with_capacity(map.len());
            for k in keys {
                sorted.insert(k.clone(), canonicalize_json(&map[k]));
            }
            Value::Object(sorted)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(canonicalize_json).collect()),
        other => other.clone(),
    }
}

pub fn compute_db_audit_hash(ev: &SecurityAuditEventRow) -> String {
    let canonical_payload = canonicalize_json(&ev.payload_json);
    let canonical = serde_json::json!({
        "seq": ev.seq,
        "event_id": ev.event_id,
        "trace_id": ev.trace_id,
        "span_id": ev.span_id,
        "task_id": ev.task_id,
        "actor": ev.actor,
        "event_type": ev.event_type,
        "tool_name": ev.tool_name,
        "action": ev.action,
        "risk_level": ev.risk_level,
        "summary": ev.summary,
        "payload_json": canonical_payload,
        "prev_hash": ev.prev_hash,
        "created_at": ev.created_at.to_rfc3339_opts(SecondsFormat::Micros, true),
    });
    let bytes = serde_json::to_vec(&canonical).expect("canonical audit JSON");
    hex::encode(Sha256::digest(&bytes))
}

fn scan_audit_row(row: &sqlx::postgres::PgRow) -> Result<SecurityAuditEventRow> {
    Ok(SecurityAuditEventRow {
        seq: row.try_get("seq")?,
        event_id: row.try_get("event_id")?,
        trace_id: row.try_get("trace_id")?,
        span_id: row.try_get("span_id")?,
        task_id: row.try_get("task_id")?,
        actor: row.try_get("actor")?,
        event_type: row.try_get("event_type")?,
        tool_name: row.try_get("tool_name")?,
        action: row.try_get("action")?,
        risk_level: row.try_get("risk_level")?,
        summary: row.try_get("summary")?,
        payload_json: row.try_get("payload_json")?,
        prev_hash: row.try_get("prev_hash")?,
        event_hash: row.try_get("event_hash")?,
        created_at: row.try_get("created_at")?,
    })
}

fn scan_two_person(row: &sqlx::postgres::PgRow) -> Result<TwoPersonApproval> {
    Ok(TwoPersonApproval {
        intercept_pending_id: row.try_get("intercept_pending_id")?,
        mode: row.try_get("mode")?,
        first_approver: row.try_get("first_approver")?,
        first_approver_ip: row.try_get("first_approver_ip")?,
        first_approved_at: row.try_get("first_approved_at")?,
        second_approver: row.try_get("second_approver")?,
        second_approver_ip: row.try_get("second_approver_ip")?,
        second_approved_at: row.try_get("second_approved_at")?,
    })
}

impl DB {
    pub async fn get_emergency_stop_state(&self) -> Result<EmergencyStopRecord> {
        let row = sqlx::query(
            "SELECT active, reason, activated_by, activated_at, token_epoch, updated_at
             FROM emergency_stop_state WHERE id = 1",
        )
        .fetch_optional(&self.pool)
        .await?;
        match row {
            Some(r) => Ok(EmergencyStopRecord {
                active: r.try_get(0)?,
                reason: r.try_get(1)?,
                activated_by: r.try_get(2)?,
                activated_at: r.try_get(3)?,
                token_epoch: r.try_get(4)?,
                updated_at: r.try_get(5)?,
            }),
            None => Ok(EmergencyStopRecord {
                active: false,
                reason: String::new(),
                activated_by: String::new(),
                activated_at: None,
                token_epoch: 0,
                updated_at: Utc::now(),
            }),
        }
    }

    /// Activates emergency stop, bumps `token_epoch`, and revokes all active user
    /// sessions atomically in a single transaction.
    pub async fn activate_emergency_stop(
        &self,
        actor: &str,
        reason: &str,
    ) -> Result<(EmergencyStopRecord, u64)> {
        let mut tx = self.pool.begin().await?;
        let row = sqlx::query(
            "INSERT INTO emergency_stop_state (id, active, reason, activated_by, activated_at, token_epoch, updated_at)
             VALUES (1, TRUE, $1, $2, now(), 1, now())
             ON CONFLICT (id) DO UPDATE
               SET active = TRUE,
                   reason = EXCLUDED.reason,
                   activated_by = EXCLUDED.activated_by,
                   activated_at = now(),
                   token_epoch = emergency_stop_state.token_epoch + 1,
                   updated_at = now()
             RETURNING active, reason, activated_by, activated_at, token_epoch, updated_at",
        )
        .bind(reason)
        .bind(actor)
        .fetch_one(&mut *tx)
        .await?;

        let revoked = sqlx::query(
            "UPDATE user_sessions SET revoked_at = now() WHERE revoked_at IS NULL",
        )
        .execute(&mut *tx)
        .await?
        .rows_affected();

        tx.commit().await?;
        Ok((
            EmergencyStopRecord {
                active: row.try_get(0)?,
                reason: row.try_get(1)?,
                activated_by: row.try_get(2)?,
                activated_at: row.try_get(3)?,
                token_epoch: row.try_get(4)?,
                updated_at: row.try_get(5)?,
            },
            revoked,
        ))
    }

    pub async fn clear_emergency_stop(&self) -> Result<EmergencyStopRecord> {
        let row = sqlx::query(
            "UPDATE emergency_stop_state
                SET active = FALSE, reason = '', activated_by = '', activated_at = NULL, updated_at = now()
              WHERE id = 1
             RETURNING active, reason, activated_by, activated_at, token_epoch, updated_at",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(EmergencyStopRecord {
            active: row.try_get(0)?,
            reason: row.try_get(1)?,
            activated_by: row.try_get(2)?,
            activated_at: row.try_get(3)?,
            token_epoch: row.try_get(4)?,
            updated_at: row.try_get(5)?,
        })
    }

    pub async fn get_two_person_approval(
        &self,
        intercept_pending_id: i64,
    ) -> Result<Option<TwoPersonApproval>> {
        let row = sqlx::query(
            "SELECT intercept_pending_id, mode, first_approver, first_approver_ip, first_approved_at,
                    second_approver, second_approver_ip, second_approved_at
             FROM two_person_approvals
             WHERE intercept_pending_id = $1",
        )
        .bind(intercept_pending_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(scan_two_person).transpose()
    }

    /// Records either the first approval or (when a first approver already exists)
    /// the second distinct approver. Rejects self-approval by the same user.
    pub async fn record_two_person_approval(
        &self,
        intercept_pending_id: i64,
        approver: &str,
        approver_ip: &str,
        mode: &str,
    ) -> Result<TwoPersonApproval> {
        let mut tx = self.pool.begin().await?;
        let existing = sqlx::query(
            "SELECT intercept_pending_id, mode, first_approver, first_approver_ip, first_approved_at,
                    second_approver, second_approver_ip, second_approved_at
             FROM two_person_approvals
             WHERE intercept_pending_id = $1
             FOR UPDATE",
        )
        .bind(intercept_pending_id)
        .fetch_optional(&mut *tx)
        .await?;

        let result = match existing {
            None => {
                let row = sqlx::query(
                    "INSERT INTO two_person_approvals (intercept_pending_id, mode, first_approver, first_approver_ip)
                     VALUES ($1, $2, $3, $4)
                     RETURNING intercept_pending_id, mode, first_approver, first_approver_ip, first_approved_at,
                               second_approver, second_approver_ip, second_approved_at",
                )
                .bind(intercept_pending_id)
                .bind(mode)
                .bind(approver)
                .bind(approver_ip)
                .fetch_one(&mut *tx)
                .await?;
                scan_two_person(&row)?
            }
            Some(row) => {
                let cur = scan_two_person(&row)?;
                if cur.second_approver.is_some() {
                    return Err(DbError::Conflict(
                        "two-person approval is already complete".into(),
                    ));
                }
                if cur.first_approver.eq_ignore_ascii_case(approver) {
                    return Err(DbError::Conflict(
                        "two-person approval requires a second distinct approver; self-approval is not permitted".into(),
                    ));
                }
                let updated = sqlx::query(
                    "UPDATE two_person_approvals
                        SET second_approver = $2,
                            second_approver_ip = $3,
                            second_approved_at = now()
                      WHERE intercept_pending_id = $1
                     RETURNING intercept_pending_id, mode, first_approver, first_approver_ip, first_approved_at,
                               second_approver, second_approver_ip, second_approved_at",
                )
                .bind(intercept_pending_id)
                .bind(approver)
                .bind(approver_ip)
                .fetch_one(&mut *tx)
                .await?;
                scan_two_person(&updated)?
            }
        };

        tx.commit().await?;
        Ok(result)
    }

    /// Appends a single SHA-256 hash-chained event serialized under an advisory
    /// transaction lock so concurrent writes cannot fork the chain.
    pub async fn append_security_audit_event(
        &self,
        input: NewSecurityAuditRow,
    ) -> Result<SecurityAuditEventRow> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SELECT pg_advisory_xact_lock($1)")
            .bind(AUDIT_CHAIN_LOCK_KEY)
            .execute(&mut *tx)
            .await?;

        let prev: Option<(i64, String)> = sqlx::query_as(
            "SELECT seq, event_hash FROM security_audit_events ORDER BY seq DESC LIMIT 1",
        )
        .fetch_optional(&mut *tx)
        .await?;
        let next_seq = prev.as_ref().map(|(s, _)| s + 1).unwrap_or(1);
        let prev_hash = prev
            .map(|(_, h)| h)
            .unwrap_or_else(|| AUDIT_GENESIS_HASH.to_string());

        let event_id = Uuid::new_v4().to_string();
        let trace_id = if input.trace_id.is_empty() {
            Uuid::new_v4().simple().to_string()
        } else {
            input.trace_id
        };
        let span_id = if input.span_id.is_empty() {
            Uuid::new_v4().simple().to_string()[..16].to_string()
        } else {
            input.span_id
        };
        let actor = if input.actor.trim().is_empty() {
            "system".to_string()
        } else {
            input.actor.trim().to_string()
        };
        let risk_level = if input.risk_level.trim().is_empty() {
            "low".to_string()
        } else {
            input.risk_level.trim().to_string()
        };
        let payload_json = if input.payload_json.is_null() {
            Value::Object(Map::new())
        } else {
            input.payload_json
        };
        // Truncate timestamp to microsecond precision to match PostgreSQL TIMESTAMPTZ.
        let now = Utc::now();
        let created_at = DateTime::parse_from_rfc3339(
            &now.to_rfc3339_opts(SecondsFormat::Micros, true),
        )
        .map(|dt| dt.with_timezone(&Utc))
        .unwrap_or(now);

        let mut ev = SecurityAuditEventRow {
            seq: next_seq,
            event_id,
            trace_id,
            span_id,
            task_id: input.task_id,
            actor,
            event_type: input.event_type,
            tool_name: input.tool_name,
            action: input.action,
            risk_level,
            summary: input.summary,
            payload_json,
            prev_hash,
            event_hash: String::new(),
            created_at,
        };
        ev.event_hash = compute_db_audit_hash(&ev);

        sqlx::query(
            "INSERT INTO security_audit_events
                (seq, event_id, trace_id, span_id, task_id, actor, event_type, tool_name, action,
                 risk_level, summary, payload_json, prev_hash, event_hash, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)",
        )
        .bind(ev.seq)
        .bind(&ev.event_id)
        .bind(&ev.trace_id)
        .bind(&ev.span_id)
        .bind(ev.task_id)
        .bind(&ev.actor)
        .bind(&ev.event_type)
        .bind(&ev.tool_name)
        .bind(&ev.action)
        .bind(&ev.risk_level)
        .bind(&ev.summary)
        .bind(&ev.payload_json)
        .bind(&ev.prev_hash)
        .bind(&ev.event_hash)
        .bind(ev.created_at)
        .execute(&mut *tx)
        .await?;

        // Advance bigserial sequence to stay ahead of explicit seq inserts.
        sqlx::query(
            "SELECT setval(pg_get_serial_sequence('security_audit_events', 'seq'), $1, true)",
        )
        .bind(ev.seq)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(ev)
    }

    pub async fn list_security_audit_events(
        &self,
        filter: &SecurityAuditFilter,
    ) -> Result<Vec<SecurityAuditEventRow>> {
        let limit = if filter.limit <= 0 {
            200
        } else {
            filter.limit.min(5000)
        };
        let rows = sqlx::query(
            "SELECT seq, event_id, trace_id, span_id, task_id, actor, event_type, tool_name,
                    action, risk_level, summary, payload_json, prev_hash, event_hash, created_at
             FROM security_audit_events
             WHERE ($1::bigint IS NULL OR task_id = $1)
               AND ($2::text IS NULL OR trace_id = $2)
               AND ($3::text IS NULL OR event_type = $3)
               AND ($4::text IS NULL OR actor = $4)
             ORDER BY seq ASC
             LIMIT $5",
        )
        .bind(filter.task_id)
        .bind(filter.trace_id.as_deref())
        .bind(filter.event_type.as_deref())
        .bind(filter.actor.as_deref())
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(scan_audit_row(r)?);
        }
        Ok(out)
    }

    pub async fn list_all_security_audit_events_asc(&self) -> Result<Vec<SecurityAuditEventRow>> {
        let rows = sqlx::query(
            "SELECT seq, event_id, trace_id, span_id, task_id, actor, event_type, tool_name,
                    action, risk_level, summary, payload_json, prev_hash, event_hash, created_at
             FROM security_audit_events
             ORDER BY seq ASC",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(scan_audit_row(r)?);
        }
        Ok(out)
    }
}
