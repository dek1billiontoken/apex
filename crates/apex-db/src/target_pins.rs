use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Executor, Postgres, Row, Transaction};

use crate::db::DB;
use crate::error::{DbError, Result};
use crate::intercept_detail::{InterceptAudit, InterceptTarget, first_audit_json};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TargetScopeRef {
    pub task_id: i64,
    pub conversation_id: i64,
}

impl TargetScopeRef {
    pub fn check(&self) -> Result<()> {
        if (self.task_id > 0) == (self.conversation_id > 0) {
            return Err(DbError::InvalidArgument(format!(
                "target scope must name one task or one conversation, got task {} and conversation {}",
                self.task_id, self.conversation_id
            )));
        }
        Ok(())
    }

    pub fn pending_scope(&self) -> (Option<String>, Option<i64>) {
        if self.task_id > 0 {
            (Some(self.task_id.to_string()), None)
        } else {
            (None, Some(self.conversation_id))
        }
    }
}

pub fn target_key(host: &str, port: i32) -> String {
    format!("{host}:{port}")
}

pub const TARGET_PIN_ACTIVE: &str = "active";
pub const TARGET_PIN_SUPERSEDED: &str = "superseded";
pub const TARGET_PIN_REVOKED: &str = "revoked";

pub const TARGET_PIN_REVOKED_BY_OPERATOR: &str = "operator";
pub const TARGET_PIN_REVOKED_TASK_DELETED: &str = "task_deleted";
pub const TARGET_PIN_REVOKED_CONVERSATION_DELETE: &str = "conversation_deleted";

pub const TARGET_GATE_DISABLED_REASON: &str =
    "the target gate was switched off; nothing was pinned";
pub const SETTING_TARGET_EXEMPT_HOSTS: &str = "target_gate_exempt_hosts";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetPin {
    pub id: i64,
    pub task_id: Option<i64>,
    pub conversation_id: Option<i64>,
    pub host: String,
    pub port: i32,
    pub version: i32,
    pub pinned_ips: Vec<String>,
    pub resolver: String,
    pub resolved_at: DateTime<Utc>,
    pub status: String,
    pub intercept_id: Option<i64>,
    pub decided_by: String,
    pub decided_from: String,
    pub name_only_effective: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub revoked_reason: String,
    pub created_at: DateTime<Utc>,
}

const TARGET_PIN_COLS: &str = "id, task_id, conversation_id, host, port, version, array_to_json(pinned_ips)::text, resolver, resolved_at, status, intercept_id, decided_by, decided_from, name_only_effective, revoked_at, revoked_reason, created_at";
const TARGET_PIN_SCOPE: &str = "COALESCE(task_id,0)=$1 AND COALESCE(conversation_id,0)=$2";

fn scan_target_pin(row: &sqlx::postgres::PgRow) -> Result<TargetPin> {
    let ips_raw: String = row.try_get(6)?;
    let pinned_ips: Vec<String> = serde_json::from_str(&ips_raw)?;
    Ok(TargetPin {
        id: row.try_get(0)?,
        task_id: row.try_get(1)?,
        conversation_id: row.try_get(2)?,
        host: row.try_get(3)?,
        port: row.try_get(4)?,
        version: row.try_get(5)?,
        pinned_ips,
        resolver: row.try_get(7)?,
        resolved_at: row.try_get(8)?,
        status: row.try_get(9)?,
        intercept_id: row.try_get(10)?,
        decided_by: row.try_get(11)?,
        decided_from: row.try_get(12)?,
        name_only_effective: row.try_get(13)?,
        revoked_at: row.try_get(14)?,
        revoked_reason: row.try_get(15)?,
        created_at: row.try_get(16)?,
    })
}

async fn query_target_pins<'e, E>(
    exec: E,
    query: &str,
    task_id: i64,
    conv_id: i64,
    host: Option<&str>,
    port: Option<i32>,
) -> Result<Vec<TargetPin>>
where
    E: Executor<'e, Database = Postgres>,
{
    let mut q = sqlx::query(sqlx::AssertSqlSafe(query)).bind(task_id).bind(conv_id);
    if let Some(h) = host {
        q = q.bind(h);
    }
    if let Some(p) = port {
        q = q.bind(p);
    }
    let rows = q.fetch_all(exec).await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in &rows {
        out.push(scan_target_pin(row)?);
    }
    Ok(out)
}

#[derive(Debug, Clone, Default)]
pub struct TargetRequest {
    pub scope: TargetScopeRef,
    pub host: String,
    pub port: i32,
    pub rule_id: i64,
    pub agent_name: String,
    pub tool_name: String,
    pub tool_input: Vec<u8>,
    pub reason: String,
    pub audit: Option<InterceptAudit>,
}

#[derive(Debug, Clone, Default)]
pub struct TargetAddresses {
    pub ips: Vec<String>,
    pub resolver: String,
    pub resolved_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct TargetDecision {
    pub scope: TargetScopeRef,
    pub agent_name: String,
    pub tool_name: String,
    pub tool_input: Vec<u8>,
    pub status: String,
    pub reason: String,
    pub audit: Option<InterceptAudit>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TargetExemption {
    pub host: String,
    pub port: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetExemptionChange {
    pub id: i64,
    pub changed_at: DateTime<Utc>,
    pub changed_by: String,
    pub before: Value,
    pub after: Value,
    pub digest: String,
}

pub(crate) async fn revoke_task_pins_tx(
    tx: &mut Transaction<'_, Postgres>,
    task_id: i64,
) -> Result<()> {
    sqlx::query(
        "UPDATE target_pins SET status='revoked', revoked_at=now(), revoked_reason=$2
         WHERE task_id=$1 AND status='active'",
    )
    .bind(task_id)
    .bind(TARGET_PIN_REVOKED_TASK_DELETED)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(crate) async fn revoke_conversation_pins_tx(
    tx: &mut Transaction<'_, Postgres>,
    conv_ids: &[i64],
) -> Result<()> {
    sqlx::query(
        "UPDATE target_pins SET status='revoked', revoked_at=now(), revoked_reason=$2
         WHERE conversation_id=ANY($1::bigint[]) AND status='active'",
    )
    .bind(conv_ids)
    .bind(TARGET_PIN_REVOKED_CONVERSATION_DELETE)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(crate) async fn settle_task_target_requests_tx(
    tx: &mut Transaction<'_, Postgres>,
    task_id: i64,
) -> Result<()> {
    sqlx::query(
        "UPDATE intercept_pending SET status='denied', decided_at=NOW(), decided_by='system',
            audit=CASE WHEN audit IS NULL THEN NULL ELSE audit ||
            '{\"effective_action\":\"deny\",\"decision_reason\":\"task deleted\",\"execution_status\":\"not_executed\"}'::jsonb END
         WHERE COALESCE(task_id,'')=$1 AND status='pending' AND target_key IS NOT NULL",
    )
    .bind(task_id.to_string())
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn system_deny_target_request_tx(
    tx: &mut Transaction<'_, Postgres>,
    id: i64,
    reason: &str,
) -> Result<()> {
    sqlx::query(
        "UPDATE intercept_pending SET status='denied', decided_at=NOW(), decided_by='system',
            audit=CASE WHEN audit IS NULL THEN NULL ELSE (audit - 'approver' - 'approver_addr') ||
                jsonb_build_object(
                    'effective_action', 'deny',
                    'decision_reason', $2::text,
                    'execution_status', 'not_executed',
                    'targets', COALESCE((
                        SELECT jsonb_agg(value || '{\"outcome\":\"denied\"}'::jsonb)
                        FROM jsonb_array_elements(COALESCE(audit->'targets', '[]'::jsonb)) AS target(value)
                    ), '[]'::jsonb)
                ) END
         WHERE id=$1 AND status='pending' AND target_key IS NOT NULL",
    )
    .bind(id)
    .bind(reason)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

async fn write_target_pin_tx(
    tx: &mut Transaction<'_, Postgres>,
    scope: TargetScopeRef,
    intercept_id: i64,
    t: &mut InterceptTarget,
    approver: &str,
    remote_addr: &str,
) -> Result<TargetPin> {
    scope.check()?;
    let ver_q = format!(
        "SELECT COALESCE(max(version),0)+1 FROM target_pins WHERE {TARGET_PIN_SCOPE} AND host=$3 AND port=$4"
    );
    let version: i32 = sqlx::query_scalar(sqlx::AssertSqlSafe(ver_q.as_str()))
        .bind(scope.task_id)
        .bind(scope.conversation_id)
        .bind(&t.host)
        .bind(t.port)
        .fetch_one(&mut **tx)
        .await?;

    let mut ips = BTreeSet::new();
    for ip in &t.resolved_ips {
        if !ip.is_empty() {
            ips.insert(ip.clone());
        }
    }
    if ips.is_empty() {
        return Err(DbError::TargetPinEmpty);
    }

    let prev_q = format!(
        "SELECT {TARGET_PIN_COLS} FROM target_pins
         WHERE {TARGET_PIN_SCOPE} AND host=$3 AND port=$4 AND status='active' FOR UPDATE"
    );
    let prev_row = sqlx::query(sqlx::AssertSqlSafe(prev_q.as_str()))
        .bind(scope.task_id)
        .bind(scope.conversation_id)
        .bind(&t.host)
        .bind(t.port)
        .fetch_optional(&mut **tx)
        .await?;

    if let Some(row) = prev_row {
        let prev = scan_target_pin(&row)?;
        for ip in prev.pinned_ips {
            ips.insert(ip);
        }
        sqlx::query("UPDATE target_pins SET status='superseded' WHERE id=$1")
            .bind(prev.id)
            .execute(&mut **tx)
            .await?;
    }

    let pinned: Vec<String> = ips.into_iter().collect();
    let (task_id, conv_id) = if scope.task_id > 0 {
        (Some(scope.task_id), None)
    } else {
        (None, Some(scope.conversation_id))
    };

    let ins_q = format!(
        "INSERT INTO target_pins(task_id, conversation_id, host, port, version, pinned_ips, resolver, resolved_at, intercept_id, decided_by, decided_from, name_only_effective)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
         RETURNING {TARGET_PIN_COLS}"
    );
    let row = sqlx::query(sqlx::AssertSqlSafe(ins_q.as_str()))
        .bind(task_id)
        .bind(conv_id)
        .bind(&t.host)
        .bind(t.port)
        .bind(version)
        .bind(&pinned)
        .bind(&t.resolver)
        .bind(t.resolved_at)
        .bind(intercept_id)
        .bind(approver)
        .bind(remote_addr)
        .bind(t.name_only_effective)
        .fetch_one(&mut **tx)
        .await?;

    let pin = scan_target_pin(&row)?;
    t.outcome = "pinned".to_string();
    t.pin_id = pin.id;
    t.pin_version = pin.version;
    t.pinned_ips = pin.pinned_ips.clone();
    Ok(pin)
}

impl DB {
    pub async fn active_target_pins(
        &self,
        scope: TargetScopeRef,
        host: &str,
        port: i32,
    ) -> Result<Vec<TargetPin>> {
        scope.check()?;
        let q = format!(
            "SELECT {TARGET_PIN_COLS} FROM target_pins
             WHERE {TARGET_PIN_SCOPE} AND host=$3 AND port IN ($4, 0) AND status='active'
             ORDER BY port DESC"
        );
        query_target_pins(
            &self.pool,
            &q,
            scope.task_id,
            scope.conversation_id,
            Some(host),
            Some(port),
        )
        .await
    }

    pub async fn list_target_pins(&self, scope: TargetScopeRef) -> Result<Vec<TargetPin>> {
        scope.check()?;
        let q = format!(
            "SELECT {TARGET_PIN_COLS} FROM target_pins WHERE {TARGET_PIN_SCOPE} ORDER BY id DESC"
        );
        query_target_pins(&self.pool, &q, scope.task_id, scope.conversation_id, None, None).await
    }

    pub async fn revoke_target_pin(
        &self,
        scope: TargetScopeRef,
        pin_id: i64,
    ) -> Result<Option<TargetPin>> {
        scope.check()?;
        let upd_q = format!(
            "UPDATE target_pins SET status='revoked', revoked_at=now(), revoked_reason=$4
             WHERE {TARGET_PIN_SCOPE} AND id=$3 AND status='active'"
        );
        sqlx::query(sqlx::AssertSqlSafe(upd_q.as_str()))
            .bind(scope.task_id)
            .bind(scope.conversation_id)
            .bind(pin_id)
            .bind(TARGET_PIN_REVOKED_BY_OPERATOR)
            .execute(&self.pool)
            .await?;

        let sel_q = format!(
            "SELECT {TARGET_PIN_COLS} FROM target_pins WHERE {TARGET_PIN_SCOPE} AND id=$3"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sel_q.as_str()))
            .bind(scope.task_id)
            .bind(scope.conversation_id)
            .bind(pin_id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(scan_target_pin(&r)?)),
            None => Ok(None),
        }
    }

    pub async fn close_target_requests(
        &self,
        scope: TargetScopeRef,
        reason: &str,
    ) -> Result<Vec<i64>> {
        scope.check()?;
        let (task_id, _) = scope.pending_scope();
        let task_key = task_id.unwrap_or_default();
        let mut tx = self.pool.begin().await?;
        let ids: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM intercept_pending
             WHERE COALESCE(task_id,'')=$1 AND COALESCE(conversation_id,0)=$2
               AND status='pending' AND target_key IS NOT NULL
             ORDER BY id FOR UPDATE",
        )
        .bind(&task_key)
        .bind(scope.conversation_id)
        .fetch_all(&mut *tx)
        .await?;

        for &id in &ids {
            system_deny_target_request_tx(&mut tx, id, reason).await?;
        }
        tx.commit().await?;
        Ok(ids)
    }

    pub async fn find_or_create_target_request(&self, r: TargetRequest) -> Result<(i64, bool)> {
        r.scope.check()?;
        let raw: Value = if r.tool_input.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_slice(&r.tool_input)?
        };
        let rule_id = if r.rule_id != 0 { Some(r.rule_id) } else { None };
        let (task_id, conv_id) = r.scope.pending_scope();
        let key = target_key(&r.host, r.port);
        let audit = first_audit_json(r.audit.as_ref());

        let inserted: Option<i64> = sqlx::query_scalar(
            "INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, reason, decision_source, audit, target_key)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'target', $8, $9)
             ON CONFLICT (COALESCE(task_id,''), COALESCE(conversation_id,0), target_key)
                 WHERE status = 'pending' AND target_key IS NOT NULL
             DO NOTHING RETURNING id",
        )
        .bind(rule_id)
        .bind(conv_id)
        .bind(&task_id)
        .bind(&r.agent_name)
        .bind(&r.tool_name)
        .bind(&raw)
        .bind(&r.reason)
        .bind(&audit)
        .bind(&key)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(id) = inserted {
            return Ok((id, true));
        }
        let task_key = task_id.unwrap_or_default();
        let existing: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM intercept_pending
             WHERE COALESCE(task_id,'')=$1 AND COALESCE(conversation_id,0)=$2 AND target_key=$3 AND status='pending'",
        )
        .bind(&task_key)
        .bind(r.scope.conversation_id)
        .bind(&key)
        .fetch_optional(&self.pool)
        .await?;
        Ok((existing.unwrap_or(0), false))
    }

    pub async fn target_request_key(&self, id: i64) -> Result<String> {
        let key: Option<Option<String>> =
            sqlx::query_scalar("SELECT target_key FROM intercept_pending WHERE id=$1")
                .bind(id)
                .fetch_optional(&self.pool)
                .await?;
        Ok(key.flatten().unwrap_or_default())
    }

    pub async fn resolve_target_request(
        &self,
        id: i64,
        allowed: bool,
        approver: &str,
        remote_addr: &str,
    ) -> Result<(Option<TargetPin>, bool)> {
        self.resolve_target_request_with(id, allowed, approver, remote_addr, None)
            .await
    }

    pub async fn resolve_target_request_with(
        &self,
        id: i64,
        allowed: bool,
        approver: &str,
        remote_addr: &str,
        resolved: Option<&TargetAddresses>,
    ) -> Result<(Option<TargetPin>, bool)> {
        let mut tx = self.pool.begin().await?;
        let initial_task_id: Option<Option<String>> = sqlx::query_scalar(
            "SELECT task_id FROM intercept_pending
             WHERE id=$1 AND status='pending' AND target_key IS NOT NULL",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(initial_task_id) = initial_task_id else {
            return Ok((None, false));
        };

        let mut task_gate_enabled = true;
        if allowed {
            if let Some(ref tid_str) = initial_task_id {
                let task_id_val: i64 = tid_str.parse().map_err(|e| {
                    DbError::InvalidArgument(format!(
                        "target request {id}: task id {tid_str:?}: {e}"
                    ))
                })?;
                let gate: Option<bool> = sqlx::query_scalar(
                    "SELECT target_gate FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE",
                )
                .bind(task_id_val)
                .fetch_optional(&mut *tx)
                .await?;
                task_gate_enabled = gate.unwrap_or(false);
            }
        }

        let row = sqlx::query(
            "SELECT task_id, conversation_id, audit FROM intercept_pending
             WHERE id=$1 AND status='pending' AND target_key IS NOT NULL FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;

        let Some(row) = row else {
            return Ok((None, false));
        };
        let task_id: Option<String> = row.try_get(0)?;
        let conv_id: Option<i64> = row.try_get(1)?;
        let audit_val: Option<Value> = row.try_get(2)?;

        if allowed && task_id.is_some() && !task_gate_enabled {
            system_deny_target_request_tx(&mut tx, id, TARGET_GATE_DISABLED_REASON).await?;
            tx.commit().await?;
            return Err(DbError::TargetGateDisabled);
        }

        let mut audit: InterceptAudit = match audit_val {
            Some(v) => serde_json::from_value(v)?,
            None => InterceptAudit::default(),
        };

        let mut status = "denied";
        let mut action = "deny";
        let mut reason = "user rejected the target; nothing was pinned";
        let mut execution = "not_executed";
        let mut pin: Option<TargetPin> = None;

        if allowed {
            if audit.targets.len() != 1 {
                return Err(DbError::InvalidArgument(format!(
                    "target request {id} records {} targets, want 1",
                    audit.targets.len()
                )));
            }
            reason = "user approved the target; the displayed addresses were pinned";
            if audit.targets[0].resolved_ips.is_empty() {
                if let Some(res) = resolved {
                    audit.targets[0].resolved_ips = res.ips.clone();
                    audit.targets[0].resolver = res.resolver.clone();
                    audit.targets[0].resolved_at = res.resolved_at;
                    reason = "user approved the target by name; the addresses it resolved to after the approval were pinned";
                }
            }
            let mut scope = TargetScopeRef {
                task_id: 0,
                conversation_id: conv_id.unwrap_or(0),
            };
            if let Some(ref tid_str) = task_id {
                scope.task_id = tid_str.parse().map_err(|e| {
                    DbError::InvalidArgument(format!(
                        "target request {id}: task id {tid_str:?}: {e}"
                    ))
                })?;
            }
            let created_pin = write_target_pin_tx(
                &mut tx,
                scope,
                id,
                &mut audit.targets[0],
                approver,
                remote_addr,
            )
            .await?;
            pin = Some(created_pin);
            status = "allowed";
            action = "allow";
            execution = if audit.merged_ask && audit.correlation == "exact" {
                "awaiting_result"
            } else {
                "unknown"
            };
        } else if audit.targets.len() == 1 {
            audit.targets[0].outcome = "denied".to_string();
        }

        let mut fields = serde_json::Map::new();
        fields.insert("effective_action".into(), Value::from(action));
        fields.insert("decision_reason".into(), Value::from(reason));
        fields.insert("execution_status".into(), Value::from(execution));
        fields.insert("targets".into(), serde_json::to_value(&audit.targets)?);
        if !approver.is_empty() {
            fields.insert("approver".into(), Value::from(approver));
        }
        if !remote_addr.is_empty() {
            fields.insert("approver_addr".into(), Value::from(remote_addr));
        }
        let patch = Value::Object(fields);

        sqlx::query(
            "UPDATE intercept_pending SET status=$2, decided_at=NOW(), decided_by='human',
                audit=COALESCE(audit,'{}'::jsonb) || $3::jsonb WHERE id=$1",
        )
        .bind(id)
        .bind(status)
        .bind(patch)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok((pin, true))
    }

    pub async fn log_target_decision(&self, r: TargetDecision) -> Result<i64> {
        r.scope.check()?;
        let raw: Value = if r.tool_input.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::from_slice(&r.tool_input)?
        };
        let (task_id, conv_id) = r.scope.pending_scope();
        let audit = first_audit_json(r.audit.as_ref());
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO intercept_pending(conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, decision_source, audit, decided_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, NOW(), 'target', $8, 'system') RETURNING id",
        )
        .bind(conv_id)
        .bind(task_id)
        .bind(&r.agent_name)
        .bind(&r.tool_name)
        .bind(&raw)
        .bind(&r.status)
        .bind(&r.reason)
        .bind(&audit)
        .fetch_one(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn target_exemptions(&self) -> Result<(Vec<TargetExemption>, String)> {
        let Some(raw) = self.get_setting(SETTING_TARGET_EXEMPT_HOSTS).await? else {
            return Ok((Vec::new(), String::new()));
        };
        let list: Vec<TargetExemption> = serde_json::from_str(&raw).map_err(|e| {
            DbError::InvalidArgument(format!("stored target-gate exemption list: {e}"))
        })?;
        Ok((list, raw))
    }

    pub async fn replace_target_exemptions(
        &self,
        list: &[TargetExemption],
        changed_by: &str,
        digest: &str,
    ) -> Result<()> {
        let after = serde_json::to_string(list)?;
        let mut tx = self.pool.begin().await?;
        let stored: Option<String> =
            sqlx::query_scalar("SELECT value FROM settings WHERE key=$1 FOR UPDATE")
                .bind(SETTING_TARGET_EXEMPT_HOSTS)
                .fetch_optional(&mut *tx)
                .await?;
        let before = stored.filter(|s| serde_json::from_str::<Value>(s).is_ok());

        sqlx::query(
            "INSERT INTO settings(key, value) VALUES ($1, $2)
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
        )
        .bind(SETTING_TARGET_EXEMPT_HOSTS)
        .bind(&after)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "INSERT INTO target_gate_exemption_log(changed_by, before, after, digest)
             VALUES ($1, $2::jsonb, $3::jsonb, $4)",
        )
        .bind(changed_by)
        .bind(before)
        .bind(&after)
        .bind(digest)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    pub async fn list_target_exemption_log(
        &self,
        limit: i64,
    ) -> Result<Vec<TargetExemptionChange>> {
        let rows = sqlx::query(
            "SELECT id, changed_at, changed_by, before, after, digest
             FROM target_gate_exemption_log ORDER BY id DESC LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push(TargetExemptionChange {
                id: row.try_get(0)?,
                changed_at: row.try_get(1)?,
                changed_by: row.try_get(2)?,
                before: row.try_get::<Option<Value>, _>(3)?.unwrap_or(Value::Null),
                after: row.try_get(4)?,
                digest: row.try_get(5)?,
            });
        }
        Ok(out)
    }
}
