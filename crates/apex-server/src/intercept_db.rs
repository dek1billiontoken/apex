//! [`apex_intercept::InterceptDb`] over [`apex_db::DB`] (Go: `intercept.New(pg)`
//! takes the Postgres handle directly; the Rust crate is decoupled from
//! `apex-db` through that trait).
//!
//! The audit and target types of the two crates are the same JSON documents
//! (`intercept_pending.audit`), so those cross the boundary through their serde
//! form instead of a second hand-written copy of every field. Types that differ
//! (rules, pins, approval rows) are mapped field by field.

use std::sync::Arc;

use async_trait::async_trait;
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::Value;

use apex_db::DB;
use apex_intercept as ic;
use ic::{DbError, DbResult};

/// The interceptor's database: the live Postgres handle.
pub struct PgInterceptDb {
    db: Arc<DB>,
}

impl PgInterceptDb {
    pub fn new(db: Arc<DB>) -> Self {
        Self { db }
    }
}

/// Builds the server's interceptor over `db` (Go: `intercept.New(pg)`).
pub fn new_interceptor(db: Arc<DB>) -> Arc<ic::Interceptor> {
    Arc::new(ic::Interceptor::new(Arc::new(PgInterceptDb::new(db))))
}

/// Maps a database error keeping the two cases callers branch on.
pub fn map_err(e: apex_db::DbError) -> DbError {
    match e {
        apex_db::DbError::TargetGateDisabled => DbError::TargetGateDisabled,
        apex_db::DbError::TargetPinEmpty => DbError::TargetPinEmpty(e.to_string()),
        other => DbError::Other(other.to_string()),
    }
}

fn convert<A: Serialize, B: DeserializeOwned>(a: &A) -> DbResult<B> {
    serde_json::to_value(a)
        .and_then(serde_json::from_value)
        .map_err(|e| DbError::other(format!("convert: {e}")))
}

fn scope_to_db(s: ic::TargetScopeRef) -> apex_db::target_pins::TargetScopeRef {
    apex_db::target_pins::TargetScopeRef {
        task_id: s.task_id,
        conversation_id: s.conversation_id,
    }
}

fn pin_from_db(p: apex_db::target_pins::TargetPin) -> ic::TargetPin {
    ic::TargetPin {
        id: p.id,
        task_id: p.task_id,
        conversation_id: p.conversation_id,
        host: p.host,
        port: p.port,
        version: p.version,
        pinned_ips: p.pinned_ips,
        resolver: p.resolver,
        resolved_at: p.resolved_at,
        status: p.status,
        intercept_id: p.intercept_id,
        decided_by: p.decided_by,
        decided_from: p.decided_from,
        name_only_effective: p.name_only_effective,
        revoked_at: p.revoked_at,
        revoked_reason: p.revoked_reason,
        created_at: p.created_at,
    }
}

fn rule_from_db(r: apex_db::intercept::InterceptRule) -> ic::InterceptRule {
    ic::InterceptRule {
        id: r.id,
        name: r.name,
        description: String::new(),
        enabled: r.enabled,
        priority: r.priority,
        match_type: r.match_type,
        match_target: r.match_target,
        pattern: r.pattern,
        action: r.action,
        message: r.message,
        timeout_enabled: r.timeout_enabled,
        timeout_seconds: r.timeout_seconds,
        timeout_action: r.timeout_action,
        expires_at: r.expires_at,
    }
}

fn asset_rule_from_db(
    r: apex_db::asset_intercept::AssetInterceptRule,
    task_id: Option<i64>,
) -> ic::AssetInterceptRule {
    ic::AssetInterceptRule {
        id: r.id,
        task_id,
        kind: r.kind,
        pattern: r.pattern,
        action: r.action,
        note: r.note,
        enabled: r.enabled,
        expires_at: r.expires_at,
    }
}

fn row_from_db(r: apex_db::intercept::InterceptApprovalRow) -> DbResult<ic::InterceptApprovalRow> {
    let p = r.pending;
    Ok(ic::InterceptApprovalRow {
        id: p.id,
        rule_id: p.rule_id,
        conversation_id: p.conversation_id,
        task_id: p.task_id,
        agent_name: Some(p.agent_name),
        tool_name: p.tool_name,
        tool_input: serde_json::to_vec(&p.tool_input).map_err(|e| DbError::other(e.to_string()))?,
        status: p.status,
        reason: p.reason,
        decided_at: p.decided_at,
        created_at: p.created_at,
        decision_source: p.decision_source,
        decided_by: p.decided_by,
        conv_title: r.conv_title,
        conv_agent_key: r.conv_agent_key,
        rule_name: r.rule_name,
    })
}

/// The request body as the JSON the row stores; an empty body is `{}` like Go.
fn input_json(input: &[u8]) -> DbResult<Value> {
    if input.is_empty() {
        return Ok(Value::Object(Default::default()));
    }
    serde_json::from_slice(input)
        .map_err(|e| DbError::other(format!("tool input is not JSON: {e}")))
}

#[async_trait]
impl ic::InterceptDb for PgInterceptDb {
    async fn list_intercept_rules(&self) -> DbResult<Vec<ic::InterceptRule>> {
        let rules = self.db.list_intercept_rules().await.map_err(map_err)?;
        Ok(rules.into_iter().map(rule_from_db).collect())
    }

    async fn get_setting(&self, key: &str) -> DbResult<Option<String>> {
        self.db.get_setting(key).await.map_err(map_err)
    }

    async fn set_setting(&self, key: &str, value: &str) -> DbResult<()> {
        self.db.set_setting(key, value).await.map_err(map_err)
    }

    async fn get_bool(&self, key: &str, default: bool) -> bool {
        self.db.get_bool(key, default).await
    }

    async fn set_bool(&self, key: &str, value: bool) -> DbResult<()> {
        self.db.set_bool(key, value).await.map_err(map_err)
    }

    async fn create_decided_intercept(
        &self,
        rule_id: i64,
        conv_id: i64,
        task_id: &str,
        agent_name: &str,
        tool_name: &str,
        input: &[u8],
        status: &str,
        reason: &str,
        audit: &ic::InterceptAudit,
    ) -> DbResult<i64> {
        let audit: apex_db::intercept_detail::InterceptAudit = convert(audit)?;
        self.db
            .create_decided_intercept(
                rule_id,
                conv_id,
                task_id,
                agent_name,
                tool_name,
                input_json(input)?,
                status,
                reason,
                Some(&audit),
            )
            .await
            .map_err(map_err)
    }

    async fn create_intercept_pending(
        &self,
        rule_id: i64,
        conv_id: i64,
        task_id: &str,
        agent_name: &str,
        tool_name: &str,
        input: &[u8],
        reason: &str,
        audit: &ic::InterceptAudit,
    ) -> DbResult<i64> {
        let audit: apex_db::intercept_detail::InterceptAudit = convert(audit)?;
        self.db
            .create_intercept_pending(
                rule_id,
                conv_id,
                task_id,
                agent_name,
                tool_name,
                input_json(input)?,
                reason,
                Some(&audit),
            )
            .await
            .map_err(map_err)
    }

    async fn get_intercept_detail(&self, id: i64) -> DbResult<Option<ic::InterceptDetail>> {
        let Some(d) = self.db.get_intercept_detail(id).await.map_err(map_err)? else {
            return Ok(None);
        };
        let audit = d.audit.as_ref().map(convert).transpose()?;
        Ok(Some(ic::InterceptDetail {
            row: row_from_db(d.row)?,
            audit,
        }))
    }

    async fn append_conv_activity(&self, conv_id: i64, activity: ic::Activity) -> DbResult<i64> {
        let a = apex_db::exploration::Activity {
            kind: activity.kind,
            summary: activity.summary,
            detail: activity.detail,
            ..Default::default()
        };
        self.db
            .append_conv_activity(conv_id, &a)
            .await
            .map_err(map_err)
    }

    async fn resolve_intercept(
        &self,
        id: i64,
        status: &str,
        action: &str,
        reason: &str,
        decided_by: &str,
    ) -> DbResult<bool> {
        self.db
            .resolve_intercept(id, status, action, reason, decided_by)
            .await
            .map_err(map_err)
    }

    async fn resolve_intercept_by(
        &self,
        id: i64,
        status: &str,
        action: &str,
        reason: &str,
        decided_by: &str,
        approver: &str,
        remote_addr: &str,
    ) -> DbResult<bool> {
        self.db
            .resolve_intercept_by(
                id,
                status,
                action,
                reason,
                decided_by,
                approver,
                remote_addr,
            )
            .await
            .map_err(map_err)
    }

    async fn complete_intercept(
        &self,
        id: i64,
        run_id: &str,
        tool_use_id: &str,
        status: &str,
        output: &str,
        truncated: bool,
    ) -> DbResult<()> {
        self.db
            .complete_intercept(id, run_id, tool_use_id, status, output, truncated)
            .await
            .map_err(map_err)
    }

    async fn target_request_key(&self, pending_id: i64) -> DbResult<String> {
        self.db
            .target_request_key(pending_id)
            .await
            .map_err(map_err)
    }

    async fn resolve_target_request_with(
        &self,
        pending_id: i64,
        allowed: bool,
        approver: &str,
        remote_addr: &str,
        addrs: Option<&ic::TargetAddresses>,
    ) -> DbResult<(Option<ic::TargetPin>, bool)> {
        let addrs = addrs.map(|a| apex_db::target_pins::TargetAddresses {
            ips: a.ips.clone(),
            resolver: a.resolver.clone(),
            resolved_at: a.resolved_at,
        });
        let (pin, ok) = self
            .db
            .resolve_target_request_with(pending_id, allowed, approver, remote_addr, addrs.as_ref())
            .await
            .map_err(map_err)?;
        Ok((pin.map(pin_from_db), ok))
    }

    async fn open_target_request(&self, req: ic::DbTargetRequest) -> DbResult<(i64, bool)> {
        // The row's key is derived from host and port by the database call.
        let audit: apex_db::intercept_detail::InterceptAudit = convert(&req.audit)?;
        self.db
            .find_or_create_target_request(apex_db::target_pins::TargetRequest {
                scope: scope_to_db(req.scope),
                host: req.host,
                port: req.port,
                rule_id: 0,
                agent_name: req.agent_name,
                tool_name: req.tool_name,
                tool_input: req.tool_input,
                reason: req.reason,
                audit: Some(audit),
            })
            .await
            .map_err(map_err)
    }

    async fn settle_target_request(
        &self,
        pending_id: i64,
        status: &str,
        reason: &str,
    ) -> DbResult<bool> {
        // Go: ResolveIntercept(id, status, "deny", reason, "system").
        self.db
            .resolve_intercept(pending_id, status, "deny", reason, "system")
            .await
            .map_err(map_err)
    }

    async fn list_asset_intercept_rules(&self) -> DbResult<Vec<ic::AssetInterceptRule>> {
        let rules = self
            .db
            .list_asset_intercept_rules()
            .await
            .map_err(map_err)?;
        Ok(rules
            .into_iter()
            .map(|r| asset_rule_from_db(r, None))
            .collect())
    }

    async fn task_intercept_rules_split(
        &self,
        task_id: i64,
    ) -> DbResult<(Vec<ic::AssetInterceptRule>, Vec<ic::AssetInterceptRule>)> {
        let (block, allow) = self
            .db
            .assets()
            .task_intercept_rules_split(task_id)
            .await
            .map_err(map_err)?;
        let tag = |v: Vec<apex_db::asset_intercept::AssetInterceptRule>| {
            v.into_iter()
                .map(|r| asset_rule_from_db(r, Some(task_id)))
                .collect::<Vec<_>>()
        };
        Ok((tag(block), tag(allow)))
    }

    async fn list_target_pins(&self, scope: ic::TargetScopeRef) -> DbResult<Vec<ic::TargetPin>> {
        let pins = self
            .db
            .list_target_pins(scope_to_db(scope))
            .await
            .map_err(map_err)?;
        Ok(pins.into_iter().map(pin_from_db).collect())
    }

    async fn task_egress_grants(&self, task_id: i64) -> DbResult<Vec<ic::ScopeEgress>> {
        let grants = self.db.task_egress_grants(task_id).await.map_err(map_err)?;
        Ok(grants
            .into_iter()
            .map(|g| ic::ScopeEgress {
                kind: g.kind,
                value: g.value,
            })
            .collect())
    }

    async fn target_exemptions(&self) -> DbResult<(Vec<ic::TargetExemption>, String)> {
        let (list, raw) = self.db.target_exemptions().await.map_err(map_err)?;
        let list = list
            .into_iter()
            .map(|e| ic::TargetExemption {
                host: e.host,
                port: e.port,
                note: e.note,
            })
            .collect();
        Ok((list, raw))
    }

    async fn log_target_decision(&self, dec: ic::TargetDecision) -> DbResult<i64> {
        let audit: apex_db::intercept_detail::InterceptAudit = convert(&dec.audit)?;
        self.db
            .log_target_decision(apex_db::target_pins::TargetDecision {
                scope: scope_to_db(dec.scope),
                agent_name: dec.agent_name,
                tool_name: dec.tool_name,
                tool_input: dec.tool_input,
                status: dec.status,
                reason: dec.reason,
                audit: Some(audit),
            })
            .await
            .map_err(map_err)
    }
}
