use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;
use crate::findings::SqlArg;
use crate::intercept_detail::{InterceptAudit, first_audit_json};

pub const MODEL_REASON_PREFIX: &str = "[model]";
const LEGACY_MODEL_REASON_PREFIX: &str = "[模型]";

pub fn is_model_reason(reason: &str) -> bool {
    reason.to_ascii_lowercase().starts_with(MODEL_REASON_PREFIX)
        || reason.starts_with(LEGACY_MODEL_REASON_PREFIX)
}

pub fn intercept_source(rule_id: i64, reason: &str) -> &'static str {
    if rule_id != 0 {
        "rule"
    } else if is_model_reason(reason) {
        "model"
    } else {
        "unknown"
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptRule {
    pub id: i64,
    pub name: String,
    pub enabled: bool,
    pub priority: i32,
    pub match_target: String,
    pub match_type: String,
    pub pattern: String,
    pub action: String,
    pub message: String,
    pub timeout_enabled: bool,
    pub timeout_seconds: i32,
    pub timeout_action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptPending {
    pub id: i64,
    pub rule_id: Option<i64>,
    pub conversation_id: Option<i64>,
    pub task_id: Option<String>,
    pub agent_name: String,
    pub tool_name: String,
    pub tool_input: Value,
    pub status: String,
    pub decision_source: String,
    pub decided_by: String,
    pub reason: String,
    pub decided_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptApprovalRow {
    #[serde(flatten)]
    pub pending: InterceptPending,
    pub conv_title: String,
    pub conv_agent_key: String,
    pub rule_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptApprovalDetail {
    #[serde(flatten)]
    pub row: InterceptApprovalRow,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audit: Option<InterceptAudit>,
}

#[derive(Debug, Clone, Default)]
pub struct InterceptApprovalFilter {
    pub status: String,
    pub decision_source: String,
    pub decided_by: String,
}

const INTERCEPT_RULE_COLS: &str = "id, name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, expires_at, created_at, updated_at";
const INTERCEPT_PENDING_COLS: &str = "id, rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, created_at, decision_source, decided_by";

const APPROVAL_DECISION_SOURCE: &str = "COALESCE(NULLIF(ip.decision_source,''), CASE
 WHEN ip.rule_id IS NOT NULL THEN 'rule'
 WHEN lower(ip.reason) LIKE '[model]%' OR ip.reason LIKE '[模型]%' THEN 'model' ELSE 'unknown' END)";

fn approval_row_columns() -> String {
    format!(
        "ip.id, ip.rule_id, ip.conversation_id, ip.task_id, ip.agent_name,
         ip.tool_name, ip.tool_input, ip.status, ip.reason, ip.decided_at, ip.created_at, {APPROVAL_DECISION_SOURCE},
         ip.decided_by,
         COALESCE(c.title,'') AS conv_title,
         COALESCE(c.agent_key,'') AS conv_agent_key,
         COALESCE(ir.name,'') AS rule_name"
    )
}

const APPROVAL_ROW_JOINS: &str = "
FROM intercept_pending ip
LEFT JOIN conversations c ON c.id = ip.conversation_id
LEFT JOIN intercept_rules ir ON ir.id = ip.rule_id";

fn scan_intercept_rule(r: &sqlx::postgres::PgRow) -> Result<InterceptRule> {
    Ok(InterceptRule {
        id: r.try_get(0)?,
        name: r.try_get(1)?,
        enabled: r.try_get(2)?,
        priority: r.try_get(3)?,
        match_target: r.try_get(4)?,
        match_type: r.try_get(5)?,
        pattern: r.try_get(6)?,
        action: r.try_get(7)?,
        message: r.try_get(8)?,
        timeout_enabled: r.try_get(9)?,
        timeout_seconds: r.try_get(10)?,
        timeout_action: r.try_get(11)?,
        expires_at: r.try_get(12)?,
        created_at: r.try_get(13)?,
        updated_at: r.try_get(14)?,
    })
}

fn scan_intercept_pending(r: &sqlx::postgres::PgRow) -> Result<InterceptPending> {
    Ok(InterceptPending {
        id: r.try_get(0)?,
        rule_id: r.try_get(1)?,
        conversation_id: r.try_get(2)?,
        task_id: r.try_get(3)?,
        agent_name: r.try_get(4)?,
        tool_name: r.try_get(5)?,
        tool_input: r.try_get(6)?,
        status: r.try_get(7)?,
        reason: r.try_get(8)?,
        decided_at: r.try_get(9)?,
        created_at: r.try_get(10)?,
        decision_source: r.try_get(11)?,
        decided_by: r.try_get(12)?,
    })
}

fn scan_approval_row(r: &sqlx::postgres::PgRow) -> Result<InterceptApprovalRow> {
    Ok(InterceptApprovalRow {
        pending: InterceptPending {
            id: r.try_get(0)?,
            rule_id: r.try_get(1)?,
            conversation_id: r.try_get(2)?,
            task_id: r.try_get(3)?,
            agent_name: r.try_get(4)?,
            tool_name: r.try_get(5)?,
            tool_input: r.try_get(6)?,
            status: r.try_get(7)?,
            reason: r.try_get(8)?,
            decided_at: r.try_get(9)?,
            created_at: r.try_get(10)?,
            decision_source: r.try_get(11)?,
            decided_by: r.try_get(12)?,
        },
        conv_title: r.try_get(13)?,
        conv_agent_key: r.try_get(14)?,
        rule_name: r.try_get(15)?,
    })
}

impl DB {
    pub async fn list_intercept_rules(&self) -> Result<Vec<InterceptRule>> {
        let sql = format!("SELECT {INTERCEPT_RULE_COLS} FROM intercept_rules ORDER BY priority DESC, id");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_all(&self.pool).await?;
        rows.iter().map(scan_intercept_rule).collect()
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_arguments)]
    pub async fn create_intercept_rule(
        &self,
        name: &str,
        match_target: &str,
        match_type: &str,
        pattern: &str,
        action: &str,
        message: &str,
        priority: i32,
        enabled: bool,
        timeout_enabled: bool,
        timeout_seconds: i32,
        timeout_action: &str,
    ) -> Result<InterceptRule> {
        self.create_intercept_rule_with_expiry(
            name,
            match_target,
            match_type,
            pattern,
            action,
            message,
            priority,
            enabled,
            timeout_enabled,
            timeout_seconds,
            timeout_action,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_intercept_rule_with_expiry(
        &self,
        name: &str,
        match_target: &str,
        match_type: &str,
        pattern: &str,
        action: &str,
        message: &str,
        priority: i32,
        enabled: bool,
        timeout_enabled: bool,
        timeout_seconds: i32,
        timeout_action: &str,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<InterceptRule> {
        let sql = format!(
            "INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action, expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
             RETURNING {INTERCEPT_RULE_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(name)
            .bind(enabled)
            .bind(priority)
            .bind(match_target)
            .bind(match_type)
            .bind(pattern)
            .bind(action)
            .bind(message)
            .bind(timeout_enabled)
            .bind(timeout_seconds)
            .bind(timeout_action)
            .bind(expires_at)
            .fetch_one(&self.pool)
            .await?;
        scan_intercept_rule(&row)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_intercept_rule(
        &self,
        id: i64,
        name: &str,
        match_target: &str,
        match_type: &str,
        pattern: &str,
        action: &str,
        message: &str,
        priority: i32,
        enabled: bool,
        timeout_enabled: bool,
        timeout_seconds: i32,
        timeout_action: &str,
    ) -> Result<InterceptRule> {
        self.update_intercept_rule_with_expiry(
            id,
            name,
            match_target,
            match_type,
            pattern,
            action,
            message,
            priority,
            enabled,
            timeout_enabled,
            timeout_seconds,
            timeout_action,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn update_intercept_rule_with_expiry(
        &self,
        id: i64,
        name: &str,
        match_target: &str,
        match_type: &str,
        pattern: &str,
        action: &str,
        message: &str,
        priority: i32,
        enabled: bool,
        timeout_enabled: bool,
        timeout_seconds: i32,
        timeout_action: &str,
        expires_at: Option<DateTime<Utc>>,
    ) -> Result<InterceptRule> {
        let sql = format!(
            "UPDATE intercept_rules
             SET name=$2, enabled=$3, priority=$4, match_target=$5,
                 match_type=$6, pattern=$7, action=$8, message=$9,
                 timeout_enabled=$10, timeout_seconds=$11, timeout_action=$12,
                 expires_at=$13
             WHERE id=$1
             RETURNING {INTERCEPT_RULE_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .bind(name)
            .bind(enabled)
            .bind(priority)
            .bind(match_target)
            .bind(match_type)
            .bind(pattern)
            .bind(action)
            .bind(message)
            .bind(timeout_enabled)
            .bind(timeout_seconds)
            .bind(timeout_action)
            .bind(expires_at)
            .fetch_one(&self.pool)
            .await?;
        scan_intercept_rule(&row)
    }

    pub async fn delete_intercept_rule(&self, id: i64) -> Result<()> {
        sqlx::query("DELETE FROM intercept_rules WHERE id=$1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn toggle_intercept_rule(&self, id: i64, enabled: bool) -> Result<()> {
        sqlx::query("UPDATE intercept_rules SET enabled=$2 WHERE id=$1")
            .bind(id)
            .bind(enabled)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_intercept_pending(
        &self,
        rule_id: i64,
        conv_id: i64,
        task_id: &str,
        agent_name: &str,
        tool_name: &str,
        input: Value,
        reason: &str,
        audit: Option<&InterceptAudit>,
    ) -> Result<i64> {
        let raw = if input.is_null() {
            Value::Object(Default::default())
        } else {
            input
        };
        let conv_ptr = (conv_id != 0).then_some(conv_id);
        let task_ptr = (!task_id.is_empty()).then_some(task_id);
        let rule_ptr = (rule_id != 0).then_some(rule_id);
        let source = intercept_source(rule_id, reason);
        let audit_json = first_audit_json(audit);
        let turbo = match task_id.trim().parse::<i64>() {
            Ok(tid) if tid > 0 => self.is_task_turbo(tid).await,
            _ => false,
        };

        let id: i64 = if turbo {
            sqlx::query_scalar(
                "INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, decision_source, audit, decided_by)
                 VALUES ($1, $2, $3, $4, $5, $6, 'allowed', $7, NOW(), $8, $9, 'turbo') RETURNING id",
            )
            .bind(rule_ptr)
            .bind(conv_ptr)
            .bind(task_ptr)
            .bind(agent_name)
            .bind(tool_name)
            .bind(raw)
            .bind(reason)
            .bind(source)
            .bind(audit_json)
            .fetch_one(&self.pool)
            .await?
        } else {
            sqlx::query_scalar(
                "INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, reason, decision_source, audit)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id",
            )
            .bind(rule_ptr)
            .bind(conv_ptr)
            .bind(task_ptr)
            .bind(agent_name)
            .bind(tool_name)
            .bind(raw)
            .bind(reason)
            .bind(source)
            .bind(audit_json)
            .fetch_one(&self.pool)
            .await?
        };
        Ok(id)
    }

    pub async fn decide_intercept_pending(&self, id: i64, status: &str) -> Result<()> {
        sqlx::query("UPDATE intercept_pending SET status=$2, decided_at=NOW() WHERE id=$1")
            .bind(id)
            .bind(status)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_decided_intercept(
        &self,
        rule_id: i64,
        conv_id: i64,
        task_id: &str,
        agent_name: &str,
        tool_name: &str,
        input: Value,
        status: &str,
        reason: &str,
        audit: Option<&InterceptAudit>,
    ) -> Result<i64> {
        let raw = if input.is_null() {
            Value::Object(Default::default())
        } else {
            input
        };
        let conv_ptr = (conv_id != 0).then_some(conv_id);
        let task_ptr = (!task_id.is_empty()).then_some(task_id);
        let rule_ptr = (rule_id != 0).then_some(rule_id);
        let decided_by = if rule_id != 0 { "rule" } else { "model" };
        let source = intercept_source(rule_id, reason);
        let audit_json = first_audit_json(audit);

        let id: i64 = sqlx::query_scalar(
            "INSERT INTO intercept_pending(rule_id, conversation_id, task_id, agent_name, tool_name, tool_input, status, reason, decided_at, decision_source, audit, decided_by)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, NOW(), $9, $10, $11) RETURNING id",
        )
        .bind(rule_ptr)
        .bind(conv_ptr)
        .bind(task_ptr)
        .bind(agent_name)
        .bind(tool_name)
        .bind(raw)
        .bind(status)
        .bind(reason)
        .bind(source)
        .bind(audit_json)
        .bind(decided_by)
        .fetch_one(&self.pool)
        .await?;
        Ok(id)
    }

    pub async fn list_pending_intercepts(&self) -> Result<Vec<InterceptPending>> {
        let sql = format!(
            "SELECT {INTERCEPT_PENDING_COLS} FROM intercept_pending WHERE status='pending' ORDER BY created_at DESC"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_all(&self.pool).await?;
        rows.iter().map(scan_intercept_pending).collect()
    }

    pub async fn get_intercept_pending(&self, id: i64) -> Result<Option<InterceptPending>> {
        let sql = format!("SELECT {INTERCEPT_PENDING_COLS} FROM intercept_pending WHERE id=$1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(scan_intercept_pending).transpose()
    }

    pub async fn get_intercept_detail(&self, id: i64) -> Result<Option<InterceptApprovalDetail>> {
        let cols = approval_row_columns();
        let sql = format!("SELECT {cols}, ip.audit {APPROVAL_ROW_JOINS} WHERE ip.id=$1");
        let Some(row) = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
        else {
            return Ok(None);
        };
        let approval_row = scan_approval_row(&row)?;
        let raw_audit: Option<Value> = row.try_get(16)?;
        let audit: Option<InterceptAudit> = raw_audit
            .map(serde_json::from_value)
            .transpose()?;
        Ok(Some(InterceptApprovalDetail {
            row: approval_row,
            audit,
        }))
    }

    pub async fn list_all_intercepts(&self, limit: i64) -> Result<Vec<InterceptApprovalRow>> {
        let cols = approval_row_columns();
        let sql = format!("SELECT {cols} {APPROVAL_ROW_JOINS} ORDER BY ip.created_at DESC LIMIT $1");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(limit).fetch_all(&self.pool).await?;
        rows.iter().map(scan_approval_row).collect()
    }

    pub async fn list_all_intercepts_page(
        &self,
        page: i64,
        size: i64,
        filter: &InterceptApprovalFilter,
    ) -> Result<(Vec<InterceptApprovalRow>, i64)> {
        self.list_intercepts_page("", page, size, filter).await
    }

    pub async fn list_task_intercepts(&self, task_id: &str) -> Result<Vec<InterceptApprovalRow>> {
        let cols = approval_row_columns();
        let sql = format!(
            "SELECT {cols} {APPROVAL_ROW_JOINS} WHERE ip.task_id=$1 ORDER BY ip.created_at DESC"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(task_id).fetch_all(&self.pool).await?;
        rows.iter().map(scan_approval_row).collect()
    }

    pub async fn list_task_intercepts_page(
        &self,
        task_id: &str,
        page: i64,
        size: i64,
        filter: &InterceptApprovalFilter,
    ) -> Result<(Vec<InterceptApprovalRow>, i64)> {
        self.list_intercepts_page(task_id, page, size, filter).await
    }

    async fn list_intercepts_page(
        &self,
        task_id: &str,
        mut page: i64,
        mut size: i64,
        filter: &InterceptApprovalFilter,
    ) -> Result<(Vec<InterceptApprovalRow>, i64)> {
        if page < 1 {
            page = 1;
        }
        if size <= 0 {
            size = 20;
        }
        if size > 100 {
            size = 100;
        }
        let offset = (page - 1) * size;

        let mut conds = Vec::new();
        let mut args: Vec<SqlArg> = Vec::new();
        let mut add = |col: &str, val: &str| {
            if !val.is_empty() {
                args.push(SqlArg::Text(val.to_string()));
                conds.push(format!("{col}=${}", args.len()));
            }
        };
        add("ip.task_id", task_id);
        add("ip.status", &filter.status);
        add(APPROVAL_DECISION_SOURCE, &filter.decision_source);
        add("ip.decided_by", &filter.decided_by);

        let where_clause = if conds.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conds.join(" AND "))
        };

        let count_sql = format!("SELECT COUNT(*) FROM intercept_pending ip{where_clause}");
        let mut cq = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(count_sql.as_str()));
        for arg in &args {
            cq = match arg {
                SqlArg::Text(s) => cq.bind(s.as_str()),
                SqlArg::I64(v) => cq.bind(*v),
                SqlArg::TextArray(arr) => cq.bind(arr),
            };
        }
        let total = cq.fetch_one(&self.pool).await?;

        let cols = approval_row_columns();
        let limit_idx = args.len() + 1;
        let offset_idx = args.len() + 2;
        let data_sql = format!(
            "SELECT {cols} {APPROVAL_ROW_JOINS}{where_clause} ORDER BY ip.created_at DESC, ip.id DESC LIMIT ${limit_idx} OFFSET ${offset_idx}"
        );
        let mut dq = sqlx::query(sqlx::AssertSqlSafe(data_sql.as_str()));
        for arg in &args {
            dq = arg.bind_to(dq);
        }
        dq = dq.bind(size).bind(offset);
        let rows = dq.fetch_all(&self.pool).await?;
        let out = rows
            .iter()
            .map(scan_approval_row)
            .collect::<Result<Vec<_>>>()?;
        Ok((out, total))
    }
}
