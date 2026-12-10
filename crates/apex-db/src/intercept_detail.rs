use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::db::DB;
use crate::error::{DbError, Result};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptContextEntry {
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool_use_id: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JudgeAnswer {
    pub id: String,
    pub answer: String,
    pub evidence: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptTarget {
    pub host: String,
    pub port: i32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default)]
    pub resolved_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resolver: String,
    pub resolved_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub pin_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i32")]
    pub pin_version: i32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    pub outcome: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub name_only_effective: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exempt_void: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub redirect_from: String,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

fn is_zero_i32(v: &i32) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptAudit {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub run_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool_use_id: String,
    pub correlation: String,
    pub input_digest: String,
    pub user_message: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub user_truncated: bool,
    #[serde(default)]
    pub context: Vec<InterceptContextEntry>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub context_truncated: bool,
    pub captured_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub model_fallback: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_input: Option<Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub model_input_digest: String,
    pub initial_action: String,
    pub initial_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub effective_action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub decision_reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rule_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub config_digest: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub profile_id: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub judge_answers: Vec<JudgeAnswer>,
    pub execution_status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub output: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub output_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_ended_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<InterceptTarget>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub merged_ask: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approver: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approver_addr: String,
}

pub(crate) fn first_audit_json(audit: Option<&InterceptAudit>) -> Option<Value> {
    audit.and_then(|a| serde_json::to_value(a).ok())
}

impl DB {
    pub async fn resolve_intercept(
        &self,
        id: i64,
        status: &str,
        action: &str,
        reason: &str,
        decided_by: &str,
    ) -> Result<bool> {
        self.resolve_intercept_by(id, status, action, reason, decided_by, "", "")
            .await
    }

    pub async fn resolve_intercept_by(
        &self,
        id: i64,
        status: &str,
        action: &str,
        reason: &str,
        decided_by: &str,
        approver: &str,
        remote_addr: &str,
    ) -> Result<bool> {
        if !matches!(decided_by, "human" | "rule" | "model" | "system") {
            return Err(DbError::InvalidArgument(format!(
                "decided_by must be human, rule, model or system, got {decided_by:?}"
            )));
        }
        let execution = if action == "allow" {
            "awaiting_result"
        } else {
            "not_executed"
        };
        let mut fields = serde_json::Map::new();
        fields.insert("effective_action".into(), Value::from(action));
        fields.insert("decision_reason".into(), Value::from(reason));
        fields.insert("execution_status".into(), Value::from(execution));
        if !approver.is_empty() {
            fields.insert("approver".into(), Value::from(approver));
        }
        if !remote_addr.is_empty() {
            fields.insert("approver_addr".into(), Value::from(remote_addr));
        }
        let patch = Value::Object(fields);
        let res = sqlx::query(
            "UPDATE intercept_pending SET status=$2, decided_at=NOW(), decided_by=$5,
                audit=CASE WHEN audit IS NULL THEN NULL ELSE audit || $3::jsonb ||
                CASE WHEN $4='allow' AND audit->>'correlation' IS DISTINCT FROM 'exact'
                THEN '{\"execution_status\":\"unknown\"}'::jsonb ELSE '{}'::jsonb END END
                WHERE id=$1 AND status='pending'",
        )
        .bind(id)
        .bind(status)
        .bind(patch)
        .bind(action)
        .bind(decided_by)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() == 1)
    }

    pub async fn complete_intercept(
        &self,
        id: i64,
        run_id: &str,
        tool_use_id: &str,
        status: &str,
        output: &str,
        truncated: bool,
    ) -> Result<()> {
        let patch = serde_json::json!({
            "execution_status": status,
            "output": output,
            "output_truncated": truncated,
            "execution_ended_at": Utc::now(),
        });
        sqlx::query(
            "UPDATE intercept_pending SET audit=audit || $4::jsonb
             WHERE id=$1 AND audit->>'run_id'=$2 AND audit->>'tool_use_id'=$3
             AND audit->>'effective_action'='allow' AND audit->>'execution_status'='awaiting_result'",
        )
        .bind(id)
        .bind(run_id)
        .bind(tool_use_id)
        .bind(patch)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
