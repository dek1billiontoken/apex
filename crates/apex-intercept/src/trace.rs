use crate::context::InterceptContext;
use crate::db::InterceptAudit;
use crate::intercept::Decision;
use chrono::Utc;
use sha2::{Digest, Sha256};

pub trait ResultBinder: Send + Sync {
    fn bind_intercept_result(&self, pending_id: i64, audit: &InterceptAudit);
}

#[derive(Debug, Clone, Default)]
pub struct TraceAuditMeta {
    pub run_id: String,
    pub tool_use_id: String,
    pub correlation: String,
    pub user_message: String,
    pub user_truncated: bool,
}

pub fn digest_input(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

pub fn audit_for(ctx: &InterceptContext, dec: &Decision, input: &[u8], status: &str) -> InterceptAudit {
    let initial_action = if dec.action.is_empty() {
        status.to_string()
    } else {
        dec.action.clone()
    };
    let effective_action = match status {
        "allowed" => "allow".to_string(),
        "denied" => "deny".to_string(),
        _ => String::new(),
    };
    let execution_status = match status {
        "allowed" => "awaiting_result".to_string(),
        "denied" => "not_executed".to_string(),
        _ => "pending".to_string(),
    };
    let model_input = dec
        .model_input
        .as_ref()
        .and_then(|b| serde_json::from_slice(b).ok());

    let _ = ctx;
    InterceptAudit {
        run_id: String::new(),
        tool_use_id: String::new(),
        correlation: "unavailable".to_string(),
        input_digest: digest_input(input),
        user_message: String::new(),
        user_truncated: false,
        context: Vec::new(),
        context_truncated: false,
        captured_at: Utc::now(),
        model_fallback: dec.model_fallback,
        model_input,
        model_input_digest: dec.model_input_digest.clone(),
        initial_action,
        initial_reason: dec.message.clone(),
        effective_action,
        decision_reason: if status == "pending" {
            String::new()
        } else {
            dec.message.clone()
        },
        rule_name: dec.rule_name.clone(),
        config_digest: dec.config_digest.clone(),
        profile_id: dec.profile_id,
        judge_answers: dec.judge_answers.clone(),
        execution_status,
        output: String::new(),
        output_truncated: false,
        execution_ended_at: None,
        targets: Vec::new(),
        merged_ask: false,
        approver: String::new(),
        approver_addr: String::new(),
    }
}
