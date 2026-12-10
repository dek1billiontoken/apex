pub mod channel;
pub mod dingtalk;
pub mod email;
pub mod event;
pub mod feishu;
pub mod filter;
pub mod html;
pub mod http;
pub mod markdown;
pub mod mask;
pub mod render;
pub mod slack;
pub mod telegram;
pub mod webhook;
pub mod wecom;

pub use channel::{
    get_channel, is_permanent, kinds, permanent, valid_kind, CallContext, Channel, ConfigMap,
    NotifyError,
};
pub use event::{Item, Limits, Message, Snapshot};
pub use filter::{match_filter, parse_filter, valid_min_severity, Filter};
pub use http::{
    allow_local_targets, new_guarded_client, redact_transport_error, validate_endpoint_url,
    AllowLocalTargetsGuard, GuardedHttpClient, ALLOW_LOCAL_TARGETS_ENV,
};
pub use mask::{
    is_masked, mask_config, masked_value, merge_config, prepare_config_update, ConfigUpdateError,
    ErrDestinationChangedWithoutCredentials, MASKED_PREFIX,
};

pub const KIND_DINGTALK: &str = "dingtalk";
pub const KIND_FEISHU: &str = "feishu";
pub const KIND_WECOM: &str = "wecom";
pub const KIND_WEBHOOK: &str = "webhook";
pub const KIND_TELEGRAM: &str = "telegram";
pub const KIND_EMAIL: &str = "email";
pub const KIND_SLACK: &str = "slack";

pub const EVENT_FINDING_CREATED: &str = "finding_created";
pub const EVENT_FINDING_STATUS_CHANGED: &str = "finding_status_changed";

pub const INIT_KIND: &str = KIND_DINGTALK;

pub fn severity_rank(severity: &str) -> i32 {
    match severity {
        "low" => 1,
        "medium" => 2,
        "high" => 3,
        "critical" => 4,
        _ => 0,
    }
}

pub fn severity_label(severity: &str) -> String {
    match severity {
        "critical" => "🔴 Critical".to_string(),
        "high" => "🟠 High".to_string(),
        "medium" => "🟡 Medium".to_string(),
        "low" => "🔵 Low".to_string(),
        _ => severity.to_string(),
    }
}

pub fn status_label(status: &str) -> String {
    match status {
        "pending" => "Pending".to_string(),
        "in_progress" => "In progress".to_string(),
        "confirmed" => "Confirmed".to_string(),
        "resolved" => "Resolved".to_string(),
        "fixed" => "Fixed".to_string(),
        "false_positive" => "False positive".to_string(),
        "ignored" => "Ignored".to_string(),
        "duplicate" => "Duplicate".to_string(),
        "risk_accepted" => "Risk accepted".to_string(),
        _ => status.to_string(),
    }
}

pub fn at_least(severity: &str, min: &str) -> bool {
    if min.is_empty() {
        return true;
    }
    severity_rank(severity) >= severity_rank(min)
}

#[cfg(test)]
mod tests;
