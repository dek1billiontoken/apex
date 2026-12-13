pub mod alwaysallow_denylist;
pub mod argv;
pub mod argv_compound;
pub mod assessment_identification;
pub mod bash_ast;
pub mod closed_judge;
pub mod context;
pub mod db;
pub mod direct_hop;
pub mod host_escape;
pub mod intercept;
pub mod persistence;
pub mod prompt;
pub mod review_context;
pub mod risk;
pub mod runtime_egress;
pub mod sandbox_identity;
pub mod stateful_guard;
pub mod target;
pub mod target_dial;
pub mod target_exempt;
pub mod target_extract;
pub mod target_gate;
pub mod target_lookup;
pub mod target_redirect;
pub mod target_rendered;
pub mod target_request;
pub mod target_resolve;
pub mod trace;

pub use context::{InterceptContext, TargetScope, TaskContextInfo};
pub use db::{
    canonical_intercept_domain, canonical_intercept_ip, domain_suffix_pattern,
    match_asset_intercept_rules, same_assessment_origin, target_key, valid_domain_suffix_pattern,
    valid_fuzzy_domain_pattern, valid_intercept_domain, Activity, AssessmentIdentity,
    AssetInterceptRule, DbError, DbResult, InterceptApprovalRow, InterceptAudit,
    InterceptContextEntry, InterceptDb, InterceptDetail, InterceptRule, InterceptTarget,
    JudgeAnswer, ScopeEgress, TargetAddresses, TargetDecision, TargetExemption, TargetPin,
    TargetRequest as DbTargetRequest, TargetScopeRef, MODEL_REASON_PREFIX,
    TARGET_GATE_DISABLED_REASON, TARGET_PIN_ACTIVE, TARGET_PIN_REVOKED,
    TARGET_PIN_REVOKED_BY_OPERATOR, TARGET_PIN_REVOKED_CONVERSATION_DELETE,
    TARGET_PIN_REVOKED_TASK_DELETED, TARGET_PIN_SUPERSEDED,
};
pub use intercept::{
    Completer, DecideError, Decision, Interceptor, JudgeConfig, Reviewer, DEFAULT_ENABLED_TOOLS,
    JUDGE_MODE_CLOSED, JUDGE_MODE_FREEFORM,
};
pub use alwaysallow_denylist::always_allow_prefix;
pub use stateful_guard::{
    check_stateful_tool, classify_http_action, record_stateful_read_only, stateful_guard_enabled,
    stateful_lease_ttl, touch_stateful_heartbeat, LeaseStatus, StatefulActor, StatefulTargetGuard,
    WaitLeaseResult,
};
pub use target::{normalize_host, normalize_target, valid_hostname, Target, TARGET_CIDR, TARGET_DOMAIN, TARGET_IP};
pub use target_extract::{extract_targets, unwrap_extra_tool};
pub use target_gate::{
    TargetResult, TargetStore, MAX_UNPINNED_TARGETS, TARGET_RESOLVE_FAILED, TARGET_RULE_BLOCKED,
    TARGET_TOO_MANY,
};
pub use target_request::{
    target_name, TargetRequest, TARGET_CANCELLED, TARGET_DENIED, TARGET_GATE_UNAVAILABLE,
    TARGET_TIMEOUT, TARGET_WAIT_EXCEEDED,
};
pub use target_resolve::{HostResolver, ResolveAnswer, ResolveCache, SystemResolver};

pub use host_escape::{detect_host_escape, detect_host_escape_text, format_host_escape_block, HostEscapeSignal};
pub use risk::{assess_risk, assess_risk_with_taint, RiskAssessment};
