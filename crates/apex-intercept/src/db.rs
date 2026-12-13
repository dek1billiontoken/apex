use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::LazyLock;
use url::Url;

pub const MODEL_REASON_PREFIX: &str = "[model]";
pub const TARGET_GATE_DISABLED_REASON: &str = "the target gate was switched off; nothing was pinned";

pub const TARGET_PIN_ACTIVE: &str = "active";
pub const TARGET_PIN_SUPERSEDED: &str = "superseded";
pub const TARGET_PIN_REVOKED: &str = "revoked";

pub const TARGET_PIN_REVOKED_BY_OPERATOR: &str = "operator";
pub const TARGET_PIN_REVOKED_TASK_DELETED: &str = "task_deleted";
pub const TARGET_PIN_REVOKED_CONVERSATION_DELETE: &str = "conversation_deleted";

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error("the target gate was disabled before the target approval was decided")]
    TargetGateDisabled,
    #[error("target pin has no addresses: {0}")]
    TargetPinEmpty(String),
    #[error("{0}")]
    Other(String),
}

impl DbError {
    pub fn other(msg: impl Into<String>) -> Self {
        Self::Other(msg.into())
    }
}

pub type DbResult<T> = Result<T, DbError>;

const ASSESSMENT_USER_AGENT: &str = "APEX-Assessment/1.0";

static ASSESSMENT_REF_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]{0,64}$").unwrap());
static ASCII_DNS_LABEL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$").unwrap());

/// AssessmentIdentity holds a task's validated assessment identifier and allowed
/// HTTP(S) origins. The zero value is disabled.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AssessmentIdentity {
    user_agent: String,
    origins: HashSet<String>,
}

impl AssessmentIdentity {
    pub fn from_config(reference: Option<&str>, raw_origins: &[String]) -> Result<Self, String> {
        if raw_origins.is_empty() {
            return Err("each task requires a nonempty origins list".to_string());
        }
        let mut ua = ASSESSMENT_USER_AGENT.to_string();
        if let Some(r) = reference {
            if !ASSESSMENT_REF_RE.is_match(r) {
                return Err("reference must be an empty string or contain 1 to 64 characters from A-Z, a-z, 0-9, dot, underscore and hyphen".to_string());
            }
            if !r.is_empty() {
                ua.push_str(" (engagement=");
                ua.push_str(r);
                ua.push(')');
            }
        }
        let mut origins = HashSet::with_capacity(raw_origins.len());
        for (i, raw) in raw_origins.iter().enumerate() {
            let u = Url::parse(raw).map_err(|_| {
                format!(
                    "origins entry {} must be an exact HTTP(S) origin without credentials, path, query or fragment",
                    i + 1
                )
            })?;
            if !u.username().is_empty()
                || u.password().is_some()
                || (u.path() != "" && u.path() != "/")
                || u.query().is_some()
                || raw.contains('#')
            {
                return Err(format!(
                    "origins entry {} must be an exact HTTP(S) origin without credentials, path, query or fragment",
                    i + 1
                ));
            }
            let key = assessment_origin_key(&u);
            if key.is_empty() {
                return Err(format!(
                    "origins entry {} requires HTTP(S), an ASCII DNS name or IP address, and a valid port",
                    i + 1
                ));
            }
            origins.insert(key);
        }
        Ok(Self {
            user_agent: ua,
            origins,
        })
    }

    pub fn user_agent(&self) -> &str {
        &self.user_agent
    }

    pub fn allows_origin(&self, u: &Url) -> bool {
        if self.origins.is_empty() {
            return false;
        }
        let key = assessment_origin_key(u);
        !key.is_empty() && self.origins.contains(&key)
    }

    pub fn is_empty(&self) -> bool {
        self.user_agent.is_empty() && self.origins.is_empty()
    }
}

pub fn same_assessment_origin(a: &Url, b: &Url) -> bool {
    let key = assessment_origin_key(a);
    !key.is_empty() && key == assessment_origin_key(b)
}

fn assessment_origin_key(u: &Url) -> String {
    let port = match u.scheme() {
        "http" => u.port().unwrap_or(80),
        "https" => u.port().unwrap_or(443),
        _ => return String::new(),
    };
    if port == 0 {
        return String::new();
    }
    let Some(host) = u.host_str() else {
        return String::new();
    };
    let h = host.trim_matches(|c| c == '[' || c == ']');
    if let Ok(ip) = h.parse::<IpAddr>() {
        let canonical_ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        return format!("{}://{}:{}", u.scheme(), canonical_ip, port);
    }
    let clean = h.trim_end_matches('.');
    if clean.is_empty() {
        return String::new();
    }
    for label in clean.split('.') {
        if !ASCII_DNS_LABEL_RE.is_match(label) {
            return String::new();
        }
    }
    format!("{}://{}:{}", u.scheme(), clean.to_ascii_lowercase(), port)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptRule {
    pub id: i64,
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub enabled: bool,
    pub priority: i32,
    pub match_type: String,   // "string" | "regex" | "argv"
    pub match_target: String, // "tool_name" | "tool_input"
    pub pattern: String,
    pub action: String, // "allow" | "deny" | "ask"
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub timeout_enabled: bool,
    #[serde(default)]
    pub timeout_seconds: i32,
    #[serde(default)]
    pub timeout_action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

impl InterceptRule {
    pub fn is_expired_at(&self, now: DateTime<Utc>) -> bool {
        self.expires_at.is_some_and(|exp| now >= exp)
    }

    pub fn is_expired(&self) -> bool {
        self.is_expired_at(Utc::now())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AssetInterceptRule {
    pub id: i64,
    #[serde(default)]
    pub task_id: Option<i64>,
    pub kind: String, // exact_domain | exact_ip | exact_url | domain_suffix | fuzzy_domain | fuzzy_ip | fuzzy_url | cidr
    pub pattern: String,
    #[serde(default)]
    pub action: String, // "block" | "allow"
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
}

impl AssetInterceptRule {
    pub fn reason(&self) -> String {
        let mut s = format!(
            "Matched asset interception rule [{}: {}]",
            asset_intercept_kind_label(&self.kind),
            self.pattern
        );
        let note = self.note.trim();
        if !note.is_empty() {
            s.push_str(" (");
            s.push_str(note);
            s.push(')');
        }
        s
    }
}

pub fn asset_intercept_kind_label(kind: &str) -> &str {
    match kind {
        "exact_domain" => "Domain (exact)",
        "exact_ip" => "IP (exact)",
        "exact_url" => "URL (exact)",
        "domain_suffix" => "Domain (suffix)",
        "fuzzy_domain" => "Domain (fuzzy)",
        "fuzzy_ip" => "IP (fuzzy)",
        "fuzzy_url" => "URL (fuzzy)",
        "cidr" => "CIDR range",
        other => other,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptContextEntry {
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub tool_use_id: String,
    pub text: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_error: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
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
    #[serde(default, skip_serializing_if = "is_false")]
    pub name_only_effective: bool,
    #[serde(default, skip_serializing_if = "is_false")]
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
    #[serde(default, skip_serializing_if = "is_false")]
    pub user_truncated: bool,
    #[serde(default)]
    pub context: Vec<InterceptContextEntry>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub context_truncated: bool,
    pub captured_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "is_false")]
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
    #[serde(default, skip_serializing_if = "is_false")]
    pub output_truncated: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution_ended_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub targets: Vec<InterceptTarget>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub merged_ask: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approver: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub approver_addr: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptApprovalRow {
    pub id: i64,
    pub rule_id: Option<i64>,
    pub conversation_id: Option<i64>,
    pub task_id: Option<String>,
    pub agent_name: Option<String>,
    pub tool_name: String,
    pub tool_input: Vec<u8>,
    pub status: String,
    pub reason: String,
    pub decided_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub decision_source: String,
    pub decided_by: String,
    pub conv_title: String,
    pub conv_agent_key: String,
    pub rule_name: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct InterceptDetail {
    #[serde(flatten)]
    pub row: InterceptApprovalRow,
    pub audit: Option<InterceptAudit>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TargetScopeRef {
    pub task_id: i64,
    pub conversation_id: i64,
}

impl TargetScopeRef {
    pub fn check(&self) -> Result<(), String> {
        if (self.task_id > 0) == (self.conversation_id > 0) {
            return Err(format!(
                "target scope must name one task or one conversation, got task {} and conversation {}",
                self.task_id, self.conversation_id
            ));
        }
        Ok(())
    }
}

pub fn target_key(host: &str, port: i32) -> String {
    format!("{}:{}", host, port)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
    pub revoked_at: Option<DateTime<Utc>>,
    pub revoked_reason: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TargetExemption {
    pub host: String,
    pub port: i32,
    pub note: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TargetRequest {
    pub scope: TargetScopeRef,
    pub target_key: String,
    pub host: String,
    pub port: i32,
    pub agent_name: String,
    pub tool_name: String,
    pub tool_input: Vec<u8>,
    pub reason: String,
    pub audit: InterceptAudit,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TargetDecision {
    pub scope: TargetScopeRef,
    pub agent_name: String,
    pub tool_name: String,
    pub tool_input: Vec<u8>,
    pub status: String,
    pub reason: String,
    pub audit: InterceptAudit,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TargetAddresses {
    pub ips: Vec<String>,
    pub resolver: String,
    pub resolved_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopeEgress {
    pub kind: String,  // "domain" | "cidr"
    pub value: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Activity {
    pub kind: String,
    pub summary: String,
    pub detail: String,
}

pub fn canonical_intercept_domain(s: &str) -> String {
    canonical_intercept_domain_inner(s).0
}

fn canonical_intercept_domain_inner(s: &str) -> (String, bool) {
    let d = s.trim().to_ascii_lowercase();
    let d = d.strip_suffix('.').unwrap_or(&d).to_string();
    if d.is_empty() {
        return (String::new(), false);
    }
    if let Ok(ascii) = idna::domain_to_ascii(&d) {
        if !ascii.is_empty() {
            return (ascii, true);
        }
    }
    (d, false)
}

pub fn valid_intercept_domain(s: &str) -> Result<String, String> {
    for ch in s.trim().chars() {
        if ch.is_whitespace() || ch.is_control() {
            return Err("contains whitespace or a control character".to_string());
        }
    }
    let (d, mapped) = canonical_intercept_domain_inner(s);
    if d.is_empty() {
        return Err("empty domain".to_string());
    }
    if d.parse::<IpAddr>().is_ok() {
        return Err("is an IP address (use exact_ip or cidr)".to_string());
    }
    let labels: Vec<&str> = d.split('.').collect();
    for l in &labels {
        if l.is_empty() {
            return Err("has an empty label (leading, doubled or extra trailing dot)".to_string());
        }
    }
    if labels.len() < 2 {
        return Err("is a single label, not a domain (e.g. example.com)".to_string());
    }
    if labels.last().unwrap().trim_matches(|c: char| c.is_ascii_digit()).is_empty() {
        return Err("looks like an IP address (use exact_ip or cidr)".to_string());
    }
    if d.contains('*') || d.contains('/') || d.contains(':') {
        return Err("contains a URL or wildcard character (*, / or :)".to_string());
    }
    if !mapped {
        if !d.is_ascii() {
            return Err("is not a valid internationalized domain name".to_string());
        }
        for l in &labels {
            if l.starts_with("xn--") {
                return Err(format!("has an invalid punycode label: {}", l));
            }
        }
    }
    Ok(d)
}

pub fn valid_fuzzy_domain_pattern(s: &str) -> Result<String, String> {
    let t = s.trim();
    for ch in t.chars() {
        if ch.is_whitespace() || ch.is_control() {
            return Err("contains whitespace or a control character".to_string());
        }
    }
    if t.contains("..") {
        return Err("has an empty label (doubled dot)".to_string());
    }
    let d = canonical_intercept_domain(t);
    if d.is_empty() {
        return Err("empty domain".to_string());
    }
    if d.contains("..") {
        return Err("has an empty label (doubled dot)".to_string());
    }
    Ok(d)
}

fn domain_suffix_domain(s: &str) -> &str {
    let d = s.trim();
    if let Some(rest) = d.strip_prefix("*.") {
        rest
    } else {
        d.strip_prefix('.').unwrap_or(d)
    }
}

pub fn domain_suffix_pattern(s: &str) -> String {
    canonical_intercept_domain(domain_suffix_domain(s))
}

pub fn valid_domain_suffix_pattern(s: &str) -> Result<String, String> {
    valid_intercept_domain(domain_suffix_domain(s))
}

pub fn canonical_intercept_ip(s: &str) -> Option<String> {
    let addr: IpAddr = s.trim().parse().ok()?;
    let unmapped = match addr {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    Some(unmapped.to_string())
}

pub fn match_asset_intercept_rules<'a>(
    rules: &'a [AssetInterceptRule],
    domains: &[String],
    ips: &[String],
    urls: &[String],
) -> Option<(&'a AssetInterceptRule, String)> {
    let now = Utc::now();
    for r in rules {
        if !r.enabled || r.expires_at.is_some_and(|exp| now >= exp) {
            continue;
        }
        if let Some(hit) = match_one_asset_rule(r, domains, ips, urls) {
            return Some((r, hit));
        }
    }
    None
}

fn match_one_asset_rule(
    r: &AssetInterceptRule,
    domains: &[String],
    ips: &[String],
    urls: &[String],
) -> Option<String> {
    let p = r.pattern.trim();
    if p.is_empty() {
        return None;
    }
    match r.kind.as_str() {
        "exact_domain" => {
            let want = canonical_intercept_domain(p);
            if want.is_empty() {
                return None;
            }
            for d in domains {
                if canonical_intercept_domain(d) == want {
                    return Some(d.clone());
                }
            }
        }
        "exact_ip" => {
            let want = canonical_intercept_ip(p)?;
            for ip in ips {
                if canonical_intercept_ip(ip).as_deref() == Some(want.as_str()) {
                    return Some(ip.clone());
                }
            }
        }
        "exact_url" => {
            for u in urls {
                if u == p {
                    return Some(u.clone());
                }
            }
        }
        "domain_suffix" => {
            let want = domain_suffix_pattern(p);
            if want.is_empty() {
                return None;
            }
            let dot_want = format!(".{}", want);
            for d in domains {
                let cd = canonical_intercept_domain(d);
                if cd == want || cd.ends_with(&dot_want) {
                    return Some(d.clone());
                }
            }
        }
        "fuzzy_domain" => {
            let want = canonical_intercept_domain(p);
            if want.is_empty() {
                return None;
            }
            for d in domains {
                if canonical_intercept_domain(d).contains(&want) {
                    return Some(d.clone());
                }
            }
        }
        "fuzzy_ip" => {
            for ip in ips {
                if ip.contains(p) {
                    return Some(ip.clone());
                }
            }
        }
        "fuzzy_url" => {
            for u in urls {
                if u.contains(p) {
                    return Some(u.clone());
                }
            }
        }
        "cidr" => {
            let net: IpNet = p.parse().ok()?;
            let net = match net {
                IpNet::V6(v6) => {
                    if let Some(v4) = v6.addr().to_ipv4_mapped() {
                        if v6.prefix_len() >= 96 {
                            IpNet::V4(ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96).ok()?)
                        } else {
                            IpNet::V6(v6)
                        }
                    } else {
                        IpNet::V6(v6)
                    }
                }
                v4 => v4,
            };
            for ip in ips {
                if let Ok(addr) = ip.trim().parse::<IpAddr>() {
                    let unmapped = match addr {
                        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
                        v4 => v4,
                    };
                    if net.contains(&unmapped) {
                        return Some(ip.clone());
                    }
                }
            }
        }
        _ => {}
    }
    None
}

#[async_trait]
pub trait InterceptDb: Send + Sync {
    async fn list_intercept_rules(&self) -> DbResult<Vec<InterceptRule>>;
    async fn get_setting(&self, key: &str) -> DbResult<Option<String>>;
    async fn set_setting(&self, key: &str, value: &str) -> DbResult<()>;
    async fn get_bool(&self, key: &str, default: bool) -> bool;
    async fn set_bool(&self, key: &str, value: bool) -> DbResult<()>;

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
        audit: &InterceptAudit,
    ) -> DbResult<i64>;

    async fn create_intercept_pending(
        &self,
        rule_id: i64,
        conv_id: i64,
        task_id: &str,
        agent_name: &str,
        tool_name: &str,
        input: &[u8],
        reason: &str,
        audit: &InterceptAudit,
    ) -> DbResult<i64>;

    async fn get_intercept_detail(&self, id: i64) -> DbResult<Option<InterceptDetail>>;
    async fn append_conv_activity(&self, conv_id: i64, activity: Activity) -> DbResult<i64>;

    async fn resolve_intercept(
        &self,
        id: i64,
        status: &str,
        action: &str,
        reason: &str,
        decided_by: &str,
    ) -> DbResult<bool>;

    async fn resolve_intercept_by(
        &self,
        id: i64,
        status: &str,
        action: &str,
        reason: &str,
        decided_by: &str,
        approver: &str,
        remote_addr: &str,
    ) -> DbResult<bool>;

    async fn complete_intercept(
        &self,
        id: i64,
        run_id: &str,
        tool_use_id: &str,
        status: &str,
        output: &str,
        truncated: bool,
    ) -> DbResult<()>;

    async fn target_request_key(&self, pending_id: i64) -> DbResult<String>;

    async fn resolve_target_request_with(
        &self,
        pending_id: i64,
        allowed: bool,
        approver: &str,
        remote_addr: &str,
        addrs: Option<&TargetAddresses>,
    ) -> DbResult<(Option<TargetPin>, bool)>;

    async fn open_target_request(&self, req: TargetRequest) -> DbResult<(i64, bool)>;

    async fn settle_target_request(
        &self,
        pending_id: i64,
        status: &str,
        reason: &str,
    ) -> DbResult<bool>;

    async fn list_asset_intercept_rules(&self) -> DbResult<Vec<AssetInterceptRule>>;
    async fn task_intercept_rules_split(
        &self,
        task_id: i64,
    ) -> DbResult<(Vec<AssetInterceptRule>, Vec<AssetInterceptRule>)>;
    async fn list_target_pins(&self, scope: TargetScopeRef) -> DbResult<Vec<TargetPin>>;
    async fn task_egress_grants(&self, task_id: i64) -> DbResult<Vec<ScopeEgress>>;
    async fn target_exemptions(&self) -> DbResult<(Vec<TargetExemption>, String)>;
    async fn log_target_decision(&self, dec: TargetDecision) -> DbResult<i64>;
}
