use crate::argv::{argv_prefix, check_argv_allow, parse_argv_pattern};
use crate::argv_compound::{
    argv_compound_match_file, bash_decoded_input_from_ast, parse_bash_command, ArgvMatch,
};
use crate::bash_ast::File as BashFile;
use crate::closed_judge::judge_closed;
use crate::context::InterceptContext;
use crate::db::{
    Activity, DbError, InterceptDb, InterceptDetail, InterceptRule, JudgeAnswer,
    TargetAddresses, TargetScopeRef, MODEL_REASON_PREFIX,
};
use crate::persistence::persistence_decision;
use crate::prompt::{effective_judge_prompt, ReviewInput, DEFAULT_JUDGE_PROMPT};
use crate::review_context::build_review_input;
use crate::target::Target;
use crate::target_dial::BaseDialFn;
use crate::target_gate::{DbTargetStore, TargetStore};
use crate::target_resolve::{HostResolver, ResolveCache, SystemResolver};
use crate::trace::{audit_for, digest_input};
use async_trait::async_trait;
use regex::Regex;
use regex_syntax::hir::HirKind;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::oneshot;

const MAX_PREFILTER_NEEDLES: usize = 12;
const BUILTIN_RULE_PREFIX: &str = "[built-in]";

pub const JUDGE_MODE_CLOSED: &str = "closed";
pub const JUDGE_MODE_FREEFORM: &str = "freeform";

const SETTING_JUDGE_ENABLED: &str = "llm_judge_enabled";
const SETTING_JUDGE_PROFILE_ID: &str = "llm_judge_profile_id";
const SETTING_JUDGE_PROMPT: &str = "llm_judge_prompt";
const SETTING_JUDGE_TIMEOUT_SECS: &str = "llm_judge_timeout_seconds";
const SETTING_JUDGE_FAIL_ACTION: &str = "llm_judge_fail_action";
const SETTING_JUDGE_ASK_TIMEOUT_SECS: &str = "llm_judge_ask_timeout_seconds";
const SETTING_JUDGE_ASK_TIMEOUT_ACTION: &str = "llm_judge_ask_timeout_action";
const SETTING_JUDGE_MODE: &str = "llm_judge_mode";

const DEFAULT_JUDGE_TIMEOUT_SECS: i32 = 15;
const DEFAULT_JUDGE_FAIL_ACTION: &str = "ask";
const DEFAULT_JUDGE_ASK_TIMEOUT_SECS: i32 = 300;
const DEFAULT_JUDGE_ASK_TIMEOUT_ACTION: &str = "deny";

pub const DEFAULT_ENABLED_TOOLS: &[&str] = &[
    "Bash",
    "WebFetch",
    "web_search",
    "shell_open",
    "shell_send",
    "Write",
    "Edit",
    "MultiEdit",
    "ExecuteExtraTool",
    "Monitor",
];

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Decision {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model_input: Option<Vec<u8>>,
    #[serde(default)]
    pub model_input_digest: String,
    #[serde(default)]
    pub model_fallback: bool,
    #[serde(default)]
    pub rule_name: String,
    #[serde(default)]
    pub config_digest: String,
    #[serde(default)]
    pub profile_id: i64,
    #[serde(default)]
    pub action: String, // "allow" | "deny" | "ask"
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub rule_id: i64,
    #[serde(default)]
    pub timeout_enabled: bool,
    #[serde(default)]
    pub timeout_seconds: i32,
    #[serde(default)]
    pub timeout_action: String, // "deny" | "allow"
    #[serde(default)]
    pub judge_answers: Vec<JudgeAnswer>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JudgeConfig {
    pub enabled: bool,
    pub mode: String,
    pub profile_id: i64,
    pub prompt: String,
    pub timeout_seconds: i32,
    pub fail_action: String,
    pub ask_timeout_seconds: i32,
    pub ask_timeout_action: String,
}

impl Default for JudgeConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: JUDGE_MODE_CLOSED.to_string(),
            profile_id: 0,
            prompt: DEFAULT_JUDGE_PROMPT.to_string(),
            timeout_seconds: DEFAULT_JUDGE_TIMEOUT_SECS,
            fail_action: DEFAULT_JUDGE_FAIL_ACTION.to_string(),
            ask_timeout_seconds: DEFAULT_JUDGE_ASK_TIMEOUT_SECS,
            ask_timeout_action: DEFAULT_JUDGE_ASK_TIMEOUT_ACTION.to_string(),
        }
    }
}

#[async_trait]
pub trait Reviewer: Send + Sync {
    async fn review(
        &self,
        ctx: &InterceptContext,
        profile_id: i64,
        prompt: &str,
        input: ReviewInput,
    ) -> Result<Decision, String>;
}

#[async_trait]
pub trait Completer: Send + Sync {
    async fn complete(
        &self,
        ctx: &InterceptContext,
        profile_id: i64,
        system: &str,
        user: &str,
    ) -> Result<(String, i64), String>;
}

#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub rule: InterceptRule,
    pub re: Option<Regex>,
    pub re_needles: Vec<String>,
    pub argv: Vec<String>,
    pub bad: bool,
    pub allow_ok: bool,
    pub config_digest: String,
}

pub(crate) struct PendingManager {
    waiters: Mutex<HashMap<i64, Vec<oneshot::Sender<bool>>>>,
}

impl PendingManager {
    pub fn new() -> Self {
        Self {
            waiters: Mutex::new(HashMap::new()),
        }
    }

    pub fn add(&self, id: i64) -> oneshot::Receiver<bool> {
        let (tx, rx) = oneshot::channel();
        let mut g = self.waiters.lock().unwrap();
        g.entry(id).or_default().push(tx);
        rx
    }

    pub fn resolve(&self, id: i64, allowed: bool) {
        let list = {
            let mut g = self.waiters.lock().unwrap();
            g.remove(&id).unwrap_or_default()
        };
        for tx in list {
            let _ = tx.send(allowed);
        }
    }

    pub fn remove(&self, id: i64) {
        let mut g = self.waiters.lock().unwrap();
        if let Some(list) = g.get_mut(&id) {
            list.retain(|tx| !tx.is_closed());
            if list.is_empty() {
                g.remove(&id);
            }
        }
    }
}

pub struct InterceptorInner {
    pub cached: Option<Vec<CompiledRule>>,
    pub enabled_tools: Option<HashSet<String>>,
    pub load_failed: bool,
    pub reviewer: Option<Arc<dyn Reviewer>>,
    pub completer: Option<Arc<dyn Completer>>,
    pub upstream_proxy: Option<Arc<dyn Fn() -> bool + Send + Sync>>,
    pub tool_proxy: Option<Arc<dyn Fn(&str) -> bool + Send + Sync>>,
    pub derived_exempt: Option<Arc<dyn Fn() -> Vec<String> + Send + Sync>>,
    pub dial: Option<BaseDialFn>,
}

pub struct Interceptor {
    pub db: Arc<dyn InterceptDb>,
    pub inner: RwLock<InterceptorInner>,
    pub(crate) pending: PendingManager,
    pub targets: Arc<dyn TargetStore>,
    pub resolve: ResolveCache,
    first_use: Mutex<HashSet<String>>,
}

#[derive(Debug, thiserror::Error)]
pub enum DecideError {
    #[error("approval already decided or does not exist; please refresh the list")]
    AlreadyDecided,
    #[error("approval already decided: {0}")]
    TargetGateDisabled(String),
    #[error("approval already decided: the approved name resolves to an address an asset block rule refuses: {0}")]
    TargetAddressBlocked(String),
    #[error("{0}")]
    Db(#[from] DbError),
}

impl Interceptor {
    pub fn new(db: Arc<dyn InterceptDb>) -> Self {
        let targets: Arc<dyn TargetStore> = Arc::new(DbTargetStore { db: db.clone() });
        let resolver: Arc<dyn HostResolver> = Arc::new(SystemResolver);
        Self {
            db,
            inner: RwLock::new(InterceptorInner {
                cached: None,
                enabled_tools: None,
                load_failed: false,
                reviewer: None,
                completer: None,
                upstream_proxy: None,
                tool_proxy: None,
                derived_exempt: None,
                dial: None,
            }),
            pending: PendingManager::new(),
            targets,
            resolve: ResolveCache::new(resolver),
            first_use: Mutex::new(HashSet::new()),
        }
    }

    pub fn with_resolver(db: Arc<dyn InterceptDb>, resolver: Arc<dyn HostResolver>) -> Self {
        let targets: Arc<dyn TargetStore> = Arc::new(DbTargetStore { db: db.clone() });
        Self {
            db,
            inner: RwLock::new(InterceptorInner {
                cached: None,
                enabled_tools: None,
                load_failed: false,
                reviewer: None,
                completer: None,
                upstream_proxy: None,
                tool_proxy: None,
                derived_exempt: None,
                dial: None,
            }),
            pending: PendingManager::new(),
            targets,
            resolve: ResolveCache::new(resolver),
            first_use: Mutex::new(HashSet::new()),
        }
    }

    pub(crate) fn mark_first_use(&self, key: &str) -> bool {
        let mut g = self.first_use.lock().unwrap();
        g.insert(key.to_string())
    }

    pub fn set_upstream_proxy_check(&self, f: Option<Arc<dyn Fn() -> bool + Send + Sync>>) {
        self.inner.write().unwrap().upstream_proxy = f;
    }

    pub fn set_tool_proxy_check(&self, f: Option<Arc<dyn Fn(&str) -> bool + Send + Sync>>) {
        self.inner.write().unwrap().tool_proxy = f;
    }

    pub fn set_reviewer(&self, r: Option<Arc<dyn Reviewer>>) {
        self.inner.write().unwrap().reviewer = r;
    }

    pub fn set_completer(&self, c: Option<Arc<dyn Completer>>) {
        self.inner.write().unwrap().completer = c;
    }

    pub fn invalidate(&self) {
        let mut g = self.inner.write().unwrap();
        g.cached = None;
        g.enabled_tools = None;
    }

    async fn load_rules_and_tools(&self) -> Result<(Vec<CompiledRule>, HashSet<String>), DbError> {
        let rules = self.db.list_intercept_rules().await?;
        let val = self.db.get_setting("intercept_enabled_tools").await?;

        let mut out = Vec::new();
        for r in rules {
            if !r.enabled {
                continue;
            }
            match compile_rule(r.clone()) {
                Ok(cr) => out.push(cr),
                Err(mut cr) => {
                    if r.action != "deny" && r.action != "ask" {
                        continue;
                    }
                    cr.bad = true;
                    cr.rule.action = "deny".to_string();
                    cr.rule.message = format!(
                        "intercept rule [{}] has a pattern that does not compile; calls are blocked until the rule is fixed or disabled",
                        r.name
                    );
                    cr.config_digest = rule_config_digest(&cr.rule);
                    out.push(cr);
                }
            }
        }
        let tools = enabled_tools_from_setting(val.as_deref());
        let mut g = self.inner.write().unwrap();
        g.load_failed = false;
        g.cached = Some(out.clone());
        g.enabled_tools = Some(tools.clone());
        Ok((out, tools))
    }

    async fn rules(&self) -> Result<Vec<CompiledRule>, DbError> {
        {
            let g = self.inner.read().unwrap();
            if let Some(c) = &g.cached {
                return Ok(c.clone());
            }
        }
        match self.load_rules_and_tools().await {
            Ok((rules, _)) => Ok(rules),
            Err(e) => {
                let mut g = self.inner.write().unwrap();
                if !g.load_failed {
                    g.load_failed = true;
                    tracing::error!(err = %e, "[intercept] the rule store cannot be read; every tool call is denied until it can");
                }
                Err(e)
            }
        }
    }

    pub async fn is_tool_enabled(&self, name: &str) -> bool {
        {
            let g = self.inner.read().unwrap();
            if let Some(tools) = &g.enabled_tools {
                return tools.contains(name);
            }
        }
        match self.load_rules_and_tools().await {
            Ok((_, tools)) => tools.contains(name),
            Err(_) => true,
        }
    }

    pub async fn get_enabled_tools(&self) -> Result<Vec<String>, DbError> {
        match self.db.get_setting("intercept_enabled_tools").await? {
            None => Ok(DEFAULT_ENABLED_TOOLS.iter().map(|s| s.to_string()).collect()),
            Some(val) => serde_json::from_str::<Vec<String>>(&val)
                .map_err(|e| DbError::other(format!("intercept_enabled_tools is not valid JSON: {}", e))),
        }
    }

    pub async fn set_enabled_tools(&self, tools: &[String]) -> Result<(), DbError> {
        let b = serde_json::to_string(tools).map_err(|e| DbError::other(e.to_string()))?;
        self.db.set_setting("intercept_enabled_tools", &b).await?;
        self.invalidate();
        Ok(())
    }

    pub async fn get_judge_config(&self) -> JudgeConfig {
        let enabled = self.db.get_bool(SETTING_JUDGE_ENABLED, false).await;
        let mode = self
            .get_setting_choice(
                SETTING_JUDGE_MODE,
                JUDGE_MODE_CLOSED,
                &[JUDGE_MODE_CLOSED, JUDGE_MODE_FREEFORM],
            )
            .await;
        let profile_id = self.get_setting_int(SETTING_JUDGE_PROFILE_ID, 0).await as i64;
        let mut timeout_seconds = self
            .get_setting_int(SETTING_JUDGE_TIMEOUT_SECS, DEFAULT_JUDGE_TIMEOUT_SECS)
            .await;
        let fail_action = self
            .get_setting_choice(
                SETTING_JUDGE_FAIL_ACTION,
                DEFAULT_JUDGE_FAIL_ACTION,
                &["allow", "ask", "deny"],
            )
            .await;
        let mut ask_timeout_seconds = self
            .get_setting_int(
                SETTING_JUDGE_ASK_TIMEOUT_SECS,
                DEFAULT_JUDGE_ASK_TIMEOUT_SECS,
            )
            .await;
        let ask_timeout_action = self
            .get_setting_choice(
                SETTING_JUDGE_ASK_TIMEOUT_ACTION,
                DEFAULT_JUDGE_ASK_TIMEOUT_ACTION,
                &["allow", "deny"],
            )
            .await;

        let prompt = match self.db.get_setting(SETTING_JUDGE_PROMPT).await {
            Ok(Some(v)) if !v.trim().is_empty() => v,
            _ => DEFAULT_JUDGE_PROMPT.to_string(),
        };
        if timeout_seconds <= 0 {
            timeout_seconds = DEFAULT_JUDGE_TIMEOUT_SECS;
        }
        if ask_timeout_seconds <= 0 {
            ask_timeout_seconds = DEFAULT_JUDGE_ASK_TIMEOUT_SECS;
        }
        JudgeConfig {
            enabled,
            mode,
            profile_id,
            prompt,
            timeout_seconds,
            fail_action,
            ask_timeout_seconds,
            ask_timeout_action,
        }
    }

    async fn get_setting_int(&self, key: &str, def: i32) -> i32 {
        match self.db.get_setting(key).await {
            Ok(Some(v)) => v.trim().parse::<i32>().unwrap_or(def),
            _ => def,
        }
    }

    async fn get_setting_choice(&self, key: &str, def: &str, allowed: &[&str]) -> String {
        match self.db.get_setting(key).await {
            Ok(Some(v)) => {
                let t = v.trim();
                if allowed.contains(&t) {
                    t.to_string()
                } else {
                    def.to_string()
                }
            }
            _ => def.to_string(),
        }
    }

    pub async fn set_judge_config(&self, c: &JudgeConfig) -> Result<(), DbError> {
        self.db.set_bool(SETTING_JUDGE_ENABLED, c.enabled).await?;
        self.db.set_setting(SETTING_JUDGE_MODE, &c.mode).await?;
        self.db
            .set_setting(SETTING_JUDGE_PROFILE_ID, &c.profile_id.to_string())
            .await?;
        let prompt_to_store = if !c.prompt.trim().is_empty()
            && c.prompt.trim() != DEFAULT_JUDGE_PROMPT.trim()
        {
            c.prompt.as_str()
        } else {
            ""
        };
        self.db
            .set_setting(SETTING_JUDGE_PROMPT, prompt_to_store)
            .await?;
        self.db
            .set_setting(SETTING_JUDGE_TIMEOUT_SECS, &c.timeout_seconds.to_string())
            .await?;
        self.db
            .set_setting(SETTING_JUDGE_FAIL_ACTION, &c.fail_action)
            .await?;
        self.db
            .set_setting(
                SETTING_JUDGE_ASK_TIMEOUT_SECS,
                &c.ask_timeout_seconds.to_string(),
            )
            .await?;
        self.db
            .set_setting(SETTING_JUDGE_ASK_TIMEOUT_ACTION, &c.ask_timeout_action)
            .await?;
        Ok(())
    }

    pub async fn judge(
        &self,
        ctx: &InterceptContext,
        tool: &str,
        arguments: &[u8],
    ) -> Option<Decision> {
        let cfg = self.get_judge_config().await;
        let (rv, cp) = {
            let g = self.inner.read().unwrap();
            (g.reviewer.clone(), g.completer.clone())
        };
        judge_with(ctx, cfg, rv.as_ref(), cp.as_ref(), tool, arguments).await
    }

    pub async fn match_call(&self, tool_name: &str, input: &[u8]) -> Option<Decision> {
        let rules = match self.rules().await {
            Ok(r) => r,
            Err(_) => return Some(store_unreadable_decision()),
        };
        let now = chrono::Utc::now();
        let mut ms = MatchState::new(tool_name, input);
        let mut possible: Option<Decision> = None;
        for r in &rules {
            if r.rule.is_expired_at(now) {
                continue;
            }
            let m = rule_match_state(r, &mut ms);
            if m == ArgvMatch::Possible && possible.is_none() {
                possible = Some(possible_argv_decision(r));
            }
            if m == ArgvMatch::Matched && (possible.is_none() || r.rule.action == "deny") {
                return Some(persistence_decision(r));
            }
        }
        possible
    }

    pub async fn match_builtin(&self, tool_name: &str, input: &[u8]) -> Option<Decision> {
        if !self.is_tool_enabled(tool_name).await {
            return None;
        }
        let rules = match self.rules().await {
            Ok(r) => r,
            Err(_) => return Some(store_unreadable_decision()),
        };
        let now = chrono::Utc::now();
        let mut ms = MatchState::new(tool_name, input);
        for r in &rules {
            if r.rule.is_expired_at(now) || r.rule.action != "deny"
                || !r.rule.name.starts_with(BUILTIN_RULE_PREFIX)
                || !rule_matches_state(r, &mut ms)
            {
                continue;
            }
            let mut d = persistence_decision(r);
            d.timeout_enabled = false;
            d.timeout_seconds = 0;
            d.timeout_action.clear();
            return Some(d);
        }
        None
    }

    pub fn set_rules_for_test(&self, rules: Vec<InterceptRule>) {
        let mut out = Vec::new();
        for r in rules {
            if !r.enabled {
                continue;
            }
            let cr = compile_rule(r.clone()).expect("SetRulesForTest: bad pattern");
            out.push(cr);
        }
        let tools: HashSet<String> = DEFAULT_ENABLED_TOOLS.iter().map(|s| s.to_string()).collect();
        let mut g = self.inner.write().unwrap();
        g.cached = Some(out);
        g.enabled_tools = Some(tools);
    }

    pub async fn log_decision(
        &self,
        ctx: &InterceptContext,
        conv_id: i64,
        dec: &Decision,
        tool_name: &str,
        input: &[u8],
        status: &str,
    ) {
        let (task_id, agent_name) = ctx.task_info();
        let audit = audit_for(ctx, dec, input, status);
        if let Ok(id) = self
            .db
            .create_decided_intercept(
                dec.rule_id,
                conv_id,
                task_id,
                agent_name,
                tool_name,
                input,
                status,
                &dec.message,
                &audit,
            )
            .await
        {
            if let Some(binder) = &ctx.trace_binder {
                binder.bind_intercept_result(id, &audit);
            }
        }
    }

    pub async fn handle_ask(
        &self,
        ctx: &InterceptContext,
        conv_id: i64,
        dec: &Decision,
        tool_name: &str,
        input: &[u8],
    ) -> bool {
        let (task_id, agent_name) = ctx.task_info();
        let audit = audit_for(ctx, dec, input, "pending");
        let Ok(pending_id) = self
            .db
            .create_intercept_pending(
                dec.rule_id,
                conv_id,
                task_id,
                agent_name,
                tool_name,
                input,
                &dec.message,
                &audit,
            )
            .await
        else {
            return false;
        };

        if let Some(binder) = &ctx.trace_binder {
            binder.bind_intercept_result(pending_id, &audit);
        }
        let rx = self.pending.add(pending_id);

        if let Ok(Some(saved)) = self.db.get_intercept_detail(pending_id).await {
            if saved.row.status != "pending" {
                self.pending.remove(pending_id);
                return saved.row.status == "allowed"
                    || saved
                        .audit
                        .as_ref()
                        .is_some_and(|a| a.effective_action == "allow");
            }
        }

        let input_val: serde_json::Value =
            serde_json::from_slice(input).unwrap_or(serde_json::Value::Null);
        let detail = serde_json::json!({
            "pending_id": pending_id,
            "tool": tool_name,
            "input": input_val,
        })
        .to_string();
        let act = Activity {
            kind: "intercept_request".to_string(),
            summary: format!("tool {} requests approval (#{})", tool_name, pending_id),
            detail,
        };
        if conv_id != 0 {
            let _ = self.db.append_conv_activity(conv_id, act).await;
        } else if let Some(emit) = ctx
            .task_info
            .as_ref()
            .and_then(|t| t.emit.as_ref())
        {
            emit(act);
        }

        if !dec.timeout_enabled {
            let res = rx.await.unwrap_or(false);
            self.pending.remove(pending_id);
            return res;
        }

        let secs = if dec.timeout_seconds <= 0 {
            60
        } else {
            dec.timeout_seconds as u64
        };
        match tokio::time::timeout(Duration::from_secs(secs), rx).await {
            Ok(res) => {
                self.pending.remove(pending_id);
                res.unwrap_or(false)
            }
            Err(_) => {
                self.pending.remove(pending_id);
                let allowed = dec.timeout_action == "allow";
                let action = if allowed { "allow" } else { "deny" };
                match self
                    .db
                    .resolve_intercept(
                        pending_id,
                        "timeout",
                        action,
                        "approval timed out, applying timeout policy",
                        "system",
                    )
                    .await
                {
                    Ok(true) => allowed,
                    Ok(false) => {
                        if let Ok(Some(detail)) = self.db.get_intercept_detail(pending_id).await {
                            detail.row.status == "allowed"
                                || detail
                                    .audit
                                    .as_ref()
                                    .is_some_and(|a| a.effective_action == "allow")
                        } else {
                            false
                        }
                    }
                    Err(_) => false,
                }
            }
        }
    }

    pub async fn decide(
        &self,
        pending_id: i64,
        allowed: bool,
        approver: &str,
        remote_addr: &str,
    ) -> Result<(), DecideError> {
        let status = if allowed { "allowed" } else { "denied" };
        let (action, reason) = if allowed {
            ("allow", "user approved execution")
        } else {
            ("deny", "user rejected execution")
        };

        let target_key = self.db.target_request_key(pending_id).await?;
        let resolved = if !target_key.is_empty() {
            let addrs = if allowed {
                self.resolve_approved_name(pending_id).await?
            } else {
                None
            };
            match self
                .db
                .resolve_target_request_with(
                    pending_id,
                    allowed,
                    approver,
                    remote_addr,
                    addrs.as_ref(),
                )
                .await
            {
                Ok((_, res)) => res,
                Err(DbError::TargetGateDisabled) => {
                    self.pending.resolve(pending_id, false);
                    return Err(DecideError::TargetGateDisabled(
                        "the target gate was disabled before the target approval was decided".to_string(),
                    ));
                }
                Err(e) => return Err(DecideError::Db(e)),
            }
        } else {
            self.db
                .resolve_intercept_by(
                    pending_id,
                    status,
                    action,
                    reason,
                    "human",
                    approver,
                    remote_addr,
                )
                .await?
        };

        if !resolved {
            return Err(DecideError::AlreadyDecided);
        }
        self.pending.resolve(pending_id, allowed);
        Ok(())
    }

    async fn resolve_approved_name(
        &self,
        pending_id: i64,
    ) -> Result<Option<TargetAddresses>, DecideError> {
        let Some(detail) = self.db.get_intercept_detail(pending_id).await? else {
            return Ok(None);
        };
        let Some(audit) = &detail.audit else {
            return Ok(None);
        };
        if audit.targets.len() != 1 {
            return Ok(None);
        }
        let t = &audit.targets[0];
        if t.kind != crate::target::TARGET_DOMAIN || !t.resolved_ips.is_empty() {
            return Ok(None);
        }
        let ctx = InterceptContext::default();
        let res = self
            .resolve
            .lookup(&ctx, &t.host, true)
            .await
            .map_err(|e| {
                DecideError::Db(DbError::TargetPinEmpty(format!(
                    "{} did not resolve after the approval ({})",
                    t.host, e
                )))
            })?;

        let ref_ = detail_scope(&detail).map_err(DbError::other)?;
        let rules = self
            .targets
            .block_rules(ref_)
            .await
            .map_err(|e| DbError::other(format!("the asset rules could not be read: {}", e)))?;

        let domains = vec![t.host.clone()];
        if let Some((rule, _)) =
            crate::db::match_asset_intercept_rules(&rules, &domains, &res.ips, &[])
        {
            let target = Target {
                kind: t.kind.clone(),
                host: t.host.clone(),
                port: t.port,
            };
            let reason = format!(
                "{} resolved on approval to {}, and an asset rule blocks it, so nothing was pinned. {}",
                target,
                res.ips.join(", "),
                rule.reason()
            );
            let _ = self
                .db
                .settle_target_request(pending_id, "denied", &reason)
                .await?;
            return Err(DecideError::TargetAddressBlocked(reason));
        }

        Ok(Some(TargetAddresses {
            ips: res.ips,
            resolver: self.resolve.name().to_string(),
            resolved_at: res.at,
        }))
    }
}

fn detail_scope(d: &InterceptDetail) -> Result<TargetScopeRef, String> {
    if let Some(tid) = &d.row.task_id {
        let id: i64 = tid
            .parse()
            .map_err(|e| format!("target request {}: task id {:?}: {}", d.row.id, tid, e))?;
        return Ok(TargetScopeRef {
            task_id: id,
            conversation_id: 0,
        });
    }
    if let Some(cid) = d.row.conversation_id {
        return Ok(TargetScopeRef {
            task_id: 0,
            conversation_id: cid,
        });
    }
    Err(format!("target request {} names no scope", d.row.id))
}

pub async fn judge_with(
    ctx: &InterceptContext,
    mut cfg: JudgeConfig,
    rv: Option<&Arc<dyn Reviewer>>,
    cp: Option<&Arc<dyn Completer>>,
    tool: &str,
    arguments: &[u8],
) -> Option<Decision> {
    let closed = cfg.mode != JUDGE_MODE_FREEFORM;
    if !cfg.enabled || (!closed && rv.is_none()) {
        return None;
    }

    let policy = cfg.prompt.clone();
    cfg.prompt = effective_judge_prompt(&cfg.prompt);
    let timeout_secs = cfg.timeout_seconds;
    let fail_action = cfg.fail_action.clone();
    let ask_timeout_secs = cfg.ask_timeout_seconds;
    let ask_timeout_action = cfg.ask_timeout_action.clone();

    let fut = async {
        let (mut out, model_input) = if closed {
            judge_closed(ctx, cp, cfg.profile_id, &policy, tool, arguments).await
        } else {
            match build_review_input(ctx, tool, arguments) {
                Err(e) => (
                    Decision {
                        action: "ask".to_string(),
                        model_fallback: true,
                        message: format!("review context incomplete, manual confirmation required: {}", e),
                        ..Default::default()
                    },
                    Vec::new(),
                ),
                Ok(ri) => {
                    let mi = serde_json::to_vec(&ri).unwrap_or_default();
                    let reviewer = rv.unwrap();
                    match reviewer.review(ctx, cfg.profile_id, &cfg.prompt, ri).await {
                        Ok(d) => (d, mi),
                        Err(e) => (
                            Decision {
                                model_fallback: true,
                                action: cfg.fail_action.clone(),
                                message: format!("model review failed, applying failure policy: {}", e),
                                ..Default::default()
                            },
                            mi,
                        ),
                    }
                }
            }
        };

        if !matches!(out.action.as_str(), "allow" | "ask" | "deny") {
            out = Decision {
                profile_id: out.profile_id,
                model_fallback: true,
                action: cfg.fail_action.clone(),
                message: "model output unparsable, applying failure policy".to_string(),
                ..Default::default()
            };
        }
        out.rule_id = 0;
        if !model_input.is_empty() {
            out.model_input_digest = digest_input(&model_input);
            out.model_input = Some(model_input);
        }
        if out.profile_id != 0 {
            cfg.profile_id = out.profile_id;
        }
        out.profile_id = cfg.profile_id;
        let cfg_json = serde_json::to_vec(&cfg).unwrap_or_default();
        out.config_digest = digest_input(&cfg_json);
        out.message = judge_reason(&out.action, &out.message);
        if out.action == "ask" {
            out.timeout_enabled = true;
            out.timeout_seconds = cfg.ask_timeout_seconds;
            out.timeout_action = cfg.ask_timeout_action;
        }
        out
    };

    if timeout_secs > 0 {
        match tokio::time::timeout(Duration::from_secs(timeout_secs as u64), fut).await {
            Ok(d) => Some(d),
            Err(_) => {
                let mut d = Decision {
                    model_fallback: true,
                    action: fail_action.clone(),
                    message: judge_reason(&fail_action, "model review timed out, applying failure policy"),
                    ..Default::default()
                };
                if d.action == "ask" {
                    d.timeout_enabled = true;
                    d.timeout_seconds = ask_timeout_secs;
                    d.timeout_action = ask_timeout_action;
                }
                Some(d)
            }
        }
    } else {
        Some(fut.await)
    }
}

pub fn judge_reason(action: &str, message: &str) -> String {
    if message.is_empty() {
        format!("{} {}", MODEL_REASON_PREFIX, judge_action_label(action))
    } else if !message.starts_with(MODEL_REASON_PREFIX) {
        format!("{} {}", MODEL_REASON_PREFIX, message)
    } else {
        message.to_string()
    }
}

fn judge_action_label(action: &str) -> &str {
    match action {
        "allow" => "allow",
        "deny" => "block",
        "ask" => "escalated to manual approval",
        other => other,
    }
}

pub fn default_message(action: &str, name: &str) -> String {
    match action {
        "deny" => format!("intercept rule [{}] forbids executing this tool", name),
        "ask" => format!("intercept rule [{}] requires user approval, please wait", name),
        _ => String::new(),
    }
}

fn store_unreadable_decision() -> Decision {
    Decision {
        action: "deny".to_string(),
        message: "the intercept rules could not be loaded, so the call cannot be checked; it is blocked until the rule store is readable again".to_string(),
        ..Default::default()
    }
}

fn enabled_tools_from_setting(val: Option<&str>) -> HashSet<String> {
    let defaults = || DEFAULT_ENABLED_TOOLS.iter().map(|s| s.to_string()).collect();
    let Some(raw) = val else {
        return defaults();
    };
    match serde_json::from_str::<Vec<String>>(raw) {
        Ok(names) => names.into_iter().collect(),
        Err(_) => defaults(),
    }
}

fn rule_config_digest(r: &InterceptRule) -> String {
    let b = serde_json::to_vec(r).unwrap_or_default();
    digest_input(&b)
}

fn compile_rule(r: InterceptRule) -> Result<CompiledRule, CompiledRule> {
    let mut cr = CompiledRule {
        config_digest: rule_config_digest(&r),
        rule: r,
        re: None,
        re_needles: Vec::new(),
        argv: Vec::new(),
        bad: false,
        allow_ok: false,
    };
    match cr.rule.match_type.as_str() {
        "regex" => match Regex::new(&cr.rule.pattern) {
            Ok(re) => {
                cr.re_needles = extract_regex_needles(&cr.rule.pattern);
                cr.re = Some(re);
            }
            Err(_) => return Err(cr),
        },
        "argv" => match parse_argv_pattern(&cr.rule.pattern) {
            Ok(tokens) => {
                cr.allow_ok = cr.rule.action == "allow" && check_argv_allow(&tokens).is_ok();
                cr.argv = tokens;
            }
            Err(_) => return Err(cr),
        },
        _ => {}
    }
    Ok(cr)
}

pub fn extract_regex_needles(pattern: &str) -> Vec<String> {
    let Ok(hir) = regex_syntax::Parser::new().parse(pattern) else {
        return Vec::new();
    };
    hir_needles(&hir).unwrap_or_default()
}

fn hir_needles(hir: &regex_syntax::hir::Hir) -> Option<Vec<String>> {
    match hir.kind() {
        HirKind::Literal(lit) => {
            let s = std::str::from_utf8(&lit.0).ok()?;
            if s.is_empty() || !s.is_ascii() {
                return None;
            }
            Some(vec![s.to_ascii_lowercase()])
        }
        HirKind::Capture(cap) => hir_needles(&cap.sub),
        HirKind::Repetition(rep) if rep.min >= 1 => hir_needles(&rep.sub),
        HirKind::Concat(subs) => {
            let mut best: Option<Vec<String>> = None;
            let mut best_score = i32::MIN;
            for sub in subs {
                let Some(ns) = hir_needles(sub) else { continue };
                if ns.is_empty() {
                    continue;
                }
                let min_len = ns.iter().map(|n| n.len()).min().unwrap_or(0) as i32;
                let score = min_len * 100 - (ns.len() as i32) * 20;
                if best.is_none() || score > best_score {
                    best = Some(ns);
                    best_score = score;
                }
            }
            best
        }
        HirKind::Alternation(subs) => {
            if subs.is_empty() {
                return None;
            }
            let mut union = Vec::new();
            for sub in subs {
                let ns = hir_needles(sub)?;
                if ns.is_empty() {
                    return None;
                }
                for n in ns {
                    if !union.contains(&n) {
                        union.push(n);
                        if union.len() > MAX_PREFILTER_NEEDLES {
                            return None;
                        }
                    }
                }
            }
            Some(union)
        }
        _ => None,
    }
}

fn ascii_lower(s: &str) -> Option<String> {
    if !s.is_ascii() {
        return None;
    }
    Some(s.to_ascii_lowercase())
}

fn needles_may_match(lower: &str, needles: &[String]) -> bool {
    needles.iter().any(|n| lower.contains(n.as_str()))
}

struct MatchState<'a> {
    tool_name: &'a str,
    input: &'a [u8],
    raw_input: Option<String>,
    raw_lower: Option<Option<String>>,
    tool_lower: Option<Option<String>>,
    bash_parsed: Option<Option<(BashFile, String)>>,
    dec_input: Option<Option<(String, Option<String>)>>,
    prefix: Option<Option<Vec<String>>>,
}

impl<'a> MatchState<'a> {
    fn new(tool_name: &'a str, input: &'a [u8]) -> Self {
        Self {
            tool_name,
            input,
            raw_input: None,
            raw_lower: None,
            tool_lower: None,
            bash_parsed: None,
            dec_input: None,
            prefix: None,
        }
    }

    fn raw_subject(&mut self) -> (&str, Option<&str>) {
        if self.raw_input.is_none() {
            let raw = String::from_utf8_lossy(self.input).into_owned();
            let lower = ascii_lower(&raw);
            self.raw_input = Some(raw);
            self.raw_lower = Some(lower);
        }
        (
            self.raw_input.as_deref().unwrap(),
            self.raw_lower.as_ref().unwrap().as_deref(),
        )
    }

    fn tool_subject(&mut self) -> (&str, Option<&str>) {
        if self.tool_lower.is_none() {
            self.tool_lower = Some(ascii_lower(self.tool_name));
        }
        (self.tool_name, self.tool_lower.as_ref().unwrap().as_deref())
    }

    fn bash_ast(&mut self) -> Option<&(BashFile, String)> {
        if self.bash_parsed.is_none() {
            self.bash_parsed = Some(if self.tool_name == "Bash" {
                parse_bash_command(self.input)
            } else {
                None
            });
        }
        self.bash_parsed.as_ref().unwrap().as_ref()
    }

    fn decoded_input(&mut self) -> Option<(&str, Option<&str>)> {
        if self.dec_input.is_none() {
            let input = self.input;
            let dec = if let Some((f, _)) = self.bash_ast() {
                bash_decoded_input_from_ast(input, f)
                    .map(|s| {
                        let l = ascii_lower(&s);
                        (s, l)
                    })
            } else {
                None
            };
            self.dec_input = Some(dec);
        }
        self.dec_input
            .as_ref()
            .unwrap()
            .as_ref()
            .map(|(s, l)| (s.as_str(), l.as_deref()))
    }

    fn argv_allow_prefix(&mut self) -> Option<&[String]> {
        if self.prefix.is_none() {
            let p = if let Some((_, cmd)) = self.bash_ast() {
                argv_prefix(cmd).ok()
            } else {
                None
            };
            self.prefix = Some(p);
        }
        self.prefix.as_ref().unwrap().as_deref()
    }
}

fn possible_argv_decision(r: &CompiledRule) -> Decision {
    let mut d = persistence_decision(r);
    if r.rule.action == "deny" {
        d.action = "ask".to_string();
        d.timeout_action = "deny".to_string();
    }
    d.message = format!(
        "intercept rule [{}] may match this command: part of it is only known when it runs, manual approval required",
        r.rule.name
    );
    d
}

fn rule_match_state(r: &CompiledRule, ms: &mut MatchState<'_>) -> ArgvMatch {
    if !r.bad
        && r.rule.match_type == "argv"
        && (r.rule.action == "deny" || r.rule.action == "ask")
    {
        if r.rule.match_target != "tool_input" {
            return ArgvMatch::NoMatch;
        }
        let Some((f, _)) = ms.bash_ast() else {
            return ArgvMatch::NoMatch;
        };
        return argv_compound_match_file(&r.argv, f);
    }
    if rule_matches_state(r, ms) {
        ArgvMatch::Matched
    } else {
        ArgvMatch::NoMatch
    }
}

fn rule_matches_state(r: &CompiledRule, ms: &mut MatchState<'_>) -> bool {
    if r.bad {
        return true;
    }
    if r.rule.match_type == "argv" {
        if r.rule.action == "allow" {
            if !r.allow_ok || r.rule.match_target != "tool_input" {
                return false;
            }
            return ms.argv_allow_prefix().is_some_and(|p| p == r.argv.as_slice());
        }
        if r.rule.action == "deny" || r.rule.action == "ask" {
            if r.rule.match_target != "tool_input" {
                return false;
            }
            return ms
                .bash_ast()
                .is_some_and(|(f, _)| argv_compound_match_file(&r.argv, f) != ArgvMatch::NoMatch);
        }
        return false;
    }

    let (subject, lower) = match r.rule.match_target.as_str() {
        "tool_name" => ms.tool_subject(),
        "tool_input" => ms.raw_subject(),
        _ => return false,
    };
    if text_rule_matches_fast(r, subject, lower) {
        return true;
    }
    if r.rule.match_target != "tool_input" || (r.rule.action != "deny" && r.rule.action != "ask") {
        return false;
    }
    if let Some((dec, dec_lower)) = ms.decoded_input() {
        return text_rule_matches_fast(r, dec, dec_lower);
    }
    false
}

fn text_rule_matches_fast(r: &CompiledRule, subject: &str, lower: Option<&str>) -> bool {
    if r.rule.match_type == "regex" {
        let Some(re) = &r.re else { return false };
        if let Some(l) = lower {
            if !r.re_needles.is_empty() && !needles_may_match(l, &r.re_needles) {
                return false;
            }
        }
        return re.is_match(subject);
    }
    subject.contains(&r.rule.pattern)
}
