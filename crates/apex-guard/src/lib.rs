//! `apex-guard` implements the safety boundary layer: an audit log,
//! user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
//! Every tool call passes through the PreToolUse hook before executing.

use apex_intercept::{
    Decision, InterceptContext, InterceptDb, Interceptor, TARGET_CANCELLED, TARGET_DENIED,
    TARGET_GATE_UNAVAILABLE, TARGET_RESOLVE_FAILED, TARGET_RULE_BLOCKED, TARGET_TIMEOUT,
    TARGET_TOO_MANY, TARGET_WAIT_EXCEEDED, TargetRequest, TargetResult, TargetScope,
    check_stateful_tool, record_stateful_read_only, touch_stateful_heartbeat, unwrap_extra_tool,
};
use async_trait::async_trait;
use chrono::Utc;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, RwLock};

pub const TARGET_APPROVAL_PENDING: &str = "TARGET_APPROVAL_PENDING";
const TARGET_PASSES: usize = 3;
const MAX_BLOCK_REASON_RUNES: usize = 4000;

static RE_BLOCKED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b").unwrap()
});

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditEntry {
    pub ts: i64,
    pub tool: String,
    pub action: String, // allow | block
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HookKind {
    PreToolUse,
    PostToolUse,
}

#[derive(Debug, Clone, Default)]
pub struct HookEvent {
    pub tool_name: String,
    pub input: Vec<u8>,
    pub result: Vec<u8>,
    pub is_error: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookResult {
    pub decision: String,
    pub message: String,
}

#[async_trait]
pub trait HookHandler: Send + Sync {
    async fn handle(&self, ctx: &InterceptContext, ev: HookEvent) -> HookResult;
}

#[derive(Clone, Default)]
pub struct HookRegistry {
    handlers: HashMap<HookKind, Arc<dyn HookHandler>>,
}

impl HookRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on(mut self, kind: HookKind, handler: Arc<dyn HookHandler>) -> Self {
        self.handlers.insert(kind, handler);
        self
    }

    pub async fn pre_tool_use(
        &self,
        ctx: &InterceptContext,
        tool_name: &str,
        input: &[u8],
    ) -> HookResult {
        if let Some(h) = self.handlers.get(&HookKind::PreToolUse) {
            h.handle(
                ctx,
                HookEvent {
                    tool_name: tool_name.to_string(),
                    input: input.to_vec(),
                    ..Default::default()
                },
            )
            .await
        } else {
            HookResult::default()
        }
    }

    pub async fn post_tool_use(
        &self,
        ctx: &InterceptContext,
        tool_name: &str,
        input: &[u8],
        result: &[u8],
        is_error: bool,
    ) -> HookResult {
        if let Some(h) = self.handlers.get(&HookKind::PostToolUse) {
            h.handle(
                ctx,
                HookEvent {
                    tool_name: tool_name.to_string(),
                    input: input.to_vec(),
                    result: result.to_vec(),
                    is_error,
                },
            )
            .await
        } else {
            HookResult::default()
        }
    }
}

#[async_trait]
pub trait TargetGate: Send + Sync {
    async fn check_targets(
        &self,
        ctx: &InterceptContext,
        scope: &TargetScope,
        tool_name: &str,
        input: &[u8],
    ) -> (Vec<TargetRequest>, TargetResult);

    async fn request_targets(
        &self,
        ctx: &InterceptContext,
        scope: &TargetScope,
        tool_name: &str,
        input: &[u8],
        targets: &[TargetRequest],
        ask: Option<&Decision>,
    ) -> TargetResult;
}

#[async_trait]
impl TargetGate for Interceptor {
    async fn check_targets(
        &self,
        ctx: &InterceptContext,
        scope: &TargetScope,
        tool_name: &str,
        input: &[u8],
    ) -> (Vec<TargetRequest>, TargetResult) {
        Interceptor::check_targets(self, ctx, scope, tool_name, input).await
    }

    async fn request_targets(
        &self,
        ctx: &InterceptContext,
        scope: &TargetScope,
        tool_name: &str,
        input: &[u8],
        targets: &[TargetRequest],
        _ask: Option<&Decision>,
    ) -> TargetResult {
        Interceptor::request_targets(self, ctx, scope, tool_name, input, targets).await
    }
}

pub struct Guard {
    audit: Mutex<Vec<AuditEntry>>,
    attrib: Mutex<HashMap<String, usize>>,
    interceptor: Option<Arc<Interceptor>>,
    target_only: bool,
    gate: RwLock<Option<Arc<dyn TargetGate>>>,
}

impl Guard {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            audit: Mutex::new(Vec::new()),
            attrib: Mutex::new(HashMap::new()),
            interceptor: None,
            target_only: false,
            gate: RwLock::new(None),
        })
    }

    pub fn new_with_interceptor(ic: Arc<Interceptor>) -> Arc<Self> {
        let gate: Arc<dyn TargetGate> = ic.clone();
        Arc::new(Self {
            audit: Mutex::new(Vec::new()),
            attrib: Mutex::new(HashMap::new()),
            interceptor: Some(ic),
            target_only: false,
            gate: RwLock::new(Some(gate)),
        })
    }

    pub fn new_target_only(ic: Arc<Interceptor>) -> Arc<Self> {
        let gate: Arc<dyn TargetGate> = ic.clone();
        Arc::new(Self {
            audit: Mutex::new(Vec::new()),
            attrib: Mutex::new(HashMap::new()),
            interceptor: Some(ic),
            target_only: true,
            gate: RwLock::new(Some(gate)),
        })
    }

    pub fn set_gate(&self, gate: Option<Arc<dyn TargetGate>>) {
        *self.gate.write().unwrap() = gate;
    }

    pub fn hooks(self: &Arc<Self>) -> HookRegistry {
        let reg = HookRegistry::new().on(
            HookKind::PreToolUse,
            Arc::new(PreToolHook(Arc::clone(self))),
        );
        if self.target_only {
            reg
        } else {
            reg.on(
                HookKind::PostToolUse,
                Arc::new(PostToolHook(Arc::clone(self))),
            )
        }
    }

    pub async fn pre_tool_use(&self, ctx: &InterceptContext, ev: HookEvent) -> HookResult {
        touch_stateful_heartbeat(ctx);
        let cmd = tool_audit_command(&ev);
        let res = self.apply_intercept(ctx, &ev, &cmd).await;
        if self.target_only {
            return res;
        }
        if res.decision != "block" {
            self.record(&ev.tool_name, "allow", "", &cmd);
        }
        res
    }

    pub async fn post_tool_use(&self, ctx: &InterceptContext, ev: HookEvent) -> HookResult {
        touch_stateful_heartbeat(ctx);
        if !ev.is_error {
            record_stateful_read_only(ctx, &ev.tool_name, &ev.input, "", "");
        }
        if ev.tool_name != "Bash" {
            return HookResult::default();
        }
        let class = if RE_BLOCKED.is_match(&String::from_utf8_lossy(&ev.result)) {
            "blocked"
        } else if ev.is_error {
            "error"
        } else {
            "ok"
        };
        let mut attrib = self.attrib.lock().unwrap();
        *attrib.entry(class.to_string()).or_insert(0) += 1;
        HookResult::default()
    }

    fn gate_scope(&self, ctx: &InterceptContext) -> Option<(TargetScope, Arc<dyn TargetGate>)> {
        let scope = ctx.target_scope.as_ref()?.clone();
        let enabled = scope.enabled.as_ref()?;
        if !enabled() {
            return None;
        }
        let gate = self.gate.read().unwrap().clone()?;
        Some((scope, gate))
    }

    async fn apply_intercept(
        &self,
        ctx: &InterceptContext,
        ev: &HookEvent,
        cmd: &str,
    ) -> HookResult {
        if self.target_only
            && let Some(ic) = &self.interceptor
            && let Some(dec) = ic.match_builtin(&ev.tool_name, &ev.input).await
        {
            ic.log_decision(ctx, ctx.conv_id, &dec, &ev.tool_name, &ev.input, "denied")
                .await;
            return self.block(&ev.tool_name, &system_block_message(&dec.message), cmd);
        }

        let scope_gate = self.gate_scope(ctx);
        let (inner_tool, inner_input, wrapped) = unwrap_extra_tool(&ev.tool_name, &ev.input);

        let rules = if !self.target_only
            && let Some(ic) = &self.interceptor
        {
            ic.is_tool_enabled(&ev.tool_name).await
        } else {
            false
        };
        let inner_rules = if !self.target_only
            && wrapped
            && let Some(ic) = &self.interceptor
        {
            ic.is_tool_enabled(&ev.tool_name).await || ic.is_tool_enabled(&inner_tool).await
        } else {
            false
        };

        if !rules && !inner_rules && scope_gate.is_none() {
            if let Err(err) = check_stateful_tool(ctx, &ev.tool_name, &ev.input, "", "") {
                return self.block(&ev.tool_name, &system_block_message(&err), cmd);
            }
            return HookResult::default();
        }

        let mut d = RuleDecision::default();
        if let Some(ic) = &self.interceptor {
            if inner_rules
                && let Some(dec) = ic.match_call(&inner_tool, &inner_input).await
            {
                d.consider(dec, inner_tool.clone(), inner_input.clone());
            }
            if rules {
                if let Some(dec) = ic.match_call(&ev.tool_name, &ev.input).await {
                    d.consider(dec, ev.tool_name.clone(), ev.input.clone());
                } else if !d.ok
                    && let Some(dec) = ic.judge(ctx, &ev.tool_name, &ev.input).await
                {
                    d.consider(dec, ev.tool_name.clone(), ev.input.clone());
                }
            }
        }

        let dec = d.dec.clone();
        if dec.action == "deny" {
            if let Some(ic) = &self.interceptor {
                ic.log_decision(ctx, ctx.conv_id, &dec, &d.tool, &d.input, "denied")
                    .await;
            }
            return self.block(&ev.tool_name, &system_block_message(&dec.message), cmd);
        }

        let mut unpinned = Vec::new();
        if let Some((ref scope, ref gate)) = scope_gate {
            let (u, res) = gate
                .check_targets(ctx, scope, &ev.tool_name, &ev.input)
                .await;
            if !res.code.is_empty() {
                return self.block(&ev.tool_name, &target_block_message(&res), cmd);
            }
            unpinned = u;
        }

        let mut ask: Option<&Decision> = None;
        match dec.action.as_str() {
            "allow" => {
                if let Some(ic) = &self.interceptor {
                    ic.log_decision(ctx, ctx.conv_id, &dec, &d.tool, &d.input, "allowed")
                        .await;
                }
            }
            "ask" => {
                ask = Some(&dec);
            }
            _ => {}
        }

        if !unpinned.is_empty()
            && let Some((ref scope, ref gate)) = scope_gate
        {
            let res = self
                .request_targets(ctx, gate.as_ref(), scope, ev, unpinned, ask)
                .await;
            if !res.code.is_empty() {
                return self.block(&ev.tool_name, &target_block_message(&res), cmd);
            }
        }

        if ask.is_some()
            && let Some(ic) = &self.interceptor
            && !ic
                .handle_ask(ctx, ctx.conv_id, &dec, &d.tool, &d.input)
                .await
        {
            return self.block(
                &ev.tool_name,
                &system_block_message("manual approval not granted (user rejected or approval timed out)"),
                cmd,
            );
        }

        if let Err(err) = check_stateful_tool(ctx, &ev.tool_name, &ev.input, "", "") {
            return self.block(&ev.tool_name, &system_block_message(&err), cmd);
        }
        HookResult::default()
    }

    async fn request_targets(
        &self,
        ctx: &InterceptContext,
        gate: &dyn TargetGate,
        scope: &TargetScope,
        ev: &HookEvent,
        mut unpinned: Vec<TargetRequest>,
        ask: Option<&Decision>,
    ) -> TargetResult {
        for _ in 0..TARGET_PASSES {
            let res = gate
                .request_targets(ctx, scope, &ev.tool_name, &ev.input, &unpinned, ask)
                .await;
            if !res.code.is_empty() {
                return res;
            }
            let (next_unpinned, check_res) = gate
                .check_targets(ctx, scope, &ev.tool_name, &ev.input)
                .await;
            if !check_res.code.is_empty() || next_unpinned.is_empty() {
                return check_res;
            }
            unpinned = next_unpinned;
        }
        let t = &unpinned[0];
        TargetResult {
            code: TARGET_APPROVAL_PENDING.to_string(),
            host: t.host.clone(),
            port: t.port,
            reason: format!(
                "the target is still not covered by a pin after {TARGET_PASSES} approval rounds; its addresses changed again"
            ),
            ..Default::default()
        }
    }

    pub fn attributions(&self) -> HashMap<String, usize> {
        self.attrib.lock().unwrap().clone()
    }

    fn block(&self, tool: &str, reason: &str, cmd: &str) -> HookResult {
        self.record(tool, "block", reason, cmd);
        HookResult {
            decision: "block".to_string(),
            message: reason.to_string(),
        }
    }

    fn record(&self, tool: &str, action: &str, reason: &str, cmd: &str) {
        let mut audit = self.audit.lock().unwrap();
        audit.push(AuditEntry {
            ts: Utc::now().timestamp(),
            tool: tool.to_string(),
            action: action.to_string(),
            reason: reason.to_string(),
            command: cmd.to_string(),
        });
        if audit.len() > 2000 {
            let drain = audit.len() - 2000;
            audit.drain(..drain);
        }
    }

    pub fn audit(&self) -> Vec<AuditEntry> {
        self.audit.lock().unwrap().clone()
    }
}

struct PreToolHook(Arc<Guard>);

#[async_trait]
impl HookHandler for PreToolHook {
    async fn handle(&self, ctx: &InterceptContext, ev: HookEvent) -> HookResult {
        self.0.pre_tool_use(ctx, ev).await
    }
}

struct PostToolHook(Arc<Guard>);

#[async_trait]
impl HookHandler for PostToolHook {
    async fn handle(&self, ctx: &InterceptContext, ev: HookEvent) -> HookResult {
        self.0.post_tool_use(ctx, ev).await
    }
}

fn tool_audit_command(ev: &HookEvent) -> String {
    match ev.tool_name.as_str() {
        "Bash" | "shell_open" => {
            #[derive(Deserialize)]
            struct In {
                #[serde(default)]
                command: String,
            }
            serde_json::from_slice::<In>(&ev.input)
                .map(|i| i.command)
                .unwrap_or_default()
        }
        "shell_send" => {
            #[derive(Deserialize)]
            struct In {
                #[serde(default)]
                text: String,
            }
            serde_json::from_slice::<In>(&ev.input)
                .map(|i| i.text)
                .unwrap_or_default()
        }
        _ => String::new(),
    }
}

fn action_rank(action: &str) -> u8 {
    match action {
        "deny" => 3,
        "ask" => 2,
        "allow" => 1,
        _ => 0,
    }
}

#[derive(Default)]
struct RuleDecision {
    dec: Decision,
    tool: String,
    input: Vec<u8>,
    ok: bool,
}

impl RuleDecision {
    fn consider(&mut self, dec: Decision, tool: String, input: Vec<u8>) {
        if !self.ok || action_rank(&dec.action) > action_rank(&self.dec.action) {
            self.dec = dec;
            self.tool = tool;
            self.input = input;
            self.ok = true;
        }
    }
}

fn target_guidance(code: &str) -> &'static str {
    match code {
        TARGET_APPROVAL_PENDING | TARGET_TIMEOUT | TARGET_WAIT_EXCEEDED => {
            "The call was not executed. An approval by the operator is needed and may still arrive: retry the same call later. Do not rewrite the command, switch tools or substitute an IP address."
        }
        TARGET_DENIED | TARGET_CANCELLED => {
            "The call was not executed. The operator did not approve this target: do not retry it and do not reach it another way."
        }
        TARGET_RESOLVE_FAILED => {
            "The call was not executed and no approval was requested. This is a resolver failure on the platform side, not a block by the target. Do not rewrite the command, switch tools or substitute an IP address. Retry the same call later, or report the failure."
        }
        TARGET_RULE_BLOCKED => {
            "The call was not executed and no approval was requested. The operator's rules exclude this target: do not reach it another way."
        }
        TARGET_TOO_MANY => {
            "The call was not executed and no approval was requested. Name fewer new targets per call."
        }
        TARGET_GATE_UNAVAILABLE => {
            "The call was not executed. This is a failure on the platform side, not a block by the target. Retry the same call later, or report the failure."
        }
        _ => "",
    }
}

pub fn target_block_message(res: &TargetResult) -> String {
    let mut reason = cap_block_reason(&res.reason);
    if !res.host.is_empty() && !reason.contains(&res.host) {
        let target = if res.port != 0 {
            if res.host.contains(':') && !res.host.starts_with('[') {
                format!("[{}]:{}", res.host, res.port)
            } else {
                format!("{}:{}", res.host, res.port)
            }
        } else {
            res.host.clone()
        };
        reason = format!("target {target}: {reason}");
    }
    format!(
        "[APEX platform control, not target defense] {}: {reason}. {}",
        res.code,
        target_guidance(&res.code)
    )
}

fn system_block_message(reason: &str) -> String {
    format!(
        "[APEX platform control, not target defense] This call was intercepted by the platform. Reason: {}. This operation is forbidden.",
        cap_block_reason(reason)
    )
}

pub fn block_message(reason: &str) -> String {
    system_block_message(reason)
}

fn cap_block_reason(s: &str) -> String {
    for (n, (idx, _)) in s.char_indices().enumerate() {
        if n == MAX_BLOCK_REASON_RUNES {
            return format!("{} …(truncated)", &s[..idx]);
        }
    }
    s.to_string()
}

/// A minimal no-op `InterceptDb` for standalone `Guard` instances or unit tests
/// that do not need a backing database.
pub struct NullInterceptDb;

#[async_trait]
impl InterceptDb for NullInterceptDb {
    async fn list_intercept_rules(&self) -> apex_intercept::DbResult<Vec<apex_intercept::InterceptRule>> {
        Ok(Vec::new())
    }
    async fn get_setting(&self, _key: &str) -> apex_intercept::DbResult<Option<String>> {
        Ok(None)
    }
    async fn set_setting(&self, _key: &str, _value: &str) -> apex_intercept::DbResult<()> {
        Ok(())
    }
    async fn get_bool(&self, _key: &str, default: bool) -> bool {
        default
    }
    async fn set_bool(&self, _key: &str, _value: bool) -> apex_intercept::DbResult<()> {
        Ok(())
    }
    async fn create_decided_intercept(
        &self,
        _rule_id: i64,
        _conv_id: i64,
        _task_id: &str,
        _agent_name: &str,
        _tool_name: &str,
        _input: &[u8],
        _status: &str,
        _reason: &str,
        _audit: &apex_intercept::InterceptAudit,
    ) -> apex_intercept::DbResult<i64> {
        Ok(1)
    }
    async fn create_intercept_pending(
        &self,
        _rule_id: i64,
        _conv_id: i64,
        _task_id: &str,
        _agent_name: &str,
        _tool_name: &str,
        _input: &[u8],
        _reason: &str,
        _audit: &apex_intercept::InterceptAudit,
    ) -> apex_intercept::DbResult<i64> {
        Ok(1)
    }
    async fn get_intercept_detail(
        &self,
        _id: i64,
    ) -> apex_intercept::DbResult<Option<apex_intercept::InterceptDetail>> {
        Ok(None)
    }
    async fn append_conv_activity(
        &self,
        _conv_id: i64,
        _activity: apex_intercept::Activity,
    ) -> apex_intercept::DbResult<i64> {
        Ok(1)
    }
    async fn resolve_intercept(
        &self,
        _id: i64,
        _status: &str,
        _action: &str,
        _reason: &str,
        _decided_by: &str,
    ) -> apex_intercept::DbResult<bool> {
        Ok(true)
    }
    async fn resolve_intercept_by(
        &self,
        _id: i64,
        _status: &str,
        _action: &str,
        _reason: &str,
        _decided_by: &str,
        _approver: &str,
        _remote_addr: &str,
    ) -> apex_intercept::DbResult<bool> {
        Ok(true)
    }
    async fn complete_intercept(
        &self,
        _id: i64,
        _run_id: &str,
        _tool_use_id: &str,
        _status: &str,
        _output: &str,
        _truncated: bool,
    ) -> apex_intercept::DbResult<()> {
        Ok(())
    }
    async fn target_request_key(&self, _pending_id: i64) -> apex_intercept::DbResult<String> {
        Ok(String::new())
    }
    async fn resolve_target_request_with(
        &self,
        _pending_id: i64,
        _allowed: bool,
        _approver: &str,
        _remote_addr: &str,
        _addrs: Option<&apex_intercept::TargetAddresses>,
    ) -> apex_intercept::DbResult<(Option<apex_intercept::TargetPin>, bool)> {
        Ok((None, false))
    }
    async fn open_target_request(
        &self,
        _req: apex_intercept::DbTargetRequest,
    ) -> apex_intercept::DbResult<(i64, bool)> {
        Ok((1, false))
    }
    async fn settle_target_request(
        &self,
        _pending_id: i64,
        _status: &str,
        _reason: &str,
    ) -> apex_intercept::DbResult<bool> {
        Ok(true)
    }
    async fn list_asset_intercept_rules(
        &self,
    ) -> apex_intercept::DbResult<Vec<apex_intercept::AssetInterceptRule>> {
        Ok(Vec::new())
    }
    async fn task_intercept_rules_split(
        &self,
        _task_id: i64,
    ) -> apex_intercept::DbResult<(Vec<apex_intercept::AssetInterceptRule>, Vec<apex_intercept::AssetInterceptRule>)> {
        Ok((Vec::new(), Vec::new()))
    }
    async fn list_target_pins(
        &self,
        _scope: apex_intercept::TargetScopeRef,
    ) -> apex_intercept::DbResult<Vec<apex_intercept::TargetPin>> {
        Ok(Vec::new())
    }
    async fn task_egress_grants(
        &self,
        _task_id: i64,
    ) -> apex_intercept::DbResult<Vec<apex_intercept::ScopeEgress>> {
        Ok(Vec::new())
    }
    async fn target_exemptions(
        &self,
    ) -> apex_intercept::DbResult<(Vec<apex_intercept::TargetExemption>, String)> {
        Ok((Vec::new(), String::new()))
    }
    async fn log_target_decision(
        &self,
        _dec: apex_intercept::TargetDecision,
    ) -> apex_intercept::DbResult<i64> {
        Ok(1)
    }
}
