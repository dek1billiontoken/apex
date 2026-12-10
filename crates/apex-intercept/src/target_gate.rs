use crate::context::{InterceptContext, TargetScope};
use crate::db::{
    match_asset_intercept_rules, target_key, AssetInterceptRule, InterceptDb, InterceptTarget,
    ScopeEgress, TargetDecision, TargetPin, TargetScopeRef, TARGET_PIN_ACTIVE,
};
use crate::direct_hop::direct_hop;
use crate::intercept::Interceptor;
use crate::runtime_egress::{runtime_egress_owns_call, scope_ref};
use crate::target::{Target, TARGET_CIDR, TARGET_DOMAIN, TARGET_IP};
use crate::target_exempt::{validate_exemption_host, voids_exemption, Exemptions};
use crate::target_extract::extract_declared;
use crate::target_request::{target_name, TargetRequest, TARGET_GATE_UNAVAILABLE};
use crate::target_resolve::subset;
use crate::trace::{audit_for, digest_input};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use ipnet::IpNet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

pub const TARGET_RESOLVE_FAILED: &str = "TARGET_RESOLVE_FAILED";
pub const TARGET_RULE_BLOCKED: &str = "TARGET_RULE_BLOCKED";
pub const TARGET_TOO_MANY: &str = "TARGET_TOO_MANY";

pub const MAX_UNPINNED_TARGETS: usize = 5;
pub const LITERAL_RESOLVER: &str = "literal";

#[derive(Debug, Clone, Default)]
pub struct TargetResult {
    pub code: String,
    pub host: String,
    pub port: i32,
    pub reason: String,
    pub checked_ips: Vec<String>,
}

#[async_trait]
pub trait TargetStore: Send + Sync {
    async fn block_rules(&self, scope: TargetScopeRef) -> Result<Vec<AssetInterceptRule>, String>;
    async fn task_allow_rules(&self, scope: TargetScopeRef) -> Result<Vec<AssetInterceptRule>, String>;
    async fn scope_pins(&self, scope: TargetScopeRef) -> Result<Vec<TargetPin>, String>;
    async fn egress_grants(&self, scope: TargetScopeRef) -> Result<Vec<ScopeEgress>, String>;
    async fn exemptions(&self) -> Result<(Vec<crate::db::TargetExemption>, String), String>;
    async fn log_decision(&self, dec: TargetDecision) -> Result<(), String>;
}

pub struct DbTargetStore {
    pub db: Arc<dyn InterceptDb>,
}

#[async_trait]
impl TargetStore for DbTargetStore {
    async fn block_rules(&self, scope: TargetScopeRef) -> Result<Vec<AssetInterceptRule>, String> {
        let mut rules = self
            .db
            .list_asset_intercept_rules()
            .await
            .map_err(|e| e.to_string())?;
        if scope.task_id == 0 {
            return Ok(rules);
        }
        let (block, _) = self
            .db
            .task_intercept_rules_split(scope.task_id)
            .await
            .map_err(|e| e.to_string())?;
        rules.extend(block);
        Ok(rules)
    }

    async fn task_allow_rules(&self, scope: TargetScopeRef) -> Result<Vec<AssetInterceptRule>, String> {
        let (_, allow) = self
            .db
            .task_intercept_rules_split(scope.task_id)
            .await
            .map_err(|e| e.to_string())?;
        Ok(allow)
    }

    async fn scope_pins(&self, scope: TargetScopeRef) -> Result<Vec<TargetPin>, String> {
        let mut pins = self
            .db
            .list_target_pins(scope)
            .await
            .map_err(|e| e.to_string())?;
        pins.retain(|p| p.status == TARGET_PIN_ACTIVE);
        Ok(pins)
    }

    async fn egress_grants(&self, scope: TargetScopeRef) -> Result<Vec<ScopeEgress>, String> {
        if scope.task_id == 0 {
            return Ok(Vec::new());
        }
        self.db
            .task_egress_grants(scope.task_id)
            .await
            .map_err(|e| e.to_string())
    }

    async fn exemptions(&self) -> Result<(Vec<crate::db::TargetExemption>, String), String> {
        let (list, raw) = self
            .db
            .target_exemptions()
            .await
            .map_err(|e| e.to_string())?;
        let raw_str = if raw.is_empty() { "[]" } else { &raw };
        Ok((list, digest_input(raw_str.as_bytes())))
    }

    async fn log_decision(&self, dec: TargetDecision) -> Result<(), String> {
        self.db
            .log_target_decision(dec)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }
}

pub fn pins_for<'a>(pins: &'a [TargetPin], host: &str, port: i32) -> Vec<&'a TargetPin> {
    let mut out: Vec<&TargetPin> = pins
        .iter()
        .filter(|p| p.status == TARGET_PIN_ACTIVE && p.host == host && (p.port == port || p.port == 0))
        .collect();
    out.sort_by(|a, b| b.port.cmp(&a.port));
    out
}

#[derive(Debug, Clone)]
pub struct PreresolvedTarget {
    pub host: String,
    pub port: i32,
    pub ips: Vec<String>,
}

const COVER_DERIVED: &str = "derived";
const COVER_STORED: &str = "stored";
const COVER_PIN: &str = "pin";
const COVER_NAME_ONLY: &str = "name_only";
const COVER_SCOPE: &str = "scope_grant";

#[derive(Debug, Clone)]
pub(crate) struct CheckedTarget {
    target: Target,
    ips: Vec<String>,
    resolver: String,
    resolved_at: DateTime<Utc>,
    err: Option<String>,
    exempt_void: bool,
    cover: String,
    unresolved: bool,
}

impl CheckedTarget {
    fn new(target: Target) -> Self {
        Self {
            target,
            ips: Vec::new(),
            resolver: String::new(),
            resolved_at: DateTime::default(),
            err: None,
            exempt_void: false,
            cover: String::new(),
            unresolved: false,
        }
    }

    fn audit(&self, outcome: &str) -> InterceptTarget {
        InterceptTarget {
            host: self.target.host.clone(),
            port: self.target.port,
            kind: self.target.kind.clone(),
            resolved_ips: self.ips.clone(),
            resolver: self.resolver.clone(),
            resolved_at: self.resolved_at,
            outcome: outcome.to_string(),
            exempt_void: self.exempt_void,
            ..Default::default()
        }
    }
}

impl Interceptor {
    pub async fn check_targets(
        &self,
        ctx: &InterceptContext,
        scope: &TargetScope,
        tool_name: &str,
        input: &[u8],
    ) -> (Vec<TargetRequest>, TargetResult) {
        let Some(enabled) = &scope.enabled else {
            return (Vec::new(), TargetResult::default());
        };
        if !enabled() {
            return (Vec::new(), TargetResult::default());
        }
        if runtime_egress_owns_call(ctx, tool_name, input) {
            let (owned, res) = self.runtime_egress_may_own_call(ctx, scope).await;
            if owned || !res.code.is_empty() {
                return (Vec::new(), res);
            }
        }
        let declared = extract_declared(tool_name, input);
        if declared.targets.is_empty() {
            return (Vec::new(), TargetResult::default());
        }
        self.run_target_check(
            ctx,
            scope,
            tool_name,
            input,
            declared.urls,
            declared.targets,
            false,
            false,
            "",
            None,
        )
        .await
    }

    pub(crate) async fn check_redirect_target(
        &self,
        ctx: &InterceptContext,
        scope: &TargetScope,
        target: Target,
        redirect_from: &str,
        raw_url: &str,
    ) -> (Vec<TargetRequest>, TargetResult) {
        self.run_target_check(
            ctx,
            scope,
            "redirect",
            raw_url.as_bytes(),
            vec![raw_url.to_string()],
            vec![target],
            false,
            true,
            redirect_from,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn run_target_check(
        &self,
        ctx: &InterceptContext,
        scope: &TargetScope,
        tool_name: &str,
        input: &[u8],
        urls: Vec<String>,
        targets: Vec<Target>,
        fresh: bool,
        direct: bool,
        redirect_from: &str,
        preresolved: Option<PreresolvedTarget>,
    ) -> (Vec<TargetRequest>, TargetResult) {
        let ref_ = match scope_ref(scope) {
            Ok(r) => r,
            Err(e) => {
                return (
                    Vec::new(),
                    TargetResult {
                        code: TARGET_GATE_UNAVAILABLE.to_string(),
                        host: targets[0].host.clone(),
                        port: targets[0].port,
                        reason: e,
                        ..Default::default()
                    },
                );
            }
        };

        let first = CheckedTarget::new(targets[0].clone());
        let rules = match self.targets.block_rules(ref_).await {
            Ok(r) => r,
            Err(e) => {
                return self
                    .target_block(
                        ctx,
                        scope,
                        ref_,
                        tool_name,
                        input,
                        redirect_from,
                        TARGET_GATE_UNAVAILABLE,
                        "gate_unavailable",
                        &first,
                        &format!("the asset rules could not be read: {}", e),
                    )
                    .await;
            }
        };
        let ex = match self.load_exemptions().await {
            Ok(e) => e,
            Err(err) => {
                return self
                    .target_block(
                        ctx,
                        scope,
                        ref_,
                        tool_name,
                        input,
                        redirect_from,
                        TARGET_GATE_UNAVAILABLE,
                        "gate_unavailable",
                        &first,
                        &format!("the exemption list could not be read: {}", err),
                    )
                    .await;
            }
        };
        let grants = match self.targets.egress_grants(ref_).await {
            Ok(g) => g,
            Err(err) => {
                return self
                    .target_block(
                        ctx,
                        scope,
                        ref_,
                        tool_name,
                        input,
                        redirect_from,
                        TARGET_GATE_UNAVAILABLE,
                        "gate_unavailable",
                        &first,
                        &format!("the egress grants could not be read: {}", err),
                    )
                    .await;
            }
        };
        let grants_digest = canonical_grant_digest(&grants);

        if let Some((rule, u)) = match_asset_intercept_rules(&rules, &[], &[], &urls) {
            let mut ct = CheckedTarget::new(targets[0].clone());
            if let Some(t) = crate::target::normalize_target(&u) {
                ct.target = t;
            }
            return self
                .target_block(
                    ctx,
                    scope,
                    ref_,
                    tool_name,
                    input,
                    redirect_from,
                    TARGET_RULE_BLOCKED,
                    "rule_blocked",
                    &ct,
                    &format!("{} is blocked by an asset rule. {}", u, rule.reason()),
                )
                .await;
        }

        let mut checked: Vec<CheckedTarget> = targets.into_iter().map(CheckedTarget::new).collect();
        for ct in &mut checked {
            if ct.target.kind != TARGET_DOMAIN {
                ct.ips = vec![ct.target.host.clone()];
                ct.resolver = LITERAL_RESOLVER.to_string();
                ct.resolved_at = Utc::now();
            }
            if let Some(rule) = block_rule(&rules, ct) {
                let reason = format!("{} is blocked by an asset rule. {}", ct.target, rule.reason());
                return self
                    .target_block(
                        ctx,
                        scope,
                        ref_,
                        tool_name,
                        input,
                        redirect_from,
                        TARGET_RULE_BLOCKED,
                        "rule_blocked",
                        ct,
                        &reason,
                    )
                    .await;
            }
        }

        let (proxied_fn, tool_proxy_fn) = {
            let g = self.inner.read().unwrap();
            (g.upstream_proxy.clone(), g.tool_proxy.clone())
        };
        let name_only = !(direct || direct_hop(ctx))
            && (proxied_fn.as_ref().is_some_and(|f| f())
                || tool_proxy_fn.as_ref().is_some_and(|f| f(tool_name)));

        let mut pins_cache: Option<Vec<TargetPin>> = None;
        let mut slots: Vec<Option<TargetRequest>> = vec![None; checked.len()];
        let mut uses: Vec<(String, String, String, CheckedTarget, Option<TargetPin>)> = Vec::new();

        // First pass: targets that need no lookup (derived exemption, IP/CIDR, unapproved name)
        let mut named_indices: Vec<usize> = Vec::new();
        for n in 0..checked.len() {
            let is_domain_non_derived = checked[n].target.kind == TARGET_DOMAIN
                && !ex
                    .derived
                    .contains(&target_key(&checked[n].target.host, checked[n].target.port));
            if is_domain_non_derived {
                if pins_cache.is_none() {
                    match self.targets.scope_pins(ref_).await {
                        Ok(p) => pins_cache = Some(p),
                        Err(e) => {
                            return self
                                .target_block(
                                    ctx,
                                    scope,
                                    ref_,
                                    tool_name,
                                    input,
                                    redirect_from,
                                    TARGET_GATE_UNAVAILABLE,
                                    "gate_unavailable",
                                    &checked[n],
                                    &format!("the pins could not be read: {}", e),
                                )
                                .await;
                        }
                    }
                }
                let pins = pins_cache.as_ref().unwrap();
                let key = target_key(&checked[n].target.host, checked[n].target.port);
                let approved = pins.iter().any(|p| p.host == checked[n].target.host)
                    || ex.stored.contains(&key)
                    || scope_grant_cover(&grants, &checked[n]);
                if approved {
                    named_indices.push(n);
                    continue;
                }
                checked[n].unresolved = true;
            }

            if let Some(res) = self
                .decide_target(
                    ctx,
                    scope,
                    ref_,
                    tool_name,
                    input,
                    redirect_from,
                    &rules,
                    &ex,
                    &grants,
                    &grants_digest,
                    name_only,
                    fresh,
                    &preresolved,
                    &mut pins_cache,
                    &mut checked[n],
                    &mut slots[n],
                    &mut uses,
                )
                .await
            {
                return (Vec::new(), res);
            }
        }

        let unpinned_early = collect_requests(&slots);
        if unpinned_early.len() > MAX_UNPINNED_TARGETS {
            return self
                .too_many_targets(ctx, scope, ref_, tool_name, input, redirect_from, unpinned_early)
                .await;
        }

        // Resolve approved names and check block rules on resolved IPs
        for &n in &named_indices {
            self.resolve_target(ctx, &mut checked[n], fresh, &preresolved)
                .await;
            if let Some(rule) = block_rule(&rules, &checked[n]) {
                let reason = format!(
                    "{} is blocked by an asset rule. {}",
                    checked[n].target,
                    rule.reason()
                );
                return self
                    .target_block(
                        ctx,
                        scope,
                        ref_,
                        tool_name,
                        input,
                        redirect_from,
                        TARGET_RULE_BLOCKED,
                        "rule_blocked",
                        &checked[n],
                        &reason,
                    )
                    .await;
            }
        }

        for &n in &named_indices {
            if let Some(res) = self
                .decide_target(
                    ctx,
                    scope,
                    ref_,
                    tool_name,
                    input,
                    redirect_from,
                    &rules,
                    &ex,
                    &grants,
                    &grants_digest,
                    name_only,
                    fresh,
                    &preresolved,
                    &mut pins_cache,
                    &mut checked[n],
                    &mut slots[n],
                    &mut uses,
                )
                .await
            {
                return (Vec::new(), res);
            }
        }

        let unpinned = collect_requests(&slots);
        if unpinned.len() > MAX_UNPINNED_TARGETS {
            return self
                .too_many_targets(ctx, scope, ref_, tool_name, input, redirect_from, unpinned)
                .await;
        }

        if unpinned.is_empty() {
            for (kind, digest, _key_suffix, ct, pin_opt) in uses {
                match kind.as_str() {
                    "exempt" => {
                        self.log_exempt_used(ctx, scope, ref_, tool_name, input, redirect_from, &ct, &digest)
                            .await;
                    }
                    "scope_grant" => {
                        self.log_scope_grant_used(
                            ctx,
                            scope,
                            ref_,
                            tool_name,
                            input,
                            redirect_from,
                            &ct,
                            &digest,
                        )
                        .await;
                    }
                    "pin" => {
                        if let Some(pin) = pin_opt {
                            self.log_pin_used(
                                ctx,
                                scope,
                                ref_,
                                tool_name,
                                input,
                                redirect_from,
                                &ct,
                                &pin,
                                name_only,
                            )
                            .await;
                        }
                    }
                    _ => {}
                }
            }
        }

        let checked_ips = checked.first().map(|c| c.ips.clone()).unwrap_or_default();
        (
            unpinned,
            TargetResult {
                checked_ips,
                ..Default::default()
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn decide_target(
        &self,
        ctx: &InterceptContext,
        scope: &TargetScope,
        ref_: TargetScopeRef,
        tool_name: &str,
        input: &[u8],
        redirect_from: &str,
        rules: &[AssetInterceptRule],
        ex: &Exemptions,
        grants: &[ScopeEgress],
        grants_digest: &str,
        name_only: bool,
        fresh: bool,
        preresolved: &Option<PreresolvedTarget>,
        pins_cache: &mut Option<Vec<TargetPin>>,
        ct: &mut CheckedTarget,
        slot: &mut Option<TargetRequest>,
        uses: &mut Vec<(String, String, String, CheckedTarget, Option<TargetPin>)>,
    ) -> Option<TargetResult> {
        let key = target_key(&ct.target.host, ct.target.port);
        if ex.derived.contains(&key) {
            ct.cover = COVER_DERIVED.to_string();
            uses.push((
                "exempt".to_string(),
                ex.digest.clone(),
                key,
                ct.clone(),
                None,
            ));
            return None;
        }
        if ex.stored.contains(&key) {
            if exemption_holds(ct) {
                ct.cover = COVER_STORED.to_string();
                uses.push((
                    "exempt".to_string(),
                    ex.digest.clone(),
                    key,
                    ct.clone(),
                    None,
                ));
                return None;
            }
            ct.exempt_void = true;
        }
        if ct.unresolved {
            *slot = Some(TargetRequest {
                host: ct.target.host.clone(),
                port: ct.target.port,
                kind: ct.target.kind.clone(),
                reason: "no_pin".to_string(),
                name_only,
                ..Default::default()
            });
            return None;
        }
        if ct.err.is_some() {
            let reason = self.resolve_failure_reason(ref_, ct, pins_cache).await;
            let (_, res) = self
                .target_block(
                    ctx,
                    scope,
                    ref_,
                    tool_name,
                    input,
                    redirect_from,
                    TARGET_RESOLVE_FAILED,
                    "resolve_failed",
                    ct,
                    &reason,
                )
                .await;
            return Some(res);
        }
        if scope_grant_cover(grants, ct) {
            ct.cover = if name_only {
                COVER_NAME_ONLY.to_string()
            } else {
                COVER_SCOPE.to_string()
            };
            uses.push((
                "scope_grant".to_string(),
                grants_digest.to_string(),
                key,
                ct.clone(),
                None,
            ));
            return None;
        }

        if pins_cache.is_none() {
            match self.targets.scope_pins(ref_).await {
                Ok(p) => *pins_cache = Some(p),
                Err(e) => {
                    let (_, res) = self
                        .target_block(
                            ctx,
                            scope,
                            ref_,
                            tool_name,
                            input,
                            redirect_from,
                            TARGET_GATE_UNAVAILABLE,
                            "gate_unavailable",
                            ct,
                            &format!("the pins could not be read: {}", e),
                        )
                        .await;
                    return Some(res);
                }
            }
        }

        let mut matching_pins: Vec<TargetPin> = pins_for(
            pins_cache.as_ref().unwrap(),
            &ct.target.host,
            ct.target.port,
        )
        .into_iter()
        .cloned()
        .collect();

        let mut pin = covering_pin(&matching_pins, &ct.ips, name_only).cloned();
        if pin.is_none() && ct.target.kind == TARGET_DOMAIN && !fresh {
            self.resolve_target(ctx, ct, true, preresolved).await;
            if ct.err.is_some() {
                let reason = self.resolve_failure_reason(ref_, ct, pins_cache).await;
                let (_, res) = self
                    .target_block(
                        ctx,
                        scope,
                        ref_,
                        tool_name,
                        input,
                        redirect_from,
                        TARGET_RESOLVE_FAILED,
                        "resolve_failed",
                        ct,
                        &reason,
                    )
                    .await;
                return Some(res);
            }
            if let Some(rule) = block_rule(rules, ct) {
                let reason = format!("{} is blocked by an asset rule. {}", ct.target, rule.reason());
                let (_, res) = self
                    .target_block(
                        ctx,
                        scope,
                        ref_,
                        tool_name,
                        input,
                        redirect_from,
                        TARGET_RULE_BLOCKED,
                        "rule_blocked",
                        ct,
                        &reason,
                    )
                    .await;
                return Some(res);
            }
            matching_pins = pins_for(
                pins_cache.as_ref().unwrap(),
                &ct.target.host,
                ct.target.port,
            )
            .into_iter()
            .cloned()
            .collect();
            pin = covering_pin(&matching_pins, &ct.ips, name_only).cloned();
        }

        if let Some(p) = pin {
            ct.cover = if name_only {
                COVER_NAME_ONLY.to_string()
            } else {
                COVER_PIN.to_string()
            };
            uses.push(("pin".to_string(), String::new(), key, ct.clone(), Some(p)));
            return None;
        }

        let mut req = TargetRequest {
            host: ct.target.host.clone(),
            port: ct.target.port,
            kind: ct.target.kind.clone(),
            resolved_ips: ct.ips.clone(),
            resolver: ct.resolver.clone(),
            resolved_at: ct.resolved_at,
            reason: "no_pin".to_string(),
            exempt_void: ct.exempt_void,
            name_only,
            pin: None,
        };
        if let Some(first_pin) = matching_pins.into_iter().next() {
            req.port = first_pin.port;
            req.reason = "new_ip".to_string();
            req.pin = Some(first_pin);
        }
        *slot = Some(req);
        None
    }

    async fn resolve_target(
        &self,
        ctx: &InterceptContext,
        ct: &mut CheckedTarget,
        fresh: bool,
        preresolved: &Option<PreresolvedTarget>,
    ) {
        if let Some(p) = preresolved {
            if p.host == ct.target.host && p.port == ct.target.port {
                ct.ips = p.ips.clone();
                ct.resolver = "sandbox-policy".to_string();
                ct.resolved_at = Utc::now();
                ct.err = None;
                return;
            }
        }
        ct.resolver = self.resolve.name().to_string();
        match self.resolve.lookup(ctx, &ct.target.host, fresh).await {
            Ok(ans) => {
                ct.ips = ans.ips;
                ct.resolved_at = ans.at;
                ct.err = None;
            }
            Err(e) => {
                ct.ips = Vec::new();
                ct.resolved_at = Utc::now();
                ct.err = Some(e);
            }
        }
    }

    async fn resolve_failure_reason(
        &self,
        ref_: TargetScopeRef,
        ct: &CheckedTarget,
        pins_cache: &mut Option<Vec<TargetPin>>,
    ) -> String {
        let mut reason = format!(
            "the platform could not resolve {} ({})",
            ct.target.host,
            ct.err.as_deref().unwrap_or("unknown error")
        );
        if pins_cache.is_none() {
            if let Ok(p) = self.targets.scope_pins(ref_).await {
                *pins_cache = Some(p);
            }
        }
        if let Some(pins) = pins_cache {
            let matching = pins_for(pins, &ct.target.host, ct.target.port);
            if let Some(p) = matching.first() {
                reason.push_str(&format!(
                    ", so it cannot compare the address with the approved pin (v{}: {})",
                    p.version,
                    p.pinned_ips.join(", ")
                ));
            }
        }
        reason
    }

    #[allow(clippy::too_many_arguments)]
    async fn too_many_targets(
        &self,
        ctx: &InterceptContext,
        _scope: &TargetScope,
        ref_: TargetScopeRef,
        tool_name: &str,
        input: &[u8],
        redirect_from: &str,
        unpinned: Vec<TargetRequest>,
    ) -> (Vec<TargetRequest>, TargetResult) {
        let names: Vec<String> = unpinned.iter().map(target_name).collect();
        let audit_targets: Vec<InterceptTarget> = unpinned
            .iter()
            .map(|r| InterceptTarget {
                host: r.host.clone(),
                port: r.port,
                kind: r.kind.clone(),
                resolved_ips: r.resolved_ips.clone(),
                resolver: r.resolver.clone(),
                resolved_at: r.resolved_at,
                reason: r.reason.clone(),
                outcome: "too_many".to_string(),
                ..Default::default()
            })
            .collect();
        let reason = format!(
            "this call names {} targets that are not approved ({}); at most {} are requested per call",
            unpinned.len(),
            names.join(", "),
            MAX_UNPINNED_TARGETS
        );
        self.log_target_gate(
            ctx,
            ref_,
            tool_name,
            input,
            redirect_from,
            "denied",
            &format!("{}: {}", TARGET_TOO_MANY, reason),
            "",
            audit_targets,
        )
        .await;
        (
            Vec::new(),
            TargetResult {
                code: TARGET_TOO_MANY.to_string(),
                host: unpinned[0].host.clone(),
                port: unpinned[0].port,
                reason,
                ..Default::default()
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn target_block(
        &self,
        ctx: &InterceptContext,
        _scope: &TargetScope,
        ref_: TargetScopeRef,
        tool_name: &str,
        input: &[u8],
        redirect_from: &str,
        code: &str,
        outcome: &str,
        ct: &CheckedTarget,
        reason: &str,
    ) -> (Vec<TargetRequest>, TargetResult) {
        self.log_target_gate(
            ctx,
            ref_,
            tool_name,
            input,
            redirect_from,
            "denied",
            &format!("{}: {}", code, reason),
            "",
            vec![ct.audit(outcome)],
        )
        .await;
        (
            Vec::new(),
            TargetResult {
                code: code.to_string(),
                host: ct.target.host.clone(),
                port: ct.target.port,
                reason: reason.to_string(),
                ..Default::default()
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn log_target_gate(
        &self,
        ctx: &InterceptContext,
        ref_: TargetScopeRef,
        tool_name: &str,
        input: &[u8],
        redirect_from: &str,
        status: &str,
        reason: &str,
        config_digest: &str,
        mut targets: Vec<InterceptTarget>,
    ) {
        let action = if status == "allowed" { "allow" } else { "deny" };
        let dec = crate::intercept::Decision {
            action: action.to_string(),
            message: reason.to_string(),
            config_digest: config_digest.to_string(),
            ..Default::default()
        };
        let mut audit = audit_for(ctx, &dec, input, status);
        if status == "allowed" {
            audit.execution_status = "unknown".to_string();
        }
        for t in &mut targets {
            t.redirect_from = redirect_from.to_string();
        }
        audit.targets = targets;
        let (_, agent_name) = ctx.task_info();
        let _ = self
            .targets
            .log_decision(TargetDecision {
                scope: ref_,
                agent_name: agent_name.to_string(),
                tool_name: tool_name.to_string(),
                tool_input: input.to_vec(),
                status: status.to_string(),
                reason: reason.to_string(),
                audit,
            })
            .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn log_exempt_used(
        &self,
        ctx: &InterceptContext,
        scope: &TargetScope,
        ref_: TargetScopeRef,
        tool_name: &str,
        input: &[u8],
        redirect_from: &str,
        ct: &CheckedTarget,
        digest: &str,
    ) {
        let key = format!(
            "exempt|{}|{}|{}",
            scope_name(scope),
            target_key(&ct.target.host, ct.target.port),
            digest
        );
        if !self.mark_first_use(&key) {
            return;
        }
        let reason = format!(
            "Target {} is exempt from target approval for {}.",
            ct.target,
            scope_name(scope)
        );
        self.log_target_gate(
            ctx,
            ref_,
            tool_name,
            input,
            redirect_from,
            "allowed",
            &reason,
            digest,
            vec![ct.audit("exempt")],
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn log_scope_grant_used(
        &self,
        ctx: &InterceptContext,
        scope: &TargetScope,
        ref_: TargetScopeRef,
        tool_name: &str,
        input: &[u8],
        redirect_from: &str,
        ct: &CheckedTarget,
        digest: &str,
    ) {
        let key = format!(
            "scope|{}|{}|{}",
            scope_name(scope),
            target_key(&ct.target.host, ct.target.port),
            digest
        );
        if !self.mark_first_use(&key) {
            return;
        }
        let reason = format!(
            "Target {} is covered by an operator-approved egress grant for {}.",
            ct.target,
            scope_name(scope)
        );
        self.log_target_gate(
            ctx,
            ref_,
            tool_name,
            input,
            redirect_from,
            "allowed",
            &reason,
            digest,
            vec![ct.audit("scope_grant")],
        )
        .await;
    }

    #[allow(clippy::too_many_arguments)]
    async fn log_pin_used(
        &self,
        ctx: &InterceptContext,
        scope: &TargetScope,
        ref_: TargetScopeRef,
        tool_name: &str,
        input: &[u8],
        redirect_from: &str,
        ct: &CheckedTarget,
        pin: &TargetPin,
        name_only: bool,
    ) {
        let key = format!("pin|{}", pin.id);
        if !self.mark_first_use(&key) {
            return;
        }
        let mut t = ct.audit("pin_match");
        t.pin_id = pin.id;
        t.pin_version = pin.version;
        t.pinned_ips = pin.pinned_ips.clone();
        t.name_only_effective = name_only;
        let reason = format!(
            "Target {} is covered by pin v{} of {}.",
            ct.target,
            pin.version,
            scope_name(scope)
        );
        self.log_target_gate(
            ctx,
            ref_,
            tool_name,
            input,
            redirect_from,
            "allowed",
            &reason,
            "",
            vec![t],
        )
        .await;
    }
}

pub(crate) fn scope_name(scope: &TargetScope) -> String {
    if !scope.task_id.is_empty() {
        format!("task {}", scope.task_id)
    } else {
        format!("conversation {}", scope.conversation_id)
    }
}

pub(crate) fn scope_wait_bound(scope: &TargetScope) -> Duration {
    if scope.wait_bound.is_zero() {
        Duration::from_secs(300)
    } else {
        scope.wait_bound
    }
}

fn collect_requests(slots: &[Option<TargetRequest>]) -> Vec<TargetRequest> {
    let mut out = Vec::new();
    for slot in slots.iter().flatten() {
        if !has_request(&out, slot) {
            out.push(slot.clone());
        }
    }
    out
}

fn has_request(list: &[TargetRequest], r: &TargetRequest) -> bool {
    list.iter().any(|x| x.host == r.host && x.port == r.port)
}

fn covering_pin<'a>(pins: &'a [TargetPin], resolved: &[String], name_only: bool) -> Option<&'a TargetPin> {
    pins.iter()
        .find(|p| name_only || subset(resolved, &p.pinned_ips))
}

fn exemption_holds(ct: &CheckedTarget) -> bool {
    if ct.target.kind == TARGET_IP {
        return validate_exemption_host(&ct.target.host).is_ok();
    }
    if ct.target.kind != TARGET_DOMAIN || ct.err.is_some() || ct.ips.is_empty() {
        return false;
    }
    !ct.ips.iter().any(|ip| voids_exemption(ip))
}

pub(crate) fn block_rule<'a>(
    rules: &'a [AssetInterceptRule],
    ct: &CheckedTarget,
) -> Option<&'a AssetInterceptRule> {
    let mut domains = Vec::new();
    let mut ips = ct.ips.clone();
    match ct.target.kind.as_str() {
        TARGET_DOMAIN => domains.push(ct.target.host.clone()),
        TARGET_CIDR => {
            if let Ok(net) = ct.target.host.parse::<IpNet>() {
                ips = vec![ct.target.host.clone(), net.addr().to_string()];
            }
        }
        _ => {}
    }
    match_asset_intercept_rules(rules, &domains, &ips, &[]).map(|(r, _)| r)
}

fn scope_grant_cover(grants: &[ScopeEgress], ct: &CheckedTarget) -> bool {
    if grants.is_empty() {
        return false;
    }
    let unmap = |ip: IpAddr| -> IpAddr {
        match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        }
    };
    let in_cidr = |v: &str, addr: IpAddr| -> bool {
        if let Ok(net) = v.parse::<IpNet>() {
            return net.contains(&addr);
        }
        if let Ok(a) = v.parse::<IpAddr>() {
            return unmap(a) == addr;
        }
        false
    };

    match ct.target.kind.as_str() {
        TARGET_DOMAIN => {
            let h = ct.target.host.trim_end_matches('.').to_ascii_lowercase();
            if h.is_empty() {
                return false;
            }
            let dot_h = format!(".{}", h);
            let _ = dot_h;
            grants.iter().any(|g| {
                g.kind == "domain" && (h == g.value || h.ends_with(&format!(".{}", g.value)))
            })
        }
        TARGET_CIDR => {
            let Ok(pfx) = ct.target.host.parse::<IpNet>() else {
                return false;
            };
            let pfx = pfx.trunc();
            for g in grants {
                if g.kind != "cidr" {
                    continue;
                }
                let gp = if let Ok(net) = g.value.parse::<IpNet>() {
                    net.trunc()
                } else if let Ok(a) = g.value.parse::<IpAddr>() {
                    IpNet::from(a)
                } else {
                    continue;
                };
                if gp.prefix_len() <= pfx.prefix_len() && gp.contains(&unmap(pfx.addr())) {
                    return true;
                }
            }
            false
        }
        _ => {
            let h = ct.target.host.trim_matches(|c| c == '[' || c == ']');
            let Ok(addr) = h.parse::<IpAddr>() else {
                return false;
            };
            let addr = unmap(addr);
            grants.iter().any(|g| g.kind == "cidr" && in_cidr(&g.value, addr))
        }
    }
}

fn canonical_grant_digest(grants: &[ScopeEgress]) -> String {
    let mut lines: Vec<String> = grants
        .iter()
        .map(|g| format!("{}|{}", g.kind, g.value.to_ascii_lowercase()))
        .collect();
    lines.sort();
    digest_input(lines.join("\n").as_bytes())
}
