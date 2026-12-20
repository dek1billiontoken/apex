//! Role-aware model tiering and automatic escalation for `apex-llmpool`.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use crate::pool::{estimate_tokens, Member, Pool};
use apex_support::llm::CompletionRequest;

/// Ordered model capability/cost tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTier {
    Local = 0,
    Fast = 1,
    Balanced = 2,
    Frontier = 3,
}

impl ModelTier {
    /// Steps up one capability tier, saturating at `Frontier`.
    pub fn escalate(self) -> Self {
        match self {
            Self::Local => Self::Fast,
            Self::Fast => Self::Balanced,
            Self::Balanced | Self::Frontier => Self::Frontier,
        }
    }

    /// Steps down one tier, saturating at `Local`.
    pub fn downgrade(self) -> Self {
        match self {
            Self::Frontier => Self::Balanced,
            Self::Balanced => Self::Fast,
            Self::Fast | Self::Local => Self::Local,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Fast => "fast",
            Self::Balanced => "balanced",
            Self::Frontier => "frontier",
        }
    }
}

/// Routing and escalation policy for multi-agent roles.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TierPolicy {
    /// Default tier per role (`"planner"`, `"main"`, `"reporter"`, `"worker"`, `"worker_recon"`).
    pub role_defaults: BTreeMap<String, ModelTier>,
    /// Escalate one tier after this many mentor stalls in the same intent (0 disables).
    pub escalate_on_stalls: u32,
    /// Escalate one tier after this many malformed/unparseable tool calls (0 disables).
    pub escalate_on_parse_errors: u32,
    /// If remaining task budget percentage is `<= downgrade_threshold_pct`, cap tier at `Fast`.
    pub downgrade_threshold_pct: u8,
    /// Optional task cost cap in micro-USD (`0` = unlimited).
    pub max_task_cost_microusd: i64,
    /// Optional intent cost cap in micro-USD (`0` = unlimited).
    pub max_intent_cost_microusd: i64,
    /// Require fallback tool-call parsing to validate against the request's tool allowlist.
    pub strict_tool_allowlist: bool,
}

impl Default for TierPolicy {
    fn default() -> Self {
        let mut role_defaults = BTreeMap::new();
        role_defaults.insert("planner".to_string(), ModelTier::Frontier);
        role_defaults.insert("main".to_string(), ModelTier::Frontier);
        role_defaults.insert("reporter".to_string(), ModelTier::Frontier);
        role_defaults.insert("worker_recon".to_string(), ModelTier::Local);
        role_defaults.insert("worker".to_string(), ModelTier::Fast);
        Self {
            role_defaults,
            escalate_on_stalls: 1,
            escalate_on_parse_errors: 2,
            downgrade_threshold_pct: 15,
            max_task_cost_microusd: 0,
            max_intent_cost_microusd: 0,
            strict_tool_allowlist: true,
        }
    }
}

/// Per-turn routing context passed by the agent loop.
#[derive(Debug, Clone, Default)]
pub struct RoleRouteContext {
    pub role: String,
    pub intent_phase: String,
    pub stall_count: u32,
    pub parse_error_count: u32,
    pub remaining_budget_pct: Option<u8>,
    pub min_tier_floor: Option<ModelTier>,
}

/// Reason a turn deviated from the role's default tier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum EscalationReason {
    None,
    StallLimit { count: u32 },
    MalformedToolCall { count: u32 },
    ContextWindowOverflow { estimated: usize, member_window: usize },
    CostDowngrade { remaining_pct: u8 },
}

/// Selects the target `ModelTier` and reason for a given `RoleRouteContext`.
pub fn select_tier(policy: &TierPolicy, ctx: &RoleRouteContext) -> (ModelTier, EscalationReason) {
    let composite_key = if !ctx.intent_phase.is_empty() {
        format!("{}_{}", ctx.role, ctx.intent_phase)
    } else {
        ctx.role.clone()
    };

    let mut tier = policy
        .role_defaults
        .get(&composite_key)
        .or_else(|| policy.role_defaults.get(&ctx.role))
        .copied()
        .unwrap_or(ModelTier::Balanced);

    let mut reason = EscalationReason::None;

    if policy.escalate_on_stalls > 0 && ctx.stall_count >= policy.escalate_on_stalls {
        let steps = ctx.stall_count / policy.escalate_on_stalls;
        for _ in 0..steps {
            tier = tier.escalate();
        }
        reason = EscalationReason::StallLimit {
            count: ctx.stall_count,
        };
    } else if policy.escalate_on_parse_errors > 0
        && ctx.parse_error_count >= policy.escalate_on_parse_errors
    {
        let steps = ctx.parse_error_count / policy.escalate_on_parse_errors;
        for _ in 0..steps {
            tier = tier.escalate();
        }
        reason = EscalationReason::MalformedToolCall {
            count: ctx.parse_error_count,
        };
    }

    if let Some(floor) = ctx.min_tier_floor {
        if tier < floor {
            tier = floor;
        }
    }

    if let Some(rem) = ctx.remaining_budget_pct {
        if policy.downgrade_threshold_pct > 0
            && rem <= policy.downgrade_threshold_pct
            && tier > ModelTier::Fast
        {
            tier = ModelTier::Fast;
            reason = EscalationReason::CostDowngrade { remaining_pct: rem };
        }
    }

    (tier, reason)
}

/// Sidecar tier metadata keyed by `Member::id` so existing `Member` literals remain intact.
#[derive(Debug, Clone)]
pub struct TieredRouter {
    policy: TierPolicy,
    member_tiers: HashMap<i64, ModelTier>,
}

impl TieredRouter {
    pub fn new(policy: TierPolicy, member_tiers: HashMap<i64, ModelTier>) -> Self {
        Self {
            policy,
            member_tiers,
        }
    }

    pub fn policy(&self) -> &TierPolicy {
        &self.policy
    }

    pub fn tier_of(&self, member_id: i64) -> ModelTier {
        self.member_tiers
            .get(&member_id)
            .copied()
            .unwrap_or(ModelTier::Balanced)
    }

    /// Orders healthy pool members for the requested role, preferring the target tier
    /// and falling back upward (higher capability) before downward (lower capability).
    pub fn order_for_role(
        &self,
        pool: &Pool,
        req: &CompletionRequest,
        ctx: &RoleRouteContext,
    ) -> (Vec<Arc<Member>>, ModelTier, EscalationReason) {
        let (target_tier, mut reason) = select_tier(&self.policy, ctx);
        let est = estimate_tokens(req);
        let base_order = pool.order(req);

        let mut exact = Vec::new();
        let mut higher = Vec::new();
        let mut lower = Vec::new();

        for m in base_order {
            let mt = self.tier_of(m.id);
            if mt == target_tier {
                exact.push(m);
            } else if mt > target_tier {
                higher.push((mt, m));
            } else {
                lower.push((mt, m));
            }
        }

        // Check if target-tier members were filtered out solely due to context window overflow.
        if exact.is_empty() {
            if let Some(overflowed) = pool.members().iter().find(|m| {
                self.tier_of(m.id) == target_tier && m.window_tokens > 0 && est > m.window_tokens
            }) {
                reason = EscalationReason::ContextWindowOverflow {
                    estimated: est,
                    member_window: overflowed.window_tokens,
                };
            }
        }

        // Prefer closest higher tier first, then closest lower tier.
        higher.sort_by_key(|(t, _)| *t);
        lower.sort_by_key(|(t, _)| std::cmp::Reverse(*t));

        let mut ordered = exact;
        ordered.extend(higher.into_iter().map(|(_, m)| m));
        ordered.extend(lower.into_iter().map(|(_, m)| m));

        (ordered, target_tier, reason)
    }
}
