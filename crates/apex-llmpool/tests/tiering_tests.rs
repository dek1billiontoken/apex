use apex_llmpool::{
    CostLedger, CostStatus, EscalationReason, Member, ModelPricing, ModelTier, Pool,
    RoleRouteContext, TierPolicy, TieredRouter,
};
use apex_support::llm::{
    CompletionRequest, Context, LlmError, Message, Provider, StreamResult, Usage,
};
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Arc;

struct DummyProv;

#[async_trait]
impl Provider for DummyProv {
    async fn stream(&self, _ctx: &Context, _req: CompletionRequest) -> StreamResult {
        Box::pin(futures::stream::empty())
    }
    async fn complete(
        &self,
        _ctx: &Context,
        _req: CompletionRequest,
    ) -> Result<(Message, String, Usage), LlmError> {
        Err(LlmError::Other("dummy".into()))
    }
}

fn make_member(id: i64, name: &str, window_tokens: usize) -> Arc<Member> {
    Arc::new(Member {
        id,
        name: name.to_string(),
        model: name.to_string(),
        format: "openai".to_string(),
        priority: 0,
        active: true,
        rank: id as i32,
        window_tokens,
        prov: Arc::new(DummyProv),
    })
}

fn empty_req() -> CompletionRequest {
    CompletionRequest {
        model: "default".to_string(),
        max_tokens: 256,
        ..Default::default()
    }
}

#[test]
fn role_default_routing_planner_frontier_worker_recon_local() {
    let policy = TierPolicy::default();
    let pool = Pool::new(
        vec![
            make_member(1, "local-ollama", 8192),
            make_member(2, "fast-mini", 128_000),
            make_member(3, "frontier-opus", 200_000),
        ],
        None,
    )
    .unwrap();

    let tiers = HashMap::from([
        (1, ModelTier::Local),
        (2, ModelTier::Fast),
        (3, ModelTier::Frontier),
    ]);
    let router = TieredRouter::new(policy, tiers);

    let (ordered, tier, reason) = router.order_for_role(
        &pool,
        &empty_req(),
        &RoleRouteContext {
            role: "planner".to_string(),
            ..Default::default()
        },
    );
    assert_eq!(tier, ModelTier::Frontier);
    assert_eq!(reason, EscalationReason::None);
    assert_eq!(ordered[0].id, 3);

    let (ordered, tier, reason) = router.order_for_role(
        &pool,
        &empty_req(),
        &RoleRouteContext {
            role: "worker".to_string(),
            intent_phase: "recon".to_string(),
            ..Default::default()
        },
    );
    assert_eq!(tier, ModelTier::Local);
    assert_eq!(reason, EscalationReason::None);
    assert_eq!(ordered[0].id, 1);
}

#[test]
fn escalation_on_stall_and_parse_errors() {
    let policy = TierPolicy::default();
    let (tier, reason) = apex_llmpool::select_tier(
        &policy,
        &RoleRouteContext {
            role: "worker".to_string(),
            intent_phase: "recon".to_string(),
            stall_count: 1,
            ..Default::default()
        },
    );
    assert_eq!(tier, ModelTier::Fast);
    assert_eq!(reason, EscalationReason::StallLimit { count: 1 });

    let (tier, reason) = apex_llmpool::select_tier(
        &policy,
        &RoleRouteContext {
            role: "worker".to_string(),
            intent_phase: "recon".to_string(),
            parse_error_count: 2,
            ..Default::default()
        },
    );
    assert_eq!(tier, ModelTier::Fast);
    assert_eq!(reason, EscalationReason::MalformedToolCall { count: 2 });
}

#[test]
fn cost_downgrade_caps_frontier_at_fast() {
    let policy = TierPolicy::default();
    let (tier, reason) = apex_llmpool::select_tier(
        &policy,
        &RoleRouteContext {
            role: "planner".to_string(),
            remaining_budget_pct: Some(10),
            ..Default::default()
        },
    );
    assert_eq!(tier, ModelTier::Fast);
    assert_eq!(reason, EscalationReason::CostDowngrade { remaining_pct: 10 });
}

#[test]
fn window_overflow_skips_local_and_escalates() {
    let policy = TierPolicy::default();
    let pool = Pool::new(
        vec![
            make_member(1, "local-small", 512),
            make_member(2, "fast-large", 128_000),
        ],
        None,
    )
    .unwrap();
    let tiers = HashMap::from([(1, ModelTier::Local), (2, ModelTier::Fast)]);
    let router = TieredRouter::new(policy, tiers);

    let mut req = empty_req();
    req.system = vec!["x".repeat(5000)];

    let (ordered, _tier, reason) = router.order_for_role(
        &pool,
        &req,
        &RoleRouteContext {
            role: "worker".to_string(),
            intent_phase: "recon".to_string(),
            ..Default::default()
        },
    );
    assert_eq!(ordered[0].id, 2);
    assert!(matches!(reason, EscalationReason::ContextWindowOverflow { .. }));
}

#[test]
fn cost_ledger_microusd_precision_and_caps() {
    let ledger = CostLedger::new(100_000, 40_000); // $0.10 task, $0.04 intent
    let pricing = ModelPricing {
        input_per_1m_usd: 3.0,
        output_per_1m_usd: 15.0,
        cache_read_per_1m_usd: 0.3,
        cache_write_per_1m_usd: 3.75,
    };
    let usage = Usage {
        input_tokens: 10_000,  // 30_000 microusd
        output_tokens: 1_000,  // 15_000 microusd
        cache_read_input_tokens: 0,
        cache_creation_input_tokens: 0,
    };
    let (delta, status) = ledger.record("intent-1", &pricing, &usage);
    assert_eq!(delta, 45_000);
    assert_eq!(
        status,
        CostStatus::IntentCapExceeded {
            spent: 45_000,
            cap: 40_000
        }
    );
    assert_eq!(ledger.remaining_task_budget_pct(), Some(55));

    let (_d2, status2) = ledger.record("intent-2", &pricing, &usage);
    assert_eq!(status2, CostStatus::IntentCapExceeded { spent: 45_000, cap: 40_000 });
    let (_d3, status3) = ledger.record("intent-3", &pricing, &usage);
    assert!(matches!(status3, CostStatus::TaskCapExceeded { .. }));
}

#[test]
fn cost_ledger_tier_telemetry_and_alert_thresholds() {
    let ledger = CostLedger::new(1_000_000, 500_000); // $1.00 task, $0.50 intent
    assert_eq!(ledger.alert_level(), apex_llmpool::BudgetAlertLevel::Normal);

    let fast_pricing = ModelPricing {
        input_per_1m_usd: 1.0,
        output_per_1m_usd: 2.0,
        cache_read_per_1m_usd: 0.0,
        cache_write_per_1m_usd: 0.0,
    };
    let frontier_pricing = ModelPricing {
        input_per_1m_usd: 10.0,
        output_per_1m_usd: 30.0,
        cache_read_per_1m_usd: 0.0,
        cache_write_per_1m_usd: 0.0,
    };

    // 100k input @ $1/1M = $0.10 = 100_000 microusd
    let (delta1, status1) = ledger.record_for_tier(
        "intent-1",
        ModelTier::Fast.as_str(),
        &fast_pricing,
        &Usage {
            input_tokens: 100_000,
            output_tokens: 0,
            cache_read_input_tokens: 0,
            cache_creation_input_tokens: 0,
        },
    );
    assert_eq!(delta1, 100_000);
    assert_eq!(status1, CostStatus::Ok);
    assert_eq!(ledger.alert_level(), apex_llmpool::BudgetAlertLevel::Normal);

    // 70k input @ $10/1M = $0.70 = 700_000 microusd -> total 800_000 (80% warning)
    let (_delta2, status2) = ledger.record_for_tier(
        "intent-2",
        ModelTier::Frontier.as_str(),
        &frontier_pricing,
        &Usage {
            input_tokens: 70_000,
            output_tokens: 0,
            cache_read_input_tokens: 0,
            cache_creation_input_tokens: 0,
        },
    );
    assert!(matches!(status2, CostStatus::IntentCapExceeded { .. }));
    assert_eq!(ledger.alert_level(), apex_llmpool::BudgetAlertLevel::Warning80);

    let snap = ledger.snapshot();
    assert_eq!(snap.total_calls, 2);
    assert_eq!(snap.task_spent_microusd, 800_000);
    assert_eq!(snap.remaining_task_pct, Some(20));
    assert_eq!(snap.tier_spent_microusd.get("fast"), Some(&100_000));
    assert_eq!(snap.tier_spent_microusd.get("frontier"), Some(&700_000));
    assert_eq!(snap.tier_calls.get("frontier"), Some(&1));
    assert_eq!(apex_llmpool::format_microusd(1_250_000), "$1.2500");
    assert_eq!(apex_llmpool::format_microusd(-50_000), "-$0.0500");
}
