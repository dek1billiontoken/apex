//! Integer micro-USD cost estimation and budget tracking for `apex-llmpool`.

use apex_support::llm::Usage;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Pricing in USD per 1,000,000 tokens.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct ModelPricing {
    pub input_per_1m_usd: f64,
    pub output_per_1m_usd: f64,
    pub cache_read_per_1m_usd: f64,
    pub cache_write_per_1m_usd: f64,
}

impl ModelPricing {
    pub const fn free() -> Self {
        Self {
            input_per_1m_usd: 0.0,
            output_per_1m_usd: 0.0,
            cache_read_per_1m_usd: 0.0,
            cache_write_per_1m_usd: 0.0,
        }
    }

    /// Computes cost in integer micro-USD (`1 USD = 1_000_000 microusd`) to avoid float drift.
    pub fn estimate_microusd(&self, usage: &Usage) -> i64 {
        let in_cost = (usage.input_tokens.max(0) as f64) * self.input_per_1m_usd;
        let out_cost = (usage.output_tokens.max(0) as f64) * self.output_per_1m_usd;
        let cr_cost = (usage.cache_read_input_tokens.max(0) as f64) * self.cache_read_per_1m_usd;
        let cw_cost = (usage.cache_creation_input_tokens.max(0) as f64) * self.cache_write_per_1m_usd;
        // Since pricing is per 1_000_000 tokens, multiplying by tokens directly yields micro-USD.
        let total = in_cost + out_cost + cr_cost + cw_cost;
        if !total.is_finite() || total <= 0.0 {
            0
        } else {
            total.round() as i64
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CostStatus {
    Ok,
    IntentCapExceeded { spent: i64, cap: i64 },
    TaskCapExceeded { spent: i64, cap: i64 },
}

#[derive(Debug, Default)]
struct LedgerInner {
    task_spent_microusd: i64,
    intent_spent_microusd: HashMap<String, i64>,
}

/// Thread-safe micro-USD cost tracker enforcing optional task and intent caps.
#[derive(Debug)]
pub struct CostLedger {
    max_task_microusd: i64,
    max_intent_microusd: i64,
    inner: Mutex<LedgerInner>,
}

impl CostLedger {
    pub fn new(max_task_microusd: i64, max_intent_microusd: i64) -> Self {
        Self {
            max_task_microusd: max_task_microusd.max(0),
            max_intent_microusd: max_intent_microusd.max(0),
            inner: Mutex::new(LedgerInner::default()),
        }
    }

    pub fn record(&self, intent_id: &str, pricing: &ModelPricing, usage: &Usage) -> (i64, CostStatus) {
        let delta = pricing.estimate_microusd(usage);
        let mut inner = self.inner.lock();
        inner.task_spent_microusd = inner.task_spent_microusd.saturating_add(delta);
        let intent_total = inner
            .intent_spent_microusd
            .entry(intent_id.to_string())
            .and_modify(|v| *v = v.saturating_add(delta))
            .or_insert(delta);
        let intent_spent = *intent_total;
        let task_spent = inner.task_spent_microusd;

        let status = if self.max_task_microusd > 0 && task_spent >= self.max_task_microusd {
            CostStatus::TaskCapExceeded {
                spent: task_spent,
                cap: self.max_task_microusd,
            }
        } else if self.max_intent_microusd > 0 && intent_spent >= self.max_intent_microusd {
            CostStatus::IntentCapExceeded {
                spent: intent_spent,
                cap: self.max_intent_microusd,
            }
        } else {
            CostStatus::Ok
        };
        (delta, status)
    }

    pub fn task_spent_microusd(&self) -> i64 {
        self.inner.lock().task_spent_microusd
    }

    pub fn intent_spent_microusd(&self, intent_id: &str) -> i64 {
        self.inner
            .lock()
            .intent_spent_microusd
            .get(intent_id)
            .copied()
            .unwrap_or(0)
    }

    /// Remaining task budget as integer percentage `0..=100`, or `None` when unlimited.
    pub fn remaining_task_budget_pct(&self) -> Option<u8> {
        if self.max_task_microusd <= 0 {
            return None;
        }
        let spent = self.task_spent_microusd();
        let rem = self.max_task_microusd.saturating_sub(spent);
        let pct = ((rem as u128) * 100 / (self.max_task_microusd as u128)).min(100);
        Some(pct as u8)
    }
}
