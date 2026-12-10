use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::db::DB;
use crate::error::Result;

pub const SETTING_LLM_RETRY_POLICY: &str = "llm_retry_policy";
pub const MAX_RETRY_ATTEMPTS: i32 = 20;
pub const MAX_RETRY_INTERVAL_MS: i32 = 3_600_000;

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetryRule {
    #[serde(default)]
    pub attempts: i32,
    #[serde(default)]
    pub interval_ms: i32,
}

impl RetryRule {
    pub fn interval(&self) -> Duration {
        if self.interval_ms <= 0 {
            Duration::ZERO
        } else {
            Duration::from_millis(self.interval_ms as u64)
        }
    }

    pub fn or(mut self, fallback: RetryRule) -> RetryRule {
        if self.attempts == 0 {
            self.attempts = fallback.attempts;
        }
        if self.interval_ms == 0 {
            self.interval_ms = fallback.interval_ms;
        }
        self
    }

    pub fn clamped(mut self) -> RetryRule {
        if self.attempts < -1 {
            self.attempts = -1;
        }
        if self.attempts > MAX_RETRY_ATTEMPTS {
            self.attempts = MAX_RETRY_ATTEMPTS;
        }
        if self.interval_ms < 0 {
            self.interval_ms = 0;
        }
        if self.interval_ms > MAX_RETRY_INTERVAL_MS {
            self.interval_ms = MAX_RETRY_INTERVAL_MS;
        }
        self
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct RetryOverride {
    #[serde(default)]
    pub connect: RetryRule,
    #[serde(default)]
    pub empty: RetryRule,
    #[serde(default)]
    pub stream: RetryRule,
}

impl RetryOverride {
    pub fn clamped(mut self) -> RetryOverride {
        self.connect = self.connect.clamped();
        self.empty = self.empty.clamped();
        self.stream = self.stream.clamped();
        self
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LLMRetryPolicy {
    #[serde(default)]
    pub connect: RetryRule,
    #[serde(default)]
    pub empty: RetryRule,
    #[serde(default)]
    pub stream: RetryRule,
    #[serde(default)]
    pub breaker: RetryRule,
    #[serde(default)]
    pub intent: RetryRule,
}

impl LLMRetryPolicy {
    pub fn clamped(mut self) -> LLMRetryPolicy {
        self.connect = self.connect.clamped();
        self.empty = self.empty.clamped();
        self.stream = self.stream.clamped();
        self.breaker = self.breaker.clamped();
        self.intent = self.intent.clamped();
        self
    }
}

impl DB {
    pub async fn llm_retry_policy(&self) -> LLMRetryPolicy {
        let Ok(Some(raw)) = self.get_setting(SETTING_LLM_RETRY_POLICY).await else {
            return LLMRetryPolicy::default();
        };
        if raw.is_empty() {
            return LLMRetryPolicy::default();
        }
        serde_json::from_str::<LLMRetryPolicy>(&raw)
            .map(|p| p.clamped())
            .unwrap_or_default()
    }

    pub async fn set_llm_retry_policy(&self, p: LLMRetryPolicy) -> Result<()> {
        let raw = serde_json::to_string(&p.clamped())?;
        self.set_setting(SETTING_LLM_RETRY_POLICY, &raw).await
    }
}
