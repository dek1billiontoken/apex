//! Global Emergency Stop switch checked on every tool invocation.
//!
//! Activating the emergency stop flips an `AtomicBool` immediately so no running
//! agent worker can slip another tool call through — zero lock contention on
//! the normal path and zero cache flush delay.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::RwLock;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EmergencyStopSnapshot {
    pub active: bool,
    pub reason: String,
    pub activated_by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub activated_at: Option<DateTime<Utc>>,
    pub token_epoch: i64,
}

pub struct EmergencyStopSwitch {
    active: AtomicBool,
    token_epoch: AtomicI64,
    meta: RwLock<EmergencyStopSnapshot>,
}

impl Default for EmergencyStopSwitch {
    fn default() -> Self {
        Self::new()
    }
}

impl EmergencyStopSwitch {
    pub fn new() -> Self {
        Self {
            active: AtomicBool::new(false),
            token_epoch: AtomicI64::new(0),
            meta: RwLock::new(EmergencyStopSnapshot::default()),
        }
    }

    /// Fast-path atomic check called on every `PreToolUse` hook.
    #[inline]
    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Acquire)
    }

    #[inline]
    pub fn token_epoch(&self) -> i64 {
        self.token_epoch.load(Ordering::Acquire)
    }

    pub fn snapshot(&self) -> EmergencyStopSnapshot {
        self.meta.read().unwrap().clone()
    }

    /// Activates the global freeze and bumps `token_epoch` by 1.
    pub fn activate(&self, actor: &str, reason: &str) -> EmergencyStopSnapshot {
        let next_epoch = self.token_epoch.fetch_add(1, Ordering::SeqCst) + 1;
        let snap = EmergencyStopSnapshot {
            active: true,
            reason: if reason.trim().is_empty() {
                "emergency stop activated by administrator".to_string()
            } else {
                reason.trim().to_string()
            },
            activated_by: actor.to_string(),
            activated_at: Some(Utc::now()),
            token_epoch: next_epoch,
        };
        *self.meta.write().unwrap() = snap.clone();
        self.active.store(true, Ordering::Release);
        snap
    }

    /// Clears the global freeze while preserving the monotonic `token_epoch`.
    pub fn clear(&self) -> EmergencyStopSnapshot {
        self.active.store(false, Ordering::Release);
        let epoch = self.token_epoch.load(Ordering::Acquire);
        let snap = EmergencyStopSnapshot {
            active: false,
            reason: String::new(),
            activated_by: String::new(),
            activated_at: None,
            token_epoch: epoch,
        };
        *self.meta.write().unwrap() = snap.clone();
        snap
    }

    /// Restores persisted state from PostgreSQL during server startup.
    pub fn hydrate(&self, snap: EmergencyStopSnapshot) {
        self.token_epoch.store(snap.token_epoch, Ordering::SeqCst);
        self.active.store(snap.active, Ordering::Release);
        *self.meta.write().unwrap() = snap;
    }

    /// Formats the tool-block message shown to agents when the freeze is active.
    pub fn block_message(&self) -> String {
        let snap = self.snapshot();
        format!(
            "GLOBAL EMERGENCY STOP ACTIVE (by {}): {} — all tool execution is frozen until an administrator clears the stop.",
            if snap.activated_by.is_empty() {
                "admin"
            } else {
                &snap.activated_by
            },
            if snap.reason.is_empty() {
                "all tool calls frozen"
            } else {
                &snap.reason
            }
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emergency_stop_lifecycle_bumps_epoch_and_blocks() {
        let sw = EmergencyStopSwitch::new();
        assert!(!sw.is_active());
        assert_eq!(sw.token_epoch(), 0);

        let s1 = sw.activate("alice", "suspected runaway worker");
        assert!(sw.is_active());
        assert_eq!(s1.token_epoch, 1);
        assert!(sw.block_message().contains("suspected runaway worker"));

        let s2 = sw.clear();
        assert!(!sw.is_active());
        assert_eq!(s2.token_epoch, 1);

        let s3 = sw.activate("bob", "second freeze");
        assert_eq!(s3.token_epoch, 2);
    }
}
