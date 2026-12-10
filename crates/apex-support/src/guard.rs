use std::collections::HashMap;
use std::sync::Arc;

use chrono::Utc;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AuditEntry {
    pub ts: i64,
    pub tool: String,
    pub action: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
}

#[derive(Debug, Clone, Default)]
pub struct HookEvent {
    pub tool_name: String,
    pub input: Value,
    pub output: String,
    pub is_error: bool,
}

#[derive(Debug, Clone, Default)]
pub struct HookResult {
    pub decision: String,
    pub reason: String,
}

pub type HookHandler = Arc<dyn Fn(&HookEvent) -> HookResult + Send + Sync>;

#[derive(Clone, Default)]
pub struct HookRegistry {
    pre_tool_use: Vec<HookHandler>,
    post_tool_use: Vec<HookHandler>,
}

impl HookRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on_pre_tool_use(&mut self, h: HookHandler) {
        self.pre_tool_use.push(h);
    }

    pub fn on_post_tool_use(&mut self, h: HookHandler) {
        self.post_tool_use.push(h);
    }

    pub fn run_pre_tool_use(&self, ev: &HookEvent) -> HookResult {
        for h in &self.pre_tool_use {
            let res = h(ev);
            if res.decision == "block" {
                return res;
            }
        }
        HookResult {
            decision: "allow".to_string(),
            reason: String::new(),
        }
    }

    pub fn run_post_tool_use(&self, ev: &HookEvent) {
        for h in &self.post_tool_use {
            let _ = h(ev);
        }
    }
}

pub struct Guard {
    audit: Mutex<Vec<AuditEntry>>,
    attrib: Mutex<HashMap<String, usize>>,
    target_only: bool,
    hooks: HookRegistry,
}

impl Default for Guard {
    fn default() -> Self {
        Self {
            audit: Mutex::new(Vec::new()),
            attrib: Mutex::new(HashMap::new()),
            target_only: false,
            hooks: HookRegistry::new(),
        }
    }
}

impl Guard {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            audit: Mutex::new(Vec::new()),
            attrib: Mutex::new(HashMap::new()),
            target_only: false,
            hooks: HookRegistry::new(),
        })
    }

    pub fn new_target_only() -> Arc<Self> {
        Arc::new(Self {
            audit: Mutex::new(Vec::new()),
            attrib: Mutex::new(HashMap::new()),
            target_only: true,
            hooks: HookRegistry::new(),
        })
    }

    pub fn hooks(&self) -> &HookRegistry {
        &self.hooks
    }

    pub fn record(&self, tool: &str, action: &str, reason: &str, command: &str) {
        if self.target_only && action != "block" {
            return;
        }
        let mut audit = self.audit.lock();
        if audit.len() >= 1000 {
            audit.remove(0);
        }
        audit.push(AuditEntry {
            ts: Utc::now().timestamp(),
            tool: tool.to_string(),
            action: action.to_string(),
            reason: reason.to_string(),
            command: command.to_string(),
        });
    }

    pub fn record_failure(&self, category: &str) {
        let mut attrib = self.attrib.lock();
        *attrib.entry(category.to_string()).or_insert(0) += 1;
    }

    pub fn audit(&self) -> Vec<AuditEntry> {
        self.audit.lock().clone()
    }

    pub fn attribution(&self) -> HashMap<String, usize> {
        self.attrib.lock().clone()
    }
}
