use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Parent {
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub conversation_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub task_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub exploration_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub intent_id: i64,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

impl Parent {
    pub fn key(&self) -> String {
        if self.conversation_id > 0 {
            return format!("conv-{}", self.conversation_id);
        }
        if self.intent_id > 0 {
            return format!(
                "task-{}-exp-{}-worker-i{}",
                self.task_id, self.exploration_id, self.intent_id
            );
        }
        format!("task-{}-exp-{}-main", self.task_id, self.exploration_id)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Model {
    #[serde(default)]
    pub profile_id: i64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub identity: String,
    #[serde(default)]
    pub streaming: bool,
    #[serde(default)]
    pub window_tokens: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub parent: Parent,
    #[serde(default)]
    pub run_id: i64,
    #[serde(default)]
    pub version: i64,
    pub captured_at: DateTime<Utc>,
    #[serde(default)]
    pub model: Model,
    #[serde(default)]
    pub request: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ContextInfo {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub phase: String,
    #[serde(default)]
    pub recent_exchanges: i64,
    #[serde(default)]
    pub history_summarized: bool,
    #[serde(default)]
    pub snapshot_summarized: bool,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub estimated_input_tokens: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub input_budget: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub output_tokens: i64,
    #[serde(default)]
    pub overflow_retried: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Exchange {
    #[serde(default)]
    pub id: String,
    #[serde(skip)]
    pub session_key: String,
    #[serde(default)]
    pub client_request_id: String,
    #[serde(skip)]
    pub generation: i64,
    #[serde(default)]
    pub question: String,
    #[serde(default)]
    pub answer: String,
    #[serde(default)]
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default)]
    pub model: Model,
    pub snapshot_at: DateTime<Utc>,
    pub created_at: DateTime<Utc>,
    #[serde(default)]
    pub sequence: i64,
    #[serde(default)]
    pub usage: Value,
    #[serde(default)]
    pub ordinal: i64,
    #[serde(default)]
    pub context: ContextInfo,
}

impl Exchange {
    pub fn running(&self) -> bool {
        self.status == "running"
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Memory {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub history: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub through: i64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub snapshot_key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub snapshot_summary: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub tail_start: i64,
}
