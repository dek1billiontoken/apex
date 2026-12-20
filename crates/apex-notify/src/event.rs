pub const EVENT_INTERCEPT_REQUEST: &str = "intercept_request";
pub const EVENT_INTERCEPT_CRITICAL: &str = "intercept_critical";

use serde::{Deserialize, Serialize};

use crate::markdown::{DEFAULT_MAX_ASSETS_SHOWN, DEFAULT_MAX_SUMMARY_RUNES};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub finding_id: i64,
    #[serde(default)]
    pub task_id: i64,
    #[serde(default)]
    pub vulnclass: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub severity: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub asset_ids: Vec<i64>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub from_status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub to_status: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Item {
    pub finding_id: i64,
    pub name: String,
    pub vulnclass: String,
    pub severity: String,
    pub summary: String,
    pub assets: Vec<String>,
    pub detail_url: String,
    pub from_status: String,
    pub to_status: String,
}

impl Item {
    pub fn is_status_change(&self) -> bool {
        !self.from_status.is_empty() || !self.to_status.is_empty()
    }

    pub fn title(&self) -> &str {
        if !self.name.is_empty() {
            return &self.name;
        }
        if !self.vulnclass.is_empty() {
            return &self.vulnclass;
        }
        "(unnamed vulnerability)"
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    pub items: Vec<Item>,
    pub batch: bool,
    pub window_minutes: i32,
    pub home_url: String,
    pub limits: Option<Limits>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Limits {
    pub summary_runes: isize,
    pub assets_shown: isize,
}

impl Message {
    pub fn effective_limits(&self) -> Limits {
        match self.limits {
            Some(l) => l,
            None => Limits {
                summary_runes: DEFAULT_MAX_SUMMARY_RUNES,
                assets_shown: DEFAULT_MAX_ASSETS_SHOWN,
            },
        }
    }
}
