use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use serde_json::{Map, Value};

use crate::dingtalk::DingTalkChannel;
use crate::email::EmailChannel;
use crate::event::Message;
use crate::feishu::FeishuChannel;
use crate::slack::SlackChannel;
use crate::telegram::TelegramChannel;
use crate::webhook::WebhookChannel;
use crate::wecom::WeComChannel;
use crate::{
    KIND_DINGTALK, KIND_EMAIL, KIND_FEISHU, KIND_SLACK, KIND_TELEGRAM, KIND_WEBHOOK, KIND_WECOM,
};

pub type ConfigMap = Map<String, Value>;

#[derive(Debug, Clone, Default)]
pub struct CallContext {
    cancelled: Arc<AtomicBool>,
}

impl CallContext {
    pub fn background() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyError {
    pub message: String,
    pub permanent: bool,
}

impl NotifyError {
    pub fn retryable(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            permanent: false,
        }
    }

    pub fn permanent(msg: impl Into<String>) -> Self {
        Self {
            message: msg.into(),
            permanent: true,
        }
    }
}

impl fmt::Display for NotifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for NotifyError {}

pub fn permanent(err: Option<NotifyError>) -> Option<NotifyError> {
    err.map(|mut e| {
        e.permanent = true;
        e
    })
}

pub fn is_permanent(err: Option<&NotifyError>) -> bool {
    err.map(|e| e.permanent).unwrap_or(false)
}

pub trait Channel: Send + Sync {
    fn kind(&self) -> &'static str;
    fn validate(&self, cfg: &ConfigMap) -> Result<(), String>;
    fn send(&self, ctx: &CallContext, cfg: &ConfigMap, m: &Message) -> Result<usize, NotifyError>;
    fn default_rate_per_min(&self) -> i32;
    fn secret_keys(&self) -> Vec<&'static str>;
    fn destination_keys(&self) -> Vec<&'static str>;
}

pub fn get_channel(kind: &str) -> Option<Box<dyn Channel>> {
    match kind {
        KIND_DINGTALK => Some(Box::new(DingTalkChannel)),
        KIND_FEISHU => Some(Box::new(FeishuChannel)),
        KIND_WECOM => Some(Box::new(WeComChannel)),
        KIND_WEBHOOK => Some(Box::new(WebhookChannel)),
        KIND_TELEGRAM => Some(Box::new(TelegramChannel)),
        KIND_EMAIL => Some(Box::new(EmailChannel)),
        KIND_SLACK => Some(Box::new(SlackChannel)),
        _ => None,
    }
}

pub fn valid_kind(kind: &str) -> bool {
    get_channel(kind).is_some()
}

pub fn kinds() -> Vec<&'static str> {
    let mut out = vec![
        KIND_DINGTALK,
        KIND_EMAIL,
        KIND_FEISHU,
        KIND_SLACK,
        KIND_TELEGRAM,
        KIND_WEBHOOK,
        KIND_WECOM,
    ];
    out.sort_unstable();
    out
}

pub fn cfg_string(cfg: &ConfigMap, key: &str) -> String {
    cfg.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn cfg_int(cfg: &ConfigMap, key: &str) -> i32 {
    match cfg.get(key) {
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                i as i32
            } else if let Some(f) = n.as_f64() {
                f as i32
            } else {
                0
            }
        }
        Some(Value::String(s)) => s.trim().parse::<i32>().unwrap_or(0),
        _ => 0,
    }
}

pub fn cfg_bool(cfg: &ConfigMap, key: &str) -> bool {
    match cfg.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => {
            let lower = s.trim().to_ascii_lowercase();
            lower == "true" || lower == "1" || lower == "yes"
        }
        _ => false,
    }
}

pub fn cfg_strings(cfg: &ConfigMap, key: &str) -> Vec<String> {
    match cfg.get(key) {
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        _ => {
            let s = cfg_string(cfg, key);
            if s.is_empty() {
                Vec::new()
            } else {
                vec![s]
            }
        }
    }
}

pub fn cfg_map(cfg: &ConfigMap, key: &str) -> Option<BTreeMap<String, String>> {
    let obj = cfg.get(key)?.as_object()?;
    let mut out = BTreeMap::new();
    for (k, v) in obj {
        let kt = k.trim();
        if kt.is_empty() {
            continue;
        }
        if let Some(s) = v.as_str() {
            out.insert(kt.to_string(), s.to_string());
        }
    }
    Some(out)
}
