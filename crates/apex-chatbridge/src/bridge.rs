use std::collections::HashSet;

use apex_notify::{CallContext, ConfigMap};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::telegram::{ChatBridgeError, TelegramTransport, KIND_TELEGRAM};

pub const CHAT_TYPE_PRIVATE: &str = "private";
pub const MAX_ALLOWED_CHATS: usize = 50;
pub const MAX_ALLOWED_USERS: usize = 100;

#[derive(Debug, Clone, Default)]
pub struct Update {
    pub id: i64,
    pub chat_id: String,
    pub chat_type: String,
    pub user_id: String,
    pub user_name: String,
    pub from_bot: bool,
    pub text: String,
    pub date: Option<DateTime<Utc>>,
    pub callback_id: String,
    pub callback_data: String,
    pub message_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Button {
    pub text: String,
    pub data: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub id: String,
    pub username: String,
    pub name: String,
}

pub trait Transport: Send + Sync {
    fn kind(&self) -> &'static str;
    fn validate(&self, cfg: &ConfigMap) -> Result<(), String>;
    fn secret_keys(&self) -> &'static [&'static str];
    fn destination_keys(&self) -> &'static [&'static str];
    fn validate_chat_id(&self, id: &str) -> Result<(), String>;
    fn validate_user_id(&self, id: &str) -> Result<(), String>;
    fn identity(&self, ctx: &CallContext, cfg: &ConfigMap) -> Result<Identity, ChatBridgeError>;
    fn poll(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        offset: i64,
    ) -> Result<Vec<Update>, ChatBridgeError>;
    fn send(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        chat_id: &str,
        text: &str,
    ) -> Result<(), ChatBridgeError>;
    fn send_buttons(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        chat_id: &str,
        text: &str,
        rows: &[Vec<Button>],
    ) -> Result<String, ChatBridgeError>;
    fn edit_text(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        chat_id: &str,
        message_id: &str,
        text: &str,
    ) -> Result<(), ChatBridgeError>;
    fn answer_callback(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        callback_id: &str,
        text: &str,
    ) -> Result<(), ChatBridgeError>;
}

pub fn get_transport(kind: &str) -> Option<Box<dyn Transport>> {
    match kind {
        KIND_TELEGRAM => Some(Box::new(TelegramTransport)),
        _ => None,
    }
}

pub fn kinds() -> Vec<&'static str> {
    let mut out = vec![KIND_TELEGRAM];
    out.sort();
    out
}

pub fn normalize_allowed_chats(
    t: &dyn Transport,
    ids: &[String],
) -> Result<Vec<String>, String> {
    normalize_ids(ids, "chat", |id| t.validate_chat_id(id), MAX_ALLOWED_CHATS)
}

pub fn normalize_allowed_users(
    t: &dyn Transport,
    ids: &[String],
) -> Result<Vec<String>, String> {
    normalize_ids(ids, "user", |id| t.validate_user_id(id), MAX_ALLOWED_USERS)
}

fn normalize_ids<F>(
    ids: &[String],
    what: &str,
    validate: F,
    max: usize,
) -> Result<Vec<String>, String>
where
    F: Fn(&str) -> Result<(), String>,
{
    let mut out = Vec::with_capacity(ids.len());
    let mut seen = HashSet::new();
    for raw in ids {
        let id = raw.trim();
        if id.is_empty() || seen.contains(id) {
            continue;
        }
        if let Err(e) = validate(id) {
            return Err(format!("{} id {:?}: {}", what, id, e));
        }
        seen.insert(id.to_string());
        out.push(id.to_string());
    }
    if out.len() > max {
        return Err(format!("at most {} {}s can be allowed", max, what));
    }
    Ok(out)
}
