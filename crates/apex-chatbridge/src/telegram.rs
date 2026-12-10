use std::fmt;
use std::sync::OnceLock;
use std::time::Duration;

use apex_notify::http::{parse_url, redact_transport_error};
use apex_notify::render::one_line;
use apex_notify::{
    allow_local_targets, new_guarded_client, validate_endpoint_url, CallContext, ConfigMap,
    ALLOW_LOCAL_TARGETS_ENV,
};
use chrono::{DateTime, Utc};
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::bridge::{Button, Identity, Transport, Update};

pub const KIND_TELEGRAM: &str = "telegram";

const TELEGRAM_DEFAULT_BASE: &str = "https://api.telegram.org";
const TELEGRAM_POLL_WINDOW: Duration = Duration::from_secs(25);
const TELEGRAM_CLIENT_WINDOW: Duration = Duration::from_secs(40);
const TELEGRAM_POLL_LIMIT: usize = 50;
pub(crate) const TELEGRAM_TEXT_LIMIT: usize = 4000;
const TELEGRAM_BODY_LIMIT: usize = 1 << 20;
const TELEGRAM_CALLBACK_DATA_LIMIT: usize = 64;
pub(crate) const TELEGRAM_TOAST_LIMIT: usize = 200;

fn token_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9]{1,20}:[A-Za-z0-9_-]{20,100}$").unwrap())
}

fn chat_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^-?[0-9]{1,20}$").unwrap())
}

fn user_id_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[1-9][0-9]{0,19}$").unwrap())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetryAfterError {
    pub after: Duration,
    pub msg: String,
}

impl fmt::Display for RetryAfterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for RetryAfterError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChatBridgeError {
    Canceled,
    RetryAfter(RetryAfterError),
    Message(String),
}

impl fmt::Display for ChatBridgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Canceled => f.write_str("context canceled"),
            Self::RetryAfter(e) => write!(f, "{}", e),
            Self::Message(m) => f.write_str(m),
        }
    }
}

impl std::error::Error for ChatBridgeError {}

#[derive(Debug, Clone, Deserialize)]
struct TelegramUser {
    id: i64,
    #[serde(default)]
    is_bot: bool,
    #[serde(default)]
    username: String,
    #[serde(default)]
    first_name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct TelegramChat {
    id: i64,
    #[serde(default)]
    r#type: String,
}

#[derive(Debug, Clone, Deserialize)]
struct TelegramMsg {
    #[serde(default)]
    date: i64,
    chat: TelegramChat,
    from: Option<TelegramUser>,
    #[serde(default)]
    text: String,
}

#[derive(Debug, Clone, Deserialize)]
struct TelegramCallbackMessage {
    message_id: i64,
    chat: TelegramChat,
}

#[derive(Debug, Clone, Deserialize)]
struct TelegramCallbackQuery {
    id: String,
    from: TelegramUser,
    #[serde(default)]
    data: String,
    message: Option<TelegramCallbackMessage>,
}

#[derive(Debug, Clone, Deserialize)]
struct TelegramUpdate {
    update_id: i64,
    message: Option<TelegramMsg>,
    callback_query: Option<TelegramCallbackQuery>,
}

#[derive(Debug, Clone, Deserialize)]
struct TelegramSentMessage {
    message_id: i64,
}

#[derive(Debug, Clone, Deserialize)]
struct TelegramParams {
    #[serde(default)]
    retry_after: u64,
}

#[derive(Debug, Clone, Deserialize)]
struct TelegramEnvelope {
    ok: bool,
    #[serde(default)]
    result: Value,
    #[serde(default)]
    error_code: u16,
    #[serde(default)]
    description: String,
    parameters: Option<TelegramParams>,
}

pub struct TelegramTransport;

impl TelegramTransport {
    fn send_message(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        chat_id: &str,
        text: &str,
        markup: Option<Value>,
    ) -> Result<String, ChatBridgeError> {
        self.validate_chat_id(chat_id)
            .map_err(ChatBridgeError::Message)?;
        let mut body = serde_json::Map::new();
        body.insert("chat_id".to_string(), Value::String(chat_id.to_string()));
        body.insert(
            "text".to_string(),
            Value::String(truncate_utf16(text, TELEGRAM_TEXT_LIMIT)),
        );
        body.insert(
            "link_preview_options".to_string(),
            json!({ "is_disabled": true }),
        );
        if let Some(m) = markup {
            body.insert("reply_markup".to_string(), m);
            let res: TelegramSentMessage =
                self.call_json(ctx, cfg, "sendMessage", Some(&Value::Object(body)))?;
            if res.message_id == 0 {
                return Err(ChatBridgeError::Message(
                    "telegram sendMessage: no message id in the result".to_string(),
                ));
            }
            Ok(res.message_id.to_string())
        } else {
            self.call_void(ctx, cfg, "sendMessage", Some(&Value::Object(body)))?;
            Ok(String::new())
        }
    }

    fn call_raw(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        method: &str,
        payload: Option<&Value>,
    ) -> Result<Value, ChatBridgeError> {
        self.validate(cfg).map_err(ChatBridgeError::Message)?;
        let base_raw = cfg_string(cfg, "base_url");
        let base = if base_raw.trim_end_matches('/').is_empty() {
            TELEGRAM_DEFAULT_BASE.to_string()
        } else {
            base_raw.trim_end_matches('/').to_string()
        };
        let endpoint = format!("{}/bot{}/{}", base, cfg_string(cfg, "bot_token"), method);
        let body_bytes = match payload {
            Some(v) => serde_json::to_vec(v).map_err(|e| {
                ChatBridgeError::Message(format!("telegram {}: build request: {}", method, e))
            })?,
            None => Vec::new(),
        };

        let client = new_guarded_client(TELEGRAM_CLIENT_WINDOW);
        let (status, raw) = client
            .do_raw(
                ctx,
                "POST",
                &endpoint,
                None,
                &body_bytes,
                payload.is_some(),
                TELEGRAM_BODY_LIMIT,
            )
            .map_err(|e| {
                if ctx.is_cancelled() {
                    ChatBridgeError::Canceled
                } else {
                    ChatBridgeError::Message(format!(
                        "telegram {}: {}",
                        method,
                        redact_transport_error(&e.to_string())
                    ))
                }
            })?;

        let env: TelegramEnvelope = serde_json::from_slice(&raw).map_err(|_| {
            ChatBridgeError::Message(format!(
                "telegram {}: HTTP {}, response is not Bot API JSON: {}",
                method,
                status,
                one_line(&String::from_utf8_lossy(&raw), 120)
            ))
        })?;

        if !env.ok {
            return Err(telegram_error(method, status, &env));
        }
        Ok(env.result)
    }

    fn call_json<T: serde::de::DeserializeOwned>(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        method: &str,
        payload: Option<&Value>,
    ) -> Result<T, ChatBridgeError> {
        let val = self.call_raw(ctx, cfg, method, payload)?;
        serde_json::from_value(val).map_err(|e| {
            ChatBridgeError::Message(format!("telegram {}: unexpected result: {}", method, e))
        })
    }

    fn call_void(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        method: &str,
        payload: Option<&Value>,
    ) -> Result<(), ChatBridgeError> {
        let _ = self.call_raw(ctx, cfg, method, payload)?;
        Ok(())
    }
}

impl Transport for TelegramTransport {
    fn kind(&self) -> &'static str {
        KIND_TELEGRAM
    }

    fn secret_keys(&self) -> &'static [&'static str] {
        &["bot_token"]
    }

    fn destination_keys(&self) -> &'static [&'static str] {
        &["base_url"]
    }

    fn validate(&self, cfg: &ConfigMap) -> Result<(), String> {
        let token = cfg_string(cfg, "bot_token");
        if token.is_empty() {
            return Err("missing bot token".to_string());
        }
        if !token_re().is_match(&token) {
            return Err(
                r#"the bot token should look like "123456789:AA…" as BotFather shows it"#
                    .to_string(),
            );
        }
        let base = cfg_string(cfg, "base_url");
        if !base.is_empty() {
            validate_endpoint_url(&base).map_err(|e| format!("invalid API URL: {}", e))?;
            if let Ok(u) = parse_url(&base) {
                if u.scheme.eq_ignore_ascii_case("http") && !allow_local_targets() {
                    return Err(format!(
                        "the API URL must use https (http is allowed only with {}=1, for a local test server)",
                        ALLOW_LOCAL_TARGETS_ENV
                    ));
                }
            }
        }
        Ok(())
    }

    fn validate_user_id(&self, id: &str) -> Result<(), String> {
        if !user_id_re().is_match(id) {
            return Err(
                "a Telegram user id is a positive number, for example 123456789 (send /whoami to the bot to see yours)".to_string(),
            );
        }
        Ok(())
    }

    fn validate_chat_id(&self, id: &str) -> Result<(), String> {
        if !chat_id_re().is_match(id) {
            return Err(
                "a Telegram chat id is a number, for example 123456789 or -1001234567890"
                    .to_string(),
            );
        }
        Ok(())
    }

    fn identity(&self, ctx: &CallContext, cfg: &ConfigMap) -> Result<Identity, ChatBridgeError> {
        let me: TelegramUser = self.call_json(ctx, cfg, "getMe", None)?;
        Ok(Identity {
            id: me.id.to_string(),
            username: me.username,
            name: me.first_name,
        })
    }

    fn poll(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        offset: i64,
    ) -> Result<Vec<Update>, ChatBridgeError> {
        let mut req = serde_json::Map::new();
        req.insert(
            "timeout".to_string(),
            json!(TELEGRAM_POLL_WINDOW.as_secs()),
        );
        req.insert("limit".to_string(), json!(TELEGRAM_POLL_LIMIT));
        req.insert(
            "allowed_updates".to_string(),
            json!(["message", "callback_query"]),
        );
        if offset > 0 {
            req.insert("offset".to_string(), json!(offset));
        }

        let raw: Vec<TelegramUpdate> =
            self.call_json(ctx, cfg, "getUpdates", Some(&Value::Object(req)))?;
        let mut out = Vec::with_capacity(raw.len());
        for r in raw {
            let mut u = Update {
                id: r.update_id,
                ..Default::default()
            };
            if let Some(m) = r.message {
                u.chat_id = m.chat.id.to_string();
                u.chat_type = m.chat.r#type;
                u.text = m.text;
                u.date = DateTime::<Utc>::from_timestamp(m.date, 0);
                if let Some(from) = m.from {
                    u.user_id = from.id.to_string();
                    u.user_name = from.username;
                    u.from_bot = from.is_bot;
                }
            }
            if let Some(cq) = r.callback_query {
                u.callback_id = cq.id;
                u.callback_data = cq.data;
                u.user_id = cq.from.id.to_string();
                u.user_name = cq.from.username;
                u.from_bot = cq.from.is_bot;
                if let Some(m) = cq.message {
                    u.chat_id = m.chat.id.to_string();
                    u.chat_type = m.chat.r#type;
                    u.message_id = m.message_id.to_string();
                }
            }
            out.push(u);
        }
        Ok(out)
    }

    fn send(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        chat_id: &str,
        text: &str,
    ) -> Result<(), ChatBridgeError> {
        let _ = self.send_message(ctx, cfg, chat_id, text, None)?;
        Ok(())
    }

    fn send_buttons(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        chat_id: &str,
        text: &str,
        rows: &[Vec<Button>],
    ) -> Result<String, ChatBridgeError> {
        let mut keyboard = Vec::with_capacity(rows.len());
        for row in rows {
            let mut line = Vec::with_capacity(row.len());
            for b in row {
                if b.data.is_empty() || b.data.len() > TELEGRAM_CALLBACK_DATA_LIMIT {
                    return Err(ChatBridgeError::Message(format!(
                        "button {:?}: data must be 1 to {} bytes",
                        b.text, TELEGRAM_CALLBACK_DATA_LIMIT
                    )));
                }
                line.push(json!({
                    "text": b.text,
                    "callback_data": b.data,
                }));
            }
            keyboard.push(line);
        }
        self.send_message(
            ctx,
            cfg,
            chat_id,
            text,
            Some(json!({ "inline_keyboard": keyboard })),
        )
    }

    fn edit_text(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        chat_id: &str,
        message_id: &str,
        text: &str,
    ) -> Result<(), ChatBridgeError> {
        self.validate_chat_id(chat_id)
            .map_err(ChatBridgeError::Message)?;
        let id: i64 = message_id
            .parse()
            .map_err(|_| ChatBridgeError::Message(format!("invalid message id {:?}", message_id)))?;
        let body = json!({
            "chat_id": chat_id,
            "message_id": id,
            "text": truncate_utf16(text, TELEGRAM_TEXT_LIMIT),
            "link_preview_options": { "is_disabled": true },
        });
        match self.call_void(ctx, cfg, "editMessageText", Some(&body)) {
            Err(ChatBridgeError::Message(ref m)) if m.contains("message is not modified") => Ok(()),
            other => other,
        }
    }

    fn answer_callback(
        &self,
        ctx: &CallContext,
        cfg: &ConfigMap,
        callback_id: &str,
        text: &str,
    ) -> Result<(), ChatBridgeError> {
        let mut body = serde_json::Map::new();
        body.insert(
            "callback_query_id".to_string(),
            Value::String(callback_id.to_string()),
        );
        if !text.is_empty() {
            body.insert(
                "text".to_string(),
                Value::String(truncate_utf16(text, TELEGRAM_TOAST_LIMIT)),
            );
        }
        self.call_void(ctx, cfg, "answerCallbackQuery", Some(&Value::Object(body)))
    }
}

fn telegram_error(method: &str, status: u16, env: &TelegramEnvelope) -> ChatBridgeError {
    let code = if env.error_code != 0 {
        env.error_code
    } else {
        status
    };
    let desc = one_line(&env.description, 200);
    match code {
        401 | 404 => ChatBridgeError::Message(format!(
            "telegram {}: the bot token was rejected ({} {})",
            method, code, desc
        )),
        409 => ChatBridgeError::Message(format!(
            "telegram {}: another poller or a webhook is using this bot token ({}); give ARTEX its own bot or remove the webhook",
            method, desc
        )),
        429 => {
            let secs = env
                .parameters
                .as_ref()
                .map(|p| p.retry_after)
                .filter(|&s| s > 0)
                .unwrap_or(5);
            let after = Duration::from_secs(secs);
            ChatBridgeError::RetryAfter(RetryAfterError {
                after,
                msg: format!(
                    "telegram {}: rate limited, retry after {}s",
                    method,
                    after.as_secs()
                ),
            })
        }
        _ => ChatBridgeError::Message(format!("telegram {}: {} {}", method, code, desc)),
    }
}

fn cfg_string(cfg: &ConfigMap, key: &str) -> String {
    cfg.get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub(crate) fn truncate_utf16(s: &str, n: usize) -> String {
    if utf16_len(s) <= n {
        return s.to_string();
    }
    let mut used = 0usize;
    for (i, ch) in s.char_indices() {
        let w = ch.len_utf16();
        if used + w > n.saturating_sub(1) {
            return format!("{}…", &s[..i]);
        }
        used += w;
    }
    s.to_string()
}

pub(crate) fn utf16_len(s: &str) -> usize {
    s.chars().map(|ch| ch.len_utf16()).sum()
}
