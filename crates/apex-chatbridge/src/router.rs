use std::collections::HashSet;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use apex_notify::CallContext;
use chrono::{DateTime, Utc};

use crate::bridge::{Update, CHAT_TYPE_PRIVATE};

pub const MAX_UPDATE_AGE: Duration = Duration::from_secs(120);
pub(crate) const MAX_REFUSED_CHATS: usize = 1024;

#[derive(Debug, Clone, Default)]
pub struct Access {
    pub chats: Vec<String>,
    pub users: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Request {
    pub kind: String,
    pub chat_id: String,
    pub chat_type: String,
    pub user_id: String,
    pub user_name: String,
    pub command: String,
    pub args: String,
    pub message_id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallbackReply {
    pub toast: String,
    pub edit: String,
}

pub type CallbackFn = Arc<dyn Fn(&CallContext, Request) -> CallbackReply + Send + Sync>;
pub type CommandFn = Arc<dyn Fn(&CallContext, Request) -> String + Send + Sync>;
pub type NowFn = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

#[derive(Clone)]
pub struct Command {
    pub name: String,
    pub usage: String,
    pub summary: String,
    pub run: CommandFn,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Ignored,
    Stale,
    Refused,
    Muted,
    Handled,
}

impl fmt::Display for Decision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Stale => "stale",
            Self::Refused => "refused",
            Self::Muted => "muted",
            Self::Handled => "handled",
            Self::Ignored => "ignored",
        };
        f.write_str(s)
    }
}

pub struct Router {
    pub bot_user_name: String,
    pub commands: Vec<Command>,
    pub text: Option<CommandFn>,
    pub callback: Option<CallbackFn>,
    pub now: Option<NowFn>,
    pub(crate) refused: Mutex<HashSet<String>>,
}

impl Default for Router {
    fn default() -> Self {
        Self {
            bot_user_name: String::new(),
            commands: Vec::new(),
            text: None,
            callback: None,
            now: None,
            refused: Mutex::new(HashSet::new()),
        }
    }
}

impl Router {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn route(
        &self,
        ctx: &CallContext,
        kind: &str,
        acc: &Access,
        u: &Update,
    ) -> (Decision, String) {
        if u.from_bot || u.text.trim().is_empty() {
            return (Decision::Ignored, String::new());
        }
        let now = match &self.now {
            Some(f) => f(),
            None => Utc::now(),
        };
        if let Some(dt) = u.date {
            if let Ok(age) = (now - dt).to_std() {
                if age > MAX_UPDATE_AGE {
                    return (Decision::Stale, String::new());
                }
            }
        }
        if !contains(&acc.chats, &u.chat_id) {
            return self.refuse(
                &u.chat_id,
                format!(
                    "This chat is not allowed to use this ARTEX bot. If it is yours, add chat ID {} to the allowlist in ARTEX (System → Chat bot).",
                    u.chat_id
                ),
            );
        }
        if u.chat_type != CHAT_TYPE_PRIVATE && (u.user_id.is_empty() || !contains(&acc.users, &u.user_id)) {
            if u.user_id.is_empty() {
                return (Decision::Ignored, String::new());
            }
            return self.refuse(
                &format!("{}/{}", u.chat_id, u.user_id),
                format!(
                    "You are not allowed to use this ARTEX bot in this group. If you should be, add user ID {} to the allowed users in ARTEX (System → Chat bot).",
                    u.user_id
                ),
            );
        }

        let (name, args, for_other) = parse_command(&u.text, &self.bot_user_name);
        if for_other {
            return (Decision::Ignored, String::new());
        }
        let req = Request {
            kind: kind.to_string(),
            chat_id: u.chat_id.clone(),
            chat_type: u.chat_type.clone(),
            user_id: u.user_id.clone(),
            user_name: u.user_name.clone(),
            command: name.clone(),
            args,
            message_id: String::new(),
        };
        if name.is_empty() {
            return match &self.text {
                None => (
                    Decision::Handled,
                    "Send /help to see what this bot can do.".to_string(),
                ),
                Some(f) => (Decision::Handled, f(ctx, req)),
            };
        }
        if name == "help" || name == "start" {
            return (Decision::Handled, self.help());
        }
        for c in &self.commands {
            if c.name == name {
                return (Decision::Handled, (c.run)(ctx, req));
            }
        }
        (
            Decision::Handled,
            format!("Unknown command /{}. Send /help to see the commands.", name),
        )
    }

    pub fn route_callback(
        &self,
        ctx: &CallContext,
        kind: &str,
        acc: &Access,
        u: &Update,
    ) -> (Decision, CallbackReply) {
        if u.from_bot || u.callback_id.is_empty() {
            return (Decision::Ignored, CallbackReply::default());
        }
        if !contains(&acc.chats, &u.chat_id) {
            return (
                Decision::Refused,
                CallbackReply {
                    toast: "This chat is not allowed to use this ARTEX bot.".to_string(),
                    edit: String::new(),
                },
            );
        }
        if u.chat_type != CHAT_TYPE_PRIVATE && (u.user_id.is_empty() || !contains(&acc.users, &u.user_id)) {
            return (
                Decision::Refused,
                CallbackReply {
                    toast: format!(
                        "You are not allowed to use this ARTEX bot in this group. Your user ID is {}.",
                        u.user_id
                    ),
                    edit: String::new(),
                },
            );
        }
        let Some(cb) = &self.callback else {
            return (
                Decision::Ignored,
                CallbackReply {
                    toast: "This button no longer works.".to_string(),
                    edit: String::new(),
                },
            );
        };
        let req = Request {
            kind: kind.to_string(),
            chat_id: u.chat_id.clone(),
            chat_type: u.chat_type.clone(),
            user_id: u.user_id.clone(),
            user_name: u.user_name.clone(),
            command: String::new(),
            args: u.callback_data.clone(),
            message_id: u.message_id.clone(),
        };
        (Decision::Handled, cb(ctx, req))
    }

    fn refuse(&self, key: &str, text: String) -> (Decision, String) {
        let mut guard = self.refused.lock().unwrap();
        if guard.contains(key) {
            return (Decision::Muted, String::new());
        }
        if guard.len() >= MAX_REFUSED_CHATS {
            guard.clear();
        }
        guard.insert(key.to_string());
        (Decision::Refused, text)
    }

    pub fn keep_refusals(&self, prev: Option<&Router>) {
        let Some(prev) = prev else {
            return;
        };
        if std::ptr::eq(prev, self) {
            return;
        }
        let prev_set = prev.refused.lock().unwrap().clone();
        let mut guard = self.refused.lock().unwrap();
        *guard = prev_set;
    }

    fn help(&self) -> String {
        let mut b = String::from("ARTEX bot commands:\n/help - this list");
        let mut cmds = self.commands.clone();
        cmds.sort_by(|a, b| a.name.cmp(&b.name));
        for c in cmds {
            b.push_str("\n/");
            b.push_str(&c.name);
            if !c.usage.is_empty() {
                b.push(' ');
                b.push_str(&c.usage);
            }
            if !c.summary.is_empty() {
                b.push_str(" - ");
                b.push_str(&c.summary);
            }
        }
        b
    }
}

fn parse_command(text: &str, bot_user_name: &str) -> (String, String, bool) {
    let text = text.trim();
    if !text.starts_with('/') {
        return (String::new(), text.to_string(), false);
    }
    let after_slash = &text[1..];
    let (mut head, rest) = match after_slash.find(char::is_whitespace) {
        Some(i) => (&after_slash[..i], &after_slash[i..]),
        None => (after_slash, ""),
    };
    let mut addressed = false;
    let mut target = "";
    if let Some((h, t)) = head.split_once('@') {
        head = h;
        target = t;
        addressed = true;
    }
    if head.is_empty() {
        return (String::new(), text.to_string(), false);
    }
    if addressed && !bot_user_name.is_empty() && !target.eq_ignore_ascii_case(bot_user_name) {
        return (String::new(), String::new(), true);
    }
    (head.to_ascii_lowercase(), rest.trim().to_string(), false)
}

fn contains(list: &[String], v: &str) -> bool {
    list.iter().any(|item| item == v)
}
