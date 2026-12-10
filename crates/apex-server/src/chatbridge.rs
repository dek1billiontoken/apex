use apex_chatbridge::{Access, Command, Decision, Identity, Request, Router};
use apex_db::DB;
use apex_notify::{CallContext, ConfigMap};
use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

pub const CHAT_BRIDGE_IDLE_WAIT: Duration = Duration::from_secs(30);
pub const CHAT_BRIDGE_MIN_RETRY: Duration = Duration::from_secs(2);
pub const CHAT_BRIDGE_MAX_RETRY: Duration = Duration::from_secs(60);
pub const CHAT_BRIDGE_EMPTY_POLL_WAIT: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Serialize)]
pub struct ChatBridgeStatus {
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bot: Option<Identity>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub last_error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_poll_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_update_at: Option<DateTime<Utc>>,
}

impl Default for ChatBridgeStatus {
    fn default() -> Self {
        Self {
            state: "off".to_string(),
            bot: None,
            last_error: String::new(),
            last_error_at: None,
            last_poll_at: None,
            last_update_at: None,
        }
    }
}

struct ChatBridgeState {
    wake: Arc<Notify>,
    poll_ctx: Option<CallContext>,
    status: ChatBridgeStatus,
    router: Option<Arc<Router>>,
    sig: String,
    retry: Duration,
}

impl ChatBridgeState {
    fn new() -> Self {
        Self {
            wake: Arc::new(Notify::new()),
            poll_ctx: None,
            status: ChatBridgeStatus::default(),
            router: None,
            sig: String::new(),
            retry: Duration::ZERO,
        }
    }
}

/// Manages inbound chat bridge long-poll loops across all registered
/// `apex_chatbridge` transports.
pub struct ChatBridgeRunner {
    db: Arc<DB>,
    state: Mutex<HashMap<String, ChatBridgeState>>,
    cancel: CancellationToken,
}

impl ChatBridgeRunner {
    pub fn new(db: Arc<DB>) -> Arc<Self> {
        Arc::new(Self {
            db,
            state: Mutex::new(HashMap::new()),
            cancel: CancellationToken::new(),
        })
    }

    pub fn stop(&self) {
        self.cancel.cancel();
        let guard = self.state.lock();
        for st in guard.values() {
            if let Some(ctx) = &st.poll_ctx {
                ctx.cancel();
            }
            st.wake.notify_one();
        }
    }

    pub fn status(&self, kind: &str) -> ChatBridgeStatus {
        self.state
            .lock()
            .get(kind)
            .map(|s| s.status.clone())
            .unwrap_or_default()
    }

    /// Forces the loop for `kind` to re-read its saved configuration immediately,
    /// interrupting any poll currently in flight.
    pub fn reload(&self, kind: &str) {
        let wake = {
            let mut guard = self.state.lock();
            let st = guard
                .entry(kind.to_string())
                .or_insert_with(ChatBridgeState::new);
            if let Some(ctx) = &st.poll_ctx {
                ctx.cancel();
            }
            st.sig.clear();
            st.retry = Duration::ZERO;
            Arc::clone(&st.wake)
        };
        wake.notify_one();
    }

    pub fn start(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            this.run().await;
        })
    }

    pub async fn run(self: Arc<Self>) {
        let mut handles = Vec::new();
        for kind in apex_chatbridge::kinds() {
            let this = Arc::clone(&self);
            let kind_owned = kind.to_string();
            handles.push(tokio::spawn(async move {
                this.loop_kind(&kind_owned).await;
            }));
        }
        for h in handles {
            let _ = h.await;
        }
    }

    async fn loop_kind(&self, kind: &str) {
        let wake = {
            let mut guard = self.state.lock();
            let st = guard
                .entry(kind.to_string())
                .or_insert_with(ChatBridgeState::new);
            Arc::clone(&st.wake)
        };

        while !self.cancel.is_cancelled() {
            let wait = self.step(kind).await;
            if wait.is_zero() {
                continue;
            }
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = wake.notified() => {}
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }

    /// Runs one poll-and-dispatch round for `kind`, returning how long to wait
    /// before the next round (`Duration::ZERO` = poll immediately).
    pub async fn step(&self, kind: &str) -> Duration {
        if apex_chatbridge::get_transport(kind).is_none() {
            return CHAT_BRIDGE_IDLE_WAIT;
        }
        let bridge = match self.db.chat_bridge_by_kind(kind).await {
            Ok(b) if b.enabled => b,
            Ok(_) | Err(apex_db::DbError::NotFound(_)) => {
                self.set_off(kind);
                return CHAT_BRIDGE_IDLE_WAIT;
            }
            Err(err) => return self.fail(kind, format!("load configuration: {err}")),
        };

        let Some(cfg): Option<ConfigMap> = bridge.config.as_object().cloned() else {
            return self.fail(kind, "configuration is not a JSON object".to_string());
        };
        if let Some(tr) = apex_chatbridge::get_transport(kind) {
            if let Err(err) = tr.validate(&cfg) {
                return self.fail(kind, err);
            }
        }

        let sig = config_sig(&bridge.config.to_string());
        let (known, existing_router, prev_bot_id) = {
            let mut guard = self.state.lock();
            let st = guard
                .entry(kind.to_string())
                .or_insert_with(ChatBridgeState::new);
            (
                st.sig == sig && st.router.is_some(),
                st.router.clone(),
                st.status.bot.as_ref().map(|b| b.id.clone()),
            )
        };

        let router = if known {
            existing_router.unwrap()
        } else {
            self.set_state(kind, "connecting");
            let kind_owned = kind.to_string();
            let cfg_clone = cfg.clone();
            let identity_res = tokio::task::spawn_blocking(move || {
                let tr = apex_chatbridge::get_transport(&kind_owned).unwrap();
                tr.identity(&CallContext::background(), &cfg_clone)
            })
            .await;

            let me = match identity_res {
                Ok(Ok(id)) => id,
                Ok(Err(err)) => return self.fail(kind, err.to_string()),
                Err(err) => return self.fail(kind, format!("identity task failed: {err}")),
            };

            let mut router_val = Router::new();
            router_val.bot_user_name = me.username.clone();
            router_val.commands = default_chat_bridge_commands();
            let r = Arc::new(router_val);
            if prev_bot_id.as_deref() == Some(me.id.as_str()) {
                r.keep_refusals(existing_router.as_deref());
            }
            {
                let mut guard = self.state.lock();
                let st = guard
                    .entry(kind.to_string())
                    .or_insert_with(ChatBridgeState::new);
                st.sig = sig;
                st.router = Some(Arc::clone(&r));
                st.status.bot = Some(me.clone());
            }
            info!(
                kind,
                bot = %me.username,
                allowed_chats = bridge.allowed_chats.len(),
                allowed_users = bridge.allowed_users.len(),
                "[chatbridge] online"
            );
            r
        };

        let poll_ctx = CallContext::background();
        {
            let mut guard = self.state.lock();
            if let Some(st) = guard.get_mut(kind) {
                st.poll_ctx = Some(poll_ctx.clone());
            }
        }
        let kind_owned = kind.to_string();
        let cfg_clone = cfg.clone();
        let offset = bridge.poll_offset;
        let poll_res = tokio::task::spawn_blocking(move || {
            let tr = apex_chatbridge::get_transport(&kind_owned).unwrap();
            tr.poll(&poll_ctx, &cfg_clone, offset)
        })
        .await;
        {
            let mut guard = self.state.lock();
            if let Some(st) = guard.get_mut(kind) {
                st.poll_ctx = None;
            }
        }

        let updates = match poll_res {
            Ok(Ok(u)) => u,
            Ok(Err(err)) => return self.fail(kind, err.to_string()),
            Err(err) => return self.fail(kind, format!("poll task failed: {err}")),
        };

        self.mark_online(kind, !updates.is_empty());
        if updates.is_empty() {
            return CHAT_BRIDGE_EMPTY_POLL_WAIT;
        }

        // Commit cursor before acting so a crash drops updates rather than replaying commands.
        if let Some(max_id) = updates.iter().map(|u| u.id).max() {
            if let Err(err) = self
                .db
                .set_chat_bridge_offset(kind, max_id + 1, bridge.config_version)
                .await
            {
                warn!(kind, err = %err, "[chatbridge] failed to persist poll offset");
            }
        }

        let access = Access {
            chats: bridge.allowed_chats,
            users: bridge.allowed_users,
        };
        for upd in updates {
            let kind_owned = kind.to_string();
            let cfg_clone = cfg.clone();
            let router_clone = Arc::clone(&router);
            let access_clone = access.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let Some(tr) = apex_chatbridge::get_transport(&kind_owned) else {
                    return;
                };
                let ctx = CallContext::background();
                if !upd.callback_id.is_empty() {
                    let (decision, reply) =
                        router_clone.route_callback(&ctx, &kind_owned, &access_clone, &upd);
                    if decision == Decision::Handled {
                        let _ = tr.answer_callback(&ctx, &cfg_clone, &upd.callback_id, &reply.toast);
                        if !reply.edit.is_empty() && !upd.message_id.is_empty() {
                            let _ = tr.edit_text(
                                &ctx,
                                &cfg_clone,
                                &upd.chat_id,
                                &upd.message_id,
                                &reply.edit,
                            );
                        }
                    }
                } else {
                    let (decision, reply) =
                        router_clone.route(&ctx, &kind_owned, &access_clone, &upd);
                    if (decision == Decision::Handled || decision == Decision::Refused)
                        && !reply.is_empty()
                    {
                        let _ = tr.send(&ctx, &cfg_clone, &upd.chat_id, &reply);
                    }
                }
            })
            .await;
        }

        Duration::ZERO
    }

    fn set_off(&self, kind: &str) {
        let mut guard = self.state.lock();
        let st = guard
            .entry(kind.to_string())
            .or_insert_with(ChatBridgeState::new);
        st.status.state = "off".to_string();
        st.status.last_error.clear();
        st.retry = Duration::ZERO;
    }

    fn set_state(&self, kind: &str, state: &str) {
        let mut guard = self.state.lock();
        let st = guard
            .entry(kind.to_string())
            .or_insert_with(ChatBridgeState::new);
        st.status.state = state.to_string();
    }

    fn mark_online(&self, kind: &str, had_updates: bool) {
        let now = Utc::now();
        let mut guard = self.state.lock();
        let st = guard
            .entry(kind.to_string())
            .or_insert_with(ChatBridgeState::new);
        st.status.state = "online".to_string();
        st.status.last_error.clear();
        st.status.last_poll_at = Some(now);
        if had_updates {
            st.status.last_update_at = Some(now);
        }
        st.retry = Duration::ZERO;
    }

    fn fail(&self, kind: &str, msg: String) -> Duration {
        let now = Utc::now();
        let mut guard = self.state.lock();
        let st = guard
            .entry(kind.to_string())
            .or_insert_with(ChatBridgeState::new);
        st.status.state = "error".to_string();
        st.status.last_error = msg;
        st.status.last_error_at = Some(now);
        st.retry = if st.retry.is_zero() {
            CHAT_BRIDGE_MIN_RETRY
        } else {
            (st.retry * 2).min(CHAT_BRIDGE_MAX_RETRY)
        };
        st.retry
    }
}

pub fn default_chat_bridge_commands() -> Vec<Command> {
    vec![Command {
        name: "whoami".to_string(),
        usage: String::new(),
        summary: "show this chat's ID and your user ID".to_string(),
        run: Arc::new(|_ctx: &CallContext, req: Request| {
            format!("Chat ID: {}\nYour user ID: {}", req.chat_id, req.user_id)
        }),
    }]
}

pub fn config_sig(raw: &str) -> String {
    let digest = Sha256::digest(raw.as_bytes());
    hex::encode(digest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_sig_is_deterministic_sha256_hex() {
        let a = config_sig(r#"{"token":"abc"}"#);
        let b = config_sig(r#"{"token":"abc"}"#);
        let c = config_sig(r#"{"token":"xyz"}"#);
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 64);
    }
}
