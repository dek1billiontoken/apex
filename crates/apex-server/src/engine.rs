use parking_lot::Mutex;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio_util::sync::CancellationToken;

use crate::manager::Manager;

pub struct Engine {
    mgr: Arc<Manager>,
    llm_ready: AtomicBool,
    active_task_id: Mutex<Option<i64>>,
    task_tokens: Mutex<HashMap<i64, CancellationToken>>,
    intent_tokens: Mutex<HashMap<i64, CancellationToken>>,
    chat_tokens: Mutex<HashMap<String, CancellationToken>>,
    side_tokens: Mutex<HashMap<String, CancellationToken>>,
}

impl Engine {
    pub fn new(mgr: Arc<Manager>) -> Arc<Self> {
        Arc::new(Self {
            mgr,
            llm_ready: AtomicBool::new(false),
            active_task_id: Mutex::new(None),
            task_tokens: Mutex::new(HashMap::new()),
            intent_tokens: Mutex::new(HashMap::new()),
            chat_tokens: Mutex::new(HashMap::new()),
            side_tokens: Mutex::new(HashMap::new()),
        })
    }

    pub fn ready(&self) -> bool {
        self.llm_ready.load(Ordering::SeqCst)
    }

    pub fn set_ready(&self, ready: bool) {
        self.llm_ready.store(ready, Ordering::SeqCst);
    }

    pub fn active_task_id(&self) -> Option<i64> {
        *self.active_task_id.lock()
    }

    pub fn set_active_task_id(&self, task_id: Option<i64>) {
        *self.active_task_id.lock() = task_id;
    }

    pub fn register_task_token(&self, task_id: i64) -> CancellationToken {
        let tok = CancellationToken::new();
        self.task_tokens.lock().insert(task_id, tok.clone());
        tok
    }

    pub fn cancel_task(&self, task_id: i64) {
        if let Some(tok) = self.task_tokens.lock().remove(&task_id) {
            tok.cancel();
        }
    }

    pub fn register_intent_token(&self, intent_id: i64) -> CancellationToken {
        let tok = CancellationToken::new();
        self.intent_tokens.lock().insert(intent_id, tok.clone());
        tok
    }

    pub fn cancel_intent(&self, intent_id: i64) {
        if let Some(tok) = self.intent_tokens.lock().remove(&intent_id) {
            tok.cancel();
        }
    }

    pub fn register_chat_token(&self, key: impl Into<String>) -> CancellationToken {
        let tok = CancellationToken::new();
        self.chat_tokens.lock().insert(key.into(), tok.clone());
        tok
    }

    pub fn cancel_chat(&self, key: &str) -> bool {
        if let Some(tok) = self.chat_tokens.lock().remove(key) {
            tok.cancel();
            true
        } else {
            false
        }
    }

    /// Forgets the token of a chat turn that ended on its own (no cancel).
    pub fn release_chat(&self, key: &str) {
        self.chat_tokens.lock().remove(key);
    }

    pub fn is_chat_running(&self, key: &str) -> bool {
        self.chat_tokens
            .lock()
            .get(key)
            .map(|t| !t.is_cancelled())
            .unwrap_or(false)
    }

    pub fn register_side_token(&self, request_id: impl Into<String>) -> CancellationToken {
        let tok = CancellationToken::new();
        self.side_tokens.lock().insert(request_id.into(), tok.clone());
        tok
    }

    pub fn cancel_side(&self, request_id: &str) -> bool {
        if let Some(tok) = self.side_tokens.lock().remove(request_id) {
            tok.cancel();
            true
        } else {
            false
        }
    }

    pub async fn wait(&self, _timeout: Duration) -> Result<(), String> {
        let toks: Vec<CancellationToken> = self
            .task_tokens
            .lock()
            .drain()
            .map(|(_, t)| t)
            .collect();
        for t in toks {
            t.cancel();
        }
        let itoks: Vec<CancellationToken> = self
            .intent_tokens
            .lock()
            .drain()
            .map(|(_, t)| t)
            .collect();
        for t in itoks {
            t.cancel();
        }
        Ok(())
    }

    pub async fn flush_llm_health(&self) {
        let _ = &self.mgr;
    }
}
