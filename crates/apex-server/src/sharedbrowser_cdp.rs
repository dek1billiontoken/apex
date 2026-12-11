use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, oneshot, watch, Mutex as AsyncMutex};

/// Error returned by CDP transport and RPC operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CdpError {
    Closed,
    Transport(String),
    Protocol { code: i64, message: String },
    InvalidJson(String),
}

impl fmt::Display for CdpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Closed => f.write_str("devtools connection closed"),
            Self::Transport(msg) => write!(f, "cdp transport error: {msg}"),
            Self::Protocol { code, message } => write!(f, "{message} (code {code})"),
            Self::InvalidJson(msg) => write!(f, "invalid CDP JSON: {msg}"),
        }
    }
}

impl std::error::Error for CdpError {}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdpRpcError {
    pub code: i64,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdpMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(
        default,
        rename = "sessionId",
        skip_serializing_if = "Option::is_none"
    )]
    pub session_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<CdpRpcError>,
}

/// Abstracts the read half of a CDP byte-frame transport.
pub trait CdpReader: Send {
    fn read_message<'a>(
        &'a mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, CdpError>> + Send + 'a>>;
}

/// Abstracts the write half of a CDP byte-frame transport.
pub trait CdpWriter: Send {
    fn write_message<'a>(
        &'a mut self,
        msg: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CdpError>> + Send + 'a>>;

    fn close<'a>(
        &'a mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CdpError>> + Send + 'a>>;
}

/// Speaks Chrome DevTools Protocol over `--remote-debugging-pipe`:
/// JSON messages delimited by a single `0x00` byte on FD 3 (write) / FD 4 (read).
pub struct PipeCdpReader<R> {
    reader: BufReader<R>,
}

impl<R: AsyncRead + Unpin + Send> PipeCdpReader<R> {
    pub fn new(r: R) -> Self {
        Self {
            reader: BufReader::with_capacity(64 << 10, r),
        }
    }
}

impl<R: AsyncRead + Unpin + Send> CdpReader for PipeCdpReader<R> {
    fn read_message<'a>(
        &'a mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<Vec<u8>, CdpError>> + Send + 'a>>
    {
        Box::pin(async move {
            let mut buf = Vec::new();
            let n = self
                .reader
                .read_until(0u8, &mut buf)
                .await
                .map_err(|e| CdpError::Transport(e.to_string()))?;
            if n == 0 {
                return Err(CdpError::Closed);
            }
            if buf.last() == Some(&0) {
                buf.pop();
            }
            Ok(buf)
        })
    }
}

pub struct PipeCdpWriter<W> {
    writer: W,
}

impl<W: AsyncWrite + Unpin + Send> PipeCdpWriter<W> {
    pub fn new(w: W) -> Self {
        Self { writer: w }
    }
}

impl<W: AsyncWrite + Unpin + Send> CdpWriter for PipeCdpWriter<W> {
    fn write_message<'a>(
        &'a mut self,
        msg: &'a [u8],
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CdpError>> + Send + 'a>>
    {
        Box::pin(async move {
            let mut framed = Vec::with_capacity(msg.len() + 1);
            framed.extend_from_slice(msg);
            framed.push(0);
            self.writer
                .write_all(&framed)
                .await
                .map_err(|e| CdpError::Transport(e.to_string()))?;
            self.writer
                .flush()
                .await
                .map_err(|e| CdpError::Transport(e.to_string()))?;
            Ok(())
        })
    }

    fn close<'a>(
        &'a mut self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), CdpError>> + Send + 'a>>
    {
        Box::pin(async move {
            self.writer
                .shutdown()
                .await
                .map_err(|e| CdpError::Transport(e.to_string()))
        })
    }
}

pub type CdpEventCallback = Arc<dyn Fn(&str, &str, &Value) + Send + Sync>;

struct CdpConnState {
    pending: HashMap<i64, oneshot::Sender<Result<Value, CdpError>>>,
    raw_waiters: HashMap<i64, oneshot::Sender<Vec<u8>>>,
    ev_subs: HashMap<u64, mpsc::Sender<Vec<u8>>>,
    closed: bool,
}

/// Minimal Chrome DevTools Protocol client over a browser-level transport.
/// Multiplexes page sessions with flatten mode and supports proxying
/// authenticated MCP WebSocket clients via `forward_raw` / `subscribe_raw_events`.
pub struct CdpConn {
    writer: AsyncMutex<Option<Box<dyn CdpWriter>>>,
    next_id: AtomicI64,
    next_sub_id: AtomicU64,
    state: parking_lot::Mutex<CdpConnState>,
    done_tx: watch::Sender<bool>,
    done_rx: watch::Receiver<bool>,
}

impl CdpConn {
    /// Creates a `CdpConn` from split reader/writer transports and starts the
    /// background read loop.
    pub fn new(
        mut reader: Box<dyn CdpReader>,
        writer: Box<dyn CdpWriter>,
        on_event: Option<CdpEventCallback>,
    ) -> Arc<Self> {
        let (done_tx, done_rx) = watch::channel(false);
        let conn = Arc::new(Self {
            writer: AsyncMutex::new(Some(writer)),
            next_id: AtomicI64::new(1),
            next_sub_id: AtomicU64::new(1),
            state: parking_lot::Mutex::new(CdpConnState {
                pending: HashMap::new(),
                raw_waiters: HashMap::new(),
                ev_subs: HashMap::new(),
                closed: false,
            }),
            done_tx,
            done_rx,
        });

        let weak = Arc::downgrade(&conn);
        tokio::spawn(async move {
            loop {
                let raw = match reader.read_message().await {
                    Ok(msg) => msg,
                    Err(_) => break,
                };
                if raw.is_empty() {
                    continue;
                }
                let Some(strong) = weak.upgrade() else {
                    break;
                };
                strong.handle_incoming(&raw, on_event.as_ref());
            }
            if let Some(strong) = weak.upgrade() {
                strong.shutdown().await;
            }
        });

        conn
    }

    /// Creates a `CdpConn` attached to Chromium's `--remote-debugging-pipe`.
    pub fn new_pipe<W, R>(
        w: W,
        r: R,
        on_event: Option<CdpEventCallback>,
    ) -> Arc<Self>
    where
        W: AsyncWrite + Unpin + Send + 'static,
        R: AsyncRead + Unpin + Send + 'static,
    {
        Self::new(
            Box::new(PipeCdpReader::new(r)),
            Box::new(PipeCdpWriter::new(w)),
            on_event,
        )
    }

    /// Creates an in-memory inert `CdpConn` (useful for unit tests that only
    /// exercise lock/lease arbitration without a live browser).
    pub fn new_inert() -> Arc<Self> {
        let (done_tx, done_rx) = watch::channel(false);
        Arc::new(Self {
            writer: AsyncMutex::new(None),
            next_id: AtomicI64::new(1),
            next_sub_id: AtomicU64::new(1),
            state: parking_lot::Mutex::new(CdpConnState {
                pending: HashMap::new(),
                raw_waiters: HashMap::new(),
                ev_subs: HashMap::new(),
                closed: false,
            }),
            done_tx,
            done_rx,
        })
    }

    fn handle_incoming(&self, raw: &[u8], on_event: Option<&CdpEventCallback>) {
        let Ok(msg) = serde_json::from_slice::<CdpMessage>(raw) else {
            return;
        };
        if let Some(id) = msg.id.filter(|&id| id != 0) {
            let (pending_tx, raw_tx) = {
                let mut st = self.state.lock();
                (st.pending.remove(&id), st.raw_waiters.remove(&id))
            };
            if let Some(tx) = raw_tx {
                let _ = tx.send(raw.to_vec());
                return;
            }
            if let Some(tx) = pending_tx {
                if let Some(err) = msg.error {
                    let _ = tx.send(Err(CdpError::Protocol {
                        code: err.code,
                        message: err.message,
                    }));
                } else {
                    let _ = tx.send(Ok(msg.result.unwrap_or(Value::Null)));
                }
            }
            return;
        }

        if let Some(method) = msg.method.as_deref().filter(|m| !m.is_empty()) {
            if let Some(cb) = on_event {
                let sid = msg.session_id.as_deref().unwrap_or("");
                let params = msg.params.as_ref().unwrap_or(&Value::Null);
                cb(method, sid, params);
            }
            self.broadcast_raw_event(raw);
        }
    }

    fn broadcast_raw_event(&self, raw: &[u8]) {
        let st = self.state.lock();
        if st.ev_subs.is_empty() {
            return;
        }
        for tx in st.ev_subs.values() {
            let _ = tx.try_send(raw.to_vec());
        }
    }

    /// Delivers raw CDP event JSON frames to a proxied MCP client.
    /// Returns the receiver and a subscription ID for `unsubscribe_raw_events`.
    pub fn subscribe_raw_events(&self) -> (mpsc::Receiver<Vec<u8>>, u64) {
        let (tx, rx) = mpsc::channel(128);
        let sub_id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let mut st = self.state.lock();
        if !st.closed {
            st.ev_subs.insert(sub_id, tx);
        }
        (rx, sub_id)
    }

    pub fn unsubscribe_raw_events(&self, sub_id: u64) {
        let mut st = self.state.lock();
        st.ev_subs.remove(&sub_id);
    }

    /// Sends one client CDP JSON-RPC command over the shared connection with a
    /// remapped internal ID, returning the raw reply JSON with the client's
    /// original ID restored.
    pub async fn forward_raw(&self, client_frame: &[u8]) -> Result<Option<Vec<u8>>, CdpError> {
        let mut envelope: serde_json::Map<String, Value> = serde_json::from_slice(client_frame)
            .map_err(|e| CdpError::InvalidJson(e.to_string()))?;

        let Some(orig_id) = envelope.get("id").cloned() else {
            // Notification without id: forward directly.
            self.write_raw(client_frame).await?;
            return Ok(None);
        };

        let internal_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut st = self.state.lock();
            if st.closed {
                return Err(CdpError::Closed);
            }
            st.raw_waiters.insert(internal_id, tx);
        }

        envelope.insert("id".to_string(), Value::from(internal_id));
        let out = match serde_json::to_vec(&envelope) {
            Ok(v) => v,
            Err(e) => {
                self.state.lock().raw_waiters.remove(&internal_id);
                return Err(CdpError::InvalidJson(e.to_string()));
            }
        };

        if let Err(e) = self.write_raw(&out).await {
            self.state.lock().raw_waiters.remove(&internal_id);
            return Err(e);
        }

        let reply = rx.await.map_err(|_| CdpError::Closed)?;
        if reply.is_empty() {
            return Err(CdpError::Closed);
        }

        match serde_json::from_slice::<serde_json::Map<String, Value>>(&reply) {
            Ok(mut rep_env) => {
                rep_env.insert("id".to_string(), orig_id);
                let bytes = serde_json::to_vec(&rep_env)
                    .map_err(|e| CdpError::InvalidJson(e.to_string()))?;
                Ok(Some(bytes))
            }
            Err(_) => Ok(Some(reply)),
        }
    }

    async fn write_raw(&self, raw: &[u8]) -> Result<(), CdpError> {
        let mut guard = self.writer.lock().await;
        let Some(writer) = guard.as_mut() else {
            return Err(CdpError::Closed);
        };
        writer.write_message(raw).await
    }

    /// Sends one command and waits for its reply. `session_id` is empty for
    /// browser-level commands (`Target.*`, `Browser.*`).
    pub async fn call(
        &self,
        session_id: &str,
        method: &str,
        params: Option<Value>,
    ) -> Result<Value, CdpError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut st = self.state.lock();
            if st.closed {
                return Err(CdpError::Closed);
            }
            st.pending.insert(id, tx);
        }

        let mut msg = serde_json::Map::new();
        msg.insert("id".to_string(), Value::from(id));
        msg.insert("method".to_string(), Value::from(method));
        if let Some(p) = params {
            msg.insert("params".to_string(), p);
        }
        if !session_id.is_empty() {
            msg.insert("sessionId".to_string(), Value::from(session_id));
        }
        let raw = match serde_json::to_vec(&msg) {
            Ok(v) => v,
            Err(e) => {
                self.state.lock().pending.remove(&id);
                return Err(CdpError::InvalidJson(e.to_string()));
            }
        };

        if let Err(e) = self.write_raw(&raw).await {
            self.state.lock().pending.remove(&id);
            return Err(e);
        }

        rx.await.map_err(|_| CdpError::Closed)?
    }

    /// Issues a command without waiting for the reply (e.g. screencast frame acks).
    pub fn send(&self, conn: &Arc<Self>, session_id: &str, method: &str, params: Option<Value>) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut msg = serde_json::Map::new();
        msg.insert("id".to_string(), Value::from(id));
        msg.insert("method".to_string(), Value::from(method));
        if let Some(p) = params {
            msg.insert("params".to_string(), p);
        }
        if !session_id.is_empty() {
            msg.insert("sessionId".to_string(), Value::from(session_id));
        }
        let Ok(raw) = serde_json::to_vec(&msg) else {
            return;
        };
        let this = Arc::clone(conn);
        tokio::spawn(async move {
            let _ = this.write_raw(&raw).await;
        });
    }

    /// Ends the connection; pending calls fail with `CdpError::Closed`.
    pub async fn shutdown(&self) {
        let (pending, raw_waiters) = {
            let mut st = self.state.lock();
            if st.closed {
                return;
            }
            st.closed = true;
            st.ev_subs.clear();
            (
                std::mem::take(&mut st.pending),
                std::mem::take(&mut st.raw_waiters),
            )
        };
        for (_, tx) in pending {
            let _ = tx.send(Err(CdpError::Closed));
        }
        drop(raw_waiters);
        if let Some(mut writer) = self.writer.lock().await.take() {
            let _ = writer.close().await;
        }
        let _ = self.done_tx.send(true);
    }

    /// Returns a watch receiver that becomes `true` when the connection closes.
    pub fn done(&self) -> watch::Receiver<bool> {
        self.done_rx.clone()
    }

    pub fn is_closed(&self) -> bool {
        self.state.lock().closed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn pipe_transport_round_trip_and_forward_raw_restores_id() {
        let (c2p_r, mut c2p_w) = tokio::io::duplex(64 * 1024);
        let (p2c_r, p2c_w) = tokio::io::duplex(64 * 1024);

        // Fake browser echoing NUL-delimited CDP frames.
        tokio::spawn(async move {
            let mut reader = PipeCdpReader::new(p2c_r);
            loop {
                let Ok(raw) = reader.read_message().await else {
                    break;
                };
                let Ok(req) = serde_json::from_slice::<Value>(&raw) else {
                    continue;
                };
                let id = req.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                let method = req
                    .get("method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let resp = json!({
                    "id": id,
                    "result": { "echo": method }
                });
                let mut bytes = serde_json::to_vec(&resp).unwrap();
                bytes.push(0);
                if c2p_w.write_all(&bytes).await.is_err() {
                    break;
                }
                let _ = c2p_w.flush().await;
            }
        });

        let conn = CdpConn::new_pipe(p2c_w, c2p_r, None);

        // Direct RPC call
        let res = conn.call("", "Target.getTargets", None).await.unwrap();
        assert_eq!(res["echo"], "Target.getTargets");

        // ForwardRaw with client id=42 restores id=42
        let client_req = serde_json::to_vec(&json!({
            "id": 42,
            "method": "Browser.getVersion"
        }))
        .unwrap();
        let reply_bytes = conn.forward_raw(&client_req).await.unwrap().unwrap();
        let reply: Value = serde_json::from_slice(&reply_bytes).unwrap();
        assert_eq!(reply["id"], 42);
        assert_eq!(reply["result"]["echo"], "Browser.getVersion");

        conn.shutdown().await;
        assert!(conn.is_closed());
    }

    #[tokio::test]
    async fn cdp_events_reach_callback_and_subscribers() {
        let (c2p_r, mut c2p_w) = tokio::io::duplex(64 * 1024);
        let (_p2c_r, p2c_w) = tokio::io::duplex(64 * 1024);

        let seen = Arc::new(parking_lot::Mutex::new(Vec::<(String, String)>::new()));
        let seen_cb = Arc::clone(&seen);
        let cb: CdpEventCallback = Arc::new(move |method, sid, _params| {
            seen_cb.lock().push((method.to_string(), sid.to_string()));
        });

        let conn = CdpConn::new_pipe(p2c_w, c2p_r, Some(cb));
        let (mut sub_rx, sub_id) = conn.subscribe_raw_events();

        let ev = serde_json::to_vec(&json!({
            "method": "Page.screencastFrame",
            "sessionId": "sess-1",
            "params": { "data": "abc" }
        }))
        .unwrap();
        let mut framed = ev.clone();
        framed.push(0);
        c2p_w.write_all(&framed).await.unwrap();
        c2p_w.flush().await.unwrap();

        let got = tokio::time::timeout(std::time::Duration::from_secs(2), sub_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, ev);
        assert_eq!(
            seen.lock().as_slice(),
            &[("Page.screencastFrame".to_string(), "sess-1".to_string())]
        );

        conn.unsubscribe_raw_events(sub_id);
        conn.shutdown().await;
    }
}
