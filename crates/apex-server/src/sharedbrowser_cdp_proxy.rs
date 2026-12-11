use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use axum::{Json, Router};
use futures::{SinkExt, StreamExt};
use parking_lot::Mutex;
use rand::RngCore;
use serde_json::json;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::sharedbrowser::SharedBrowser;
use crate::sharedbrowser_cdp::CdpConn;

const MAX_WS_FRAME_BYTES: usize = 32 << 20;

/// Server-owned authenticated CDP endpoint exposed to `playwright-mcp`.
///
/// Every agent run receives an ephemeral 256-bit random token that is revoked
/// when the run finishes. Unauthenticated callers receive `401 Unauthorized`,
/// and requests while the operator holds control or another holder owns the
/// lease receive `403 Forbidden`.
pub struct CdpProxy {
    browser: Arc<SharedBrowser>,
    addr: SocketAddr,
    tokens: Mutex<HashMap<String, String>>, // token -> holder
    shutdown_tx: Mutex<Option<oneshot::Sender<()>>>,
}

impl CdpProxy {
    /// Binds an ephemeral loopback listener (`127.0.0.1:0`) and serves the
    /// authenticated CDP HTTP/WebSocket proxy.
    pub async fn start(browser: Arc<SharedBrowser>) -> anyhow::Result<Arc<Self>> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let (tx, rx) = oneshot::channel::<()>();

        let proxy = Arc::new(Self {
            browser,
            addr,
            tokens: Mutex::new(HashMap::new()),
            shutdown_tx: Mutex::new(Some(tx)),
        });

        let app = Router::new()
            .fallback(any(proxy_handler))
            .with_state(Arc::clone(&proxy));

        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = rx.await;
                })
                .await;
        });

        Ok(proxy)
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn close(&self) {
        self.tokens.lock().clear();
        if let Some(tx) = self.shutdown_tx.lock().take() {
            let _ = tx.send(());
        }
    }

    /// Mints an ephemeral 256-bit hex token for `holder` and returns
    /// `(token, ws_endpoint, revoke_fn)`.
    pub fn issue_token(
        self: &Arc<Self>,
        holder: &str,
    ) -> (String, String, Box<dyn FnOnce() + Send>) {
        let mut raw = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut raw);
        let token = hex::encode(raw);
        self.tokens
            .lock()
            .insert(token.clone(), holder.to_string());
        let endpoint = format!("ws://{}/cdp/{}/devtools/browser", self.addr, token);
        let this = Arc::clone(self);
        let tok_clone = token.clone();
        let revoke: Box<dyn FnOnce() + Send> = Box::new(move || {
            this.revoke_token(&tok_clone);
        });
        (token, endpoint, revoke)
    }

    pub fn revoke_token(&self, token: &str) {
        if token.is_empty() {
            return;
        }
        self.tokens.lock().remove(token);
    }

    /// Extracts the bearer token from `Authorization: Bearer <tok>` or the
    /// `/cdp/<token>/...` path prefix and matches it in constant time.
    pub fn authenticate(
        &self,
        path: &str,
        auth_header: Option<&str>,
    ) -> Option<(String, String, String)> {
        let (token, rest_path) = if let Some(trimmed) = path.strip_prefix("/cdp/") {
            if let Some((tok, rest)) = trimmed.split_once('/') {
                (tok.to_string(), format!("/{rest}"))
            } else {
                (trimmed.to_string(), "/".to_string())
            }
        } else if let Some(auth) = auth_header {
            if let Some(tok) = auth.strip_prefix("Bearer ") {
                (tok.trim().to_string(), path.to_string())
            } else {
                return None;
            }
        } else {
            return None;
        };

        if token.is_empty() {
            return None;
        }

        let tokens = self.tokens.lock();
        let mut matched_holder: Option<String> = None;
        for (k, h) in tokens.iter() {
            if k.len() == token.len() && bool::from(k.as_bytes().ct_eq(token.as_bytes())) {
                matched_holder = Some(h.clone());
            }
        }
        matched_holder.map(|holder| (token, holder, rest_path))
    }

    pub fn is_token_valid(&self, token: &str) -> bool {
        self.tokens.lock().contains_key(token)
    }
}

async fn proxy_handler(
    State(proxy): State<Arc<CdpProxy>>,
    uri: Uri,
    headers: HeaderMap,
    ws_upgrade: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());
    let Some((token, holder, rest)) = proxy.authenticate(uri.path(), auth_header) else {
        return (
            StatusCode::UNAUTHORIZED,
            "unauthorized: valid per-run CDP token required",
        )
            .into_response();
    };

    let access = proxy.browser.proxy_access_check(&holder);
    if access.operator_active {
        return (
            StatusCode::FORBIDDEN,
            "forbidden: human operator holds control of the shared browser",
        )
            .into_response();
    }
    if access.lease_blocked {
        return (
            StatusCode::FORBIDDEN,
            "forbidden: shared browser lease held by another run",
        )
            .into_response();
    }
    let Some(conn) = access.conn else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "shared browser is not running",
        )
            .into_response();
    };

    if let Ok(ws) = ws_upgrade {
        return ws
            .max_message_size(MAX_WS_FRAME_BYTES)
            .on_upgrade(move |socket| handle_ws(proxy, socket, token, holder, conn));
    }

    match rest.as_str() {
        "/json/version" => {
            let ws_url = format!("ws://{}/cdp/{}/devtools/browser", proxy.addr, token);
            (
                StatusCode::OK,
                Json(json!({
                    "Browser": "ARTEX-Shared-Browser",
                    "Protocol-Version": "1.3",
                    "webSocketDebuggerUrl": ws_url,
                })),
            )
                .into_response()
        }
        "/json" | "/json/list" => (StatusCode::OK, Json(json!([]))).into_response(),
        _ => StatusCode::NOT_FOUND.into_response(),
    }
}

async fn handle_ws(
    proxy: Arc<CdpProxy>,
    socket: WebSocket,
    token: String,
    holder: String,
    conn: Arc<CdpConn>,
) {
    let (mut ws_tx, mut ws_rx) = socket.split();
    let (mut ev_rx, sub_id) = conn.subscribe_raw_events();
    let mut done_rx = conn.done();

    let (reply_tx, mut reply_rx) = tokio::sync::mpsc::channel::<String>(64);

    // Writer task: forwards both CDP events and RPC replies to the WS client.
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = done_rx.changed() => {
                    if *done_rx.borrow() {
                        break;
                    }
                }
                ev = ev_rx.recv() => {
                    let Some(bytes) = ev else { break; };
                    if let Ok(text) = String::from_utf8(bytes) {
                        if ws_tx.send(Message::Text(text.into())).await.is_err() {
                            break;
                        }
                    }
                }
                rep = reply_rx.recv() => {
                    let Some(text) = rep else { break; };
                    if ws_tx.send(Message::Text(text.into())).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = ws_tx.close().await;
    });

    while let Some(Ok(msg)) = ws_rx.next().await {
        let frame_bytes = match msg {
            Message::Text(t) => t.as_bytes().to_vec(),
            Message::Binary(b) => b.to_vec(),
            Message::Close(_) => break,
            Message::Ping(_) | Message::Pong(_) => continue,
        };

        // Re-check token validity, operator lock, and lease on every message.
        if !proxy.is_token_valid(&token) {
            break;
        }
        let access = proxy.browser.proxy_access_check(&holder);
        if access.operator_active || access.lease_blocked {
            break;
        }

        match conn.forward_raw(&frame_bytes).await {
            Ok(Some(reply_bytes)) => {
                if let Ok(text) = String::from_utf8(reply_bytes) {
                    if reply_tx.send(text).await.is_err() {
                        break;
                    }
                }
            }
            Ok(None) => {}
            Err(_) => break,
        }
    }

    conn.unsubscribe_raw_events(sub_id);
    drop(reply_tx);
    writer_task.abort();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sharedbrowser::{SharedBrowser, SharedBrowserConfig};

    #[test]
    fn authenticate_extracts_path_and_bearer_tokens_in_constant_time() {
        let browser = SharedBrowser::new(SharedBrowserConfig::default());
        let rt = tokio::runtime::Runtime::new().unwrap();
        let proxy = rt.block_on(CdpProxy::start(browser)).unwrap();

        let (tok, _ep, revoke) = proxy.issue_token("t1/i1");
        assert!(proxy.is_token_valid(&tok));

        // Path prefix token
        let res = proxy.authenticate(&format!("/cdp/{tok}/json/version"), None);
        assert_eq!(
            res,
            Some((tok.clone(), "t1/i1".to_string(), "/json/version".to_string()))
        );

        // Bearer header token
        let res2 = proxy.authenticate("/json/list", Some(&format!("Bearer {tok}")));
        assert_eq!(
            res2,
            Some((tok.clone(), "t1/i1".to_string(), "/json/list".to_string()))
        );

        // Wrong token rejected
        assert!(proxy.authenticate("/cdp/wrongtoken/json/version", None).is_none());
        assert!(proxy.authenticate("/json/version", None).is_none());

        // Revocation invalidates immediately
        revoke();
        assert!(!proxy.is_token_valid(&tok));
        assert!(proxy
            .authenticate(&format!("/cdp/{tok}/json/version"), None)
            .is_none());

        proxy.close();
    }
}
