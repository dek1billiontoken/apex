use axum::extract::State;
use axum::http::StatusCode;
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::routing::{get, post};
use axum::{Json, Router};
use futures::stream::{self, Stream};
use serde::Deserialize;
use serde_json::Value;
use std::convert::Infallible;
use std::sync::Arc;
use std::time::Duration;

use crate::error::{ok_json, ApiError, ApiResult};
use crate::sharedbrowser::{SbInput, SharedBrowser, SharedBrowserStatus};
use crate::sharedbrowser_guard::{
    browser_mcp_proxy, is_shared_browser_mcp, json_str_map, json_str_slice, sanitize_profile_scope,
};
use crate::Server;

const DISABLED_ERR: &str =
    "the shared browser is turned off (opt-in via -shared-browser or ARTEX_SHARED_BROWSER=true)";

#[derive(Clone)]
pub struct SharedBrowserApiState {
    pub server: Arc<Server>,
    pub browser: Option<Arc<SharedBrowser>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BrowserStartRequest {
    #[serde(default)]
    pub task_id: Option<i64>,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BrowserControlRequest {
    pub action: String,
    #[serde(default)]
    pub target: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BrowserInputRequest {
    pub events: Vec<SbInput>,
}

/// Builds an Axum router for the `/api/browser/*` endpoints.
pub fn shared_browser_router(state: SharedBrowserApiState) -> Router {
    Router::new()
        .route("/api/browser/status", get(browser_status))
        .route("/api/browser/stream", get(browser_stream))
        .route("/api/browser/start", post(browser_start))
        .route("/api/browser/control", post(browser_control))
        .route("/api/browser/input", post(browser_input))
        .with_state(state)
}

pub fn browser_status_snapshot(browser: Option<&Arc<SharedBrowser>>) -> SharedBrowserStatus {
    match browser {
        Some(b) => b.status(),
        None => SharedBrowserStatus::disabled(),
    }
}

/// `GET /api/browser/status` — state: running, tabs, who drives it, CAPTCHA seen.
pub async fn browser_status(
    State(state): State<SharedBrowserApiState>,
) -> ApiResult<Json<Value>> {
    ok_json(browser_status_snapshot(state.browser.as_ref()))
}

/// `POST /api/browser/start` — starts the browser (opt-in; optional
/// `{task_id|session_id}` profile scope).
pub async fn browser_start(
    State(state): State<SharedBrowserApiState>,
    body: Option<Json<BrowserStartRequest>>,
) -> ApiResult<Json<Value>> {
    let browser = state
        .browser
        .as_ref()
        .ok_or_else(|| ApiError::conflict(DISABLED_ERR))?;

    let mut scope = "operator".to_string();
    if let Some(Json(req)) = body {
        if let Some(tid) = req.task_id.filter(|&id| id > 0) {
            scope = format!("task-{tid}");
        } else if let Some(sid) = req.session_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            scope = format!("session-{}", sanitize_profile_scope(sid));
        }
    }

    let (mut proxy, mut ca_cert_path) = (String::new(), String::new());
    if let Ok(servers) = state.server.db().list_mcp().await {
        for m in &servers {
            if is_shared_browser_mcp(m) {
                (proxy, ca_cert_path) =
                    browser_mcp_proxy(&json_str_slice(&m.args), &json_str_map(&m.env));
                break;
            }
        }
    }

    tokio::time::timeout(
        Duration::from_secs(45),
        browser.ensure(&scope, &proxy, &ca_cert_path, ""),
    )
    .await
    .map_err(|_| ApiError::internal("start the shared browser: timed out"))?
    .map_err(|e| ApiError::internal(format!("start the shared browser: {e}")))?;

    ok_json(browser.status())
}

/// `POST /api/browser/control` — `{action: take|release|select_tab|goto|back|forward|reload|new_tab|close_tab, target}`.
pub async fn browser_control(
    State(state): State<SharedBrowserApiState>,
    Json(req): Json<BrowserControlRequest>,
) -> ApiResult<Json<Value>> {
    let browser = state
        .browser
        .as_ref()
        .ok_or_else(|| ApiError::conflict(DISABLED_ERR))?;

    let res = tokio::time::timeout(Duration::from_secs(20), async {
        match req.action.as_str() {
            "take" => {
                browser.set_operator(true);
                Ok(())
            }
            "release" => {
                browser.set_operator(false);
                Ok(())
            }
            "select_tab" => browser.select_tab(&req.target).await,
            "goto" | "back" | "forward" | "reload" | "new_tab" | "close_tab" => {
                browser.navigate(&req.action, &req.target).await
            }
            other => Err(format!("unknown_action:{other}")),
        }
    })
    .await
    .map_err(|_| ApiError::conflict("browser control timed out"))?;

    if let Err(err) = res {
        if let Some(unknown) = err.strip_prefix("unknown_action:") {
            return Err(ApiError::bad_request(format!("unknown action {unknown:?}")));
        }
        return Err(ApiError::conflict(err));
    }

    ok_json(browser.status())
}

/// `POST /api/browser/input` — `{events: [...]}` mouse, wheel, key and text
/// input (takes operator control).
pub async fn browser_input(
    State(state): State<SharedBrowserApiState>,
    Json(req): Json<BrowserInputRequest>,
) -> ApiResult<StatusCode> {
    let browser = state
        .browser
        .as_ref()
        .ok_or_else(|| ApiError::conflict(DISABLED_ERR))?;

    if req.events.len() > 200 {
        return Err(ApiError::bad_request("too many events in one request"));
    }

    tokio::time::timeout(Duration::from_secs(10), browser.input(&req.events))
        .await
        .map_err(|_| ApiError::conflict("browser input timed out"))?
        .map_err(ApiError::conflict)?;

    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/browser/stream` — SSE live view: status and JPEG frame events.
pub async fn browser_stream(
    State(state): State<SharedBrowserApiState>,
) -> ApiResult<Sse<impl Stream<Item = Result<Event, Infallible>>>> {
    let browser = state
        .browser
        .as_ref()
        .ok_or_else(|| ApiError::conflict(DISABLED_ERR))?
        .clone();

    let (rx, sub_id) = browser.subscribe();
    let guard = SubscriptionGuard {
        browser: Arc::clone(&browser),
        sub_id,
    };

    let stream = stream::unfold((rx, guard), |(mut rx, guard)| async move {
        match rx.recv().await {
            Some(bytes) => {
                let data = String::from_utf8_lossy(&bytes).into_owned();
                Some((Ok(Event::default().data(data)), (rx, guard)))
            }
            None => None,
        }
    });

    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(20))
            .text("ping"),
    ))
}

struct SubscriptionGuard {
    browser: Arc<SharedBrowser>,
    sub_id: u64,
}

impl Drop for SubscriptionGuard {
    fn drop(&mut self) {
        self.browser.unsubscribe(self.sub_id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_browser_status_reports_not_enabled_and_not_running() {
        let st = browser_status_snapshot(None);
        assert!(!st.enabled);
        assert!(!st.running);
        assert!(st.tabs.is_empty());
    }
}
