use base64::engine::general_purpose::STANDARD as BASE64_STD;
use base64::Engine;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::process::{Child, Command};
use tokio::sync::{mpsc, watch, Mutex as AsyncMutex};
use tracing::{info, warn};

use crate::execpriv::{ExecPrivilege, DEFAULT_SHARED_BROWSER_LOCK_TIMEOUT};
use crate::sharedbrowser_cdp::{CdpConn, CdpEventCallback};
use crate::sharedbrowser_cdp_proxy::CdpProxy;
use crate::sharedbrowser_guard::sanitize_profile_scope;

pub const SHARED_BROWSER_WIDTH: i32 = 1280;
pub const SHARED_BROWSER_HEIGHT: i32 = 800;
pub const SHARED_BROWSER_LEASE_IDLE: Duration = Duration::from_secs(90);
pub const SHARED_BROWSER_PROFILE_DIR: &str = "browser-profiles";

#[cfg(unix)]
pub const SHARED_BROWSER_USES_PIPE: bool = true;
#[cfg(not(unix))]
pub const SHARED_BROWSER_USES_PIPE: bool = false;

pub const SHARED_BROWSER_STALE_LOCK_FILES: &[&str] = &[
    "SingletonLock",
    "SingletonSocket",
    "SingletonCookie",
    "DevToolsActivePort",
];

/// Configuration for launching and managing the shared Chromium instance.
#[derive(Clone, Default)]
pub struct SharedBrowserConfig {
    pub executable: Option<PathBuf>,
    pub profile_dir: PathBuf,
    pub priv_cfg: ExecPrivilege,
    pub operator_lock_timeout: Duration,
    pub now: Option<Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbPage {
    pub id: String,
    pub url: String,
    pub title: String,
    #[serde(skip)]
    pub created: DateTime<Utc>,
    #[serde(skip)]
    pub changed: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SbCaptcha {
    pub kind: String,
    pub url: String,
    pub since: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct SbLease {
    pub holder: String,
    pub label: String,
    pub last: Option<DateTime<Utc>>,
    pub hold: Option<DateTime<Utc>>,
}

impl SbLease {
    pub fn active_locked(&self, now: DateTime<Utc>) -> bool {
        if self.holder.is_empty() {
            return false;
        }
        let within_idle = self
            .last
            .map(|l| {
                (now - l) < ChronoDuration::from_std(SHARED_BROWSER_LEASE_IDLE).unwrap_or_default()
            })
            .unwrap_or(false);
        let within_hold = self.hold.map(|h| now < h).unwrap_or(false);
        within_idle || within_hold
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SharedBrowserStatus {
    pub enabled: bool,
    pub running: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub profile_scope: String,
    pub tabs: Vec<SbPage>,
    pub viewed: String,
    pub operator: bool,
    pub agent: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub captcha: Option<SbCaptcha>,
    pub width: i32,
    pub height: i32,
}

impl SharedBrowserStatus {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            running: false,
            error: String::new(),
            profile_scope: String::new(),
            tabs: Vec::new(),
            viewed: String::new(),
            operator: false,
            agent: String::new(),
            captcha: None,
            width: 0,
            height: 0,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SbInput {
    #[serde(default)]
    pub kind: String,
    #[serde(default, rename = "type")]
    pub event_type: String,
    #[serde(default)]
    pub x: f64,
    #[serde(default)]
    pub y: f64,
    #[serde(default)]
    pub button: String,
    #[serde(default, rename = "clickCount")]
    pub click_count: i32,
    #[serde(default, rename = "deltaX")]
    pub delta_x: f64,
    #[serde(default, rename = "deltaY")]
    pub delta_y: f64,
    #[serde(default)]
    pub modifiers: i32,
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub code: String,
    #[serde(default)]
    pub text: String,
    #[serde(default, rename = "keyCode")]
    pub key_code: i32,
}

pub struct ProxyAccessCheck {
    pub conn: Option<Arc<CdpConn>>,
    pub operator_active: bool,
    pub lease_blocked: bool,
}

struct SharedBrowserInner {
    child: Option<Child>,
    conn: Option<Arc<CdpConn>>,
    cdp_proxy: Option<Arc<CdpProxy>>,
    profile_scope: String,
    proxy: String,
    ca_spki: String,
    last_err: String,

    pages: HashMap<String, SbPage>,
    sessions: HashMap<String, String>,
    viewed: String,
    pinned: bool,
    cast_sess: String,
    frame_w: f64,
    frame_h: f64,
    last_frame: Option<Vec<u8>>,
    subs: HashMap<u64, mpsc::Sender<Vec<u8>>>,
    next_sub_id: u64,

    operator: bool,
    operator_since: Option<DateTime<Utc>>,
    lease: SbLease,
    acks: HashMap<String, DateTime<Utc>>,
    captcha: HashMap<String, SbCaptcha>,
}

/// Owns the Chromium process, DevTools connection, authenticated CDP proxy,
/// live-view subscribers, and agent/operator arbitration.
pub struct SharedBrowser {
    cfg: SharedBrowserConfig,
    launch_mu: AsyncMutex<()>,
    cast_mu: AsyncMutex<()>,
    inner: Mutex<SharedBrowserInner>,
    stop_tx: watch::Sender<bool>,
    stop_rx: watch::Receiver<bool>,
}

impl SharedBrowser {
    pub fn new(cfg: SharedBrowserConfig) -> Arc<Self> {
        let (stop_tx, stop_rx) = watch::channel(false);
        Arc::new(Self {
            cfg,
            launch_mu: AsyncMutex::new(()),
            cast_mu: AsyncMutex::new(()),
            inner: Mutex::new(SharedBrowserInner {
                child: None,
                conn: None,
                cdp_proxy: None,
                profile_scope: String::new(),
                proxy: String::new(),
                ca_spki: String::new(),
                last_err: String::new(),
                pages: HashMap::new(),
                sessions: HashMap::new(),
                viewed: String::new(),
                pinned: false,
                cast_sess: String::new(),
                frame_w: 0.0,
                frame_h: 0.0,
                last_frame: None,
                subs: HashMap::new(),
                next_sub_id: 1,
                operator: false,
                operator_since: None,
                lease: SbLease::default(),
                acks: HashMap::new(),
                captcha: HashMap::new(),
            }),
            stop_tx,
            stop_rx,
        })
    }

    pub fn now(&self) -> DateTime<Utc> {
        if let Some(f) = &self.cfg.now {
            f()
        } else {
            Utc::now()
        }
    }

    pub fn operator_lock_timeout(&self) -> Duration {
        if !self.cfg.operator_lock_timeout.is_zero() {
            self.cfg.operator_lock_timeout
        } else {
            DEFAULT_SHARED_BROWSER_LOCK_TIMEOUT
        }
    }

    fn operator_active_locked(
        inner: &mut SharedBrowserInner,
        now: DateTime<Utc>,
        timeout: Duration,
    ) -> bool {
        if !inner.operator {
            return false;
        }
        if let Some(since) = inner.operator_since {
            let dur = ChronoDuration::from_std(timeout).unwrap_or_default();
            if (now - since) >= dur {
                inner.operator = false;
                inner.operator_since = None;
                inner.pinned = false;
                return false;
            }
        }
        true
    }

    pub fn profile_dir_for(&self, scope: &str) -> PathBuf {
        self.cfg.profile_dir.join(sanitize_profile_scope(scope))
    }

    /// Used in tests to mark the browser as running with an inert `CdpConn`.
    pub fn set_test_conn(&self, conn: Arc<CdpConn>) {
        self.inner.lock().conn = Some(conn);
    }

    /// Used in tests to inject a simulated CAPTCHA state.
    pub fn set_test_captcha(&self, tab_id: &str, captcha: SbCaptcha) {
        self.inner.lock().captcha.insert(tab_id.to_string(), captcha);
    }

    /// Used in tests to adjust lease timestamps.
    pub fn set_test_lease_last(&self, last: DateTime<Utc>) {
        self.inner.lock().lease.last = Some(last);
    }

    pub fn proxy_access_check(&self, holder: &str) -> ProxyAccessCheck {
        let now = self.now();
        let timeout = self.operator_lock_timeout();
        let mut inner = self.inner.lock();
        let operator_active = Self::operator_active_locked(&mut inner, now, timeout);
        let lease_blocked = !inner.lease.holder.is_empty()
            && inner.lease.holder != holder
            && inner.lease.active_locked(now);
        let conn = inner.conn.clone();
        ProxyAccessCheck {
            conn,
            operator_active,
            lease_blocked,
        }
    }

    /// Starts the browser for the given isolated profile scope, or restarts it
    /// when the scope, proxy, or capture CA pin changed.
    pub async fn ensure(
        self: &Arc<Self>,
        scope: &str,
        proxy: &str,
        ca_cert_path: &str,
        holder: &str,
    ) -> Result<(), String> {
        let scope = sanitize_profile_scope(scope);
        let mut ca_spki = String::new();
        if !proxy.is_empty() && !ca_cert_path.is_empty() {
            match cert_spki_hash(Path::new(ca_cert_path)) {
                Ok(hash) => ca_spki = hash,
                Err(err) => {
                    // Fail closed: never fall back to --ignore-certificate-errors.
                    warn!(
                        ca_cert_path = ca_cert_path,
                        error = %err,
                        "[browser] capture CA unreadable; refusing to disable TLS verification"
                    );
                }
            }
        }

        let _launch_guard = self.launch_mu.lock().await;
        let (running, same, busy_other, other_label) = {
            let now = self.now();
            let timeout = self.operator_lock_timeout();
            let mut inner = self.inner.lock();
            let running = inner.conn.is_some();
            let same = inner.profile_scope == scope
                && inner.proxy == proxy
                && inner.ca_spki == ca_spki;
            let op_active = Self::operator_active_locked(&mut inner, now, timeout);
            let lease_busy = !inner.lease.holder.is_empty()
                && inner.lease.holder != holder
                && inner.lease.active_locked(now);
            let busy_other = running && !same && (op_active || lease_busy);
            (running, same, busy_other, inner.lease.label.clone())
        };

        if running && same {
            return Ok(());
        }
        if busy_other {
            if !other_label.is_empty() {
                return Err(format!(
                    "shared browser is in use by another run ({other_label}) on a different profile"
                ));
            }
            return Err("shared browser is currently held by the human operator".to_string());
        }
        if running {
            info!(
                from = %self.inner.lock().profile_scope,
                to = %scope,
                "[browser] profile/proxy changed; restarting shared browser"
            );
            self.stop_locked().await;
        }

        let res = self.launch(&scope, proxy, &ca_spki).await;
        {
            let mut inner = self.inner.lock();
            match &res {
                Ok(()) => inner.last_err.clear(),
                Err(e) => inner.last_err = e.clone(),
            }
        }
        self.broadcast_status();
        res
    }

    /// Ensures the authenticated server-side CDP proxy is running and mints
    /// a per-run bearer token endpoint for `playwright-mcp`.
    pub async fn issue_mcp_endpoint(
        self: &Arc<Self>,
        holder: &str,
    ) -> Result<(String, Box<dyn FnOnce() + Send>), String> {
        let existing_proxy = {
            let inner = self.inner.lock();
            if inner.conn.is_none() {
                return Err("shared browser is not running".to_string());
            }
            inner.cdp_proxy.clone()
        };

        let proxy = match existing_proxy {
            Some(p) => p,
            None => {
                let p = CdpProxy::start(Arc::clone(self))
                    .await
                    .map_err(|e| format!("cdp proxy start: {e}"))?;
                let mut inner = self.inner.lock();
                if let Some(existing) = inner.cdp_proxy.clone() {
                    p.close();
                    existing
                } else {
                    inner.cdp_proxy = Some(Arc::clone(&p));
                    p
                }
            }
        };

        let (_tok, ep, rev) = proxy.issue_token(holder);
        Ok((ep, rev))
    }

    async fn launch(
        self: &Arc<Self>,
        scope: &str,
        proxy: &str,
        ca_spki: &str,
    ) -> Result<(), String> {
        let exe = match &self.cfg.executable {
            Some(p) if !p.as_os_str().is_empty() => p.clone(),
            _ => find_chromium()?,
        };
        let profile_dir =
            prepare_shared_browser_profile_dir(&self.cfg.profile_dir, scope, &self.cfg.priv_cfg)
                .map_err(|e| format!("browser profile: {e}"))?;

        let args = shared_browser_args(&profile_dir, proxy, ca_spki, std::env::consts::OS);
        let mut cmd = Command::new(&exe);
        cmd.args(&args);
        cmd.stdin(std::process::Stdio::null());
        cmd.stdout(std::process::Stdio::null());
        cmd.stderr(std::process::Stdio::piped());

        let this_for_events = Arc::downgrade(self);
        let on_event: CdpEventCallback = Arc::new(move |method, sid, params| {
            if let Some(sb) = this_for_events.upgrade() {
                sb.on_event(method, sid, params);
            }
        });

        let (conn, child) = start_shared_browser_cdp(cmd, &profile_dir, on_event).await?;

        {
            let mut inner = self.inner.lock();
            inner.child = Some(child);
            inner.conn = Some(Arc::clone(&conn));
            inner.profile_scope = scope.to_string();
            inner.proxy = proxy.to_string();
            inner.ca_spki = ca_spki.to_string();
            inner.pages.clear();
            inner.sessions.clear();
            inner.captcha.clear();
            inner.viewed.clear();
            inner.cast_sess.clear();
            inner.pinned = false;
        }

        if let Err(e) = conn
            .call(
                "",
                "Target.setDiscoverTargets",
                Some(json!({ "discover": true })),
            )
            .await
        {
            self.stop_locked().await;
            return Err(format!("watch browser tabs: {e}"));
        }

        let this_watch = Arc::clone(self);
        let conn_watch = Arc::clone(&conn);
        tokio::spawn(async move {
            this_watch.watch(conn_watch).await;
        });

        let this_captcha = Arc::clone(self);
        let conn_captcha = Arc::clone(&conn);
        tokio::spawn(async move {
            this_captcha.captcha_loop(conn_captcha).await;
        });

        info!(
            scope = scope,
            profile = %profile_dir.display(),
            pipe = SHARED_BROWSER_USES_PIPE,
            "[browser] shared browser up"
        );
        Ok(())
    }

    async fn watch(&self, conn: Arc<CdpConn>) {
        let mut done_rx = conn.done();
        let mut stop_rx = self.stop_rx.clone();
        loop {
            tokio::select! {
                _ = done_rx.changed() => {
                    if *done_rx.borrow() {
                        break;
                    }
                }
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        break;
                    }
                }
            }
        }
        conn.shutdown().await;

        let (child_to_kill, proxy_to_close) = {
            let mut inner = self.inner.lock();
            let same_conn = inner
                .conn
                .as_ref()
                .map(|c| Arc::ptr_eq(c, &conn))
                .unwrap_or(false);
            if same_conn {
                inner.conn = None;
                let child = inner.child.take();
                let proxy = inner.cdp_proxy.take();
                inner.pages.clear();
                inner.sessions.clear();
                inner.captcha.clear();
                inner.viewed.clear();
                inner.cast_sess.clear();
                inner.operator = false;
                inner.operator_since = None;
                if !*self.stop_rx.borrow() {
                    info!("[browser] shared browser stopped");
                }
                (child, proxy)
            } else {
                (None, None)
            }
        };

        if let Some(mut child) = child_to_kill {
            let _ = child.kill().await;
        }
        if let Some(proxy) = proxy_to_close {
            proxy.close();
        }
        self.broadcast_status();
    }

    async fn stop_locked(&self) {
        let (conn, child, proxy) = {
            let mut inner = self.inner.lock();
            (
                inner.conn.take(),
                inner.child.take(),
                inner.cdp_proxy.take(),
            )
        };
        if let Some(p) = proxy {
            p.close();
        }
        if let Some(c) = conn {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                c.call("", "Browser.close", None),
            )
            .await;
            c.shutdown().await;
        }
        if let Some(mut ch) = child {
            let _ = ch.kill().await;
        }
    }

    pub async fn stop(&self) {
        let _ = self.stop_tx.send(true);
        let _guard = self.launch_mu.lock().await;
        self.stop_locked().await;
    }

    pub fn running(&self) -> bool {
        self.inner.lock().conn.is_some()
    }

    // ---------- tab tracking ----------

    fn on_event(self: &Arc<Self>, method: &str, session_id: &str, params: &Value) {
        match method {
            "Target.targetCreated" | "Target.targetInfoChanged" => {
                let Some(ti) = params.get("targetInfo") else {
                    return;
                };
                if ti.get("type").and_then(|v| v.as_str()) != Some("page") {
                    return;
                }
                let target_id = ti
                    .get("targetId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                if target_id.is_empty() {
                    return;
                }
                let url = ti.get("url").and_then(|v| v.as_str()).unwrap_or("").to_string();
                let title = ti
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let now = self.now();
                let timeout = self.operator_lock_timeout();

                let switch_view = {
                    let mut inner = self.inner.lock();
                    let mut follow = false;
                    let mut remove_captcha = false;
                    if let Some(pg) = inner.pages.get_mut(&target_id) {
                        if pg.url != url {
                            pg.changed = now;
                            follow = true;
                            remove_captcha = true;
                        }
                        pg.url = url.clone();
                        pg.title = title.clone();
                    } else {
                        inner.pages.insert(
                            target_id.clone(),
                            SbPage {
                                id: target_id.clone(),
                                url: url.clone(),
                                title,
                                created: now,
                                changed: now,
                            },
                        );
                        follow = true;
                    }
                    if remove_captcha {
                        inner.captcha.remove(&target_id);
                    }
                    let op_active = Self::operator_active_locked(&mut inner, now, timeout);
                    let sv = inner.viewed.is_empty()
                        || (follow && !inner.pinned && !op_active && url != "about:blank");
                    if sv {
                        inner.viewed = target_id;
                    }
                    sv
                };
                if switch_view {
                    let this = Arc::clone(self);
                    tokio::spawn(async move {
                        this.refresh_screencast().await;
                    });
                }
                self.broadcast_status();
            }
            "Target.targetDestroyed" => {
                let target_id = params
                    .get("targetId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let known = {
                    let mut inner = self.inner.lock();
                    let known = inner.pages.remove(&target_id).is_some();
                    inner.sessions.remove(&target_id);
                    inner.captcha.remove(&target_id);
                    if inner.viewed == target_id {
                        inner.viewed = Self::newest_page_locked(&inner.pages);
                        inner.cast_sess.clear();
                        inner.pinned = false;
                    }
                    known
                };
                if known {
                    let this = Arc::clone(self);
                    tokio::spawn(async move {
                        this.refresh_screencast().await;
                    });
                    self.broadcast_status();
                }
            }
            "Target.detachedFromTarget" => {
                let sid = params
                    .get("sessionId")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if sid.is_empty() {
                    return;
                }
                let mut inner = self.inner.lock();
                inner.sessions.retain(|_, v| v != sid);
                if inner.cast_sess == sid {
                    inner.cast_sess.clear();
                }
            }
            "Page.screencastFrame" => {
                let data = params
                    .get("data")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let frame_sid = params
                    .get("sessionId")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0);
                let dev_w = params
                    .get("metadata")
                    .and_then(|m| m.get("deviceWidth"))
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);
                let dev_h = params
                    .get("metadata")
                    .and_then(|m| m.get("deviceHeight"))
                    .and_then(|v| v.as_f64())
                    .unwrap_or(0.0);

                let (conn, current) = {
                    let mut inner = self.inner.lock();
                    let current = session_id == inner.cast_sess;
                    if current {
                        inner.frame_w = dev_w;
                        inner.frame_h = dev_h;
                    }
                    (inner.conn.clone(), current)
                };
                if let Some(c) = conn {
                    c.send(
                        &c,
                        session_id,
                        "Page.screencastFrameAck",
                        Some(json!({ "sessionId": frame_sid })),
                    );
                }
                if !current {
                    return;
                }
                if let Ok(ev) = serde_json::to_vec(&json!({
                    "type": "frame",
                    "data": data,
                    "width": dev_w,
                    "height": dev_h,
                })) {
                    self.inner.lock().last_frame = Some(ev.clone());
                    self.publish(&ev);
                }
            }
            _ => {}
        }
    }

    fn newest_page_locked(pages: &HashMap<String, SbPage>) -> String {
        let mut best: Option<(&str, DateTime<Utc>)> = None;
        for (id, p) in pages {
            match best {
                None => best = Some((id.as_str(), p.changed)),
                Some((_, bt)) if p.changed > bt => best = Some((id.as_str(), p.changed)),
                _ => {}
            }
        }
        best.map(|(id, _)| id.to_string()).unwrap_or_default()
    }

    async fn session(&self, target_id: &str) -> Result<(String, Arc<CdpConn>), String> {
        let (conn, sid) = {
            let inner = self.inner.lock();
            (
                inner.conn.clone(),
                inner.sessions.get(target_id).cloned().unwrap_or_default(),
            )
        };
        let conn = conn.ok_or_else(|| "the shared browser is not running".to_string())?;
        if !sid.is_empty() {
            return Ok((sid, conn));
        }
        let raw = conn
            .call(
                "",
                "Target.attachToTarget",
                Some(json!({ "targetId": target_id, "flatten": true })),
            )
            .await
            .map_err(|e| e.to_string())?;
        let sid = raw
            .get("sessionId")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        if sid.is_empty() {
            return Err("attach to tab failed".to_string());
        }
        self.inner
            .lock()
            .sessions
            .insert(target_id.to_string(), sid.clone());
        Ok((sid, conn))
    }

    // ---------- live view ----------

    pub fn subscribe(self: &Arc<Self>) -> (mpsc::Receiver<Vec<u8>>, u64) {
        let (tx, rx) = mpsc::channel(16);
        let (sub_id, last_frame) = {
            let mut inner = self.inner.lock();
            let id = inner.next_sub_id;
            inner.next_sub_id += 1;
            inner.subs.insert(id, tx.clone());
            (id, inner.last_frame.clone())
        };

        if let Ok(st) = serde_json::to_vec(&json!({ "type": "status", "status": self.status() })) {
            let _ = tx.try_send(st);
        }
        if let Some(last) = last_frame {
            let _ = tx.try_send(last);
        }

        let this = Arc::clone(self);
        tokio::spawn(async move {
            this.refresh_screencast().await;
        });

        (rx, sub_id)
    }

    pub fn unsubscribe(self: &Arc<Self>, sub_id: u64) {
        let empty = {
            let mut inner = self.inner.lock();
            inner.subs.remove(&sub_id);
            inner.subs.is_empty()
        };
        if empty {
            let this = Arc::clone(self);
            tokio::spawn(async move {
                this.refresh_screencast().await;
            });
        }
    }

    fn publish(&self, ev: &[u8]) {
        let inner = self.inner.lock();
        for tx in inner.subs.values() {
            let _ = tx.try_send(ev.to_vec());
        }
    }

    pub fn broadcast_status(&self) {
        if let Ok(ev) = serde_json::to_vec(&json!({ "type": "status", "status": self.status() })) {
            self.publish(&ev);
        }
    }

    pub async fn refresh_screencast(&self) {
        let _guard = self.cast_mu.lock().await;
        let (conn, want, watching, prev) = {
            let inner = self.inner.lock();
            (
                inner.conn.clone(),
                inner.viewed.clone(),
                !inner.subs.is_empty(),
                inner.cast_sess.clone(),
            )
        };
        let Some(conn) = conn else {
            return;
        };

        let mut sid = String::new();
        if watching && !want.is_empty() {
            match tokio::time::timeout(Duration::from_secs(10), self.session(&want)).await {
                Ok(Ok((s, _))) => sid = s,
                _ => return,
            }
        }
        if prev == sid && !sid.is_empty() {
            return;
        }
        if !prev.is_empty() && prev != sid {
            let _ = conn.call(&prev, "Page.stopScreencast", None).await;
        }
        {
            let mut inner = self.inner.lock();
            inner.cast_sess = sid.clone();
            inner.last_frame = None;
        }
        if sid.is_empty() {
            return;
        }
        let _ = conn.call(&sid, "Page.enable", None).await;
        let _ = conn
            .call(
                &sid,
                "Page.startScreencast",
                Some(json!({
                    "format": "jpeg",
                    "quality": 70,
                    "maxWidth": SHARED_BROWSER_WIDTH,
                    "maxHeight": SHARED_BROWSER_HEIGHT,
                    "everyNthFrame": 1,
                })),
            )
            .await;
    }

    pub fn status(&self) -> SharedBrowserStatus {
        let now = self.now();
        let timeout = self.operator_lock_timeout();
        let mut inner = self.inner.lock();
        let op = Self::operator_active_locked(&mut inner, now, timeout);
        let mut tabs: Vec<SbPage> = inner.pages.values().cloned().collect();
        tabs.sort_by_key(|p| p.created);

        let agent = if inner.lease.active_locked(now) {
            inner.lease.label.clone()
        } else {
            String::new()
        };

        let captcha = inner
            .captcha
            .get(&inner.viewed)
            .cloned()
            .or_else(|| inner.captcha.values().next().cloned());

        SharedBrowserStatus {
            enabled: true,
            running: inner.conn.is_some(),
            error: inner.last_err.clone(),
            profile_scope: inner.profile_scope.clone(),
            tabs,
            viewed: inner.viewed.clone(),
            operator: op,
            agent,
            captcha,
            width: SHARED_BROWSER_WIDTH,
            height: SHARED_BROWSER_HEIGHT,
        }
    }

    // ---------- operator control ----------

    pub fn set_operator(&self, on: bool) {
        {
            let now = self.now();
            let mut inner = self.inner.lock();
            inner.operator = on;
            if on {
                inner.operator_since = Some(now);
            } else {
                inner.operator_since = None;
                inner.pinned = false;
            }
        }
        self.broadcast_status();
    }

    pub async fn select_tab(&self, id: &str) -> Result<(), String> {
        {
            let mut inner = self.inner.lock();
            if !inner.pages.contains_key(id) {
                return Err("no such tab".to_string());
            }
            inner.viewed = id.to_string();
            inner.pinned = true;
        }
        self.refresh_screencast().await;
        self.broadcast_status();
        Ok(())
    }

    async fn viewed_session(&self) -> Result<(String, Arc<CdpConn>, f64, f64), String> {
        let (id, mut w, mut h) = {
            let inner = self.inner.lock();
            (inner.viewed.clone(), inner.frame_w, inner.frame_h)
        };
        if id.is_empty() {
            return Err("no tab open".to_string());
        }
        let (sid, conn) = self.session(&id).await?;
        if w <= 0.0 || h <= 0.0 {
            w = SHARED_BROWSER_WIDTH as f64;
            h = SHARED_BROWSER_HEIGHT as f64;
        }
        Ok((sid, conn, w, h))
    }

    pub async fn input(&self, events: &[SbInput]) -> Result<(), String> {
        let now = self.now();
        let timeout = self.operator_lock_timeout();
        let was_operator = {
            let mut inner = self.inner.lock();
            let was_op = Self::operator_active_locked(&mut inner, now, timeout);
            if !was_op && only_mouse_moves(events) {
                return Ok(());
            }
            inner.operator = true;
            inner.operator_since = Some(now);
            was_op
        };
        if !was_operator {
            self.broadcast_status();
        }
        let (sid, conn, w, h) = self.viewed_session().await?;

        for e in events {
            let x = e.x.clamp(0.0, 1.0) * w;
            let y = e.y.clamp(0.0, 1.0) * h;
            match e.kind.as_str() {
                "mouse" => {
                    if !matches!(
                        e.event_type.as_str(),
                        "mousePressed" | "mouseReleased" | "mouseMoved"
                    ) {
                        continue;
                    }
                    let btn = if e.button.is_empty() {
                        "none"
                    } else {
                        e.button.as_str()
                    };
                    let mut p = json!({
                        "type": e.event_type,
                        "x": x,
                        "y": y,
                        "button": btn,
                        "modifiers": e.modifiers,
                    });
                    if e.event_type != "mouseMoved" {
                        let cc = if e.click_count <= 0 { 1 } else { e.click_count };
                        p["clickCount"] = json!(cc);
                    }
                    conn.call(&sid, "Input.dispatchMouseEvent", Some(p))
                        .await
                        .map_err(|err| err.to_string())?;
                }
                "wheel" => {
                    conn.call(
                        &sid,
                        "Input.dispatchMouseEvent",
                        Some(json!({
                            "type": "mouseWheel",
                            "x": x,
                            "y": y,
                            "deltaX": e.delta_x,
                            "deltaY": e.delta_y,
                            "modifiers": e.modifiers,
                        })),
                    )
                    .await
                    .map_err(|err| err.to_string())?;
                }
                "key" => {
                    if !matches!(e.event_type.as_str(), "keyDown" | "keyUp") {
                        continue;
                    }
                    let mut p = json!({
                        "type": e.event_type,
                        "key": e.key,
                        "code": e.code,
                        "modifiers": e.modifiers,
                        "windowsVirtualKeyCode": e.key_code,
                        "nativeVirtualKeyCode": e.key_code,
                    });
                    if e.event_type == "keyDown"
                        && !e.text.is_empty()
                        && (e.modifiers & (1 | 2 | 4)) == 0
                    {
                        p["text"] = json!(e.text);
                    }
                    conn.call(&sid, "Input.dispatchKeyEvent", Some(p))
                        .await
                        .map_err(|err| err.to_string())?;
                }
                "text" => {
                    if !e.text.is_empty() {
                        conn.call(&sid, "Input.insertText", Some(json!({ "text": e.text })))
                            .await
                            .map_err(|err| err.to_string())?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    pub async fn navigate(self: &Arc<Self>, action: &str, target: &str) -> Result<(), String> {
        let (conn, viewed) = {
            let now = self.now();
            let mut inner = self.inner.lock();
            inner.operator = true;
            inner.operator_since = Some(now);
            (inner.conn.clone(), inner.viewed.clone())
        };
        self.broadcast_status();
        let conn = conn.ok_or_else(|| "the shared browser is not running".to_string())?;

        match action {
            "new_tab" => {
                let mut u = normalize_browser_url(target);
                if u.is_empty() {
                    u = "about:blank".to_string();
                }
                let raw = conn
                    .call("", "Target.createTarget", Some(json!({ "url": u })))
                    .await
                    .map_err(|e| e.to_string())?;
                if let Some(tid) = raw.get("targetId").and_then(|v| v.as_str()) {
                    if !tid.is_empty() {
                        let mut inner = self.inner.lock();
                        inner.viewed = tid.to_string();
                        inner.pinned = true;
                        drop(inner);
                        let this = Arc::clone(self);
                        tokio::spawn(async move {
                            this.refresh_screencast().await;
                        });
                    }
                }
                return Ok(());
            }
            "close_tab" => {
                if viewed.is_empty() {
                    return Ok(());
                }
                conn.call("", "Target.closeTarget", Some(json!({ "targetId": viewed })))
                    .await
                    .map_err(|e| e.to_string())?;
                return Ok(());
            }
            _ => {}
        }

        let (sid, conn, _, _) = self.viewed_session().await?;
        match action {
            "goto" => {
                let u = normalize_browser_url(target);
                if u.is_empty() {
                    return Err("empty address".to_string());
                }
                conn.call(&sid, "Page.navigate", Some(json!({ "url": u })))
                    .await
                    .map_err(|e| e.to_string())?;
            }
            "back" => {
                conn.call(
                    &sid,
                    "Runtime.evaluate",
                    Some(json!({ "expression": "history.back()" })),
                )
                .await
                .map_err(|e| e.to_string())?;
            }
            "forward" => {
                conn.call(
                    &sid,
                    "Runtime.evaluate",
                    Some(json!({ "expression": "history.forward()" })),
                )
                .await
                .map_err(|e| e.to_string())?;
            }
            "reload" => {
                conn.call(&sid, "Page.reload", None)
                    .await
                    .map_err(|e| e.to_string())?;
            }
            _ => return Err(format!("unknown action {action:?}")),
        }
        Ok(())
    }

    // ---------- agent arbitration ----------

    /// Decides whether an agent run (`holder`) may call a browser tool now.
    /// Returns `""` to allow, or the refusal text the model sees.
    pub async fn agent_gate(&self, holder: &str, label: &str, tool: &str) -> String {
        let now = self.now();
        let timeout = self.operator_lock_timeout();
        {
            let mut inner = self.inner.lock();
            if inner.conn.is_none() {
                return String::new();
            }
            if Self::operator_active_locked(&mut inner, now, timeout) {
                return "The human operator has taken over the shared browser and is using it now (for example to solve a CAPTCHA or sign in). \
Do not retry browser tools in a loop: continue with work that does not need the browser, or call ask_operator to ask them to hand the browser back when they are done."
                    .to_string();
            }
            if inner.lease.holder != holder && inner.lease.active_locked(now) {
                let other = inner.lease.label.clone();
                return format!(
                    "The shared browser is in use by another agent run ({other}). Continue with work that does not need the browser and try again in a minute or two; do not loop on this call."
                );
            }
            inner.lease = SbLease {
                holder: holder.to_string(),
                label: label.to_string(),
                last: Some(now),
                hold: None,
            };
        }

        if browser_tool_is_read_only(tool) {
            return String::new();
        }

        let Some((kind, url, since)) = self.captcha_for().await else {
            return String::new();
        };
        let acked = self.inner.lock().acks.get(holder).copied();
        if let Some(a) = acked {
            if a > since {
                return String::new();
            }
        }
        format!(
            "A human check ({kind}) is on the page {url}. Do not try to solve, click through or bypass it. \
Call ask_operator now with a short question such as \"Please solve the {kind} in the shared browser (Function → Browser), then reply 'done'\" \
and attach a browser screenshot. The operator completes it in the same browser you are driving; after their reply, take a new snapshot and continue. \
Reading tools (snapshot, screenshot, console, network) still work."
        )
    }

    pub fn agent_done(&self, holder: &str) {
        let now = self.now();
        let changed = {
            let mut inner = self.inner.lock();
            let held = inner.lease.hold.map(|h| now < h).unwrap_or(false);
            let same = inner.lease.holder == holder && !held;
            if same {
                inner.lease = SbLease::default();
            }
            same
        };
        if changed {
            self.broadcast_status();
        }
    }

    pub fn note_ask(&self, holder: &str) {
        let now = self.now();
        let timeout = self.operator_lock_timeout();
        let mut inner = self.inner.lock();
        let six_hours = ChronoDuration::hours(6);
        inner.acks.retain(|_, t| (now - *t) <= six_hours);
        inner.acks.insert(holder.to_string(), now);
        if inner.conn.is_some()
            && (inner.lease.holder == holder || !inner.lease.active_locked(now))
        {
            inner.lease.holder = holder.to_string();
            inner.lease.hold =
                Some(now + ChronoDuration::from_std(timeout).unwrap_or_default());
        }
    }

    pub fn used_recently_by(&self, holder: &str) -> bool {
        let now = self.now();
        let inner = self.inner.lock();
        inner.conn.is_some() && inner.lease.holder == holder && inner.lease.active_locked(now)
    }

    // ---------- human-check detection ----------

    async fn captcha_for(&self) -> Option<(String, String, DateTime<Utc>)> {
        self.scan_captchas().await;
        let inner = self.inner.lock();
        let mut best: Option<(String, String, DateTime<Utc>)> = None;
        for c in inner.captcha.values() {
            match &best {
                None => best = Some((c.kind.clone(), c.url.clone(), c.since)),
                Some((_, _, s)) if c.since < *s => {
                    best = Some((c.kind.clone(), c.url.clone(), c.since))
                }
                _ => {}
            }
        }
        best
    }

    pub async fn scan_captchas(&self) {
        let tabs: Vec<(String, String)> = {
            let inner = self.inner.lock();
            inner
                .pages
                .iter()
                .map(|(id, p)| (id.clone(), p.url.clone()))
                .collect()
        };
        let mut changed = false;
        for (id, url) in tabs {
            if url.starts_with("about:") || url.starts_with("chrome") {
                continue;
            }
            let kind = self.inspect_tab(&id, &url).await;
            let now = self.now();
            let mut inner = self.inner.lock();
            let prev = inner.captcha.get(&id).map(|c| c.kind.clone());
            if kind.is_empty() && prev.is_some() {
                inner.captcha.remove(&id);
                changed = true;
            } else if !kind.is_empty() && prev.as_deref() != Some(kind.as_str()) {
                inner.captcha.insert(
                    id,
                    SbCaptcha {
                        kind,
                        url,
                        since: now,
                    },
                );
                changed = true;
            }
        }
        if changed {
            self.broadcast_status();
        }
    }

    async fn inspect_tab(&self, id: &str, page_url: &str) -> String {
        let res = tokio::time::timeout(Duration::from_secs(3), async {
            let (sid, conn) = self.session(id).await.ok()?;
            let mut frames = Vec::new();
            if let Ok(raw) = conn.call(&sid, "Page.getFrameTree", None).await {
                if let Some(tree) = raw.get("frameTree") {
                    collect_frame_urls(tree, &mut frames);
                }
            }
            let mut widget = String::new();
            let mut text = String::new();
            if let Ok(raw) = conn
                .call(
                    &sid,
                    "Runtime.evaluate",
                    Some(json!({ "expression": HUMAN_CHECK_PROBE, "returnByValue": true })),
                )
                .await
            {
                if let Some(val_str) = raw
                    .get("result")
                    .and_then(|r| r.get("value"))
                    .and_then(|v| v.as_str())
                {
                    if let Ok(parsed) = serde_json::from_str::<Value>(val_str) {
                        widget = parsed
                            .get("widget")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                        text = parsed
                            .get("text")
                            .and_then(|v| v.as_str())
                            .unwrap_or("")
                            .to_string();
                    }
                }
            }
            Some(classify_human_check(page_url, &frames, &widget, &text))
        })
        .await;

        res.ok().flatten().unwrap_or_default()
    }

    async fn captcha_loop(&self, conn: Arc<CdpConn>) {
        let mut done_rx = conn.done();
        let mut stop_rx = self.stop_rx.clone();
        let mut ticker = tokio::time::interval(Duration::from_secs(3));
        loop {
            tokio::select! {
                _ = done_rx.changed() => {
                    if *done_rx.borrow() {
                        return;
                    }
                }
                _ = stop_rx.changed() => {
                    if *stop_rx.borrow() {
                        return;
                    }
                }
                _ = ticker.tick() => {
                    let watching = !self.inner.lock().subs.is_empty();
                    if watching {
                        let _ = tokio::time::timeout(Duration::from_secs(5), self.scan_captchas()).await;
                    }
                }
            }
        }
    }
}

fn only_mouse_moves(events: &[SbInput]) -> bool {
    events
        .iter()
        .all(|e| e.kind == "mouse" && e.event_type == "mouseMoved")
}

/// Turns address-bar text into a URL: a scheme is kept, a loopback host gets
/// `http://`, anything else `https://`.
pub fn normalize_browser_url(input: &str) -> String {
    let s = input.trim();
    if s.is_empty() {
        return String::new();
    }
    if s.contains("://") || s.starts_with("about:") || s.starts_with("data:") {
        return s.to_string();
    }
    if s.starts_with("localhost") || s.starts_with("127.") || s.starts_with("[::1]") {
        return format!("http://{s}");
    }
    format!("https://{s}")
}

/// Lists the Playwright MCP tools that only observe. Anything else acts on the page.
pub fn browser_tool_is_read_only(tool: &str) -> bool {
    let name = match tool.rsplit_once("__") {
        Some((_, tail)) => tail,
        None => tool,
    };
    matches!(
        name,
        "browser_snapshot"
            | "browser_take_screenshot"
            | "browser_console_messages"
            | "browser_network_requests"
            | "browser_wait_for"
            | "browser_tabs"
    )
}

const HUMAN_CHECK_PROBE: &str = r#"(() => {
  const vis = (el) => { const r = el.getBoundingClientRect(); const s = getComputedStyle(el);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none'; };
  const widgets = [
    ['.g-recaptcha, [data-sitekey][class*="recaptcha"]', 'reCAPTCHA'],
    ['.h-captcha, [data-hcaptcha-widget-id]', 'hCaptcha'],
    ['.cf-turnstile, #challenge-form, #cf-challenge-running', 'Cloudflare Turnstile'],
    ['#px-captcha', 'PerimeterX'],
    ['.geetest_holder, .geetest_panel', 'GeeTest'],
  ];
  let widget = '';
  for (const [sel, kind] of widgets) { const el = document.querySelector(sel); if (el && vis(el)) { widget = kind; break; } }
  const text = (document.body && document.body.innerText || '').slice(0, 2000);
  return JSON.stringify({ widget, text });
})()"#;

fn is_google_sorry_url(page_url: &str) -> bool {
    let low = page_url.to_ascii_lowercase();
    let rest = low
        .strip_prefix("https://")
        .or_else(|| low.strip_prefix("http://"))
        .unwrap_or("");
    if rest.is_empty() {
        return false;
    }
    let rest = rest.strip_prefix("www.").unwrap_or(rest);
    let Some(after_google) = rest.strip_prefix("google.") else {
        return false;
    };
    if let Some((tld, path)) = after_google.split_once('/') {
        !tld.is_empty()
            && tld.bytes().all(|b| b.is_ascii_lowercase() || b == b'.')
            && path.starts_with("sorry/")
    } else {
        false
    }
}

fn matches_human_check_wording(text: &str) -> bool {
    let low = text.to_ascii_lowercase();
    if low.contains("i'm not a robot")
        || low.contains("i\u{2019}m not a robot")
        || low.contains("im not a robot")
        || low.contains("are you a robot")
        || low.contains("complete the security check")
        || low.contains("press & hold")
        || low.contains("press and hold")
        || low.contains("checking if the site connection is secure")
        || low.contains("checking your browser")
        || low.contains("our systems have detected unusual traffic")
        || low.contains("please solve the challenge")
    {
        return true;
    }
    if let Some(idx) = low.find("verify ") {
        let tail = &low[idx + "verify ".len()..];
        let tail = tail.strip_prefix("that ").unwrap_or(tail);
        if let Some(after_you) = tail
            .strip_prefix("you're ")
            .or_else(|| tail.strip_prefix("you are "))
        {
            let after_you = after_you.strip_prefix("a ").unwrap_or(after_you);
            if after_you.starts_with("human") {
                return true;
            }
        }
    }
    false
}

/// Names the human check a page shows, or `""` for none.
pub fn classify_human_check(
    page_url: &str,
    frames: &[String],
    widget: &str,
    text: &str,
) -> String {
    if is_google_sorry_url(page_url) {
        return "Google unusual-traffic check".to_string();
    }
    for f in frames {
        let low = f.to_ascii_lowercase();
        if low.contains("google.com/recaptcha")
            || low.contains("recaptcha.net")
            || low.contains("gstatic.com/recaptcha")
        {
            return "reCAPTCHA".to_string();
        }
        if low.contains("hcaptcha.com") {
            return "hCaptcha".to_string();
        }
        if low.contains("challenges.cloudflare.com") {
            return "Cloudflare Turnstile".to_string();
        }
        if low.contains("arkoselabs.com") || low.contains("funcaptcha.com") {
            return "Arkose/FunCaptcha".to_string();
        }
        if low.contains("captcha-delivery.com") {
            return "DataDome".to_string();
        }
        if low.contains("geetest.com") {
            return "GeeTest".to_string();
        }
    }
    if !widget.is_empty() {
        return widget.to_string();
    }
    if text.trim().len() < 1500 && matches_human_check_wording(text) {
        return "human verification page".to_string();
    }
    String::new()
}

pub fn collect_frame_urls(raw: &Value, out: &mut Vec<String>) {
    if let Some(url) = raw
        .get("frame")
        .and_then(|f| f.get("url"))
        .and_then(|v| v.as_str())
    {
        if !url.is_empty() {
            out.push(url.to_string());
        }
    }
    if let Some(children) = raw.get("childFrames").and_then(|v| v.as_array()) {
        for c in children {
            collect_frame_urls(c, out);
        }
    }
}

/// Computes the base64 SHA-256 SubjectPublicKeyInfo hash of a PEM certificate
/// for Chromium's `--ignore-certificate-errors-spki-list` flag.
pub fn cert_spki_hash(pem_path: &Path) -> Result<String, String> {
    let raw = std::fs::read_to_string(pem_path)
        .map_err(|e| format!("read {}: {e}", pem_path.display()))?;
    let der = decode_pem_certificate(&raw)
        .ok_or_else(|| format!("no PEM CERTIFICATE block in {}", pem_path.display()))?;
    let spki_tlv = extract_spki_from_x509_der(&der)
        .ok_or_else(|| format!("invalid X.509 DER in {}", pem_path.display()))?;
    let sum = Sha256::digest(spki_tlv);
    Ok(BASE64_STD.encode(sum))
}

fn decode_pem_certificate(pem: &str) -> Option<Vec<u8>> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let start = pem.find(BEGIN)? + BEGIN.len();
    let end = pem[start..].find(END)? + start;
    let b64: String = pem[start..end]
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    BASE64_STD.decode(b64).ok()
}

fn read_der_tlv(data: &[u8]) -> Option<(u8, &[u8], &[u8], &[u8])> {
    let &tag = data.first()?;
    let &len_byte = data.get(1)?;
    let (len, hdr_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || data.len() < 2 + num_octets {
            return None;
        }
        let mut l = 0usize;
        for &b in &data[2..2 + num_octets] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_octets)
    };
    let end = hdr_len.checked_add(len)?;
    if data.len() < end {
        return None;
    }
    Some((tag, &data[..end], &data[hdr_len..end], &data[end..]))
}

fn extract_spki_from_x509_der(der: &[u8]) -> Option<&[u8]> {
    let (tag, _, cert_inner, _) = read_der_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, _, mut cursor, _) = read_der_tlv(cert_inner)?;
    if tbs_tag != 0x30 {
        return None;
    }
    if let Some((first_tag, _, _, rest)) = read_der_tlv(cursor) {
        if first_tag == 0xA0 {
            cursor = rest;
        }
    }
    for _ in 0..5 {
        let (_, _, _, rest) = read_der_tlv(cursor)?;
        cursor = rest;
    }
    let (spki_tag, spki_tlv, _, _) = read_der_tlv(cursor)?;
    if spki_tag != 0x30 {
        return None;
    }
    Some(spki_tlv)
}

/// Discovers a Chromium binary: `ARTEX_BROWSER_EXECUTABLE`, else the newest
/// Playwright-installed Chromium under `PLAYWRIGHT_BROWSERS_PATH`, else on PATH.
pub fn find_chromium() -> Result<PathBuf, String> {
    if let Ok(p) = std::env::var("ARTEX_BROWSER_EXECUTABLE") {
        let p = p.trim();
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }

    let mut roots = Vec::new();
    if let Ok(p) = std::env::var("PLAYWRIGHT_BROWSERS_PATH") {
        let p = p.trim();
        if !p.is_empty() && p != "0" {
            roots.push(PathBuf::from(p));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if cfg!(target_os = "macos") {
            roots.push(PathBuf::from(&home).join("Library/Caches/ms-playwright"));
        } else {
            roots.push(PathBuf::from(&home).join(".cache/ms-playwright"));
        }
    }

    let rel_candidates: &[&str] = if cfg!(target_os = "windows") {
        &["chrome-win64/chrome.exe", "chrome-win/chrome.exe"]
    } else if cfg!(target_os = "macos") {
        &[
            "chrome-mac-arm64/Google Chrome for Testing.app/Contents/MacOS/Google Chrome for Testing",
            "chrome-mac/Chromium.app/Contents/MacOS/Chromium",
        ]
    } else {
        &["chrome-linux64/chrome", "chrome-linux/chrome"]
    };

    let mut cands: Vec<(i64, PathBuf)> = Vec::new();
    for root in roots {
        if let Ok(entries) = std::fs::read_dir(&root) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if let Some(rev_str) = name_str.strip_prefix("chromium-") {
                    if let Ok(rev) = rev_str.parse::<i64>() {
                        for rel in rel_candidates {
                            let p = entry.path().join(rel);
                            if p.is_file() {
                                cands.push((rev, p));
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    if !cands.is_empty() {
        cands.sort_by(|a, b| b.0.cmp(&a.0));
        return Ok(cands.into_iter().next().unwrap().1);
    }

    if let Ok(path_env) = std::env::var("PATH") {
        for name in ["chromium", "chromium-browser", "google-chrome", "chrome"] {
            for dir in std::env::split_paths(&path_env) {
                let candidate = dir.join(name);
                if candidate.is_file() {
                    return Ok(candidate);
                }
            }
        }
    }

    Err(
        "no Chromium found: set ARTEX_BROWSER_EXECUTABLE or install Playwright's chromium"
            .to_string(),
    )
}

/// Builds the hardened Chromium command line:
/// - On Unix, uses `--remote-debugging-pipe` (zero listening TCP port).
/// - Never passes `--ignore-certificate-errors`; pins only `ca_spki` via
///   `--ignore-certificate-errors-spki-list`.
/// - Never passes anti-bot stealth flags.
pub fn shared_browser_args(
    profile_dir: &Path,
    proxy: &str,
    ca_spki: &str,
    target_os: &str,
) -> Vec<String> {
    let mut args = vec!["--headless=new".to_string()];
    if target_os == "windows" {
        args.push("--remote-debugging-address=127.0.0.1".to_string());
        args.push("--remote-debugging-port=0".to_string());
    } else {
        args.push("--remote-debugging-pipe".to_string());
    }
    args.push(format!("--user-data-dir={}", profile_dir.display()));
    args.push("--no-first-run".to_string());
    args.push("--no-default-browser-check".to_string());
    args.push("--password-store=basic".to_string());
    args.push("--disable-dev-shm-usage".to_string());
    args.push(format!(
        "--window-size={},{}",
        SHARED_BROWSER_WIDTH, SHARED_BROWSER_HEIGHT
    ));
    if target_os == "linux" {
        args.push("--no-sandbox".to_string());
    }
    if !proxy.is_empty() {
        args.push(format!("--proxy-server={proxy}"));
    }
    if !ca_spki.is_empty() {
        args.push(format!("--ignore-certificate-errors-spki-list={ca_spki}"));
    }
    args.push("about:blank".to_string());
    args
}

// ---------- platform profile & pipe helpers ----------

#[cfg(unix)]
pub fn prepare_shared_browser_profile_dir(
    root: &Path,
    scope: &str,
    priv_cfg: &ExecPrivilege,
) -> Result<PathBuf, String> {
    use nix::errno::Errno;
    use nix::fcntl::{open, openat, OFlag};
    use nix::sys::stat::{fchmod, mkdirat, Mode};
    use nix::unistd::{fchown, unlinkat, Gid, Uid, UnlinkatFlags};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let scope = sanitize_profile_scope(scope);
    std::fs::create_dir_all(root).map_err(|e| format!("create profile root: {e}"))?;

    let root_raw = open(
        root,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open profile root {}: {e}", root.display()))?;
    let root_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

    if priv_cfg.enabled {
        fchown(
            root_fd.as_raw_fd(),
            Some(Uid::from_raw(0)),
            Some(Gid::from_raw(0)),
        )
        .map_err(|e| format!("chown profile root {}: {e}", root.display()))?;
        fchmod(root_fd.as_raw_fd(), Mode::from_bits_truncate(0o755))
            .map_err(|e| format!("chmod profile root {}: {e}", root.display()))?;
    }

    match mkdirat(
        Some(root_fd.as_raw_fd()),
        scope.as_str(),
        Mode::from_bits_truncate(0o700),
    ) {
        Ok(()) | Err(Errno::EEXIST) => {}
        Err(e) => return Err(format!("mkdir scope {scope:?}: {e}")),
    }

    let scope_raw = openat(
        Some(root_fd.as_raw_fd()),
        scope.as_str(),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| format!("open profile scope {scope:?} (symlink refused): {e}"))?;
    let scope_fd = unsafe { OwnedFd::from_raw_fd(scope_raw) };

    if priv_cfg.enabled {
        fchown(
            scope_fd.as_raw_fd(),
            Some(Uid::from_raw(priv_cfg.uid)),
            Some(Gid::from_raw(priv_cfg.gid)),
        )
        .map_err(|e| format!("chown profile scope {scope:?}: {e}"))?;
        fchmod(scope_fd.as_raw_fd(), Mode::from_bits_truncate(0o700))
            .map_err(|e| format!("chmod profile scope {scope:?}: {e}"))?;
    }

    for f in SHARED_BROWSER_STALE_LOCK_FILES {
        let _ = unlinkat(Some(scope_fd.as_raw_fd()), *f, UnlinkatFlags::NoRemoveDir);
    }

    Ok(root.join(scope))
}

#[cfg(not(unix))]
pub fn prepare_shared_browser_profile_dir(
    root: &Path,
    scope: &str,
    _priv_cfg: &ExecPrivilege,
) -> Result<PathBuf, String> {
    let scope = sanitize_profile_scope(scope);
    if let Ok(meta) = std::fs::symlink_metadata(root) {
        if meta.file_type().is_symlink() {
            return Err(format!("profile root {} must not be a symlink", root.display()));
        }
    }
    std::fs::create_dir_all(root).map_err(|e| e.to_string())?;
    let profile_dir = root.join(&scope);
    if let Ok(meta) = std::fs::symlink_metadata(&profile_dir) {
        if meta.file_type().is_symlink() {
            return Err(format!(
                "profile scope {} must not be a symlink",
                profile_dir.display()
            ));
        }
    }
    std::fs::create_dir_all(&profile_dir).map_err(|e| e.to_string())?;
    for f in SHARED_BROWSER_STALE_LOCK_FILES {
        let _ = std::fs::remove_file(profile_dir.join(f));
    }
    Ok(profile_dir)
}

#[cfg(unix)]
async fn start_shared_browser_cdp(
    mut cmd: Command,
    _profile_dir: &Path,
    on_event: CdpEventCallback,
) -> Result<(Arc<CdpConn>, Child), String> {
    use nix::fcntl::{fcntl, FcntlArg, OFlag};
    use std::os::fd::AsRawFd;

    // FD 3: parent writes -> Chromium reads.
    let (in_r, in_w) = nix::unistd::pipe().map_err(|e| format!("cdp pipe in: {e}"))?;
    // FD 4: Chromium writes -> parent reads.
    let (out_r, out_w) = nix::unistd::pipe().map_err(|e| format!("cdp pipe out: {e}"))?;

    let in_r_raw = in_r.as_raw_fd();
    let out_w_raw = out_w.as_raw_fd();

    unsafe {
        cmd.pre_exec(move || {
            if nix::unistd::dup2(in_r_raw, 3).is_err() {
                return Err(std::io::Error::last_os_error());
            }
            if nix::unistd::dup2(out_w_raw, 4).is_err() {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|e| format!("start chromium: {e}"))?;

    // Drop child ends in parent so EOF propagates cleanly on exit.
    drop(in_r);
    drop(out_w);

    let set_nonblock = |fd: std::os::fd::RawFd| -> Result<(), String> {
        let flags = fcntl(fd, FcntlArg::F_GETFL).map_err(|e| format!("fcntl F_GETFL: {e}"))?;
        let mut oflags = OFlag::from_bits_truncate(flags);
        oflags.insert(OFlag::O_NONBLOCK);
        fcntl(fd, FcntlArg::F_SETFL(oflags)).map_err(|e| format!("fcntl F_SETFL: {e}"))?;
        Ok(())
    };
    set_nonblock(in_w.as_raw_fd())?;
    set_nonblock(out_r.as_raw_fd())?;

    let writer = tokio::net::unix::pipe::Sender::from_owned_fd(in_w)
        .map_err(|e| format!("cdp pipe writer: {e}"))?;
    let reader = tokio::net::unix::pipe::Receiver::from_owned_fd(out_r)
        .map_err(|e| format!("cdp pipe reader: {e}"))?;

    let conn = CdpConn::new_pipe(writer, reader, Some(on_event));
    Ok((conn, child))
}

#[cfg(not(unix))]
async fn start_shared_browser_cdp(
    _cmd: Command,
    _profile_dir: &Path,
    _on_event: CdpEventCallback,
) -> Result<(Arc<CdpConn>, Child), String> {
    Err("non-Unix DevTools WebSocket fallback is not supported in this build".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sharedbrowser_guard::browser_profile_scope;
    use apex_agent::runinfo::RunInfo;

    #[test]
    fn test_classify_human_check() {
        let long = "search result text ".repeat(120);
        let cases = [
            (
                "https://shop.example/login",
                vec![
                    "https://shop.example/login".to_string(),
                    "https://www.google.com/recaptcha/api2/anchor?k=x".to_string(),
                ],
                "",
                "Sign in".to_string(),
                "reCAPTCHA",
            ),
            (
                "https://a.example/",
                vec!["https://newassets.hcaptcha.com/captcha/v1/x".to_string()],
                "",
                String::new(),
                "hCaptcha",
            ),
            (
                "https://a.example/",
                vec!["https://challenges.cloudflare.com/cdn-cgi/challenge-platform/x".to_string()],
                "",
                String::new(),
                "Cloudflare Turnstile",
            ),
            (
                "https://www.google.com/sorry/index?continue=x",
                vec![],
                "",
                String::new(),
                "Google unusual-traffic check",
            ),
            (
                "https://a.example/",
                vec![],
                "PerimeterX",
                String::new(),
                "PerimeterX",
            ),
            (
                "https://a.example/",
                vec![],
                "",
                "Checking your browser before accessing a.example".to_string(),
                "human verification page",
            ),
            (
                "https://a.example/",
                vec![],
                "",
                "Are you a robot? Please confirm.".to_string(),
                "human verification page",
            ),
            (
                "https://search.example/?q=captcha",
                vec![],
                "",
                format!("{long} verify you are human"),
                "",
            ),
            (
                "https://a.example/",
                vec![
                    "https://a.example/".to_string(),
                    "https://ads.example/frame".to_string(),
                ],
                "",
                "Welcome back".to_string(),
                "",
            ),
        ];
        for (url, frames, widget, text, want) in cases {
            assert_eq!(classify_human_check(url, &frames, widget, &text), want);
        }
    }

    #[test]
    fn test_browser_tool_is_read_only() {
        for n in [
            "mcp__browser__browser_snapshot",
            "browser_take_screenshot",
            "mcp__browser__browser_network_requests",
        ] {
            assert!(browser_tool_is_read_only(n), "{n} should be read-only");
        }
        for n in [
            "mcp__browser__browser_click",
            "browser_type",
            "browser_navigate",
            "browser_evaluate",
            "browser_run_code",
            "browser_file_upload",
        ] {
            assert!(!browser_tool_is_read_only(n), "{n} acts on the page");
        }
    }

    #[test]
    fn test_normalize_browser_url() {
        let cases = [
            ("example.com/login", "https://example.com/login"),
            ("localhost:3000", "http://localhost:3000"),
            ("127.0.0.1:8080/x", "http://127.0.0.1:8080/x"),
            ("http://plain.example", "http://plain.example"),
            ("about:blank", "about:blank"),
            ("  ", ""),
            ("https://a.example/?q=1", "https://a.example/?q=1"),
        ];
        for (inp, want) in cases {
            assert_eq!(normalize_browser_url(inp), want);
        }
    }

    #[test]
    fn test_shared_browser_args_hardening() {
        let args = shared_browser_args(
            Path::new("/data/browser-profiles/task-7"),
            "http://127.0.0.1:8788",
            "TESTSPKI=",
            "linux",
        );
        assert!(args.contains(&"--remote-debugging-pipe".to_string()));
        assert!(args.contains(&"--ignore-certificate-errors-spki-list=TESTSPKI=".to_string()));
        assert!(!args.contains(&"--ignore-certificate-errors".to_string()));
        assert!(!args.iter().any(|a| {
            a.starts_with("--remote-debugging-port") || a.starts_with("--remote-debugging-address")
        }));
        assert!(!args
            .iter()
            .any(|a| a.contains("AutomationControlled") || a.starts_with("--user-agent")));
    }

    #[test]
    fn test_cert_spki_hash_parses_der_x509() {
        fn der_seq(inner: &[u8]) -> Vec<u8> {
            let mut out = vec![0x30];
            assert!(inner.len() < 128);
            out.push(inner.len() as u8);
            out.extend_from_slice(inner);
            out
        }
        let spki = der_seq(&[0x06, 0x03, 0x55, 0x04, 0x03, 0x03, 0x02, 0x00, 0xAA]);
        let expected = BASE64_STD.encode(Sha256::digest(&spki));

        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&[0xA0, 0x03, 0x02, 0x01, 0x02]);
        for _ in 0..5 {
            tbs_inner.extend_from_slice(&[0x05, 0x00]);
        }
        tbs_inner.extend_from_slice(&spki);
        let tbs = der_seq(&tbs_inner);

        let mut cert_inner = tbs;
        cert_inner.extend_from_slice(&[0x30, 0x00, 0x03, 0x01, 0x00]);
        let cert_der = der_seq(&cert_inner);

        let dir = tempfile::tempdir().unwrap();
        let pem_path = dir.path().join("ca.pem");
        let pem_str = format!(
            "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
            BASE64_STD.encode(&cert_der)
        );
        std::fs::write(&pem_path, pem_str).unwrap();

        let got = cert_spki_hash(&pem_path).unwrap();
        assert_eq!(got, expected);
        assert!(cert_spki_hash(&dir.path().join("missing.pem")).is_err());
    }

    #[test]
    fn test_shared_browser_profile_isolation() {
        let root = tempfile::tempdir().unwrap();
        let b = SharedBrowser::new(SharedBrowserConfig {
            profile_dir: root.path().to_path_buf(),
            ..Default::default()
        });
        let s_task1 = browser_profile_scope(&RunInfo {
            task_id: 1,
            intent_id: 10,
            ..Default::default()
        });
        let s_task2 = browser_profile_scope(&RunInfo {
            task_id: 2,
            intent_id: 10,
            ..Default::default()
        });
        let s_sess_a = browser_profile_scope(&RunInfo {
            session_id: "sess-alpha".to_string(),
            ..Default::default()
        });
        let s_sess_b = browser_profile_scope(&RunInfo {
            session_id: "sess-beta".to_string(),
            ..Default::default()
        });
        let s_evil = browser_profile_scope(&RunInfo {
            session_id: "../../etc/passwd".to_string(),
            ..Default::default()
        });

        assert_ne!(s_task1, s_task2);
        assert_ne!(s_sess_a, s_sess_b);
        assert_ne!(s_task1, s_sess_a);

        let dir1 = b.profile_dir_for(&s_task1);
        let dir2 = b.profile_dir_for(&s_task2);
        let dir_evil = b.profile_dir_for(&s_evil);
        assert_ne!(dir1, dir2);
        assert!(dir_evil.starts_with(root.path()));
    }

    #[cfg(unix)]
    #[test]
    fn test_prepare_shared_browser_profile_dir_refuses_symlink() {
        use std::os::unix::fs::symlink;

        let base = tempfile::tempdir().unwrap();
        let sensitive = base.path().join("fake-keys");
        std::fs::create_dir_all(&sensitive).unwrap();
        let sentinel = sensitive.join("SingletonLock");
        std::fs::write(&sentinel, b"secret-key-material").unwrap();

        let link_root = base.path().join("link-root");
        symlink(&sensitive, &link_root).unwrap();
        assert!(
            prepare_shared_browser_profile_dir(&link_root, "task-1", &ExecPrivilege::default())
                .is_err()
        );
        assert!(sentinel.exists());

        let real_root = base.path().join("browser-profiles");
        std::fs::create_dir_all(&real_root).unwrap();
        symlink(&sensitive, real_root.join("task-2")).unwrap();
        assert!(
            prepare_shared_browser_profile_dir(&real_root, "task-2", &ExecPrivilege::default())
                .is_err()
        );
        assert!(sentinel.exists());

        let scope_dir =
            prepare_shared_browser_profile_dir(&real_root, "task-3", &ExecPrivilege::default())
                .unwrap();
        let stale = scope_dir.join("SingletonLock");
        std::fs::write(&stale, b"stale").unwrap();
        symlink(&sensitive, scope_dir.join("Default")).unwrap();
        prepare_shared_browser_profile_dir(&real_root, "task-3", &ExecPrivilege::default())
            .unwrap();
        assert!(!stale.exists());
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"secret-key-material");
    }

    #[tokio::test]
    async fn test_agent_gate_lease_and_operator() {
        let b = SharedBrowser::new(SharedBrowserConfig::default());
        b.set_test_conn(CdpConn::new_inert());

        assert_eq!(
            b.agent_gate("t1/i1", "task 1 · intent 1", "browser_click")
                .await,
            ""
        );
        let r = b
            .agent_gate("t1/i2", "task 1 · intent 2", "browser_snapshot")
            .await;
        assert!(r.contains("in use by another agent run"));

        b.set_test_lease_last(Utc::now() - ChronoDuration::seconds(180));
        assert_eq!(
            b.agent_gate("t1/i2", "task 1 · intent 2", "browser_click")
                .await,
            ""
        );

        b.agent_done("t1/i2");
        assert_eq!(b.agent_gate("t1/i1", "x", "browser_click").await, "");

        b.set_operator(true);
        let r = b.agent_gate("t1/i1", "x", "browser_snapshot").await;
        assert!(r.contains("taken over"));
        b.set_operator(false);
        assert_eq!(b.agent_gate("t1/i1", "x", "browser_click").await, "");
    }

    #[tokio::test]
    async fn test_configurable_operator_lock_timeout_and_ask_hold() {
        let clock = Arc::new(Mutex::new(Utc::now()));
        let clock_fn = Arc::clone(&clock);
        let b = SharedBrowser::new(SharedBrowserConfig {
            operator_lock_timeout: Duration::from_secs(300),
            now: Some(Arc::new(move || *clock_fn.lock())),
            ..Default::default()
        });
        b.set_test_conn(CdpConn::new_inert());

        b.set_operator(true);
        { let mut g = clock.lock(); *g = *g + ChronoDuration::seconds(299); }
        assert!(b
            .agent_gate("t1/i1", "x", "browser_snapshot")
            .await
            .contains("taken over"));

        { let mut g = clock.lock(); *g = *g + ChronoDuration::seconds(2); }
        assert!(!b.status().operator);
        assert_eq!(b.agent_gate("t1/i1", "x", "browser_click").await, "");

        b.note_ask("t1/i1");
        b.agent_done("t1/i1");
        { let mut g = clock.lock(); *g = *g + ChronoDuration::seconds(240); }
        assert!(b
            .agent_gate("t1/i2", "y", "browser_click")
            .await
            .contains("in use"));

        { let mut g = clock.lock(); *g = *g + ChronoDuration::seconds(120); }
        assert_eq!(b.agent_gate("t1/i2", "y", "browser_click").await, "");
    }

    #[tokio::test]
    async fn test_captcha_blocks_acting_tools_until_asked() {
        let clock = Arc::new(Mutex::new(Utc::now()));
        let clock_fn = Arc::clone(&clock);
        let b = SharedBrowser::new(SharedBrowserConfig {
            now: Some(Arc::new(move || *clock_fn.lock())),
            ..Default::default()
        });
        b.set_test_conn(CdpConn::new_inert());

        let since = *clock.lock();
        b.set_test_captcha(
            "tab1",
            SbCaptcha {
                kind: "hCaptcha".to_string(),
                url: "https://a.example/login".to_string(),
                since,
            },
        );

        let r = b.agent_gate("t1/i1", "x", "browser_click").await;
        assert!(r.contains("hCaptcha") && r.contains("ask_operator"));
        assert_eq!(
            b.agent_gate("t1/i1", "x", "browser_take_screenshot").await,
            ""
        );

        { let mut g = clock.lock(); *g = *g + ChronoDuration::milliseconds(5); }
        b.note_ask("t1/i1");
        assert_eq!(b.agent_gate("t1/i1", "x", "browser_click").await, "");
    }
}
