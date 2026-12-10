pub mod auth;
pub mod broadcast;
pub mod buildinfo;
pub mod chat_mentions;
pub mod egress_guard_export;
pub mod engine;
pub mod env_scrub;
pub mod envseal;
pub mod error;
pub mod execpriv;
pub mod fact_input_schema;
pub mod findings_groups;
pub mod handlers;
pub mod llmretry;
pub mod killswitch;
pub mod llm_affinity;
pub mod llm_context;
pub mod llm_credential_route;
pub mod llm_policy_preview;
pub mod logsink;
pub mod manager;
pub mod middleware;
pub mod noise;
pub mod native_http_receipt;
pub mod missing_executable;
pub mod pathconfine;
pub mod perm;
pub mod ready;
pub mod router;
pub mod sync_dir;
pub mod update_check;
pub mod skill_zip;
pub mod target_fingerprint;
pub mod triage;
pub mod webui;

use axum::Router;
use ipnet::IpNet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::auth::AuthState;
use crate::broadcast::Broadcaster;
use crate::engine::Engine;
use crate::execpriv::{ExecPrivilege, IsolationStatus};
use crate::manager::Manager;
use crate::perm::RoutePerms;
use crate::ready::ReadyCache;

pub struct ServerOptions {
    pub trusted_proxies: Vec<IpNet>,
    pub exec_priv: ExecPrivilege,
    pub isolation: IsolationStatus,
    pub shared_browser: bool,
    pub shared_browser_lock_timeout: Duration,
    pub sandbox_client: Option<Arc<apex_sandbox::Client>>,
    pub sandbox_mode: String,
}

impl Default for ServerOptions {
    fn default() -> Self {
        Self {
            trusted_proxies: Vec::new(),
            exec_priv: ExecPrivilege::default(),
            isolation: IsolationStatus::default(),
            shared_browser: false,
            shared_browser_lock_timeout: execpriv::DEFAULT_SHARED_BROWSER_LOCK_TIMEOUT,
            sandbox_client: None,
            sandbox_mode: String::new(),
        }
    }
}

pub struct Server {
    pub mgr: Arc<Manager>,
    pub engine: Arc<Engine>,
    pub auth: Arc<AuthState>,
    pub broadcaster: Arc<Broadcaster>,
    pub ready_pg: ReadyCache,
    pub skill_dir: PathBuf,
    pub data_dir: PathBuf,
    pub key_dir: PathBuf,
    pub trusted_proxies: Vec<IpNet>,
    pub exec_priv: ExecPrivilege,
    pub isolation: IsolationStatus,
    pub shared_browser: bool,
    pub shared_browser_lock_timeout: Duration,
    pub sandbox_client: Option<Arc<apex_sandbox::Client>>,
    pub sandbox_mode: String,
}

impl Server {
    pub async fn new(
        mgr: Arc<Manager>,
        skill_dir: impl Into<PathBuf>,
        data_dir: impl Into<PathBuf>,
        key_dir: impl Into<PathBuf>,
        opts: ServerOptions,
    ) -> Result<Arc<Self>, String> {
        let skill_dir = skill_dir.into();
        let data_dir = data_dir.into();
        let key_dir = key_dir.into();

        let jwt_key = auth::load_or_create_jwt_key(&key_dir, &data_dir)?;
        let auth = Arc::new(AuthState::new(jwt_key));
        auth.sync_from_db(mgr.pg()).await;

        let engine = Engine::new(mgr.clone());
        let broadcaster = Arc::new(Broadcaster::new());

        Ok(Arc::new(Self {
            mgr,
            engine,
            auth,
            broadcaster,
            ready_pg: ReadyCache::new(),
            skill_dir,
            data_dir,
            key_dir,
            trusted_proxies: opts.trusted_proxies,
            exec_priv: opts.exec_priv,
            isolation: opts.isolation,
            shared_browser: opts.shared_browser,
            shared_browser_lock_timeout: opts.shared_browser_lock_timeout,
            sandbox_client: opts.sandbox_client,
            sandbox_mode: opts.sandbox_mode,
        }))
    }

    pub fn db(&self) -> &apex_db::DB {
        self.mgr.pg()
    }

    pub fn handler(self: &Arc<Self>) -> Router {
        let (router, _perms) = router::build_router(self.clone());
        router
    }

    pub fn handler_with_perms(self: &Arc<Self>) -> (Router, RoutePerms) {
        router::build_router(self.clone())
    }

    pub async fn wait(&self, timeout: Duration) -> Result<(), String> {
        self.engine.wait(timeout).await
    }

    pub async fn flush_llm_health(&self) {
        self.engine.flush_llm_health().await;
    }
}
