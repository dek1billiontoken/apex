pub mod customtool;
pub mod evidence_store;
pub mod fact_input_schema;
pub mod finding_export;
pub mod finding_retest_sandbox;
pub mod finding_traffic_export;
pub mod finding_verification;
pub mod finding_workflow;
pub mod goal_gate;
pub mod llm_affinity;
pub mod llm_credential_route;
pub mod llm_policy_preview;
pub mod mcp_sandbox;
pub mod mcpdiscover;
pub mod proxy_pool;
pub mod sharedbrowser;
pub mod sharedbrowser_api;
pub mod sharedbrowser_cdp;
pub mod sharedbrowser_cdp_proxy;
pub mod sharedbrowser_guard;
pub mod sync_scopesentry;
pub mod target_fingerprint;
pub mod agent_builtin_tools;
pub mod agent_mcp_tools;
pub mod agent_session;
pub mod agent_skills;
pub mod agent_tools;
mod agent_tools_extra;
pub mod ask_operator;
pub mod auth;
pub mod broadcast;
pub mod buildinfo;
pub mod chatbridge;
pub mod chatbridge_api;
pub mod chatbridge_approvals;
pub mod chatbridge_commands;
pub mod chatupload;
pub mod conversations;
pub mod datadir_private;
pub mod egress_guard_export;
pub mod engine;
pub mod engine_budget;
pub mod engine_timeout;
pub mod env_scrub;
pub mod envseal;
pub mod error;
pub mod execpriv;
pub mod handlers;
pub mod intercept_db;
pub mod isolation;
pub mod killswitch;
pub mod lite_runner;
pub mod lite_server;
pub mod login_limit;
pub mod logsink;
pub mod manager;
pub mod middleware;
pub mod notifier;
pub mod orchestration;
pub mod pathconfine;
pub mod perm;
pub mod rbac;
pub mod ready;
pub mod retarget;
pub mod rootfs;
pub mod router;
pub mod scheduler;
pub mod skill_zip;
pub mod task_archives;
pub mod task_resolution;
pub mod task_control;
pub mod task_llm;
pub mod runtime_live;
pub mod task_runtime;
pub mod tool_registry;
pub mod traffic_har;
pub mod traffic_hooks;
pub mod traffic_ingest;
pub mod traffic_rewrite;
pub mod webui;

use axum::Router;
use ipnet::IpNet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use crate::auth::AuthState;
use crate::broadcast::Broadcaster;
use crate::chatbridge::ChatBridgeRunner;
use crate::engine::Engine;
use crate::evidence_store::EvidenceStore;
use crate::execpriv::{ExecPrivilege, IsolationStatus};
use crate::manager::Manager;
use crate::notifier::Notifier;
use crate::orchestration::Orchestrator;
use crate::perm::RoutePerms;
use crate::ready::ReadyCache;
use crate::scheduler::Scheduler;
use crate::task_archives::TaskArchiveManager;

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
    pub runtime: Arc<task_runtime::TaskRuntime>,
    pub auth: Arc<AuthState>,
    /// One-time token the first-run `/setup` form must submit.
    pub setup_token: String,
    pub broadcaster: Arc<Broadcaster>,
    pub orchestrator: Arc<Orchestrator>,
    pub scheduler: Arc<Scheduler>,
    pub notifier: Arc<Notifier>,
    pub chatbridge: Arc<ChatBridgeRunner>,
    /// Tool-call and target-gate interceptor (Go: `Manager.interceptor`).
    pub interceptor: Arc<apex_intercept::Interceptor>,
    /// Shared per-task stateful mutation lease tracker.
    pub stateful_guard: Arc<apex_intercept::StatefulTargetGuard>,
    /// Global atomic emergency stop switch (hydrated from PostgreSQL).
    pub emergency_stop: Arc<apex_guard::EmergencyStopSwitch>,
    /// In-memory mirror of the hash-chained security audit trail.
    pub audit_chain: Arc<apex_guard::AuditChain>,
    /// Per-trace untrusted tool-output taint tracker for prompt-injection escalation.
    pub taint_tracker: Arc<apex_guard::TaintTracker>,
    /// Threat-Intelligence Hub (C01: STIX/TAXII/MISP + Sigma/YARA/Suricata + IOC matching).
    pub threat_intel: Arc<apex_guard::ThreatIntelHub>,
    /// Detection Validation & SIEM Connector Import store (C05).
    pub detection_validation: Arc<apex_guard::DetectionValidationStore>,
    /// Ed25519 Signed Policy Bundle & Key Rotation store (C06).
    pub policy_bundles: Arc<apex_guard::PolicyBundleStore>,
    pub task_archives: Arc<TaskArchiveManager>,
    /// Postgres-backed finding evidence store (Go: `s.evidenceStore()`).
    pub evidence: EvidenceStore,
    evidence_gc: tokio_util::sync::CancellationToken,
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
    pub llm_source: std::sync::OnceLock<Arc<runtime_live::DbTaskLlmSource>>,
    /// The tool registry (seeded tools, per-run tool factories, role resolution).
    pub tools: std::sync::OnceLock<Arc<tool_registry::ToolRegistry>>,
    /// What the live agent sessions run on (set by `runtime_live::install`).
    pub agent_env: std::sync::OnceLock<Arc<agent_tools::AgentEnv>>,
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
        let setup_token = auth::init_setup_token();

        let engine = Engine::new(mgr.clone());
        let broadcaster = Arc::new(Broadcaster::new());
        let orchestrator = Orchestrator::new(mgr.clone(), engine.clone(), broadcaster.clone());
        let runtime = task_runtime::TaskRuntime::new(engine.clone(), mgr.clone(), broadcaster.clone());
        runtime.set_sandbox(opts.sandbox_client.clone(), &opts.sandbox_mode);
        let scheduler = Scheduler::new();
        let notifier = Notifier::new(mgr.db.clone());
        let chatbridge = ChatBridgeRunner::new(mgr.db.clone());
        let task_archives = TaskArchiveManager::from_env();
        let interceptor = intercept_db::new_interceptor(mgr.db.clone());
        let managed_proxy = !mgr.proxy_addr.trim().is_empty();
        interceptor.set_upstream_proxy_check(Some(Arc::new(move || managed_proxy)));

        let emergency_stop = Arc::new(apex_guard::EmergencyStopSwitch::new());
        let audit_chain = Arc::new(apex_guard::AuditChain::new());
        let taint_tracker = Arc::new(apex_guard::TaintTracker::new());
        let threat_intel = Arc::new(apex_guard::ThreatIntelHub::new());
        let detection_validation = Arc::new(apex_guard::DetectionValidationStore::new());
        let policy_bundles = Arc::new(apex_guard::PolicyBundleStore::new());
        if let Ok(rec) = mgr.pg().get_emergency_stop_state().await {
            emergency_stop.hydrate(apex_guard::EmergencyStopSnapshot {
                active: rec.active,
                reason: rec.reason,
                activated_by: rec.activated_by,
                activated_at: rec.activated_at,
                token_epoch: rec.token_epoch,
            });
            auth.token_epoch
                .store(rec.token_epoch, std::sync::atomic::Ordering::SeqCst);
        }

        let evidence = EvidenceStore::new(
            mgr.db.clone(),
            mgr.traffic.clone(),
            mgr.data_dir.join("evidence"),
        );
        let srv = Arc::new(Self {
            mgr,
            engine,
            runtime,
            auth,
            setup_token,
            broadcaster,
            orchestrator,
            scheduler,
            notifier,
            chatbridge,
            interceptor,
            stateful_guard: Arc::new(apex_intercept::StatefulTargetGuard::new()),
            emergency_stop,
            audit_chain,
            taint_tracker,
            threat_intel,
            detection_validation,
            policy_bundles,
            task_archives,
            evidence,
            evidence_gc: tokio_util::sync::CancellationToken::new(),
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
            llm_source: std::sync::OnceLock::new(),
            tools: std::sync::OnceLock::new(),
            agent_env: std::sync::OnceLock::new(),
        });
        // Go: wireTools + seedOrchestrationTools (which includes seedFindingWorkflowTools).
        tool_registry::seed_tools(&srv).await;
        let _ = srv.tools.set(tool_registry::build_registry(&srv));
        let source = runtime_live::install(&srv);
        let _ = srv.llm_source.set(source);
        Ok(srv)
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

    /// Starts the background scheduler, notifier, chatbridge, and task archive workers.
    pub fn start_background_services(self: &Arc<Self>) {
        if let Some(source) = self.llm_source.get() {
            let runner = runtime_live::RuntimeConversationRunner::new(self.clone(), source.clone());
            let _ = conversations::set_conversation_runner(runner);
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let rt = self.runtime.clone();
            handle.spawn(async move { rt.revive_running().await });
            let srv = self.clone();
            handle.spawn(async move { mcpdiscover::discover_empty_mcps_on_startup(srv).await });
        }
        let _ = self.scheduler.start(self.clone());
        let _ = self.notifier.start();
        self.install_chat_bridge_handlers();
        let _ = self.chatbridge.start();
        let _ = self.task_archives.start(self.clone());
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(self.evidence.clone().run_gc(self.evidence_gc.clone()));
        }
    }

    /// Registers the chat bridge commands, the text handler and the approval
    /// buttons, and starts the approval pusher. Needs a running tokio runtime;
    /// without one the bridges keep only their built-in commands.
    fn install_chat_bridge_handlers(self: &Arc<Self>) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let backend = Arc::new(
            chatbridge_commands::DbBridgeBackend::new(
                self.chatbridge.db().clone(),
                self.chatbridge.clone(),
                handle.clone(),
            )
            .with_task_runtime(runtime_live::BridgeTaskRuntime::new(self.clone(), handle))
            .with_interceptor(self.interceptor.clone()),
        );
        let commands = chatbridge_commands::BridgeCommands::new(backend.clone());
        let approvals = chatbridge_approvals::ChatBridgeApprovals::new(backend);
        let mut set = commands.handlers();
        set.callback = Some(approvals.callback());
        self.chatbridge.set_handlers(Arc::new(move |_kind: &str| set.clone()));
        tokio::spawn(chatbridge_approvals::run_chat_bridge_approvals(
            self.chatbridge.clone(),
            approvals,
        ));
    }

    /// Signals all background workers to stop cleanly.
    pub fn stop_background_services(&self) {
        self.scheduler.stop();
        self.notifier.stop();
        self.chatbridge.stop();
        self.task_archives.stop();
        self.evidence_gc.cancel();
    }

    pub async fn wait(&self, timeout: Duration) -> Result<(), String> {
        self.stop_background_services();
        self.runtime.shutdown(timeout).await?;
        self.engine.wait(timeout).await
    }

    pub async fn flush_llm_health(&self) {
        self.engine.flush_llm_health().await;
    }
}

#[cfg(test)]
mod server_tests {
    use super::*;

    #[tokio::test]
    async fn server_start_background_services_is_nonblocking_with_mcp_discovery() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(50))
            .connect_lazy("postgres://postgres@127.0.0.1:1/apex_offline_test")
            .expect("lazy pool");
        let db = Arc::new(apex_db::DB { pool });
        let mgr = Manager::from_db(db, tmp.path().join("data"), "");
        let srv = Server::new(
            mgr,
            tmp.path().join("skills"),
            tmp.path().join("data"),
            tmp.path().join("keys"),
            ServerOptions::default(),
        )
        .await
        .expect("server new offline");

        let started = std::time::Instant::now();
        srv.start_background_services();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "start_background_services should not block on startup MCP discovery"
        );
        // Yield briefly so the spawned discover_empty_mcps_on_startup task polls and exits cleanly.
        tokio::time::sleep(Duration::from_millis(20)).await;
        srv.stop_background_services();
    }
}
