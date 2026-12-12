//! The live wiring of the task runtime: the LLM source over the database, the
//! agent backend, the real settle host, the chat-bridge task runtime and the
//! conversation runner.
//!
//! The live agent backend runs the planner, the workers and the main agent as
//! async tool-calling sessions (`agent_session`) over the Postgres graph
//! (`agent_tools`), resolving the per-role LLM exactly as Go does (binding ->
//! task chain -> global) through `TaskLlmRuntime`, so failover, retry and the
//! budget sink keep working. Conversations run a tool-capable session on the
//! conversation's own provider.

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use apex_agent::ctx::AgentContext;
use apex_agent::provider::ProviderConfig;
use apex_db::DB;
use apex_db::exploration::Activity;
use apex_db::task_context::TaskLLMTransition;
use apex_llmpool::health::Registry;
use apex_support::llm::{self, CompletionRequest, Context, Provider};
use async_trait::async_trait;
use futures::future::BoxFuture;
use parking_lot::Mutex;
use tokio::runtime::Handle;
use tracing::warn;

use crate::Server;
use crate::chatbridge_commands::{
    BridgeTask, ControlResult, TaskChatError, TaskChatStarted, TaskChatTurn,
    TaskRuntime as BridgeTaskRuntimeTrait, TurnEnd,
};
use crate::conversations::{ConversationRun, ConversationRunner};
use crate::engine_timeout::{DbSettleHost, SettleHost};
use crate::task_llm::{ResolvedProvider, TaskLlmRuntime, TaskLlmSource};
use crate::agent_session::{
    Completer, FileTranscripts, ProviderCompleter, SessionFault, SessionSpec, run_in_place,
};
use crate::agent_tools::{
    AgentEnv, BudgetHooks, MAIN_SYSTEM, PLANNER_SYSTEM, PlanState, ToolCtx, WORKER_SYSTEM,
    role_tools, trusted_tool_names, worker_wrapup_disabled,
};
use crate::task_runtime::{
    AgentBackend, ChatRequest, PlanOutcome, PlanRequest, TaskRuntime, WorkEnd, WorkError,
    WorkErrorKind, WorkOutcome, WorkRequest,
};
use crate::tool_registry::RunScope;

/// Builds a provider from a resolved config.
pub fn provider_from_config(cfg: &ProviderConfig) -> Arc<dyn Provider> {
    llm::new_provider(llm::Config {
        format: cfg.format.wire_format(),
        base_url: cfg.base_url.clone(),
        api_key: cfg.api_key.clone(),
        model: cfg.model.clone(),
        custom_headers: parse_custom_headers(&cfg.custom_headers),
        extra_body: HashMap::new(),
    })
}

/// Custom headers are stored as a JSON object or as `Name: value` lines.
fn parse_custom_headers(raw: &str) -> HashMap<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return HashMap::new();
    }
    if let Ok(m) = serde_json::from_str::<HashMap<String, String>>(raw) {
        return m;
    }
    raw.lines()
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .filter(|(k, _)| !k.is_empty())
        .collect()
}

/// The profile's config, or `None` when the profile is missing or lacks what
/// its format needs (an API key unless the format needs none).
pub fn config_from_profile(p: &apex_db::config::LLMProfile) -> Option<ProviderConfig> {
    let mut cfg =
        ProviderConfig::config_from(&p.format, &p.model, &p.base_url, &p.api_key, &p.proxy);
    if cfg.api_key.is_empty() && cfg.needs_api_key() {
        return None;
    }
    // The two crates carry the same options struct; copy it through its JSON form.
    if let Ok(o) = serde_json::to_value(&p.options).and_then(serde_json::from_value) {
        cfg.options = o;
    }
    cfg.rate_per_second = p.rate_per_second;
    cfg.rate_per_minute = p.rate_per_minute;
    cfg.context_window_k = p.context_window_k;
    cfg.thinking_type = p.thinking_type.clone();
    cfg.reasoning_effort = p.reasoning_effort.clone();
    cfg.stream = p.streaming;
    cfg.max_tokens = p.max_tokens;
    cfg.max_tokens_field = p.max_tokens_field.clone();
    cfg.session_header_key = p.session_header_key.clone();
    cfg.user_agent = p.user_agent.clone();
    cfg.custom_headers = p.custom_headers.clone();
    Some(cfg)
}

// ---------------------------------------------------------------------------
// TaskLlmSource
// ---------------------------------------------------------------------------

/// [`TaskLlmSource`] over the persisted profiles and agent bindings, with the
/// environment configuration as the last resort (Go `agentBindingProvider`,
/// `providerForProfile`, `globalProvider`).
type Built = (Arc<dyn Provider>, ProviderConfig);

pub struct DbTaskLlmSource {
    db: Arc<DB>,
    cache: Mutex<HashMap<i64, Built>>,
}

impl DbTaskLlmSource {
    pub fn new(db: Arc<DB>) -> Arc<Self> {
        Arc::new(Self {
            db,
            cache: Mutex::new(HashMap::new()),
        })
    }

    /// Forgets the built providers (a profile changed).
    pub fn invalidate(&self) {
        self.cache.lock().clear();
    }
}

#[async_trait]
impl TaskLlmSource for DbTaskLlmSource {
    async fn agent_binding_provider(&self, agent_key: &str) -> Option<ResolvedProvider> {
        let agent = self.db.get_agent_by_key(agent_key).await.ok()??;
        let id = agent.llm_profile_id?;
        let (provider, cfg) = self.provider_for_profile(id).await?;
        Some(ResolvedProvider {
            provider,
            cfg,
            profile_id: id,
            pooled: false,
        })
    }

    async fn provider_for_profile(
        &self,
        profile_id: i64,
    ) -> Option<(Arc<dyn Provider>, ProviderConfig)> {
        if let Some(e) = self.cache.lock().get(&profile_id) {
            return Some(e.clone());
        }
        let p = self.db.profile_by_id(profile_id).await.ok()??;
        let cfg = config_from_profile(&p)?;
        let inner = provider_from_config(&cfg);
        let wrapped: Arc<dyn Provider> = apex_llmrec::recorder::Recorder::wrap(
            inner,
            None, // the recorder only knows the sqlite stand-in store, not Postgres
            &cfg.model,
            &p.name,
            &cfg.thinking_type,
            &cfg.reasoning_effort,
            None,
        );
        self.cache
            .lock()
            .insert(profile_id, (wrapped.clone(), cfg.clone()));
        Some((wrapped, cfg))
    }

    async fn load_profile_config(&self, profile_id: i64) -> Option<ProviderConfig> {
        let p = self.db.profile_by_id(profile_id).await.ok()??;
        config_from_profile(&p)
    }

    async fn global_provider(&self) -> Option<ResolvedProvider> {
        if let Ok(Some(p)) = self.db.active_profile().await
            && let Some((provider, cfg)) = self.provider_for_profile(p.id).await
        {
            return Some(ResolvedProvider {
                provider,
                cfg,
                profile_id: p.id,
                pooled: false,
            });
        }
        let cfg = ProviderConfig::from_env()?;
        if cfg.api_key.is_empty() && cfg.needs_api_key() {
            return None;
        }
        Some(ResolvedProvider {
            provider: provider_from_config(&cfg),
            cfg,
            profile_id: 0,
            pooled: false,
        })
    }

    async fn emit_task_llm_transition(
        &self,
        task_id: i64,
        transition: &TaskLLMTransition,
        cause: &str,
    ) {
        crate::task_llm::emit_task_llm_transition(&self.db, task_id, transition, cause).await;
    }
}

// ---------------------------------------------------------------------------
// AgentBackend
// ---------------------------------------------------------------------------

/// The live [`AgentBackend`] (see the module docs).
pub struct LlmAgentBackend {
    db: Arc<DB>,
    source: Arc<dyn TaskLlmSource>,
    health: Option<Arc<Registry>>,
    env: OnceLock<Arc<AgentEnv>>,
}

/// Converts a captured record into the activity row the runtime persists.
fn to_db_activity(a: apex_agent::capture::Activity) -> Activity {
    let narrow = |v: Option<i64>| v.and_then(|n| i32::try_from(n).ok());
    Activity {
        kind: a.kind,
        tool: a.tool,
        tool_use_id: a.tool_use_id,
        is_error: a.is_error,
        summary: a.summary,
        detail: a.detail,
        input_tokens: narrow(a.input_tokens),
        output_tokens: narrow(a.output_tokens),
        cache_read_tokens: narrow(a.cache_read_tokens),
        cache_write_tokens: narrow(a.cache_write_tokens),
        ..Default::default()
    }
}

fn describe_trigger(t: &apex_agent::planner::ApexTriggerEvent) -> String {
    let mut s = format!("- {}", t.kind);
    if t.intent_id > 0 {
        s.push_str(&format!(" (intent {})", t.intent_id));
    }
    for part in [&t.summary, &t.detail] {
        if !part.is_empty() {
            s.push_str(": ");
            s.push_str(&crate::task_runtime::preview(part, 400));
        }
    }
    if !t.goals.is_empty() {
        s.push_str(&format!(" goals: {}", t.goals.join(" | ")));
    }
    if !t.hints.is_empty() {
        s.push_str(&format!(
            " hints from {}: {}",
            apex_agent::planner::hint_author(&t.hint_origin),
            t.hints.join(" | ")
        ));
    }
    s
}

/// Keeps a resumed main-agent history bounded and starting at a user turn.
fn trim_history(mut msgs: Vec<llm::Message>, max: usize) -> Vec<llm::Message> {
    if msgs.len() > max {
        msgs.drain(..msgs.len() - max);
    }
    let start = msgs
        .iter()
        .position(|m| {
            m.role == llm::Role::User
                && !m
                    .content
                    .iter()
                    .any(|b| b.block_type == llm::BlockType::ToolResult)
        })
        .unwrap_or(msgs.len());
    msgs.drain(..start);
    msgs
}

impl LlmAgentBackend {
    pub fn new(
        db: Arc<DB>,
        source: Arc<dyn TaskLlmSource>,
        health: Option<Arc<Registry>>,
    ) -> Arc<Self> {
        Arc::new(Self {
            db,
            source,
            health,
            env: OnceLock::new(),
        })
    }

    /// Gives the backend what it needs to run tool-calling sessions. Without
    /// it `plan`, `work` and `chat` report that they are not available.
    pub fn set_env(&self, env: Arc<AgentEnv>) {
        let _ = self.env.set(env);
    }

    fn env(&self) -> Result<Arc<AgentEnv>, String> {
        self.env
            .get()
            .cloned()
            .ok_or_else(|| "the agent environment is not configured".to_string())
    }

    fn role(&self, task_id: i64, key: &str) -> TaskLlmRuntime {
        TaskLlmRuntime::new(
            self.db.clone(),
            self.source.clone(),
            self.health.clone(),
            task_id.to_string(),
            key,
        )
    }

    /// The agent row of a role: disabled agents do not run; a missing row
    /// runs with the defaults.
    async fn agent(&self, key: &str) -> Result<apex_db::config::Agent, String> {
        match self.db.get_agent_by_key(key).await {
            Ok(Some(a)) if !a.enabled => Err(format!("the {key} agent is disabled")),
            Ok(Some(a)) => Ok(a),
            Ok(None) => Ok(apex_db::config::Agent {
                key: key.to_string(),
                enabled: true,
                run_seconds: 600,
                ..Default::default()
            }),
            Err(e) => Err(e.to_string()),
        }
    }

    /// The system prompt: the agent's stored template, else the built-in one.
    async fn system_prompt<V: apex_agent::prompt::PromptVars>(
        &self,
        agent: &apex_db::config::Agent,
        default: &str,
        vars: &V,
    ) -> String {
        let stored = if agent.id > 0 {
            self.db.current_prompt(agent.id).await.unwrap_or_default()
        } else {
            String::new()
        };
        let tmpl = if stored.trim().is_empty() {
            default
        } else {
            stored.as_str()
        };
        apex_agent::prompt::render_system(&agent.key, tmpl, vars)
    }

    /// Resolves the role's tools through the registry (bindings, stored
    /// descriptions, finding tools).
    async fn resolve_tools(
        &self,
        env: &AgentEnv,
        scope: &RunScope,
        tools: Vec<Arc<dyn apex_support::harness::CoreTool>>,
    ) -> Vec<Arc<dyn apex_support::harness::CoreTool>> {
        match &env.registry {
            Some(r) => r.resolve(scope, tools).await,
            None => tools,
        }
    }

    fn hooks(
        &self,
        env: &AgentEnv,
        scope: &RunScope,
        budget: BudgetHooks,
    ) -> Arc<dyn apex_support::harness::HookRunner> {
        let mut chain: Vec<Arc<dyn apex_support::harness::HookRunner>> = vec![Arc::new(budget)];
        if let Some(g) = env.guard.as_ref().and_then(|f| f(scope)) {
            chain.push(g);
        }
        Arc::new(crate::agent_session::ChainHooks(chain))
    }

    fn map_fault(fault: &SessionFault) -> (WorkEnd, WorkErrorKind, String) {
        use crate::task_llm::TaskLlmCallError as E;
        match fault {
            SessionFault::Llm(E::Runtime(e)) => (
                WorkEnd::ModelError,
                if e.chain_exhausted {
                    WorkErrorKind::ChainExhausted
                } else {
                    WorkErrorKind::TaskLlmRuntime
                },
                e.to_string(),
            ),
            SessionFault::Llm(e) => (WorkEnd::ModelError, WorkErrorKind::Other, e.to_string()),
            SessionFault::PollLoop => (
                WorkEnd::Other,
                WorkErrorKind::PollLoop,
                apex_agent::antipoll::ApexPollLoopDetectedError.to_string(),
            ),
            SessionFault::FailLoop { tool } => (
                WorkEnd::Other,
                WorkErrorKind::FailLoop { tool: tool.clone() },
                format!("failure loop detected: {tool}"),
            ),
            SessionFault::Cancelled => (WorkEnd::Other, WorkErrorKind::Other, "cancelled".into()),
        }
    }

    fn map_end(reason: &apex_support::harness::TerminalReason) -> WorkEnd {
        use apex_support::harness::TerminalReason as R;
        match reason {
            R::Completed => WorkEnd::Completed,
            R::MaxTurns => WorkEnd::MaxTurns,
            R::Timeout => WorkEnd::Timeout,
            R::ModelError => WorkEnd::ModelError,
            _ => WorkEnd::Other,
        }
    }
}

#[async_trait]
impl AgentBackend for LlmAgentBackend {
    async fn ready(&self) -> bool {
        self.source.global_provider().await.is_some()
    }

    async fn ready_for(&self, task: &apex_db::tasks::Task) -> bool {
        let ctx = Context::background();
        for role in ["planner", "worker"] {
            if self.role(task.id, role).current_for(&ctx).await.is_err() {
                return false;
            }
        }
        true
    }

    async fn plan(&self, req: PlanRequest) -> Result<PlanOutcome, String> {
        use apex_agent::budget::{planner_budget_block, planner_turn_cap};
        use apex_agent::taskclock::{
            clamp_max_duration, planner_time_budget_block_now, task_clock_from,
        };
        let env = self.env()?;
        let task = &req.task;
        if task.exploration_id <= 0 {
            return Err("planner needs a task with an exploration graph".into());
        }
        let agent = self.agent("planner").await?;
        let llm = Arc::new(self.role(task.id, "planner"));
        let session_id = format!("exp{}-planner", task.exploration_id);
        let scope = RunScope {
            agent_key: "planner".into(),
            task_id: task.id,
            exploration_id: task.exploration_id,
            intent_id: 0,
            session_id: session_id.clone(),
        };
        let handle = env
            .runtime
            .upgrade()
            .map(|rt| rt.handle(task.id))
            .unwrap_or_else(|| crate::task_runtime::TaskHandle::new(task.id));
        let plan = Arc::new(PlanState::default());
        let tctx = ToolCtx {
            env: env.clone(),
            task_id: task.id,
            exp_id: task.exploration_id,
            intent_id: 0,
            worker: "planner".into(),
            handle,
            plan: plan.clone(),
            run_dir: env.data_dir.join("tasks").join(task.id.to_string()),
        };
        let tools = self
            .resolve_tools(&env, &scope, role_tools("planner", &tctx))
            .await;

        let clock = task_clock_from(&req.ctx);
        let own = std::time::Duration::from_secs(agent.run_seconds.max(0) as u64);
        let (max_duration, clamped) = clamp_max_duration(clock.deadline_unix, own);
        let round = apex_agent::budget::budget_round_from(&req.ctx);
        let vars = apex_agent::prompt::PlannerVars {
            goal: task.goal.clone(),
            data_dir: env.data_dir.display().to_string(),
            now: apex_agent::prompt::now_str(),
            ..Default::default()
        };
        let mut system = self.system_prompt(&agent, PLANNER_SYSTEM, &vars).await;
        // Code-owned tail (not stored, not editable): ARTEX's planner appends
        // untrustedDataRules after the rendered body (agent/planner.go
        // plannerSystem) so a custom DB prompt can never drop it.
        system.push_str(apex_agent::untrusted_prompt::UNTRUSTED_DATA_RULES);
        let mut input = format!("Task goal: {}\n", task.goal);
        if !req.triggers.is_empty() {
            input.push_str("\nWhat changed since the last round:\n");
            for t in &req.triggers {
                input.push_str(&describe_trigger(t));
                input.push('\n');
            }
        }
        input.push_str(
            "\nRead the graph (graph_overview), then dispatch intents, prove goals or finish.",
        );
        input.push_str(&planner_budget_block(&req.ctx));
        input.push_str(&planner_time_budget_block_now(clock));

        let window = llm.compaction_window().await;
        let max_tokens = llm.max_tokens().await.max(0) as usize;
        let mut spec = SessionSpec::new(llm.clone() as Arc<dyn Completer>, req.ctx.clone(), input);
        spec.system = vec![system];
        spec.tools = tools;
        spec.max_turns = planner_turn_cap(&req.ctx, agent.max_turns).max(0) as usize;
        spec.max_duration = max_duration;
        spec.max_tokens = max_tokens;
        spec.window = window;
        spec.trusted_tools = trusted_tool_names();
        spec.untrusted_boundary = apex_agent::untrusted_boundary::untrusted_boundary_enabled();
        spec.settlement = Some(apex_agent::wrapup::wrapup_settlement_for_task(
            "planner",
            vec!["add_intent".into(), "Bash".into(), "WebFetch".into(), "web_search".into()],
            clamped,
        ));
        spec.tool_output_dir = Some(tctx.run_dir.join("tool-output"));
        spec.hooks = Some(self.hooks(
            &env,
            &scope,
            BudgetHooks {
                planner_round: Some(round),
                intent_meter: None,
            },
        ));
        let emit = req.emit.clone();
        let res = apex_support::transcript::with_session_id(
            session_id,
            run_in_place(spec, move |a| emit(to_db_activity(a))),
        )
        .await;
        if let Some(f) = &res.fault {
            if matches!(f, SessionFault::Cancelled) {
                return Ok(PlanOutcome::default());
            }
            let (_, _, msg) = Self::map_fault(f);
            return Err(msg);
        }
        Ok(PlanOutcome {
            met: plan.met(),
            reason: plan.reason(),
        })
    }

    async fn work(&self, req: WorkRequest) -> WorkOutcome {
        use apex_agent::budget::{intent_meter_from, worker_turn_cap};
        use apex_agent::taskclock::{clamp_max_duration, task_clock_from};
        let fail = |m: String| WorkOutcome {
            end: WorkEnd::Other,
            error: Some(WorkError::other(m)),
            wrote: String::new(),
        };
        let env = match self.env() {
            Ok(e) => e,
            Err(e) => return fail(e),
        };
        let task = &req.task;
        let iid = req.intent.id;
        let agent = match self.agent("worker").await {
            Ok(a) => a,
            Err(e) => return fail(e),
        };
        let llm = Arc::new(self.role(task.id, "worker"));
        let session_id = apex_agent::worker::worker_session_id(task.exploration_id, iid);
        let scope = RunScope {
            agent_key: "worker".into(),
            task_id: task.id,
            exploration_id: task.exploration_id,
            intent_id: iid,
            session_id: session_id.clone(),
        };
        let tctx = ToolCtx {
            env: env.clone(),
            task_id: task.id,
            exp_id: task.exploration_id,
            intent_id: iid,
            worker: req.worker.clone(),
            handle: req.handle.clone(),
            plan: Arc::new(PlanState::default()),
            run_dir: env
                .data_dir
                .join("tasks")
                .join(task.id.to_string())
                .join(format!("i{iid}")),
        };
        let tools = self
            .resolve_tools(&env, &scope, role_tools("worker", &tctx))
            .await;

        let clock = task_clock_from(&req.ctx);
        let own = std::time::Duration::from_secs(agent.run_seconds.max(0) as u64);
        let (max_duration, clamped) = clamp_max_duration(clock.deadline_unix, own);
        let meter = req.meter.clone().or_else(|| intent_meter_from(&req.ctx));
        let vars = apex_agent::prompt::WorkerVars {
            proxy_addr: env.proxy_addr.clone(),
            worker_name: req.worker.clone(),
            data_dir: env.data_dir.display().to_string(),
            now: apex_agent::prompt::now_str(),
        };
        let mut system = self.system_prompt(&agent, WORKER_SYSTEM, &vars).await;
        // Code-owned tail (not stored, not editable): ARTEX's worker appends
        // untrustedContentTail after the rendered body (agent/worker.go
        // workerSystemParts) so a custom DB prompt can never drop it.
        let tail = apex_agent::untrusted_prompt::untrusted_content_tail(&system);
        system.push_str(&tail);

        let transcripts = FileTranscripts::new(env.data_dir.join("transcripts"));
        let history = match transcripts.load(&session_id) {
            Ok(h) => h,
            Err(e) => return fail(e),
        };
        let mut input = String::new();
        if history.is_empty() {
            input.push_str(&format!(
                "Intent {iid}: {}\n",
                req.intent
                    .payload
                    .get("summary")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
            ));
            if let Some(a) = req.intent.payload.get("asset_ids") {
                input.push_str(&format!("Assets: {a}\n"));
            }
            input.push_str(&format!("Task goal: {}\n", task.goal));
            input.push_str(&format!("Work directory: {}\n", tctx.run_dir.display()));
        } else {
            input.push_str("Continue the intent from where you stopped.\n");
        }
        if let Some(m) = &req.message {
            input.push_str(&format!("\nMessage from the operator:\n{}\n", m.text));
        }

        let window = llm.compaction_window().await;
        let max_tokens = llm.max_tokens().await.max(0) as usize;
        let mut spec = SessionSpec::new(llm.clone() as Arc<dyn Completer>, req.ctx.clone(), input);
        spec.system = vec![system];
        spec.history = history;
        spec.tools = tools;
        spec.max_turns = worker_turn_cap(&req.ctx, agent.max_turns).max(0) as usize;
        spec.max_duration = max_duration;
        spec.max_tokens = max_tokens;
        spec.window = window;
        spec.trusted_tools = trusted_tool_names();
        spec.untrusted_boundary = apex_agent::untrusted_boundary::untrusted_boundary_enabled();
        spec.loop_guards = true;
        spec.steer = Some(req.steer.clone());
        spec.settlement = Some(apex_agent::wrapup::wrapup_settlement_for_task(
            "worker",
            worker_wrapup_disabled(),
            clamped,
        ));
        spec.tool_output_dir = Some(tctx.run_dir.join("tool-output"));
        spec.hooks = Some(self.hooks(
            &env,
            &scope,
            BudgetHooks {
                planner_round: None,
                intent_meter: meter,
            },
        ));
        let emit = req.emit.clone();
        let res = apex_support::transcript::with_session_id(
            session_id.clone(),
            run_in_place(spec, move |a| emit(to_db_activity(a))),
        )
        .await;
        if let Err(e) = transcripts.save(&session_id, &res.messages) {
            warn!(intent = iid, err = %e, "[worker] could not save the transcript");
        }
        let wrote = crate::task_runtime::preview(&res.terminal.text, 300);
        match &res.fault {
            Some(f) => {
                let (end, kind, message) = Self::map_fault(f);
                WorkOutcome {
                    end,
                    error: Some(WorkError { kind, message }),
                    wrote,
                }
            }
            None => WorkOutcome {
                end: Self::map_end(&res.terminal.reason),
                error: None,
                wrote,
            },
        }
    }

    async fn chat(&self, req: ChatRequest) -> Result<String, String> {
        let env = self.env()?;
        let task = &req.task;
        let agent = self.agent("mainagent").await?;
        let llm = Arc::new(self.role(task.id, "mainagent"));
        let session_id = format!("exp{}-main", task.exploration_id);
        let scope = RunScope {
            agent_key: "mainagent".into(),
            task_id: task.id,
            exploration_id: task.exploration_id,
            intent_id: 0,
            session_id: session_id.clone(),
        };
        let tctx = ToolCtx {
            env: env.clone(),
            task_id: task.id,
            exp_id: task.exploration_id,
            intent_id: 0,
            worker: "mainagent".into(),
            handle: req.handle.clone(),
            plan: Arc::new(PlanState::default()),
            run_dir: env.data_dir.join("tasks").join(task.id.to_string()),
        };
        let tools = self
            .resolve_tools(&env, &scope, role_tools("mainagent", &tctx))
            .await;
        let vars = apex_agent::prompt::MainVars {
            goal: task.goal.clone(),
            data_dir: env.data_dir.display().to_string(),
            now: apex_agent::prompt::now_str(),
            ..Default::default()
        };
        let mut system = self.system_prompt(&agent, MAIN_SYSTEM, &vars).await;
        // Code-owned tail (not stored, not editable): ARTEX's main agent
        // appends untrustedContentTail after the rendered body (agent/mainagent.go
        // mainAgentSystem) so a custom DB prompt can never drop it.
        let tail = apex_agent::untrusted_prompt::untrusted_content_tail(&system);
        system.push_str(&tail);
        let transcripts = FileTranscripts::new(env.data_dir.join("transcripts"));
        let history = trim_history(transcripts.load(&session_id)?, 60);
        let own = std::time::Duration::from_secs(agent.run_seconds.max(0) as u64);
        let window = llm.compaction_window().await;
        let max_tokens = llm.max_tokens().await.max(0) as usize;
        let mut spec = SessionSpec::new(llm.clone() as Arc<dyn Completer>, req.ctx.clone(), req.message.clone());
        spec.system = vec![system];
        spec.history = history;
        spec.tools = tools;
        spec.max_turns = if agent.max_turns > 0 { agent.max_turns as usize } else { 30 };
        spec.max_duration = own;
        spec.max_tokens = max_tokens;
        spec.window = window;
        spec.trusted_tools = trusted_tool_names();
        spec.untrusted_boundary = apex_agent::untrusted_boundary::untrusted_boundary_enabled();
        spec.hooks = Some(self.hooks(
            &env,
            &scope,
            BudgetHooks {
                planner_round: None,
                intent_meter: None,
            },
        ));
        let emit = req.emit.clone();
        let res = apex_support::transcript::with_session_id(
            session_id.clone(),
            run_in_place(spec, move |a| emit(to_db_activity(a))),
        )
        .await;
        if let Some(f) = &res.fault {
            return Err(Self::map_fault(f).2);
        }
        if let Err(e) = transcripts.save(&session_id, &res.messages) {
            warn!(task = task.id, err = %e, "[mainagent] could not save the transcript");
        }
        Ok(res.terminal.text)
    }
}

// ---------------------------------------------------------------------------
// SettleHost
// ---------------------------------------------------------------------------

/// [`SettleHost`] whose final round runs the backend planner.
pub struct RuntimeSettleHost {
    rt: Arc<TaskRuntime>,
    inner: Arc<DbSettleHost>,
}

impl RuntimeSettleHost {
    pub fn new(rt: Arc<TaskRuntime>) -> Arc<Self> {
        let inner = DbSettleHost::new(rt.mgr.db.clone());
        Arc::new(Self { rt, inner })
    }
}

#[async_trait]
impl SettleHost for RuntimeSettleHost {
    async fn task_status(&self, task_id: i64) -> String {
        self.inner.task_status(task_id).await
    }
    async fn user_paused(&self, task_id: i64) -> bool {
        self.inner.user_paused(task_id).await
    }
    async fn timeout_seconds(&self, task_id: i64) -> i64 {
        self.inner.timeout_seconds(task_id).await
    }
    async fn live_deadline_at(&self, task_id: i64) -> i64 {
        self.inner.live_deadline_at(task_id).await
    }
    async fn stamp_first_run(&self, task_id: i64, timeout_seconds: i64) -> Result<i64, String> {
        self.inner.stamp_first_run(task_id, timeout_seconds).await
    }
    async fn planner_available(&self, task_id: i64) -> bool {
        let Ok(Some(task)) = self.rt.db().get_task(task_id).await else {
            return false;
        };
        self.rt.ready_for(&task).await
    }
    async fn next_planner_round(&self, task_id: i64) -> i64 {
        self.rt.next_planner_round(task_id)
    }
    async fn plan_final(&self, ctx: &AgentContext, task_id: i64) -> Result<(bool, String), String> {
        let Some(backend) = self.rt.backend() else {
            return Ok((false, String::new()));
        };
        let Ok(Some(task)) = self.rt.db().get_task(task_id).await else {
            return Err(format!("task {task_id} not found"));
        };
        let (sink, pump) = self
            .rt
            .activity_pump(&task, |a| a.worker = "planner".into());
        let res = backend
            .plan(PlanRequest {
                ctx: ctx.clone(),
                task,
                triggers: Vec::new(),
                emit: sink,
            })
            .await;
        let _ = pump.await;
        res.map(|o| (o.met, o.reason))
    }
    async fn emit_activity(&self, task_id: i64, activity: Activity) {
        if let Ok(Some(task)) = self.rt.db().get_task(task_id).await
            && task.exploration_id > 0
        {
            self.rt.emit_activity(&task, activity).await;
        }
    }
    async fn set_task_status_guarded(
        &self,
        task_id: i64,
        status: &str,
        end_reason: &str,
    ) -> Result<bool, String> {
        self.inner
            .set_task_status_guarded(task_id, status, end_reason)
            .await
    }
    async fn has_store(&self, task_id: i64) -> bool {
        self.inner.has_store(task_id).await
    }
}

// ---------------------------------------------------------------------------
// chat bridge TaskRuntime
// ---------------------------------------------------------------------------

/// The engine side of the chat bridge's `/pause`, `/resume` and plain text.
pub struct BridgeTaskRuntime {
    srv: Arc<Server>,
    handle: Handle,
}

impl BridgeTaskRuntime {
    pub fn new(srv: Arc<Server>, handle: Handle) -> Arc<Self> {
        Arc::new(Self { srv, handle })
    }
}

impl BridgeTaskRuntimeTrait for BridgeTaskRuntime {
    fn apply_control(&self, t: &BridgeTask, action: &str) -> Result<ControlResult, String> {
        let id: i64 = t.id.parse().map_err(|_| "bad task id".to_string())?;
        let srv = self.srv.clone();
        let action = action.to_string();
        let r = self
            .handle
            .block_on(
                async move { crate::task_control::apply_task_control(&srv, id, &action).await },
            )
            .map_err(|e| e.message)?;
        Ok(ControlResult { queued: r.queued })
    }

    fn start_task_chat(
        &self,
        t: &BridgeTask,
        turn: TaskChatTurn,
    ) -> Result<TaskChatStarted, TaskChatError> {
        let id: i64 =
            t.id.parse()
                .map_err(|_| TaskChatError::Other("bad task id".into()))?;
        let key = format!("task:{id}");
        if self.srv.engine.is_chat_running(&key) {
            return Err(TaskChatError::Busy);
        }
        let Some(backend) = self.srv.runtime.backend() else {
            return Err(TaskChatError::Other(
                "the main agent is not available".into(),
            ));
        };
        let task = self
            .handle
            .block_on(self.srv.db().get_task(id))
            .map_err(|e| TaskChatError::Other(e.to_string()))?
            .ok_or_else(|| TaskChatError::Other("task not found".into()))?;
        if self.srv.engine.is_deleting(id) {
            return Err(TaskChatError::Other("task is being deleted".into()));
        }
        let tok = self.srv.engine.register_chat_token(key.clone());
        let srv = self.srv.clone();
        let TaskChatTurn {
            agent_message,
            done,
            ..
        } = turn;
        self.handle.spawn(async move {
            let (sink, pump) = srv.runtime.activity_pump(&task, |a| {
                if a.worker.is_empty() {
                    a.worker = "mainagent".into();
                }
            });
            let handle = srv.runtime.handle(id);
            let res = backend
                .chat(ChatRequest {
                    ctx: AgentContext::with_cancel(tok.clone()),
                    task,
                    message: agent_message,
                    emit: sink,
                    handle,
                })
                .await;
            let _ = pump.await;
            let cancelled = tok.is_cancelled();
            srv.engine.release_chat(&key);
            match res {
                Ok(answer) if !cancelled => done(answer, None),
                _ if cancelled => {
                    let paused = matches!(srv.db().get_task(id).await, Ok(Some(t)) if t.paused);
                    let code = if paused {
                        "chat_paused_with_task"
                    } else {
                        "chat_stopped_by_user"
                    };
                    done(String::new(), Some(TurnEnd::from_cause_code(code)))
                }
                Err(e) => done(format!("(error: {e})"), None),
                Ok(_) => done(String::new(), Some(TurnEnd::Other)),
            }
        });
        Ok(TaskChatStarted {
            mode: "agent".into(),
            rule_reply: String::new(),
        })
    }
}

// ---------------------------------------------------------------------------
// ConversationRunner
// ---------------------------------------------------------------------------

/// Runs one conversation turn (Go `runConversationTurn`, text only).
pub struct RuntimeConversationRunner {
    srv: Arc<Server>,
    source: Arc<dyn TaskLlmSource>,
}

impl RuntimeConversationRunner {
    pub fn new(srv: Arc<Server>, source: Arc<dyn TaskLlmSource>) -> Arc<Self> {
        Arc::new(Self { srv, source })
    }
}

/// The profile a conversation runs on: its own pin, else the agent binding,
/// else the global provider.
async fn resolve_conv_provider(
    source: &Arc<dyn TaskLlmSource>,
    conv: &apex_db::conversation::Conversation,
) -> Option<ResolvedProvider> {
    if let Some(pid) = conv.llm_profile_id
        && let Some((provider, cfg)) = source.provider_for_profile(pid).await
    {
        return Some(ResolvedProvider {
            provider,
            cfg,
            profile_id: pid,
            pooled: false,
        });
    }
    if let Some(b) = source.agent_binding_provider(&conv.agent_key).await {
        return Some(b);
    }
    source.global_provider().await
}

impl ConversationRunner for RuntimeConversationRunner {
    fn available(&self, c: &apex_db::conversation::Conversation) -> Result<(), String> {
        let source = self.source.clone();
        let c = c.clone();
        let handle = Handle::current();
        let fut = async move {
            match resolve_conv_provider(&source, &c).await {
                Some(_) => Ok(()),
                None => Err("no LLM is configured for this agent".to_string()),
            }
        };
        match handle.runtime_flavor() {
            tokio::runtime::RuntimeFlavor::MultiThread => {
                tokio::task::block_in_place(|| handle.block_on(fut))
            }
            _ => std::thread::scope(|s| {
                s.spawn(|| handle.block_on(fut))
                    .join()
                    .unwrap_or_else(|_| Err("LLM resolution failed".into()))
            }),
        }
    }

    fn run(&self, run: ConversationRun) -> BoxFuture<'static, ()> {
        let srv = self.srv.clone();
        let source = self.source.clone();
        Box::pin(async move {
            let db = srv.db();
            let c = run.conversation;
            let agent = match db.get_agent_by_key(&c.agent_key).await {
                Ok(Some(a)) if a.enabled => a,
                _ => {
                    let _ = db
                        .append_conv_activity(
                            c.id,
                            &Activity {
                                worker: c.agent_key.clone(),
                                kind: "text".into(),
                                is_error: true,
                                summary: "(error: agent is not available)".into(),
                                ..Default::default()
                            },
                        )
                        .await;
                    return;
                }
            };
            let Some(resolved) = resolve_conv_provider(&source, &c).await else {
                let _ = db
                    .append_conv_activity(
                        c.id,
                        &Activity {
                            worker: c.agent_key.clone(),
                            kind: "text".into(),
                            is_error: true,
                            summary: "(error: no LLM is configured for this agent)".into(),
                            ..Default::default()
                        },
                    )
                    .await;
                return;
            };
            let secs = if agent.run_seconds > 0 {
                agent.run_seconds
            } else {
                600
            };
            let ctx = Context::with_cancel(run.cancel.clone());
            // A tool-capable turn when the registry binds tools to this agent.
            if let Some(env) = srv.agent_env.get().cloned()
                && let Some(reg) = env.registry.clone()
            {
                let scope = RunScope {
                    agent_key: c.agent_key.clone(),
                    task_id: 0,
                    exploration_id: 0,
                    intent_id: 0,
                    session_id: format!("conv{}", c.id),
                };
                let tools = reg.resolve(&scope, Vec::new()).await;
                if !tools.is_empty() {
                    let completer: Arc<dyn Completer> = Arc::new(ProviderCompleter {
                        provider: resolved.provider.clone(),
                        model: resolved.cfg.model.clone(),
                    });
                    let mut spec = SessionSpec::new(
                        completer,
                        AgentContext::with_cancel(run.cancel.clone()),
                        run.message.clone(),
                    );
                    spec.system = vec![format!("You are the {} agent.", agent.name)];
                    spec.tools = tools;
                    spec.max_turns = if agent.max_turns > 0 { agent.max_turns as usize } else { 30 };
                    spec.max_duration = std::time::Duration::from_secs(secs as u64);
                    spec.max_tokens = 4096;
                    spec.window = resolved.cfg.compaction_window();
                    spec.trusted_tools = crate::agent_tools::trusted_tool_names();
                    spec.untrusted_boundary =
                        apex_agent::untrusted_boundary::untrusted_boundary_enabled();
                    let acts: Arc<Mutex<Vec<apex_agent::capture::Activity>>> =
                        Arc::new(Mutex::new(Vec::new()));
                    let sink = acts.clone();
                    let res = run_in_place(spec, move |a| sink.lock().push(a)).await;
                    let captured: Vec<_> = std::mem::take(&mut *acts.lock());
                    for a in captured {
                        if !matches!(a.kind.as_str(), "text" | "tool_use" | "tool_result" | "thinking") {
                            continue;
                        }
                        let mut row = to_db_activity(a);
                        row.worker = c.agent_key.clone();
                        let _ = db.append_conv_activity(c.id, &row).await;
                    }
                    if let Some(f) = &res.fault
                        && !matches!(f, SessionFault::Cancelled)
                    {
                        let _ = db
                            .append_conv_activity(
                                c.id,
                                &error_activity(&c.agent_key, &LlmAgentBackend::map_fault(f).2),
                            )
                            .await;
                    }
                    let _ = db.touch_conversation(c.id).await;
                    return;
                }
            }
            let creq = CompletionRequest {
                model: resolved.cfg.model.clone(),
                system: vec![format!("You are the {} agent.", agent.name)],
                messages: vec![llm::user_text(run.message)],
                max_tokens: 4096,
                ..Default::default()
            };
            let out = tokio::time::timeout(
                std::time::Duration::from_secs(secs as u64),
                resolved.provider.complete(&ctx, creq),
            )
            .await;
            let act = match out {
                Ok(Ok((msg, _, usage))) => Activity {
                    worker: c.agent_key.clone(),
                    kind: "text".into(),
                    summary: msg.text(),
                    input_tokens: i32::try_from(usage.input_tokens).ok(),
                    output_tokens: i32::try_from(usage.output_tokens).ok(),
                    ..Default::default()
                },
                _ if run.cancel.is_cancelled() => {
                    let _ = db.touch_conversation(c.id).await;
                    return;
                }
                Ok(Err(e)) => error_activity(&c.agent_key, &e.to_string()),
                Err(_) => error_activity(&c.agent_key, "run time limit reached"),
            };
            if let Err(e) = db.append_conv_activity(c.id, &act).await {
                warn!(conv = c.id, err = %e, "[conversation] could not store the reply");
            }
            let _ = db.touch_conversation(c.id).await;
        })
    }
}

fn error_activity(agent_key: &str, err: &str) -> Activity {
    Activity {
        worker: agent_key.to_string(),
        kind: "text".into(),
        is_error: true,
        summary: format!("(error: {err})"),
        detail: err.to_string(),
        ..Default::default()
    }
}

/// Registers the live trait implementations on a server (everything except the
/// chat bridge, which `Server::install_chat_bridge_handlers` completes).
pub fn install(srv: &Arc<Server>) -> Arc<DbTaskLlmSource> {
    let source = DbTaskLlmSource::new(srv.mgr.db.clone());
    let backend = LlmAgentBackend::new(srv.mgr.db.clone(), source.clone(), None);
    let env = Arc::new(AgentEnv {
        db: srv.mgr.db.clone(),
        evidence: srv.evidence.clone(),
        registry: srv.tools.get().cloned(),
        runtime: Arc::downgrade(&srv.runtime),
        data_dir: srv.mgr.data_dir.clone(),
        proxy_addr: srv.mgr.proxy_addr.clone(),
        guard: None,
    });
    backend.set_env(env.clone());
    let _ = srv.agent_env.set(env);
    srv.runtime.set_backend(backend);
    srv.engine
        .set_settle_host(RuntimeSettleHost::new(srv.runtime.clone()));
    source
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_headers_parse_json_and_lines() {
        let j = parse_custom_headers(r#"{"X-A":"1"}"#);
        assert_eq!(j.get("X-A").map(String::as_str), Some("1"));
        let l = parse_custom_headers("X-B: two\n: bad\nX-C:3");
        assert_eq!(l.get("X-B").map(String::as_str), Some("two"));
        assert_eq!(l.get("X-C").map(String::as_str), Some("3"));
        assert_eq!(l.len(), 2);
        assert!(parse_custom_headers("  ").is_empty());
    }

    #[test]
    fn profile_without_key_does_not_build_but_ollama_does() {
        let mut p = apex_db::config::LLMProfile {
            format: "openai".into(),
            model: "m".into(),
            ..Default::default()
        };
        assert!(config_from_profile(&p).is_none());
        p.api_key = "k".into();
        let cfg = config_from_profile(&p).expect("keyed profile");
        assert_eq!(cfg.model, "m");
        let o = apex_db::config::LLMProfile {
            format: "ollama".into(),
            ..Default::default()
        };
        assert!(config_from_profile(&o).is_some());
    }

    #[test]
    fn error_activity_is_marked() {
        let a = error_activity("planner", "boom");
        assert!(a.is_error);
        assert_eq!(a.summary, "(error: boom)");
        assert_eq!(a.worker, "planner");
    }
}
