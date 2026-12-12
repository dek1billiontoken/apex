//! The server's tool registry (Go `wireTools`, `seedOrchestrationTools`,
//! `seedFindingTrafficTools`, `AugmentTools` / `SetToolResolve`).
//!
//! Three jobs:
//!
//! * [`seed_tools`] writes the built-in, orchestration, skill, and finding tools
//!   into the `tools` table at startup (first insert only, so operator edits to
//!   a description, schema or binding survive a restart) and runs the one-time
//!   schema upgrades.
//! * [`ToolRegistry`] holds per-run tool factories for server-backed tools
//!   (`bind_finding_traffic`, `get_finding_traffic`, `Skill`, `list_skills`, ...)
//!   and an optional live [`McpToolProvider`] for MCP server tools.
//! * [`ToolRegistry::resolve`] turns the tools a run assembled into the tools the
//!   model sees: a tool with a row is dropped unless it is enabled and bound to
//!   the agent, kept tools carry the stored description/schema (with scalar
//!   defaults injected) and are metered; domain and skill tools bound to the
//!   agent in the table but absent from the run are injected from the factories;
//!   enabled MCP tools bound to the agent are appended from the live MCP
//!   provider.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Weak};
use std::time::Duration;

use apex_agent::core::{ApexCoreTool, ApexToolContext, ApexToolResult};
use apex_agent::ctx::AgentContext;
use apex_agent::finding_workflow::hint_traffic_schema;
use apex_agent::runinfo::{RunInfo, with_run_info};
use apex_agent::sandbox::ApexSandboxRunInfo;
use apex_agent::toolcatalog::{builtin_tool_seeds, inject_defaults};
use apex_db::DB;
use apex_db::config::MCPTool as DbMcpTool;
use apex_db::tools::Tool as DbTool;
use apex_support::harness::CoreTool;
use apex_support::llm::Context;
use async_trait::async_trait;
use futures::future::BoxFuture;
use parking_lot::RwLock;
use serde_json::{Map, Value, json};
use tracing::warn;

use crate::Server;
use crate::agent_mcp_tools::{
    DEFAULT_MAX_OUTPUT_CHARS, DEFAULT_MCP_TIMEOUT, LiveMcpToolProvider, McpToolProvider,
    McpTransport, connect_live_mcp_transport, discover_mcp_core_tools,
};
use crate::agent_session::DynamicToolPoller;
use crate::agent_skills::{
    LIST_SKILLS_TOOL_NAME, ListSkillsTool, SKILL_TOOL_NAME, SkillStore, SkillTool,
    format_skills_catalog, resolve_allowed_skills_from_db, skill_tool_descriptors,
};
use crate::customtool::{
    ScriptExec, TOOL_EXEC_FLAGS, detect_python, ensure_schema, exec_python, has_schema_props,
    python_interpreter, run_command_tool, run_http_tool, run_script_tool, unmask_tool_exec,
};
use crate::execpriv::ExecPrivilege;
use crate::mcp_sandbox::TaskMcpTransport;

/// Name, text and JSON schema of one tool, without its implementation.
#[derive(Debug, Clone)]
pub struct ToolDescriptor {
    pub name: &'static str,
    pub description: String,
    pub schema: Value,
    /// Agents the tool is bound to on first insert.
    pub agents: &'static [&'static str],
}

fn s(desc: &str) -> Value {
    json!({"type": "string", "description": desc})
}

fn int(desc: &str) -> Value {
    json!({"type": "integer", "description": desc})
}

fn obj(props: Value, required: &[&str]) -> Value {
    let mut m = Map::new();
    m.insert("type".into(), json!("object"));
    m.insert("properties".into(), props);
    if !required.is_empty() {
        m.insert("required".into(), json!(required));
    }
    Value::Object(m)
}

/// Description of `get_finding_traffic` (Go `toolGetFindingTraffic`).
pub const GET_FINDING_TRAFFIC_DESCRIPTION: &str = "Read the real traffic evidence already bound to a finding; does not depend on the capture switch. finding_id is the standalone finding record ID returned by report_finding JSON (not the exploration node ID on the first line). First call without binding_id to get the list and its version; an empty list is normal — for non-HTTP findings such as TCP, or when nothing was captured, reports can still be written from text/command evidence and binding is not mandatory. When bindings exist, read the body in segments by binding_id, side (request/response), and offset. When writing the report, pass the version you read as evidence_version to update_finding_report, whose finding_id is still the exploration node ID.";

pub fn get_finding_traffic_schema() -> Value {
    obj(
        json!({
            "finding_id": s("standalone finding record ID"),
            "binding_id": s("binding ID from the list; omit to return the list"),
            "side": s("request or response, default response"),
            "offset": {"type": "integer"},
            "length": {"type": "integer"},
        }),
        &["finding_id"],
    )
}

/// The 14 cross-task orchestration tools (1-to-1 with
/// [`crate::orchestration::ORCHESTRATION_TOOLS`]) plus their seed bindings:
/// everything defaults to the Auto agent, `bind_finding_traffic` to the
/// reporter.
pub fn orchestration_descriptors() -> Vec<ToolDescriptor> {
    let task_id = || s("task id");
    let auto: &'static [&'static str] = &["auto"];
    let d = |name: &'static str, description: &str, schema: Value| ToolDescriptor {
        name,
        description: description.to_string(),
        schema,
        agents: auto,
    };
    vec![
        d(
            "list_tasks",
            "List all tasks (id/description/goal/status/run duration/parent task/LLM profile). The orchestration agent uses it to keep the big picture, see which tasks have been stuck too long, and which LLM each task uses. llm_profile: the profile name used by the task's planner/worker; (active profile) = follows the global active one.",
            obj(json!({}), &[]),
        ),
        d(
            "list_llm_profiles",
            "List the available LLM profiles: id, name, model, format, and whether one is the currently active profile. Use the id for spawn_task's llm_profile_id parameter to give a subtask its own LLM. Never includes API keys.",
            obj(json!({}), &[]),
        ),
        d(
            "spawn_task",
            "Create a subtask and start its exploration engine; returns task_id. Use it to spin one piece of work (e.g. a challenge/a goal) off into an independent task. parent_ref is optional: set the parent task id of the current orchestration to link parent and child.",
            obj(
                json!({
                    "description": s("task description (short title)"),
                    "goal": s("task goal (what to achieve)"),
                    "parent_ref": s("optional: parent task id (for parent-child linking)"),
                    "source_task_ids": {"type": "array", "items": {"type": "string"}, "description": "optional: ids of source tasks to inherit read-only"},
                    "company_ids": {"type": "array", "items": {"type": "integer"}, "description": "optional: ids of companies to link to this task at creation"},
                    "llm_profile_id": int("optional: the LLM profile id this subtask's planner/worker uses (see list_llm_profiles)"),
                    "timeout_seconds": int("optional: task-level timeout (seconds); empty or 0 = no time limit"),
                    "plan_heartbeat_seconds": int("optional: planner heartbeat interval (seconds); empty or 0 = default 600"),
                    "seed_first_intent": {"type": "boolean", "description": "optional: pass true to issue one seed intent at creation so a worker starts immediately without waiting for the first planner round"},
                }),
                &["description", "goal"],
            ),
        ),
        d(
            "pause_task",
            "Pause the given task by stopping its active planner and worker loops while preserving all graph progress and artifacts. Reversible via operator resume or adding a new goal with set_goals.",
            obj(
                json!({"task_id": s("the id of the task to pause")}),
                &["task_id"],
            ),
        ),
        d(
            "get_task_graph",
            "Read the exploration-graph overview of the given task (same as graph_overview), selecting the task via task_id.",
            obj(json!({"task_id": task_id()}), &["task_id"]),
        ),
        d(
            "list_task_findings",
            "Read the confirmed vulnerabilities of the given task (with flags/PoCs; each carries id/task_id/intent_id/vulnclass/severity/summary/status), selecting the task via task_id.",
            obj(json!({"task_id": task_id()}), &["task_id"]),
        ),
        d(
            "add_hint",
            "Inject a strategic hint into the given task (that task's planner will read it when generating intents next round).",
            obj(
                json!({
                    "task_id": task_id(),
                    "text": s("hint text"),
                    "asset_ids": {"type": "array", "items": {"type": "integer"}, "description": "anchored asset ids (optional)"},
                    "traffic_refs": hint_traffic_schema(),
                }),
                &["task_id"],
            ),
        ),
        d(
            "get_worker_trace",
            "Read one work's (intent's) execution trace in the given task: step summaries, and the full content of selected steps.",
            obj(
                json!({
                    "task_id": task_id(),
                    "intent_id": int("intent id (the work within that task)"),
                    "step_ids": {"type": "array", "items": {"type": "integer"}, "description": "optional: step ids to fetch full content for (at most 5 per call)"},
                }),
                &["task_id", "intent_id"],
            ),
        ),
        d(
            "list_worker_traces",
            "List which works (intents) have run in the given task + each one's step count, to find which works are worth reviewing.",
            obj(json!({"task_id": task_id()}), &["task_id"]),
        ),
        d(
            "search_worker_traces",
            "Search the execution traces of all works in the given task by keyword (returns matching step summaries + intent_id).",
            obj(
                json!({"task_id": task_id(), "q": s("search keyword")}),
                &["task_id", "q"],
            ),
        ),
        d(
            "get_task_node_detail",
            "Read the full detail of one exploration-graph node of the given task (fact/finding/intent/goal) by id.",
            obj(
                json!({"task_id": task_id(), "id": int("exploration-graph node id (not an asset id)")}),
                &["task_id", "id"],
            ),
        ),
        d(
            "update_finding_report",
            "Save the detailed report (Markdown) of a registered finding. finding_id is the exploration node ID returned by report_finding. Pass evidence_version read from get_finding_traffic so the report cannot overwrite newer evidence changes.",
            obj(
                json!({
                    "finding_id": int("target vulnerability id (the id returned by report_finding)"),
                    "report": s("full report text, Markdown format"),
                    "evidence_version": int("evidence version returned by get_finding_traffic; prevents the report from overwriting newer evidence changes"),
                    "poe_level": int("proof-of-exploitation level 0-4: 1 error/timing/response variation, 2 structural manipulation, 3 actual data extracted, 4 critical impact. L3 is the minimum for verified. Omit or 0 when not proven."),
                    "evidence_quotes": {"type": "array", "items": {"type": "string"}, "description": "exact lines copied from a bound proof/verification response body (get_finding_traffic). Never from memory; the server checks each one verbatim after whitespace normalization."},
                }),
                &["finding_id", "report"],
            ),
        ),
        d(
            "get_finding_traffic",
            GET_FINDING_TRAFFIC_DESCRIPTION,
            get_finding_traffic_schema(),
        ),
        ToolDescriptor {
            name: "bind_finding_traffic",
            description: crate::finding_workflow::BIND_FINDING_TRAFFIC_DESCRIPTION.to_string(),
            schema: crate::finding_workflow::bind_finding_traffic_schema(),
            agents: &["reporter"],
        },
    ]
}

/// Seeds every tool of the registry (idempotent; first insert only, the
/// per-flag upgrades preserve operator edits) and runs the finding schema
/// upgrades. Mirrors the Go `wireTools` + `seedOrchestrationTools` sequence.
pub async fn seed_tools(srv: &Server) {
    let pg = srv.db();
    // Built-in domain tools of the planner/worker/mainagent/goals/auto/pentest.
    for seed in builtin_tool_seeds() {
        let agents = json!(seed.agents);
        if let Err(e) = pg
            .seed_tool(&seed.key, &seed.desc, &seed.schema, &agents)
            .await
        {
            warn!(tool = %seed.key, err = %e, "[tools] seed failed");
        }
    }
    // Skill tools (`Skill`, `list_skills`).
    for t in &skill_tool_descriptors() {
        if let Err(e) = pg
            .seed_tool(t.name, &t.description, &t.schema, &json!(t.agents))
            .await
        {
            warn!(tool = t.name, err = %e, "[tools] seed skill tool failed");
        }
    }
    // Cross-task orchestration tools (default: Auto; bind_finding_traffic: reporter).
    let descriptors = orchestration_descriptors();
    for t in &descriptors {
        if let Err(e) = pg
            .seed_tool(t.name, &t.description, &t.schema, &json!(t.agents))
            .await
        {
            warn!(tool = t.name, err = %e, "[tools] seed failed");
        }
    }
    seed_finding_traffic_tools(pg, &descriptors).await;
    crate::finding_workflow::seed_finding_workflow_tools(srv).await;
    if let Some(d) = descriptors
        .iter()
        .find(|d| d.name == "update_finding_report")
    {
        crate::finding_verification::seed_finding_verification_schema(pg, &d.schema).await;
    }
    crate::finding_verification::seed_finding_evidence_schema(pg).await;
}

const FINDING_TRAFFIC_FLAG: &str = "finding_traffic_tools_v1";

/// Adds the optional evidence properties (`traffic_refs`, `evidence_version`)
/// to existing rows and binds the evidence reader to the reporter, once
/// (Go `seedFindingTrafficTools`).
async fn seed_finding_traffic_tools(pg: &DB, descriptors: &[ToolDescriptor]) {
    if pg
        .get_setting(FINDING_TRAFFIC_FLAG)
        .await
        .ok()
        .flatten()
        .as_deref()
        == Some("true")
    {
        return;
    }
    for (key, prop) in [
        ("report_finding", "traffic_refs"),
        ("update_finding_report", "evidence_version"),
    ] {
        let schema = if key == "update_finding_report" {
            descriptors
                .iter()
                .find(|d| d.name == key)
                .map(|d| d.schema.clone())
        } else {
            builtin_tool_seeds()
                .into_iter()
                .find(|s| s.key == key)
                .map(|s| s.schema)
        };
        let Some(value) = schema
            .as_ref()
            .and_then(|s| s.pointer(&format!("/properties/{prop}")))
        else {
            continue; // the code schema has no such property: nothing to add
        };
        if let Err(e) = sqlx::query(
            "UPDATE tools SET schema=jsonb_set(schema,ARRAY['properties',$2::text],$3::jsonb,true),updated_at=now()
             WHERE key=$1 AND system AND NOT(COALESCE(schema->'properties','{}'::jsonb) ? $2)",
        )
        .bind(key)
        .bind(prop)
        .bind(value)
        .execute(&pg.pool)
        .await
        {
            warn!(tool = key, err = %e, "[evidence] upgrade tool schema");
            return;
        }
    }
    if matches!(pg.get_agent_by_key("reporter").await, Ok(Some(_)))
        && pg
            .add_agent_to_tool_binding("reporter", &["get_finding_traffic".to_string()])
            .await
            .is_err()
    {
        return;
    }
    let _ = pg.set_setting(FINDING_TRAFFIC_FLAG, "true").await;
}

// ---------------------------------------------------------------------------
// the registry
// ---------------------------------------------------------------------------

/// What a tool factory needs to know about the run it builds a tool for.
#[derive(Debug, Clone, Default)]
pub struct RunScope {
    pub agent_key: String,
    pub task_id: i64,
    pub exploration_id: i64,
    pub intent_id: i64,
    pub session_id: String,
}

impl RunScope {
    /// The run context the finding access checks read the caller task from.
    pub fn agent_ctx(&self) -> AgentContext {
        with_run_info(
            &AgentContext::background(),
            RunInfo {
                task_id: self.task_id,
                exploration_id: self.exploration_id,
                intent_id: self.intent_id,
                session_id: self.session_id.clone(),
            },
        )
    }
}

pub type ToolFactory = Arc<dyn Fn(&RunScope) -> Option<Arc<dyn CoreTool>> + Send + Sync>;

/// Async resolver turning skill-requested MCP server names into live `CoreTool`s
/// when a skill declaring `mcps:` frontmatter is loaded mid-session.
pub type SkillMcpResolver = Arc<
    dyn Fn(&RunScope, &[String]) -> BoxFuture<'static, Vec<Arc<dyn CoreTool>>> + Send + Sync,
>;

fn session_unlock_key(scope: &RunScope) -> String {
    if !scope.session_id.trim().is_empty() {
        scope.session_id.clone()
    } else {
        format!(
            "agent:{}:{}:{}",
            scope.agent_key, scope.task_id, scope.intent_id
        )
    }
}

struct SessionUnlockCleanup {
    key: String,
    pending: Arc<RwLock<HashMap<String, Vec<String>>>>,
    unlocked: Arc<RwLock<HashMap<String, HashSet<String>>>>,
}

impl Drop for SessionUnlockCleanup {
    fn drop(&mut self) {
        self.pending.write().remove(&self.key);
        self.unlocked.write().remove(&self.key);
    }
}

/// Reports whether a custom tool row `kind` is executable as a standalone
/// `CoreTool` (`command`, `script`, or `http`; `shell` rows are Bash hints).
pub fn is_executable_custom_tool_kind(kind: &str) -> bool {
    matches!(kind, "command" | "script" | "http")
}

pub struct ToolRegistry {
    db: Arc<DB>,
    factories: RwLock<HashMap<String, ToolFactory>>,
    skill_dir: RwLock<Option<PathBuf>>,
    mcp_provider: RwLock<Option<Arc<dyn McpToolProvider>>>,
    skill_mcp_resolver: RwLock<Option<SkillMcpResolver>>,
    skill_mcp_transports: RwLock<HashMap<String, Arc<dyn McpTransport>>>,
    pending_skill_mcps: Arc<RwLock<HashMap<String, Vec<String>>>>,
    unlocked_skill_mcps: Arc<RwLock<HashMap<String, HashSet<String>>>>,
    server: RwLock<Option<Weak<Server>>>,
}

impl ToolRegistry {
    pub fn new(db: Arc<DB>) -> Arc<Self> {
        Arc::new(Self {
            db,
            factories: RwLock::new(HashMap::new()),
            skill_dir: RwLock::new(None),
            mcp_provider: RwLock::new(None),
            skill_mcp_resolver: RwLock::new(None),
            skill_mcp_transports: RwLock::new(HashMap::new()),
            pending_skill_mcps: Arc::new(RwLock::new(HashMap::new())),
            unlocked_skill_mcps: Arc::new(RwLock::new(HashMap::new())),
            server: RwLock::new(None),
        })
    }

    /// Registers (or replaces) the factory of the domain tool `name`.
    pub fn register(&self, name: &str, f: ToolFactory) {
        self.factories.write().insert(name.to_string(), f);
    }

    /// Attaches a weak server reference for custom tool execution and live
    /// skill-triggered MCP server discovery.
    pub fn set_server(&self, srv: Weak<Server>) {
        *self.server.write() = Some(srv);
    }

    /// Configures the filesystem directory from which skills are loaded.
    pub fn set_skill_dir(&self, dir: PathBuf) {
        *self.skill_dir.write() = Some(dir);
    }

    /// Returns the configured skills root directory, if set.
    pub fn skill_dir(&self) -> Option<PathBuf> {
        self.skill_dir.read().clone()
    }

    /// Registers the live `Skill` and `list_skills` tool factories backed by
    /// `skill_dir` and optional Postgres visibility/usage tracking.
    ///
    /// Wires `SkillTool::with_on_unlock` so loading a skill with `mcps:`
    /// frontmatter queues those MCP server names for dynamic mid-session
    /// unlocking via [`ToolRegistry::session_unlock_poller`].
    pub fn register_skill_tools(&self, skill_dir: PathBuf, db: Option<Arc<DB>>) {
        self.set_skill_dir(skill_dir.clone());
        {
            let dir = skill_dir.clone();
            let db_clone = db.clone();
            let pending = Arc::clone(&self.pending_skill_mcps);
            self.register(
                SKILL_TOOL_NAME,
                Arc::new(move |scope: &RunScope| {
                    let mut tool = SkillTool::new(dir.clone(), scope.clone());
                    if let Some(pg) = &db_clone {
                        tool = tool.with_db(pg.clone());
                    }
                    let unlock_dir = dir.clone();
                    let unlock_pending = Arc::clone(&pending);
                    let session_key = session_unlock_key(scope);
                    tool = tool.with_on_unlock(Arc::new(move |skill_name: &str| {
                        let store = SkillStore::new(&unlock_dir);
                        if let Ok(loaded) = store.load_skill(skill_name)
                            && !loaded.meta.mcps.is_empty()
                        {
                            let mut map = unlock_pending.write();
                            let entry = map.entry(session_key.clone()).or_default();
                            for mcp in loaded.meta.mcps {
                                if !entry.contains(&mcp) {
                                    entry.push(mcp);
                                }
                            }
                        }
                    }));
                    Some(Arc::new(tool) as Arc<dyn CoreTool>)
                }),
            );
        }
        {
            let dir = skill_dir;
            self.register(
                LIST_SKILLS_TOOL_NAME,
                Arc::new(move |scope: &RunScope| {
                    let mut tool = ListSkillsTool::new(dir.clone(), scope.clone());
                    if let Some(pg) = &db {
                        tool = tool.with_db(pg.clone());
                    }
                    Some(Arc::new(tool) as Arc<dyn CoreTool>)
                }),
            );
        }
    }

    /// Queues any MCP servers declared in `skill_name`'s frontmatter for
    /// dynamic unlocking in `scope` (used for resumed transcript seeding).
    pub fn queue_skill_unlock(&self, scope: &RunScope, skill_name: &str) {
        let Some(dir) = self.skill_dir() else {
            return;
        };
        let store = SkillStore::new(dir);
        if let Ok(loaded) = store.load_skill(skill_name)
            && !loaded.meta.mcps.is_empty()
        {
            let key = session_unlock_key(scope);
            let mut map = self.pending_skill_mcps.write();
            let entry = map.entry(key).or_default();
            for mcp in loaded.meta.mcps {
                if !entry.contains(&mcp) {
                    entry.push(mcp);
                }
            }
        }
    }

    /// Installs (or replaces) the live MCP tool provider queried during
    /// [`ToolRegistry::resolve`].
    pub fn set_mcp_provider(&self, provider: Arc<dyn McpToolProvider>) {
        *self.mcp_provider.write() = Some(provider);
    }

    /// Installs (or replaces) the async resolver used to dynamically unlock
    /// MCP servers declared in a skill's `mcps:` frontmatter.
    pub fn set_skill_mcp_resolver(&self, resolver: SkillMcpResolver) {
        *self.skill_mcp_resolver.write() = Some(resolver);
    }

    /// Registers a named MCP transport for dynamic skill-triggered unlocking
    /// (useful for offline tests and standalone MCP bindings).
    pub fn register_skill_mcp_transport(
        &self,
        server_name: impl Into<String>,
        transport: Arc<dyn McpTransport>,
    ) {
        self.skill_mcp_transports
            .write()
            .insert(server_name.into(), transport);
    }

    /// Formats the catalog of skills visible to `agent_key` for prompt injection.
    /// Returns an empty string when no skills directory is configured or no
    /// skills are available.
    pub async fn skills_catalog_for_agent(&self, agent_key: &str) -> String {
        let Some(dir) = self.skill_dir() else {
            return String::new();
        };
        let allowed = resolve_allowed_skills_from_db(&self.db, agent_key).await;
        let store = SkillStore::new(dir).with_allowed_skills(allowed);
        match store.list_skills() {
            Ok(skills) if !skills.is_empty() => format_skills_catalog(&skills),
            _ => String::new(),
        }
    }

    /// Resolves live MCP tools bound to `scope` via the configured provider.
    /// Returns an empty vector when no provider or no MCP servers are configured.
    pub async fn resolve_mcp_tools(&self, scope: &RunScope) -> Vec<Arc<dyn CoreTool>> {
        let provider = self.mcp_provider.read().clone();
        let Some(provider) = provider else {
            return Vec::new();
        };
        provider.tools_for_agent(scope).await
    }

    /// Dynamically resolves live MCP tools for specific MCP server names
    /// requested by a skill's `mcps:` frontmatter.
    pub async fn resolve_mcp_tools_for_servers(
        &self,
        scope: &RunScope,
        server_names: &[String],
    ) -> Vec<Arc<dyn CoreTool>> {
        if server_names.is_empty() {
            return Vec::new();
        }
        let mut unique_names: Vec<String> = Vec::new();
        for name in server_names {
            let trimmed = name.trim();
            if !trimmed.is_empty() && !unique_names.iter().any(|s| s.eq_ignore_ascii_case(trimmed))
            {
                unique_names.push(trimmed.to_string());
            }
        }
        if unique_names.is_empty() {
            return Vec::new();
        }

        let mut raw_tools: Vec<Arc<dyn CoreTool>> = Vec::new();
        let mut resolved_servers: HashSet<String> = HashSet::new();

        // 1. Live skill MCP resolver (Postgres mcp_servers lookup in production).
        let resolver_opt = self.skill_mcp_resolver.read().clone();
        if let Some(resolver) = resolver_opt {
            let tools = resolver(scope, &unique_names).await;
            for t in tools {
                for sname in &unique_names {
                    let prefix = format!("mcp__{sname}__");
                    if t.name().starts_with(&prefix) {
                        resolved_servers.insert(sname.to_ascii_lowercase());
                    }
                }
                raw_tools.push(t);
            }
        }

        // 2. Registered per-server transports (standalone / offline test bindings).
        let transports: Vec<(String, Arc<dyn McpTransport>)> = {
            let map = self.skill_mcp_transports.read();
            unique_names
                .iter()
                .filter(|s| !resolved_servers.contains(&s.to_ascii_lowercase()))
                .filter_map(|s| {
                    map.iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case(s))
                        .map(|(_, tr)| (s.clone(), Arc::clone(tr)))
                })
                .collect()
        };
        for (sname, transport) in transports {
            match discover_mcp_core_tools(transport, DEFAULT_MCP_TIMEOUT, DEFAULT_MAX_OUTPUT_CHARS)
                .await
            {
                Ok(tools) => {
                    resolved_servers.insert(sname.to_ascii_lowercase());
                    raw_tools.extend(tools);
                }
                Err(err) => {
                    warn!(server = %sname, err = %err, "[skills] dynamic MCP discovery failed");
                }
            }
        }

        // 3. Fallback to configured McpToolProvider filtered by requested server prefixes.
        let remaining: Vec<String> = unique_names
            .iter()
            .filter(|s| !resolved_servers.contains(&s.to_ascii_lowercase()))
            .cloned()
            .collect();
        let provider_opt = if remaining.is_empty() {
            None
        } else {
            self.mcp_provider.read().clone()
        };
        if let Some(provider) = provider_opt {
            for t in provider.tools_for_agent(scope).await {
                if remaining
                    .iter()
                    .any(|s| t.name().starts_with(&format!("mcp__{s}__")))
                {
                    raw_tools.push(t);
                }
            }
        }

        if raw_tools.is_empty() {
            return Vec::new();
        }

        // Respect explicit `tools` table disable overrides when Postgres is reachable.
        let db_rows = self.db.list_tools().await.ok().unwrap_or_default();
        let by_key: HashMap<&str, &DbTool> = db_rows.iter().map(|r| (r.key.as_str(), r)).collect();
        let mut seen: HashSet<String> = HashSet::with_capacity(raw_tools.len());
        let mut out: Vec<Arc<dyn CoreTool>> = Vec::with_capacity(raw_tools.len());
        for t in raw_tools {
            if !seen.insert(t.name().to_string()) {
                continue;
            }
            match by_key.get(t.name()) {
                Some(row) if !row.enabled => continue,
                Some(row) => {
                    out.push(Arc::new(ResolvedTool {
                        inner: t,
                        description: row.description.clone(),
                        schema: row.schema.clone(),
                        meter: Some((self.db.clone(), scope.clone())),
                    }));
                }
                None => out.push(t),
            }
        }
        out
    }

    /// Creates a per-session [`DynamicToolPoller`] for [`crate::agent_session::SessionSpec`]
    /// that drains any MCP server names queued by `SkillTool::with_on_unlock`
    /// and resolves them before the next LLM turn. Cleans up session state on drop.
    pub fn session_unlock_poller(self: &Arc<Self>, scope: RunScope) -> DynamicToolPoller {
        let reg = Arc::clone(self);
        let key = session_unlock_key(&scope);
        let cleanup = Arc::new(SessionUnlockCleanup {
            key: key.clone(),
            pending: Arc::clone(&self.pending_skill_mcps),
            unlocked: Arc::clone(&self.unlocked_skill_mcps),
        });
        Arc::new(move || {
            let _keep_alive = Arc::clone(&cleanup);
            let queued: Vec<String> = {
                let mut pending = reg.pending_skill_mcps.write();
                pending.remove(&key).unwrap_or_default()
            };
            if queued.is_empty() {
                return Box::pin(async move {
                    let _ = _keep_alive;
                    Vec::new()
                });
            }
            let to_unlock: Vec<String> = {
                let mut unlocked = reg.unlocked_skill_mcps.write();
                let seen = unlocked.entry(key.clone()).or_default();
                queued
                    .into_iter()
                    .filter(|s| seen.insert(s.to_ascii_lowercase()))
                    .collect()
            };
            if to_unlock.is_empty() {
                return Box::pin(async move {
                    let _ = _keep_alive;
                    Vec::new()
                });
            }
            let reg_async = Arc::clone(&reg);
            let scope_async = scope.clone();
            Box::pin(async move {
                let _ = _keep_alive;
                reg_async
                    .resolve_mcp_tools_for_servers(&scope_async, &to_unlock)
                    .await
            })
        })
    }

    /// Builds a live `CoreTool` adapter for a non-shell custom tool row
    /// (`command`, `script`, or `http`).
    pub fn build_custom_core_tool(
        &self,
        row: &DbTool,
        scope: &RunScope,
    ) -> Option<Arc<dyn CoreTool>> {
        if row.system || !is_executable_custom_tool_kind(&row.kind) {
            return None;
        }
        let srv = self.server.read().clone();
        Some(Arc::new(CustomCoreTool::new(srv, row.clone(), scope.clone())) as Arc<dyn CoreTool>)
    }

    pub fn registered(&self) -> Vec<String> {
        let mut v: Vec<String> = self.factories.read().keys().cloned().collect();
        v.sort();
        v
    }

    /// Builds the registered tool `name` for a run, if any.
    pub fn build(&self, name: &str, scope: &RunScope) -> Option<Arc<dyn CoreTool>> {
        let f = self.factories.read().get(name).cloned()?;
        f(scope)
    }

    /// Resolves the tool set of one agent run (Go `SetToolResolve`).
    ///
    /// * a tool with a `tools` row is dropped unless the row is enabled and the
    ///   agent is bound; kept ones carry the stored description and schema;
    /// * tools without a row (MCP, skills, host tools) pass through;
    /// * registered domain, skill, and non-shell custom (`command`/`script`/`http`)
    ///   tools bound to the agent but absent from `tools` are injected;
    /// * enabled MCP tools bound to the agent from the live [`McpToolProvider`]
    ///   are appended (respecting any explicit `tools` table disable override);
    /// * `kind=shell` rows are environment declarations appended to Bash.
    ///
    /// A failed table read passes `tools` through untouched (Go behaviour).
    pub async fn resolve(
        &self,
        scope: &RunScope,
        tools: Vec<Arc<dyn CoreTool>>,
    ) -> Vec<Arc<dyn CoreTool>> {
        let rows = match self.db.list_tools().await {
            Ok(r) => r,
            Err(e) => {
                warn!(err = %e, "[tools] failed to read tools table, passing through with code defaults");
                return tools;
            }
        };
        self.resolve_with_rows(scope, tools, rows).await
    }

    /// Pure resolution helper taking pre-fetched `tools` table rows. Used by
    /// [`ToolRegistry::resolve`] and offline tests without Postgres.
    pub async fn resolve_with_rows(
        &self,
        scope: &RunScope,
        tools: Vec<Arc<dyn CoreTool>>,
        rows: Vec<DbTool>,
    ) -> Vec<Arc<dyn CoreTool>> {
        let by_key: HashMap<&str, &DbTool> = rows.iter().map(|r| (r.key.as_str(), r)).collect();
        let bound = |r: &DbTool| r.enabled && r.agents.iter().any(|a| a == &scope.agent_key);
        let decorate = |t: Arc<dyn CoreTool>, row: &DbTool| -> Arc<dyn CoreTool> {
            let schema = if !row.system && is_executable_custom_tool_kind(&row.kind) {
                ensure_schema(&row.schema)
            } else {
                row.schema.clone()
            };
            Arc::new(ResolvedTool {
                inner: t,
                description: row.description.clone(),
                schema,
                meter: Some((self.db.clone(), scope.clone())),
            })
        };
        let incoming: HashSet<String> = tools.iter().map(|t| t.name().to_string()).collect();
        let mut seen: HashSet<String> = HashSet::with_capacity(tools.len());
        let mut out: Vec<Arc<dyn CoreTool>> = Vec::with_capacity(tools.len());
        for t in tools {
            match by_key.get(t.name()) {
                None => {
                    seen.insert(t.name().to_string());
                    out.push(t);
                }
                Some(row) if bound(row) => {
                    seen.insert(t.name().to_string());
                    out.push(decorate(t, row));
                }
                Some(_) => {}
            }
        }
        for row in &rows {
            if row.kind == "shell" || !bound(row) || incoming.contains(&row.key) {
                continue;
            }
            if let Some(t) = self.build(&row.key, scope) {
                seen.insert(t.name().to_string());
                out.push(decorate(t, row));
            } else if let Some(t) = self.build_custom_core_tool(row, scope) {
                seen.insert(t.name().to_string());
                out.push(decorate(t, row));
            }
        }
        // Append live MCP tools bound to this agent (e.g. `mcp__<server>__<tool>`).
        for mcp_tool in self.resolve_mcp_tools(scope).await {
            if seen.contains(mcp_tool.name()) {
                continue;
            }
            match by_key.get(mcp_tool.name()) {
                None => {
                    seen.insert(mcp_tool.name().to_string());
                    out.push(mcp_tool);
                }
                Some(row) if bound(row) => {
                    seen.insert(mcp_tool.name().to_string());
                    out.push(decorate(mcp_tool, row));
                }
                Some(_) => {}
            }
        }
        let hints: Vec<String> = rows
            .iter()
            .filter(|r| r.kind == "shell" && bound(r))
            .map(|r| format!("- {}: {}", r.key, r.description))
            .collect();
        if !hints.is_empty() {
            let note = format!(
                "\n\nThe following tools are installed in this bash environment and can be called directly via Bash:\n{}",
                hints.join("\n")
            );
            for t in out.iter_mut() {
                if t.name() == "Bash" {
                    *t = Arc::new(ResolvedTool {
                        description: format!("{}{note}", t.description()),
                        schema: t.input_schema(),
                        inner: t.clone(),
                        meter: None,
                    });
                    break;
                }
            }
        }
        out
    }
}

/// A tool as the model sees it: stored description/schema, scalar defaults
/// injected into the input, every call counted in `tool_usage`.
struct ResolvedTool {
    inner: Arc<dyn CoreTool>,
    description: String,
    schema: Value,
    meter: Option<(Arc<DB>, RunScope)>,
}

#[async_trait]
impl CoreTool for ResolvedTool {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn description(&self) -> &str {
        if self.description.is_empty() {
            self.inner.description()
        } else {
            &self.description
        }
    }
    fn input_schema(&self) -> Value {
        if self.schema.as_object().is_none_or(Map::is_empty) {
            self.inner.input_schema()
        } else {
            self.schema.clone()
        }
    }
    async fn execute(&self, ctx: &Context, input: Value) -> Result<String, String> {
        if let Some((db, scope)) = &self.meter {
            let usage = apex_db::tool_usage::ToolUsage {
                tool_key: self.inner.name().to_string(),
                agent_key: scope.agent_key.clone(),
                task_id: scope.task_id,
                exploration_id: scope.exploration_id,
                intent_id: scope.intent_id,
                session_id: scope.session_id.clone(),
            };
            if let Err(e) = db.insert_tool_usage(&usage).await {
                warn!(tool = %usage.tool_key, err = %e, "[tools] usage not recorded");
            }
        }
        let input = inject_defaults(input, &self.input_schema());
        self.inner.execute(ctx, input).await
    }
}

// ---------------------------------------------------------------------------
// finding tools
// ---------------------------------------------------------------------------

/// Adapts a finished tool result to the harness' text result.
fn into_result(text: String, is_error: bool) -> Result<String, String> {
    if is_error { Err(text) } else { Ok(text) }
}

struct BindFindingTrafficTool {
    srv: Weak<Server>,
    scope: RunScope,
}

#[async_trait]
impl CoreTool for BindFindingTrafficTool {
    fn name(&self) -> &str {
        "bind_finding_traffic"
    }
    fn description(&self) -> &str {
        crate::finding_workflow::BIND_FINDING_TRAFFIC_DESCRIPTION
    }
    fn input_schema(&self) -> Value {
        crate::finding_workflow::bind_finding_traffic_schema()
    }
    async fn execute(&self, _ctx: &Context, input: Value) -> Result<String, String> {
        let srv = self.srv.upgrade().ok_or("server is shutting down")?;
        let bind = crate::finding_workflow::evidence_bind_fn(&srv);
        let r = crate::finding_workflow::run_bind_finding_traffic(
            &srv,
            &self.scope.agent_ctx(),
            &bind,
            &input,
        )
        .await;
        into_result(r.flatten().to_string(), r.is_error)
    }
}

struct GetFindingTrafficTool {
    srv: Weak<Server>,
    scope: RunScope,
}

#[async_trait]
impl CoreTool for GetFindingTrafficTool {
    fn name(&self) -> &str {
        "get_finding_traffic"
    }
    fn description(&self) -> &str {
        GET_FINDING_TRAFFIC_DESCRIPTION
    }
    fn input_schema(&self) -> Value {
        get_finding_traffic_schema()
    }
    async fn execute(&self, _ctx: &Context, input: Value) -> Result<String, String> {
        let srv = self.srv.upgrade().ok_or("server is shutting down")?;
        let id = crate::orchestration::parse_profile_id(input.get("finding_id"));
        let binding = input.get("binding_id").filter(|v| !v.is_null());
        crate::finding_workflow::agent_finding_traffic_access(
            &srv,
            &self.scope.agent_ctx(),
            id,
            false,
        )
        .await
        .map_err(|e| e.to_string())?;
        let Some(binding) = binding else {
            let list = srv
                .db()
                .get_finding_traffic(id)
                .await
                .map_err(|e| e.to_string())?;
            let list = crate::finding_workflow::traffic_summary(&list);
            return serde_json::to_string(&list).map_err(|e| e.to_string());
        };
        let bid = crate::orchestration::parse_profile_id(Some(binding));
        let side = match input.get("side").and_then(Value::as_str).unwrap_or("") {
            "" => "response",
            other => other,
        }
        .to_string();
        let offset = input.get("offset").and_then(Value::as_i64).unwrap_or(0);
        let length = input.get("length").and_then(Value::as_i64).unwrap_or(0);
        let dir = srv.evidence.dir.clone();
        let out = srv
            .evidence
            .with_binding(id, bid, move |b| async move {
                let preview = crate::evidence_store::read_evidence_preview(
                    &dir,
                    &b.snapshot,
                    &side,
                    offset,
                    length,
                )?;
                let head = if side == "response" {
                    b.snapshot.resp_head.clone()
                } else {
                    b.snapshot.req_head.clone()
                };
                Ok(json!({"binding_id": bid.to_string(), "head": head, "body": preview}))
            })
            .await
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&out).map_err(|e| e.to_string())
    }
}

// ---------------------------------------------------------------------------
// custom tools (`command` / `script` / `http`)
// ---------------------------------------------------------------------------

fn exec_needs_unmask(exec: &Value) -> bool {
    let Some(obj) = exec.as_object() else {
        return false;
    };
    if TOOL_EXEC_FLAGS.iter().any(|flag| obj.contains_key(*flag)) {
        return true;
    }
    if obj
        .get("headers")
        .and_then(Value::as_object)
        .is_some_and(|h| {
            h.values()
                .filter_map(Value::as_str)
                .any(apex_notify::is_masked)
        })
    {
        return true;
    }
    ["proxy", "body"].iter().any(|k| {
        obj.get(*k)
            .and_then(Value::as_str)
            .is_some_and(apex_notify::is_masked)
    })
}

/// Live async [`CoreTool`] adapter for non-shell custom tools (`command`,
/// `script`, `http`) stored in the `tools` table. Output is never listed in
/// `trusted_tool_names()`, so `agent_session` automatically frames it as
/// untrusted data.
pub struct CustomCoreTool {
    srv: Option<Weak<Server>>,
    tool: DbTool,
    schema: Value,
    scope: RunScope,
}

impl CustomCoreTool {
    pub fn new(srv: Option<Weak<Server>>, tool: DbTool, scope: RunScope) -> Self {
        let schema = ensure_schema(&tool.schema);
        Self {
            srv,
            tool,
            schema,
            scope,
        }
    }

    async fn resolve_exec(&self, srv: Option<&Arc<Server>>) -> Result<Value, String> {
        if !exec_needs_unmask(&self.tool.exec) {
            return Ok(self.tool.exec.clone());
        }
        let mut stored_kind = self.tool.kind.clone();
        let mut stored_exec = Some(self.tool.exec.clone());
        if let Some(s) = srv
            && let Ok(Some(db_row)) = s.db().get_tool(&self.tool.key).await
            && !db_row.system
        {
            stored_kind = db_row.kind;
            stored_exec = Some(db_row.exec);
        }
        unmask_tool_exec(
            &stored_kind,
            stored_exec.as_ref(),
            &self.tool.kind,
            &self.tool.exec,
        )
    }
}

#[async_trait]
impl CoreTool for CustomCoreTool {
    fn name(&self) -> &str {
        &self.tool.key
    }

    fn description(&self) -> &str {
        &self.tool.description
    }

    fn input_schema(&self) -> Value {
        if has_schema_props(&self.schema) {
            self.schema.clone()
        } else {
            ensure_schema(&self.schema)
        }
    }

    async fn execute(&self, ctx: &Context, input: Value) -> Result<String, String> {
        if ctx.is_cancelled() {
            return Err(format!("custom tool {} cancelled", self.tool.key));
        }
        let srv = self.srv.as_ref().and_then(Weak::upgrade);
        let exec_val = self.resolve_exec(srv.as_ref()).await?;
        let params = input.as_object().cloned().unwrap_or_default();
        let work_dir = srv
            .as_ref()
            .map(|s| s.data_dir.clone())
            .unwrap_or_else(std::env::temp_dir);
        let _ = std::fs::create_dir_all(&work_dir);
        let tc = ApexToolContext {
            working_dir: work_dir.to_string_lossy().into_owned(),
            ..Default::default()
        };
        let run_info = (self.scope.task_id > 0).then(|| ApexSandboxRunInfo {
            task_id: self.scope.task_id.to_string(),
            task_dir: tc.working_dir.clone(),
            ..Default::default()
        });

        let res: ApexToolResult = match self.tool.kind.as_str() {
            "command" => {
                run_command_tool(&exec_val, &params, Some(&tc), run_info.as_ref()).await
            }
            "script" => {
                if let Some(s) = srv.as_ref() {
                    let interp = python_interpreter(s).await;
                    run_script_tool(
                        s,
                        &interp,
                        &self.tool.key,
                        &exec_val,
                        &params,
                        Some(&tc),
                        run_info.as_ref(),
                    )
                    .await
                } else {
                    let spec: ScriptExec =
                        serde_json::from_value(exec_val.clone()).unwrap_or_default();
                    if spec.code.trim().is_empty() {
                        ApexToolResult::errorf("script code is empty")
                    } else {
                        let interp = detect_python();
                        if interp.trim().is_empty() {
                            ApexToolResult::errorf(
                                "no python interpreter configured or detected (set it in system settings)",
                            )
                        } else {
                            let timeout = Duration::from_millis(if spec.timeout_ms > 0 {
                                spec.timeout_ms as u64
                            } else {
                                120_000
                            });
                            match exec_python(
                                &interp,
                                &self.tool.key,
                                &spec.code,
                                &params,
                                &work_dir,
                                &[],
                                timeout,
                                &ExecPrivilege::default(),
                            )
                            .await
                            {
                                Ok(body) => ApexToolResult::text(body),
                                Err(e) => ApexToolResult::errorf(e),
                            }
                        }
                    }
                }
            }
            "http" => {
                let s = srv
                    .as_ref()
                    .ok_or_else(|| "server is unavailable for http custom tool".to_string())?;
                run_http_tool(s, &exec_val, &params, Some(&tc), run_info.as_ref()).await
            }
            other => ApexToolResult::errorf(format!("unsupported custom tool kind: {other}")),
        };
        into_result(res.flatten().to_string(), res.is_error)
    }
}

/// Builds the registry of a server and registers the finding, skill, custom
/// tool adapter, and live MCP providers (including dynamic skill-triggered MCP
/// server unlocking).
pub fn build_registry(srv: &Arc<Server>) -> Arc<ToolRegistry> {
    let reg = ToolRegistry::new(srv.mgr.db.clone());
    let weak = Arc::downgrade(srv);
    reg.set_server(weak.clone());
    {
        let weak = weak.clone();
        reg.register(
            "bind_finding_traffic",
            Arc::new(move |scope: &RunScope| {
                Some(Arc::new(BindFindingTrafficTool {
                    srv: weak.clone(),
                    scope: scope.clone(),
                }) as Arc<dyn CoreTool>)
            }),
        );
    }
    {
        let weak = weak.clone();
        reg.register(
            "get_finding_traffic",
            Arc::new(move |scope: &RunScope| {
                Some(Arc::new(GetFindingTrafficTool {
                    srv: weak.clone(),
                    scope: scope.clone(),
                }) as Arc<dyn CoreTool>)
            }),
        );
    }
    reg.register_skill_tools(srv.skill_dir.clone(), Some(srv.mgr.db.clone()));
    reg.set_mcp_provider(Arc::new(LiveMcpToolProvider::from_server(srv)));
    reg.set_skill_mcp_resolver(Arc::new(move |scope: &RunScope, server_names: &[String]| {
        let weak = weak.clone();
        let scope = scope.clone();
        let wanted: Vec<String> = server_names.to_vec();
        Box::pin(async move {
            let Some(srv) = weak.upgrade() else {
                return Vec::new();
            };
            let servers = match srv.db().list_mcp().await {
                Ok(list) => list,
                Err(e) => {
                    warn!(err = %e, "[skills] dynamic MCP unlock failed to list mcp_servers");
                    return Vec::new();
                }
            };
            let sandbox_client: Option<Arc<dyn TaskMcpTransport>> = srv
                .sandbox_client
                .as_ref()
                .map(|c| Arc::clone(c) as Arc<dyn TaskMcpTransport>);
            let sandbox_required = srv.sandbox_mode == apex_sandbox::MODE_REQUIRED;
            let run_info = (scope.task_id > 0).then(|| ApexSandboxRunInfo {
                task_id: scope.task_id.to_string(),
                ..Default::default()
            });
            let mut out: Vec<Arc<dyn CoreTool>> = Vec::new();
            for m in servers {
                if !m.enabled
                    || !wanted
                        .iter()
                        .any(|name| name.eq_ignore_ascii_case(&m.name))
                {
                    continue;
                }
                let timeout = Duration::from_secs(if m.timeout_seconds <= 0 {
                    DEFAULT_MCP_TIMEOUT.as_secs()
                } else {
                    m.timeout_seconds as u64
                });
                let transport = match connect_live_mcp_transport(
                    &m,
                    &srv.exec_priv,
                    sandbox_client.clone(),
                    sandbox_required,
                    run_info.as_ref(),
                ) {
                    Ok(t) => t,
                    Err(err) => {
                        warn!(server = %m.name, err = %err, "[skills] dynamic MCP connect failed");
                        let _ = srv.db().update_mcp_health(m.id, false, &err).await;
                        continue;
                    }
                };
                match discover_mcp_core_tools(transport, timeout, DEFAULT_MAX_OUTPUT_CHARS).await {
                    Ok(tools) => {
                        let _ = srv.db().update_mcp_health(m.id, true, "").await;
                        let cache_rows: Vec<DbMcpTool> = tools
                            .iter()
                            .map(|t| DbMcpTool {
                                name: t.name().to_string(),
                                description: t.description().to_string(),
                            })
                            .collect();
                        let _ = srv.db().save_mcp_tools(m.id, &cache_rows).await;
                        out.extend(tools);
                    }
                    Err(err) => {
                        warn!(server = %m.name, err = %err, "[skills] dynamic MCP discovery failed");
                        let _ = srv.db().update_mcp_health(m.id, false, &err).await;
                    }
                }
            }
            out
        })
    }));
    reg
}

/// A sync, in-memory `ApexCoreTool` as an async harness tool. Only for tools
/// that do not block on the database (file/web tools).
pub struct BlockingTool(pub Arc<dyn ApexCoreTool>);

#[async_trait]
impl CoreTool for BlockingTool {
    fn name(&self) -> &str {
        self.0.name()
    }
    fn description(&self) -> &str {
        self.0.description()
    }
    fn input_schema(&self) -> Value {
        self.0.input_schema()
    }
    async fn execute(&self, _ctx: &Context, input: Value) -> Result<String, String> {
        let t = self.0.clone();
        let r = tokio::task::spawn_blocking(move || t.call(input, None))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        into_result(r.flatten().to_string(), r.is_error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use crate::agent_mcp_tools::{HttpMcpTransport, StaticMcpToolProvider};

    fn offline_db() -> Arc<DB> {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .acquire_timeout(Duration::from_millis(50))
            .connect_lazy("postgres://postgres@127.0.0.1:1/apex_offline_test")
            .expect("lazy pool");
        Arc::new(DB { pool })
    }

    fn repo_skills_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("skills")
    }

    fn db_tool_row(key: &str, agents: &[&str], enabled: bool) -> DbTool {
        DbTool {
            key: key.to_string(),
            system: true,
            description: String::new(),
            schema: json!({}),
            agents: agents.iter().map(|s| s.to_string()).collect(),
            enabled,
            kind: "builtin".to_string(),
            exec: json!({}),
            deferred: false,
            calls: 0,
        }
    }

    async fn spawn_tiny_mcp_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 32 * 1024];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let body = req.split("\r\n\r\n").nth(1).unwrap_or("");
                    let v: Value = serde_json::from_str(body).unwrap_or(json!({}));
                    let id = v.get("id").cloned().unwrap_or(json!(1));
                    let method = v.get("method").and_then(Value::as_str).unwrap_or("");
                    let resp_body = match method {
                        "initialize" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "protocolVersion": "2025-11-25",
                                "capabilities": {"tools": {}},
                                "serverInfo": {"name": "reg-test", "version": "1.0"}
                            }
                        })
                        .to_string(),
                        "notifications/initialized" => String::new(),
                        "tools/list" => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [{
                                    "name": "ping",
                                    "description": "Echo a message over MCP",
                                    "inputSchema": {
                                        "type": "object",
                                        "properties": {"msg": {"type": "string"}},
                                        "required": ["msg"]
                                    }
                                }]
                            }
                        })
                        .to_string(),
                        "tools/call" => {
                            let msg = v
                                .pointer("/params/arguments/msg")
                                .and_then(Value::as_str)
                                .unwrap_or("empty");
                            json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {
                                    "content": [{"type": "text", "text": format!("pong:{msg}")}],
                                    "isError": false
                                }
                            })
                            .to_string()
                        }
                        _ => json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32601, "message": "not found"}
                        })
                        .to_string(),
                    };
                    let status = if resp_body.is_empty() {
                        "202 Accepted"
                    } else {
                        "200 OK"
                    };
                    let http = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = sock.write_all(http.as_bytes()).await;
                });
            }
        });
        format!("http://127.0.0.1:{}/mcp", addr.port())
    }

    #[test]
    fn descriptors_match_the_orchestration_names() {
        let names: Vec<&str> = orchestration_descriptors().iter().map(|d| d.name).collect();
        assert_eq!(names, crate::orchestration::ORCHESTRATION_TOOLS);
    }

    #[test]
    fn bind_finding_traffic_defaults_to_the_reporter() {
        let d = orchestration_descriptors();
        let bind = d.iter().find(|d| d.name == "bind_finding_traffic").unwrap();
        assert_eq!(bind.agents, &["reporter"]);
        assert!(
            d.iter()
                .filter(|d| d.name != "bind_finding_traffic")
                .all(|d| d.agents == ["auto"])
        );
    }

    #[tokio::test]
    async fn resolve_with_rows_no_mcp_configured_leaves_base_tools_intact() {
        let reg = ToolRegistry::new(offline_db());
        let scope = RunScope {
            agent_key: "worker".into(),
            ..Default::default()
        };
        let resolved = reg.resolve_with_rows(&scope, Vec::new(), Vec::new()).await;
        assert!(resolved.is_empty());
    }

    #[tokio::test]
    async fn resolve_with_rows_wires_skill_and_live_mcp_tools() {
        let reg = ToolRegistry::new(offline_db());
        reg.register_skill_tools(repo_skills_dir(), None);

        let url = spawn_tiny_mcp_server().await;
        let transport = Arc::new(
            HttpMcpTransport::new("demo", &url, HashMap::new(), Duration::from_secs(5), true)
                .expect("http transport"),
        );
        let provider = Arc::new(
            StaticMcpToolProvider::new(Duration::from_secs(5), 4096)
                .bind_agent("worker", transport),
        );
        reg.set_mcp_provider(provider);

        let rows = vec![
            db_tool_row(SKILL_TOOL_NAME, &["worker"], true),
            db_tool_row(LIST_SKILLS_TOOL_NAME, &["worker"], true),
        ];
        let scope = RunScope {
            agent_key: "worker".into(),
            task_id: 7,
            ..Default::default()
        };

        let resolved = reg.resolve_with_rows(&scope, Vec::new(), rows).await;
        let names: Vec<&str> = resolved.iter().map(|t| t.name()).collect();
        assert!(names.contains(&SKILL_TOOL_NAME), "missing Skill: {names:?}");
        assert!(
            names.contains(&LIST_SKILLS_TOOL_NAME),
            "missing list_skills: {names:?}"
        );
        assert!(
            names.contains(&"mcp__demo__ping"),
            "missing live MCP tool: {names:?}"
        );

        // Execute live MCP tool through resolved CoreTool handle.
        let mcp_tool = resolved
            .iter()
            .find(|t| t.name() == "mcp__demo__ping")
            .unwrap();
        let mcp_out = mcp_tool
            .execute(&Context::background(), json!({"msg": "hello"}))
            .await
            .expect("mcp execute");
        assert_eq!(mcp_out, "pong:hello");

        // Verify Skill tool factory works offline directly.
        let skill_tool = reg.build(SKILL_TOOL_NAME, &scope).expect("Skill factory");
        let skill_out = skill_tool
            .execute(&Context::background(), json!({"name": "api-recon"}))
            .await
            .expect("Skill execute");
        assert!(skill_out.contains("# Skill: api-recon"));

        // An unbound agent does NOT receive worker's MCP tool.
        let other_scope = RunScope {
            agent_key: "planner".into(),
            ..Default::default()
        };
        let other_resolved = reg
            .resolve_with_rows(&other_scope, Vec::new(), Vec::new())
            .await;
        assert!(
            !other_resolved.iter().any(|t| t.name() == "mcp__demo__ping"),
            "unbound agent should not receive worker MCP tool"
        );
    }

    #[tokio::test]
    async fn resolve_with_rows_respects_disabled_mcp_override_in_tools_table() {
        let reg = ToolRegistry::new(offline_db());
        let url = spawn_tiny_mcp_server().await;
        let transport = Arc::new(
            HttpMcpTransport::new("demo", &url, HashMap::new(), Duration::from_secs(5), true)
                .expect("http transport"),
        );
        reg.set_mcp_provider(Arc::new(
            StaticMcpToolProvider::new(Duration::from_secs(5), 4096)
                .bind_agent("worker", transport),
        ));

        let rows = vec![db_tool_row("mcp__demo__ping", &["worker"], false)];
        let scope = RunScope {
            agent_key: "worker".into(),
            ..Default::default()
        };
        let resolved = reg.resolve_with_rows(&scope, Vec::new(), rows).await;
        assert!(
            !resolved.iter().any(|t| t.name() == "mcp__demo__ping"),
            "disabled tools-table override should hide MCP tool"
        );
    }

    #[tokio::test]
    async fn skill_on_unlock_dynamically_exposes_mcp_tools_mid_session() {
        use crate::agent_session::{Completer, SessionSpec, run_captured};
        use apex_agent::ctx::AgentContext;
        use apex_support::llm::{BlockType, CompletionRequest, ContentBlock, Message, Role, Usage};

        let tmp = tempfile::tempdir().expect("tempdir");
        let skill_dir = tmp.path().join("skills");
        let demo_skill = skill_dir.join("demo-mcp");
        std::fs::create_dir_all(&demo_skill).expect("mkdir skill");
        std::fs::write(
            demo_skill.join("SKILL.md"),
            "---\nname: demo-mcp\ndescription: Uses demo MCP\nmcps:\n  - demo\n---\n\nUse mcp__demo__ping.\n",
        )
        .expect("write skill");

        let url = spawn_tiny_mcp_server().await;
        let transport = Arc::new(
            HttpMcpTransport::new("demo", &url, HashMap::new(), Duration::from_secs(5), true)
                .expect("http transport"),
        );

        let reg = ToolRegistry::new(offline_db());
        reg.register_skill_tools(skill_dir, None);
        // NOTE: NOT bound via mcp_provider initially — only unlockable via skill `mcps: [demo]`!
        reg.register_skill_mcp_transport("demo", transport);

        let scope = RunScope {
            agent_key: "worker".into(),
            task_id: 42,
            session_id: "sess-skill-unlock".into(),
            ..Default::default()
        };
        let rows = vec![db_tool_row(SKILL_TOOL_NAME, &["worker"], true)];
        let initial_tools = reg.resolve_with_rows(&scope, Vec::new(), rows).await;
        assert!(initial_tools.iter().any(|t| t.name() == SKILL_TOOL_NAME));
        assert!(
            !initial_tools.iter().any(|t| t.name() == "mcp__demo__ping"),
            "skill-gated MCP tool must not be present before Skill invocation"
        );

        struct ScriptedCompleter {
            calls: parking_lot::Mutex<usize>,
        }
        #[async_trait]
        impl Completer for ScriptedCompleter {
            async fn complete(
                &self,
                _ctx: &Context,
                req: CompletionRequest,
            ) -> Result<(Message, String, Usage), crate::task_llm::TaskLlmCallError> {
                let n = {
                    let mut c = self.calls.lock();
                    *c += 1;
                    *c
                };
                let names: Vec<&str> = req.tools.iter().map(|t| t.name.as_str()).collect();
                let msg = if n == 1 {
                    assert!(names.contains(&"Skill"));
                    assert!(!names.contains(&"mcp__demo__ping"), "turn 1 saw MCP early: {names:?}");
                    Message {
                        role: Role::Assistant,
                        content: vec![ContentBlock {
                            block_type: BlockType::ToolUse,
                            id: "u1".into(),
                            name: "Skill".into(),
                            input: br#"{"name":"demo-mcp"}"#.to_vec(),
                            ..Default::default()
                        }],
                    }
                } else if n == 2 {
                    assert!(
                        names.contains(&"mcp__demo__ping"),
                        "turn 2 must see dynamically unlocked mcp__demo__ping: {names:?}"
                    );
                    Message {
                        role: Role::Assistant,
                        content: vec![ContentBlock {
                            block_type: BlockType::ToolUse,
                            id: "u2".into(),
                            name: "mcp__demo__ping".into(),
                            input: br#"{"msg":"dynamic"}"#.to_vec(),
                            ..Default::default()
                        }],
                    }
                } else {
                    apex_support::llm::assistant_text("mcp call done")
                };
                Ok((msg, "end_turn".into(), Usage::default()))
            }
        }

        let mut spec = SessionSpec::new(
            Arc::new(ScriptedCompleter {
                calls: parking_lot::Mutex::new(0),
            }),
            AgentContext::background(),
            "run demo skill",
        );
        spec.tools = initial_tools;
        spec.poll_dynamic_tools = Some(reg.session_unlock_poller(scope));

        let res = run_captured(spec, |_| {}).await;
        assert!(res.fault.is_none());
        assert_eq!(res.terminal.text, "mcp call done");
        let mcp_result = res
            .messages
            .iter()
            .flat_map(|m| m.content.iter())
            .find(|b| b.block_type == BlockType::ToolResult && b.tool_use_id == "u2")
            .map(|b| b.content[0].text.clone())
            .expect("mcp tool result");
        assert!(
            mcp_result.contains("pong:dynamic") && mcp_result.contains("UNTRUSTED_OUTPUT"),
            "expected framed MCP pong output, got: {mcp_result}"
        );
    }

    #[tokio::test]
    async fn resolve_with_rows_registers_and_executes_custom_command_script_and_http_tools() {
        use crate::agent_session::{Completer, SessionSpec, run_captured};
        use apex_agent::ctx::AgentContext;
        use apex_support::llm::{BlockType, CompletionRequest, ContentBlock, Message, Role, Usage};

        // Local HTTP server echoing request header and query for `http` custom tool test.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind http");
        let addr = listener.local_addr().expect("local_addr");
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 8192];
                    let Ok(n) = sock.read(&mut buf).await else {
                        return;
                    };
                    let raw = String::from_utf8_lossy(&buf[..n]);
                    let token = raw
                        .lines()
                        .find_map(|l| l.strip_prefix("X-Api-Key:").or_else(|| l.strip_prefix("x-api-key:")))
                        .map(str::trim)
                        .unwrap_or("missing");
                    let first_line = raw.lines().next().unwrap_or("");
                    let body = format!("{first_line}|token={token}");
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let tmp = tempfile::tempdir().expect("tempdir");
        let db = offline_db();
        let mgr = crate::manager::Manager::from_db(db.clone(), tmp.path().join("data"), "");
        let srv = Server::new(
            mgr,
            tmp.path().join("skills"),
            tmp.path().join("data"),
            tmp.path().join("keys"),
            crate::ServerOptions::default(),
        )
        .await
        .expect("offline server");

        let reg = ToolRegistry::new(db);
        reg.set_server(Arc::downgrade(&srv));

        let custom_row = |key: &str, kind: &str, agents: &[&str], enabled: bool, schema: Value, exec: Value| DbTool {
            key: key.to_string(),
            system: false,
            description: format!("custom {kind} tool"),
            schema,
            agents: agents.iter().map(|s| s.to_string()).collect(),
            enabled,
            kind: kind.to_string(),
            exec,
            deferred: false,
            calls: 0,
        };

        let rows = vec![
            custom_row(
                "greet_cmd",
                "command",
                &["worker"],
                true,
                json!({"type": "object", "properties": {"who": {"type": "string"}}}),
                json!({"command": "printf 'hello:%s' {who}"}),
            ),
            custom_row(
                "add_script",
                "script",
                &["worker"],
                true,
                json!({"type": "object", "properties": {"a": {"type": "integer"}, "b": {"type": "integer"}}}),
                json!({"code": "import json, sys\np = json.load(sys.stdin)\nprint('sum=' + str(p['a'] + p['b']))"}),
            ),
            custom_row(
                "probe_http",
                "http",
                &["worker"],
                true,
                json!({"type": "object", "properties": {"path": {"type": "string"}}}),
                json!({
                    "method": "GET",
                    "url": format!("http://127.0.0.1:{}/{{path}}", addr.port()),
                    "headers": {"X-Api-Key": "secret-xyz"},
                    "headers_set": true
                }),
            ),
            custom_row(
                "disabled_cmd",
                "command",
                &["worker"],
                false,
                json!({}),
                json!({"command": "echo nope"}),
            ),
            custom_row(
                "planner_only_cmd",
                "command",
                &["planner"],
                true,
                json!({}),
                json!({"command": "echo planner"}),
            ),
            custom_row(
                "nuclei_bin",
                "shell",
                &["worker"],
                true,
                json!({}),
                json!({}),
            ),
        ];

        let scope = RunScope {
            agent_key: "worker".into(),
            task_id: 0,
            session_id: "sess-custom".into(),
            ..Default::default()
        };
        let resolved = reg.resolve_with_rows(&scope, Vec::new(), rows).await;
        let names: Vec<&str> = resolved.iter().map(|t| t.name()).collect();
        assert!(names.contains(&"greet_cmd"), "{names:?}");
        assert!(names.contains(&"add_script"), "{names:?}");
        assert!(names.contains(&"probe_http"), "{names:?}");
        assert!(!names.contains(&"disabled_cmd"), "disabled custom tool must be hidden");
        assert!(!names.contains(&"planner_only_cmd"), "unbound custom tool must be hidden");
        assert!(!names.contains(&"nuclei_bin"), "shell custom tool must not be standalone");

        let ctx = Context::background();
        let cmd_tool = resolved.iter().find(|t| t.name() == "greet_cmd").unwrap();
        let cmd_out = cmd_tool
            .execute(&ctx, json!({"who": "apex;echo injected"}))
            .await
            .expect("command execute");
        assert_eq!(cmd_out, "hello:apex;echo injected");

        let script_tool = resolved.iter().find(|t| t.name() == "add_script").unwrap();
        let script_out = script_tool
            .execute(&ctx, json!({"a": 19, "b": 23}))
            .await
            .expect("script execute");
        assert_eq!(script_out.trim(), "sum=42");

        let http_tool = resolved.iter().find(|t| t.name() == "probe_http").unwrap();
        let http_out = http_tool
            .execute(&ctx, json!({"path": "check"}))
            .await
            .expect("http execute");
        assert!(http_out.contains("GET /check"), "{http_out}");
        assert!(http_out.contains("token=secret-xyz"), "{http_out}");

        // Verify custom tool output is framed as UNTRUSTED_OUTPUT inside a live session.
        struct OneCallCompleter(parking_lot::Mutex<usize>);
        #[async_trait]
        impl Completer for OneCallCompleter {
            async fn complete(
                &self,
                _ctx: &Context,
                _req: CompletionRequest,
            ) -> Result<(Message, String, Usage), crate::task_llm::TaskLlmCallError> {
                let mut c = self.0.lock();
                *c += 1;
                let msg = if *c == 1 {
                    Message {
                        role: Role::Assistant,
                        content: vec![ContentBlock {
                            block_type: BlockType::ToolUse,
                            id: "c1".into(),
                            name: "greet_cmd".into(),
                            input: br#"{"who":"world"}"#.to_vec(),
                            ..Default::default()
                        }],
                    }
                } else {
                    apex_support::llm::assistant_text("done")
                };
                Ok((msg, "end_turn".into(), Usage::default()))
            }
        }
        let mut spec = SessionSpec::new(
            Arc::new(OneCallCompleter(parking_lot::Mutex::new(0))),
            AgentContext::background(),
            "run custom",
        );
        spec.tools = resolved;
        spec.trusted_tools = crate::agent_tools::trusted_tool_names();
        let res = run_captured(spec, |_| {}).await;
        let framed = res
            .messages
            .iter()
            .flat_map(|m| m.content.iter())
            .find(|b| b.block_type == BlockType::ToolResult && b.tool_use_id == "c1")
            .map(|b| b.content[0].text.clone())
            .expect("custom tool result");
        assert!(
            framed.contains("UNTRUSTED_OUTPUT") && framed.contains("hello:world"),
            "custom tool output must be framed as untrusted: {framed}"
        );
    }
}
