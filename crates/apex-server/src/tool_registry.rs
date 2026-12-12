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

use apex_agent::core::ApexCoreTool;
use apex_agent::ctx::AgentContext;
use apex_agent::finding_workflow::hint_traffic_schema;
use apex_agent::runinfo::{RunInfo, with_run_info};
use apex_agent::toolcatalog::{builtin_tool_seeds, inject_defaults};
use apex_db::DB;
use apex_db::tools::Tool as DbTool;
use apex_support::harness::CoreTool;
use apex_support::llm::Context;
use async_trait::async_trait;
use parking_lot::RwLock;
use serde_json::{Map, Value, json};
use tracing::warn;

use crate::Server;
use crate::agent_mcp_tools::{LiveMcpToolProvider, McpToolProvider};
use crate::agent_skills::{
    LIST_SKILLS_TOOL_NAME, ListSkillsTool, SKILL_TOOL_NAME, SkillStore, SkillTool,
    format_skills_catalog, resolve_allowed_skills_from_db, skill_tool_descriptors,
};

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

pub struct ToolRegistry {
    db: Arc<DB>,
    factories: RwLock<HashMap<String, ToolFactory>>,
    skill_dir: RwLock<Option<PathBuf>>,
    mcp_provider: RwLock<Option<Arc<dyn McpToolProvider>>>,
}

impl ToolRegistry {
    pub fn new(db: Arc<DB>) -> Arc<Self> {
        Arc::new(Self {
            db,
            factories: RwLock::new(HashMap::new()),
            skill_dir: RwLock::new(None),
            mcp_provider: RwLock::new(None),
        })
    }

    /// Registers (or replaces) the factory of the domain tool `name`.
    pub fn register(&self, name: &str, f: ToolFactory) {
        self.factories.write().insert(name.to_string(), f);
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
    pub fn register_skill_tools(&self, skill_dir: PathBuf, db: Option<Arc<DB>>) {
        self.set_skill_dir(skill_dir.clone());
        {
            let dir = skill_dir.clone();
            let db_clone = db.clone();
            self.register(
                SKILL_TOOL_NAME,
                Arc::new(move |scope: &RunScope| {
                    let mut tool = SkillTool::new(dir.clone(), scope.clone());
                    if let Some(pg) = &db_clone {
                        tool = tool.with_db(pg.clone());
                    }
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

    /// Installs (or replaces) the live MCP tool provider queried during
    /// [`ToolRegistry::resolve`].
    pub fn set_mcp_provider(&self, provider: Arc<dyn McpToolProvider>) {
        *self.mcp_provider.write() = Some(provider);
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
    /// * registered domain and skill tools bound to the agent but absent from
    ///   `tools` are injected;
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
            Arc::new(ResolvedTool {
                inner: t,
                description: row.description.clone(),
                schema: row.schema.clone(),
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

/// Builds the registry of a server and registers the finding, skill, and live
/// MCP tools.
pub fn build_registry(srv: &Arc<Server>) -> Arc<ToolRegistry> {
    let reg = ToolRegistry::new(srv.mgr.db.clone());
    let weak = Arc::downgrade(srv);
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
    reg.register(
        "get_finding_traffic",
        Arc::new(move |scope: &RunScope| {
            Some(Arc::new(GetFindingTrafficTool {
                srv: weak.clone(),
                scope: scope.clone(),
            }) as Arc<dyn CoreTool>)
        }),
    );
    reg.register_skill_tools(srv.skill_dir.clone(), Some(srv.mgr.db.clone()));
    reg.set_mcp_provider(Arc::new(LiveMcpToolProvider::from_server(srv)));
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
}
