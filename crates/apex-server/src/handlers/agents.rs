use axum::body::Bytes;
use axum::extract::{FromRequest, Multipart, Path, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Component, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use apex_agent::core::ApexToolContext;
use apex_db::config::{MCPServer, MCPTool};
use apex_db::skill_usage::SkillStat;
use apex_db::tools::Tool;
use apex_sandbox::MODE_REQUIRED;

use crate::agent_mcp_tools::{
    connect_live_mcp_transport, discover_mcp_core_tools, DEFAULT_MAX_OUTPUT_CHARS,
    DEFAULT_MCP_TIMEOUT,
};
use crate::agent_skills::parse_skill_markdown;
use crate::customtool::{
    self, has_schema_props, is_valid_tool_key, is_valid_tool_kind, mask_tool_exec,
    python_interpreter, run_command_tool, run_http_tool, run_script_tool, unmask_tool_exec,
    CustomToolReq, TestToolReq,
};
use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::mcp_sandbox::TaskMcpTransport;
use crate::mcpdiscover::sandbox_blocks_stdio_mcp;
use crate::skill_zip::open_skill_zip;
use crate::Server;

const MAX_SKILL_ZIP_FILES: usize = 512;
const MAX_SKILL_ZIP_FILE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_SKILL_ZIP_TOTAL_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Deserialize, Default)]
pub struct AgentsQuery {
    #[serde(default)]
    pub task: Option<i64>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
}

#[derive(Deserialize, Default)]
pub struct SkillUploadQuery {
    #[serde(default)]
    pub overwrite: Option<bool>,
}

pub async fn list_agents(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let rows: Vec<(String, String, String, bool)> = sqlx::query_as(
        "SELECT key, name, COALESCE(role, ''), COALESCE(enabled, true) FROM agents ORDER BY key",
    )
    .fetch_all(&srv.db().pool)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    let out: Vec<Value> = rows
        .into_iter()
        .map(|(key, name, role, enabled)| {
            json!({ "key": key, "name": name, "role": role, "enabled": enabled })
        })
        .collect();
    ok_json(out)
}

#[derive(Deserialize)]
pub struct CreateAgentBody {
    pub key: String,
    pub name: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub prompt: String,
}

pub async fn create_agent(
    State(srv): State<Arc<Server>>,
    Json(body): Json<CreateAgentBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if body.key.trim().is_empty() {
        return Err(ApiError::bad_request("key is required"));
    }
    sqlx::query("INSERT INTO agents (key, name, role, prompt) VALUES ($1, $2, $3, $4)")
        .bind(&body.key)
        .bind(&body.name)
        .bind(&body.role)
        .bind(&body.prompt)
        .execute(&srv.db().pool)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    created_json(json!({ "key": body.key, "name": body.name, "role": body.role }))
}

/// Formats the full `AgentDetail` payload for `GET /api/agents/{key}`, keeping
/// legacy top-level fields (`key`, `name`, `role`, `prompt`, `enabled`) alongside
/// the nested `agent` object and prompt/version/visibility/wrapup aggregates
/// expected by `web/src/lib/types.ts` and `web/src/lib/api.ts`.
pub fn format_agent_detail(
    agent: &apex_db::config::Agent,
    prompt: &str,
    variables: &[apex_db::config::PromptVar],
    versions: &[apex_db::config::PromptVersion],
    mcp_visible: &[i64],
    skill_visible: &[String],
    llm_profiles: &[apex_db::config::LLMProfile],
) -> Value {
    let agent_dto = json!({
        "id": agent.id.to_string(),
        "key": agent.key,
        "name": agent.name,
        "description": agent.description,
        "role": agent.role,
        "builtin": agent.builtin,
        "enabled": agent.enabled,
        "llm_profile_id": agent.llm_profile_id,
        "max_turns": agent.max_turns,
        "run_seconds": agent.run_seconds,
        "web_search": agent.web_search,
        "interactive_shell": agent.interactive_shell,
        "trigger_run_mode": agent.trigger_run_mode,
        "trigger_merge_mode": agent.trigger_merge_mode,
        "trigger_max_parallel": agent.trigger_max_parallel,
        "mcp_count": mcp_visible.len(),
        "skill_count": skill_visible.len(),
    });

    let profile_dtos: Vec<Value> = llm_profiles
        .iter()
        .map(|p| {
            json!({
                "id": p.id,
                "name": p.name,
                "model": p.model,
                "is_default": p.is_default,
            })
        })
        .collect();

    let wrapup_default = apex_agent::wrapup::wrapup_default(&agent.key);
    let wrapup_max_turns_default = apex_agent::wrapup::wrapup_turns_default(&agent.key);
    let task_timeout_wrapup_default = apex_agent::wrapup::task_timeout_wrapup_default(&agent.key);
    let task_timeout_wrapup_supported = !task_timeout_wrapup_default.is_empty();

    json!({
        "agent": agent_dto,
        "key": agent.key,
        "name": agent.name,
        "role": agent.role,
        "prompt": prompt,
        "enabled": agent.enabled,
        "variables": variables,
        "versions": versions,
        "visibility": {
            "mcp": mcp_visible,
            "skill": skill_visible,
        },
        "llm_profiles": profile_dtos,
        "wrapup_prompt": agent.wrapup_prompt,
        "wrapup_default": wrapup_default,
        "wrapup_max_turns": agent.wrapup_max_turns,
        "wrapup_max_turns_default": wrapup_max_turns_default,
        "task_timeout_wrapup_supported": task_timeout_wrapup_supported,
        "task_timeout_wrapup_prompt": agent.task_timeout_wrapup_prompt,
        "task_timeout_wrapup_default": task_timeout_wrapup_default,
        "task_timeout_wrapup_max_turns": agent.task_timeout_wrapup_max_turns,
        "task_timeout_wrapup_max_turns_default": wrapup_max_turns_default,
    })
}

pub async fn get_agent(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let mut agent = srv
        .db()
        .get_agent_by_key(&key)
        .await?
        .ok_or_else(|| ApiError::not_found("agent not found"))?;
    if agent.wrapup_prompt.is_empty() {
        if let Ok(Some(saved)) = srv.db().get_setting(&format!("agent.{key}.wrapup")).await {
            agent.wrapup_prompt = saved;
        }
    }
    if agent.task_timeout_wrapup_prompt.is_empty() {
        if let Ok(Some(saved)) = srv
            .db()
            .get_setting(&format!("agent.{key}.task_timeout_wrapup"))
            .await
        {
            agent.task_timeout_wrapup_prompt = saved;
        }
    }
    let prompt = srv.db().current_prompt(agent.id).await.unwrap_or_default();
    let variables = srv.db().prompt_vars(agent.id).await.unwrap_or_default();
    let versions = srv
        .db()
        .list_prompt_versions(agent.id)
        .await
        .unwrap_or_default();
    let mcp = srv
        .db()
        .agent_visible(agent.id, "mcp")
        .await
        .unwrap_or_default();
    let skill = srv
        .db()
        .agent_skill_names(agent.id)
        .await
        .unwrap_or_default();
    let profiles = srv.db().list_profiles().await.unwrap_or_default();
    ok_json(format_agent_detail(
        &agent,
        &prompt,
        &variables,
        &versions,
        &mcp,
        &skill,
        &profiles,
    ))
}

pub async fn update_agent(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    if let Some(name) = body.get("name").and_then(|v| v.as_str()) {
        sqlx::query("UPDATE agents SET name = $1 WHERE key = $2")
            .bind(name)
            .bind(&key)
            .execute(&srv.db().pool)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    if let Some(enabled) = body.get("enabled").and_then(|v| v.as_bool()) {
        sqlx::query("UPDATE agents SET enabled = $1 WHERE key = $2")
            .bind(enabled)
            .bind(&key)
            .execute(&srv.db().pool)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    get_agent(State(srv), Path(key)).await
}

pub async fn delete_agent(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
) -> ApiResult<StatusCode> {
    sqlx::query("DELETE FROM agents WHERE key = $1")
        .bind(&key)
        .execute(&srv.db().pool)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn save_agent_config(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .set_setting(&format!("agent.{key}.config"), &body.to_string())
        .await?;
    ok_json(json!({ "ok": true, "key": key }))
}

#[derive(Deserialize)]
pub struct PromptBody {
    pub prompt: String,
}

pub async fn save_prompt(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
    Json(body): Json<PromptBody>,
) -> ApiResult<Json<Value>> {
    sqlx::query("UPDATE agents SET prompt = $1 WHERE key = $2")
        .bind(&body.prompt)
        .bind(&key)
        .execute(&srv.db().pool)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "ok": true, "key": key }))
}

pub async fn reset_prompt(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    sqlx::query("UPDATE agents SET prompt = COALESCE(default_prompt, '') WHERE key = $1")
        .bind(&key)
        .execute(&srv.db().pool)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "ok": true, "key": key }))
}

pub async fn save_wrapup(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
    Json(body): Json<PromptBody>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .set_setting(&format!("agent.{key}.wrapup"), &body.prompt)
        .await?;
    ok_json(json!({ "ok": true, "key": key }))
}

pub async fn reset_wrapup(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .set_setting(&format!("agent.{key}.wrapup"), "")
        .await?;
    ok_json(json!({ "ok": true, "key": key }))
}

pub async fn save_task_timeout_wrapup(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
    Json(body): Json<PromptBody>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .set_setting(&format!("agent.{key}.task_timeout_wrapup"), &body.prompt)
        .await?;
    ok_json(json!({ "ok": true, "key": key }))
}

pub async fn reset_task_timeout_wrapup(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .set_setting(&format!("agent.{key}.task_timeout_wrapup"), "")
        .await?;
    ok_json(json!({ "ok": true, "key": key }))
}

pub async fn list_triggers(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let items = srv.db().list_triggers_for(&key).await?;
    ok_json(items)
}

pub async fn create_trigger(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
    Json(mut t): Json<apex_db::triggers::AgentTrigger>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    t.agent_key = key;
    let created = srv.db().create_trigger(&t).await?;
    created_json(created)
}

pub async fn update_trigger(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(mut t): Json<apex_db::triggers::AgentTrigger>,
) -> ApiResult<Json<Value>> {
    t.id = id;
    srv.db().update_trigger(&t).await?;
    ok_json(t)
}

pub async fn delete_trigger(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    srv.db().delete_trigger(id).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_prompt_versions(
    State(_srv): State<Arc<Server>>,
    Path(_key): Path<String>,
) -> ApiResult<Json<Value>> {
    ok_json(json!([]))
}

pub async fn prompt_vars(
    State(_srv): State<Arc<Server>>,
    Path(_key): Path<String>,
) -> ApiResult<Json<Value>> {
    ok_json(json!([
        "target", "scope", "findings", "assets", "credentials", "constraints"
    ]))
}

pub async fn preview_prompt(
    State(_srv): State<Arc<Server>>,
    Path(_key): Path<String>,
    Json(body): Json<PromptBody>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "rendered": body.prompt }))
}

// ---------------------------------------------------------------------------
// Tools
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
pub struct ToolUpdatePatch {
    pub description: String,
    pub schema: Value,
    pub agents: Value,
    pub enabled: bool,
}

/// Parses `PUT /api/tools/{key}` payloads, preserving existing `description`,
/// `schema`, `agents`, and `enabled` values whenever fields are omitted.
pub fn parse_tool_update_patch(body: &Value, existing: Option<&Tool>) -> ApiResult<ToolUpdatePatch> {
    let description = match body.get("description") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => existing
            .map(|t| t.description.clone())
            .unwrap_or_default(),
        Some(_) => return Err(ApiError::bad_request("description must be a string")),
    };

    let schema = match body.get("schema") {
        Some(Value::Null) | None => existing
            .map(|t| {
                if t.schema.is_null() {
                    json!({})
                } else {
                    t.schema.clone()
                }
            })
            .unwrap_or_else(|| json!({})),
        Some(v @ Value::Object(_)) => v.clone(),
        Some(_) => return Err(ApiError::bad_request("schema must be a JSON object")),
    };

    let agents = match body.get("agents") {
        Some(Value::Null) | None => existing
            .map(|t| json!(t.agents))
            .unwrap_or_else(|| json!([])),
        Some(Value::Array(arr)) => {
            let mut list = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(ApiError::bad_request("agents must be an array of strings"));
                };
                let trimmed = s.trim();
                if !trimmed.is_empty() {
                    list.push(Value::String(trimmed.to_string()));
                }
            }
            Value::Array(list)
        }
        Some(_) => return Err(ApiError::bad_request("agents must be an array of strings")),
    };

    let enabled = match body.get("enabled") {
        Some(Value::Bool(b)) => *b,
        Some(Value::Null) | None => existing.map(|t| t.enabled).unwrap_or(true),
        Some(_) => return Err(ApiError::bad_request("enabled must be a boolean")),
    };

    Ok(ToolUpdatePatch {
        description,
        schema,
        agents,
        enabled,
    })
}

/// Parses `POST /api/tools/custom/test` payloads into a validated `TestToolReq`.
pub fn parse_test_tool_req(body: &Value) -> ApiResult<TestToolReq> {
    let Some(obj) = body.as_object() else {
        return Err(ApiError::bad_request("request body must be a JSON object"));
    };
    let key = obj
        .get("key")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let kind = obj
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    if kind.is_empty() {
        return Err(ApiError::bad_request("kind is required"));
    }
    if !is_valid_tool_kind(&kind) {
        return Err(ApiError::bad_request(format!("unknown tool kind: {kind}")));
    }
    let exec = obj.get("exec").cloned().unwrap_or_else(|| json!({}));
    let params = match obj.get("params") {
        Some(Value::Object(map)) => map.clone(),
        Some(Value::Null) | None => Map::new(),
        Some(_) => return Err(ApiError::bad_request("params must be a JSON object")),
    };
    Ok(TestToolReq {
        key,
        kind,
        exec,
        params,
    })
}

pub fn format_tools_response(mut tools: Vec<Tool>, counts: &HashMap<String, i64>) -> Value {
    for t in &mut tools {
        if let Some(&c) = counts.get(&t.key) {
            t.calls = c;
        }
        if !t.system {
            t.exec = mask_tool_exec(&t.exec);
        }
    }
    json!({ "tools": tools })
}

pub async fn list_tools(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let tools = srv.db().list_tools().await?;
    let counts = srv.db().tool_usage_counts().await.unwrap_or_default();
    ok_json(format_tools_response(tools, &counts))
}

pub async fn update_tool(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let existing = srv.db().get_tool(&key).await?;
    let patch = parse_tool_update_patch(&body, existing.as_ref())?;
    srv.db()
        .update_tool(
            &key,
            &patch.description,
            &patch.schema,
            &patch.agents,
            patch.enabled,
        )
        .await?;
    ok_json(json!({
        "ok": true,
        "key": key,
        "description": patch.description,
        "schema": patch.schema,
        "agents": patch.agents,
        "enabled": patch.enabled,
    }))
}

pub async fn create_custom_tool(
    State(srv): State<Arc<Server>>,
    Json(mut req): Json<CustomToolReq>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    req.key = req.key.trim().to_string();
    if !is_valid_tool_key(&req.key) {
        return Err(ApiError::bad_request(
            "key must start with a lowercase letter and contain only lowercase letters/digits/underscores",
        ));
    }
    if !is_valid_tool_kind(&req.kind) {
        return Err(ApiError::bad_request(
            "kind must be command / script / http / shell",
        ));
    }
    if req.kind == "http" && !has_schema_props(&req.schema) {
        return Err(ApiError::bad_request(
            "http tools must provide a parameter JSON Schema (cannot be left empty)",
        ));
    }
    if let Ok(Some(_)) = srv.db().get_tool(&req.key).await {
        return Err(ApiError::conflict(
            "this key already exists (built-in or custom tool)",
        ));
    }
    req.exec = unmask_tool_exec("", None, &req.kind, &req.exec).map_err(ApiError::bad_request)?;
    let tool = Tool {
        key: req.key.clone(),
        system: false,
        description: req.description,
        schema: req.schema,
        agents: req.agents,
        enabled: req.enabled,
        kind: req.kind,
        exec: req.exec,
        deferred: req.deferred,
        calls: 0,
    };
    srv.db().create_custom_tool(&tool).await?;
    created_json(json!({ "key": tool.key, "ok": true }))
}

pub async fn test_custom_tool(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let mut req = parse_test_tool_req(&body)?;

    if req.kind == "shell" {
        return ok_json(json!({
            "output": "shell-kind tools are bash environment declarations with no executable content",
            "is_error": false,
            "ok": true,
            "input": body,
        }));
    }

    let mut stored_kind = String::new();
    let mut stored_exec = None;
    if !req.key.is_empty() {
        if let Some(t) = srv.db().get_tool(&req.key).await? {
            if !t.system {
                stored_kind = t.kind;
                stored_exec = Some(t.exec);
            }
        }
    }
    req.exec = unmask_tool_exec(&stored_kind, stored_exec.as_ref(), &req.kind, &req.exec)
        .map_err(ApiError::bad_request)?;

    let tc = ApexToolContext {
        working_dir: srv.data_dir.to_string_lossy().into_owned(),
        ..Default::default()
    };

    let res = match req.kind.as_str() {
        "command" => run_command_tool(&req.exec, &req.params, Some(&tc), None).await,
        "script" => {
            let interp = python_interpreter(&srv).await;
            run_script_tool(&srv, &interp, &req.key, &req.exec, &req.params, Some(&tc), None).await
        }
        "http" => run_http_tool(&srv, &req.exec, &req.params, Some(&tc), None).await,
        other => return Err(ApiError::bad_request(format!("unknown tool kind: {other}"))),
    };

    let output = res.flatten();
    ok_json(json!({
        "output": output,
        "is_error": res.is_error,
        "ok": !res.is_error,
        "input": body,
    }))
}

pub async fn update_custom_tool(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
    Json(mut req): Json<CustomToolReq>,
) -> ApiResult<Json<Value>> {
    let existing = srv
        .db()
        .get_tool(&key)
        .await?
        .filter(|t| !t.system)
        .ok_or_else(|| ApiError::bad_request("only custom tools can be edited"))?;

    if !is_valid_tool_kind(&req.kind) {
        return Err(ApiError::bad_request(
            "kind must be command / script / http / shell",
        ));
    }
    if req.kind == "http" && !has_schema_props(&req.schema) {
        return Err(ApiError::bad_request(
            "http tools must provide a parameter JSON Schema (cannot be left empty)",
        ));
    }
    req.exec = unmask_tool_exec(&existing.kind, Some(&existing.exec), &req.kind, &req.exec)
        .map_err(ApiError::bad_request)?;

    let tool = Tool {
        key: key.clone(),
        system: false,
        description: req.description,
        schema: req.schema,
        agents: req.agents,
        enabled: req.enabled,
        kind: req.kind,
        exec: req.exec,
        deferred: req.deferred,
        calls: 0,
    };
    srv.db().update_custom_tool(&tool).await?;
    ok_json(json!({ "ok": true, "key": key }))
}

pub async fn delete_custom_tool(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    srv.db().delete_custom_tool(&key).await?;
    ok_json(json!({ "deleted": key }))
}

pub fn format_python_detect_response(detected_path: &str, version: Option<&str>) -> Value {
    let interpreter = detected_path.trim();
    match version {
        Some(ver) if !interpreter.is_empty() => json!({
            "available": true,
            "python": interpreter,
            "python_interpreter": interpreter,
            "version": ver.trim(),
        }),
        _ => json!({
            "available": false,
            "python": "",
            "python_interpreter": "",
            "version": "",
        }),
    }
}

pub async fn detect_python(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let detected = customtool::detect_python();
    let candidate = if detected.is_empty() {
        "python3".to_string()
    } else {
        detected
    };
    let out = tokio::process::Command::new(&candidate)
        .arg("--version")
        .output()
        .await;
    match out {
        Ok(o) if o.status.success() => {
            let stdout = String::from_utf8_lossy(&o.stdout).trim().to_string();
            let ver = if stdout.is_empty() {
                String::from_utf8_lossy(&o.stderr).trim().to_string()
            } else {
                stdout
            };
            ok_json(format_python_detect_response(&candidate, Some(&ver)))
        }
        _ => ok_json(format_python_detect_response("", None)),
    }
}

pub async fn reset_tool(
    State(_srv): State<Arc<Server>>,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true, "key": key }))
}

// ---------------------------------------------------------------------------
// MCP
// ---------------------------------------------------------------------------

/// Serializes an `MCPServer` with all config fields explicitly present so the
/// frontend always receives `id`, `name`, `transport`, `command`, `args`,
/// `env`, `url`, `timeout_seconds`, `enabled`, `insecure`, and `tools`.
pub fn mcp_server_to_json(m: &MCPServer) -> Value {
    let args = if m.args.is_array() {
        m.args.clone()
    } else {
        json!([])
    };
    let env = if m.env.is_object() {
        m.env.clone()
    } else {
        json!({})
    };
    let mut obj = Map::new();
    obj.insert("id".into(), json!(m.id));
    obj.insert("name".into(), json!(m.name));
    obj.insert("transport".into(), json!(m.transport));
    obj.insert("command".into(), json!(m.command));
    obj.insert("args".into(), args);
    obj.insert("env".into(), env);
    obj.insert("url".into(), json!(m.url));
    obj.insert("timeout_seconds".into(), json!(m.timeout_seconds));
    obj.insert("enabled".into(), json!(m.enabled));
    obj.insert("insecure".into(), json!(m.insecure));
    obj.insert("tools".into(), json!(m.tools));
    if let Some(ts) = m.last_connect_at {
        obj.insert("last_connect_at".into(), json!(ts));
    }
    if let Some(ok) = m.last_connect_ok {
        obj.insert("last_connect_ok".into(), json!(ok));
    }
    if let Some(ref err) = m.last_connect_err {
        obj.insert("last_connect_err".into(), json!(err));
    }
    Value::Object(obj)
}

fn parse_optional_i64(val: &Value) -> Option<i64> {
    match val {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Parses `POST /api/mcp` payloads for both create (`id == 0`) and update
/// (`id > 0`), preserving existing config fields when omitted.
pub fn parse_mcp_server_body(body: &Value, existing: Option<&MCPServer>) -> ApiResult<MCPServer> {
    let Some(obj) = body.as_object() else {
        return Err(ApiError::bad_request("request body must be a JSON object"));
    };

    let id = obj
        .get("id")
        .and_then(parse_optional_i64)
        .unwrap_or_else(|| existing.map(|m| m.id).unwrap_or(0));

    let name = match obj.get("name").and_then(|v| v.as_str()) {
        Some(s) => s.trim().to_string(),
        None => existing
            .map(|m| m.name.clone())
            .unwrap_or_default(),
    };
    if name.is_empty() {
        return Err(ApiError::bad_request("name is required"));
    }

    let transport = match obj.get("transport").and_then(|v| v.as_str()) {
        Some(s) if !s.trim().is_empty() => s.trim().to_ascii_lowercase(),
        _ => existing
            .map(|m| m.transport.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "stdio".to_string()),
    };
    if !matches!(transport.as_str(), "stdio" | "http" | "sse") {
        return Err(ApiError::bad_request(format!(
            "unsupported MCP transport: {transport}"
        )));
    }

    let command = match obj.get("command") {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Null) => String::new(),
        None => existing.map(|m| m.command.clone()).unwrap_or_default(),
        Some(_) => return Err(ApiError::bad_request("command must be a string")),
    };

    let args = match obj.get("args") {
        Some(Value::Array(arr)) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(ApiError::bad_request("args must be an array of strings"));
                };
                out.push(Value::String(s.to_string()));
            }
            Value::Array(out)
        }
        Some(Value::Null) => json!([]),
        None => existing
            .map(|m| {
                if m.args.is_array() {
                    m.args.clone()
                } else {
                    json!([])
                }
            })
            .unwrap_or_else(|| json!([])),
        Some(_) => return Err(ApiError::bad_request("args must be an array of strings")),
    };

    let env = match obj.get("env") {
        Some(Value::Object(map)) => {
            let mut clean = Map::new();
            for (k, v) in map {
                let val_str = match v {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(b) => b.to_string(),
                    Value::Null => String::new(),
                    _ => {
                        return Err(ApiError::bad_request(
                            "env values must be strings",
                        ))
                    }
                };
                clean.insert(k.clone(), Value::String(val_str));
            }
            Value::Object(clean)
        }
        Some(Value::Null) => json!({}),
        None => existing
            .map(|m| {
                if m.env.is_object() {
                    m.env.clone()
                } else {
                    json!({})
                }
            })
            .unwrap_or_else(|| json!({})),
        Some(_) => return Err(ApiError::bad_request("env must be a JSON object")),
    };

    let url = match obj.get("url") {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Null) => String::new(),
        None => existing.map(|m| m.url.clone()).unwrap_or_default(),
        Some(_) => return Err(ApiError::bad_request("url must be a string")),
    };

    let timeout_seconds = match obj.get("timeout_seconds") {
        Some(v) if !v.is_null() => {
            let n = parse_optional_i64(v)
                .ok_or_else(|| ApiError::bad_request("timeout_seconds must be an integer"))?;
            i32::try_from(n.clamp(0, 3600)).unwrap_or(120)
        }
        _ => existing
            .map(|m| m.timeout_seconds)
            .filter(|&t| t > 0)
            .unwrap_or(120),
    };

    let enabled = match obj.get("enabled") {
        Some(Value::Bool(b)) => *b,
        Some(Value::Null) | None => existing.map(|m| m.enabled).unwrap_or(true),
        Some(_) => return Err(ApiError::bad_request("enabled must be a boolean")),
    };

    let insecure = match obj.get("insecure") {
        Some(Value::Bool(b)) => *b,
        Some(Value::Null) | None => existing.map(|m| m.insecure).unwrap_or(false),
        Some(_) => return Err(ApiError::bad_request("insecure must be a boolean")),
    };

    Ok(MCPServer {
        id,
        name,
        transport,
        command,
        args,
        env,
        url,
        enabled,
        insecure,
        timeout_seconds,
        last_connect_at: existing.and_then(|m| m.last_connect_at),
        last_connect_ok: existing.and_then(|m| m.last_connect_ok),
        last_connect_err: existing.and_then(|m| m.last_connect_err.clone()),
        tools: existing.map(|m| m.tools.clone()).unwrap_or_default(),
    })
}

pub async fn list_mcp(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let servers: Vec<Value> = srv
        .db()
        .list_mcp()
        .await?
        .iter()
        .map(mcp_server_to_json)
        .collect();
    ok_json(json!({ "servers": servers }))
}

pub async fn save_mcp(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let req_id = body.get("id").and_then(parse_optional_i64).unwrap_or(0);
    let existing = if req_id > 0 {
        srv.db()
            .list_mcp()
            .await?
            .into_iter()
            .find(|m| m.id == req_id)
    } else {
        None
    };
    let mut server = parse_mcp_server_body(&body, existing.as_ref())?;
    let id = srv.db().save_mcp(&server).await?;
    server.id = id;

    let all_servers: Vec<Value> = srv
        .db()
        .list_mcp()
        .await?
        .iter()
        .map(mcp_server_to_json)
        .collect();
    let mut out = mcp_server_to_json(&server);
    if let Some(map) = out.as_object_mut() {
        map.insert("servers".into(), Value::Array(all_servers));
    }
    ok_json(out)
}

pub async fn delete_mcp(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    srv.db().delete_mcp(id).await?;
    ok_json(json!({ "deleted": id }))
}

pub async fn mcp_tools(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let tools = srv.db().mcp_tools_detailed(id).await?;
    ok_json(json!({ "tools": tools }))
}

pub async fn refresh_mcp(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let m = srv
        .db()
        .list_mcp()
        .await?
        .into_iter()
        .find(|s| s.id == id)
        .ok_or_else(|| ApiError::not_found("MCP server not found"))?;

    if sandbox_blocks_stdio_mcp(Some(srv.as_ref()), &m) {
        let msg = "stdio MCP servers cannot be probed on the host when sandbox_mode=required; tools are discovered per-task inside the sandbox".to_string();
        let _ = srv.db().update_mcp_health(m.id, false, &msg).await;
        return Err(ApiError::bad_request(msg));
    }

    let sandbox_client: Option<Arc<dyn TaskMcpTransport>> = srv
        .sandbox_client
        .as_ref()
        .map(|c| Arc::clone(c) as Arc<dyn TaskMcpTransport>);
    let sandbox_required = srv.sandbox_mode == MODE_REQUIRED;

    let transport = match connect_live_mcp_transport(
        &m,
        &srv.exec_priv,
        sandbox_client,
        sandbox_required,
        None,
    ) {
        Ok(t) => t,
        Err(err) => {
            let _ = srv.db().update_mcp_health(m.id, false, &err).await;
            return Err(ApiError::bad_request(err));
        }
    };

    let timeout = if m.timeout_seconds > 0 {
        Duration::from_secs(m.timeout_seconds as u64)
    } else {
        DEFAULT_MCP_TIMEOUT
    };

    let discovered = discover_mcp_core_tools(
        Arc::clone(&transport),
        timeout,
        DEFAULT_MAX_OUTPUT_CHARS,
    )
    .await;
    let _ = transport.close().await;

    let core_tools = match discovered {
        Ok(ts) => ts,
        Err(err) => {
            let _ = srv.db().update_mcp_health(m.id, false, &err).await;
            return Err(ApiError::service_unavailable(err));
        }
    };

    let tools: Vec<MCPTool> = core_tools
        .iter()
        .map(|t| MCPTool {
            name: t.name().to_string(),
            description: t.description().to_string(),
        })
        .collect();

    let _ = srv.db().update_mcp_health(m.id, true, "").await;
    srv.db().save_mcp_tools(m.id, &tools).await?;

    ok_json(json!({
        "ok": true,
        "id": id,
        "tools": tools,
    }))
}

// ---------------------------------------------------------------------------
// Skills
// ---------------------------------------------------------------------------

pub fn validate_skill_name(name: &str) -> ApiResult<()> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return Err(ApiError::bad_request("invalid skill name"));
    }
    Ok(())
}

/// Validates and confines a relative skill file path under `skill_root/<name>/`.
/// Rejects path traversal (`..`), absolute paths, NUL bytes, backslashes, and
/// symlink escapes outside the canonical skill directory.
pub fn resolve_confined_skill_path(
    skill_root: &std::path::Path,
    name: &str,
    file: &str,
    must_exist: bool,
) -> ApiResult<PathBuf> {
    validate_skill_name(name)?;
    if file.is_empty() || file.contains('\0') || file.contains('\\') || file.starts_with('/') {
        return Err(ApiError::bad_request("invalid skill file path"));
    }

    let mut rel = PathBuf::new();
    for comp in std::path::Path::new(file).components() {
        match comp {
            Component::Normal(seg) => rel.push(seg),
            Component::CurDir => {}
            _ => return Err(ApiError::bad_request("invalid skill file path")),
        }
    }
    if rel.as_os_str().is_empty() {
        return Err(ApiError::bad_request("invalid skill file path"));
    }

    let root_canon = std::fs::canonicalize(skill_root)
        .map_err(|_| ApiError::not_found("skill root not found"))?;
    let skill_dir = root_canon.join(name);

    // If the skill directory exists, ensure it does not escape skill_root via symlink.
    let skill_dir_canon = if skill_dir.exists() {
        let c = std::fs::canonicalize(&skill_dir)
            .map_err(|_| ApiError::bad_request("invalid path"))?;
        if !c.starts_with(&root_canon) || c == root_canon {
            return Err(ApiError::bad_request("invalid path"));
        }
        c
    } else if must_exist {
        return Err(ApiError::not_found("file not found"));
    } else {
        skill_dir
    };

    let candidate = skill_dir_canon.join(&rel);
    if must_exist {
        if !candidate.exists() {
            return Err(ApiError::not_found("file not found"));
        }
        let real = std::fs::canonicalize(&candidate)
            .map_err(|_| ApiError::bad_request("invalid path"))?;
        if !real.starts_with(&skill_dir_canon) || real == skill_dir_canon {
            return Err(ApiError::bad_request("invalid path"));
        }
        if real.is_dir() {
            return Err(ApiError::bad_request("path is a directory"));
        }
        return Ok(real);
    }

    // For write/create/delete, verify every existing ancestor stays confined
    // within skill_dir_canon and reject symlink targets that escape.
    let mut cur = skill_dir_canon.clone();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    let target = std::fs::canonicalize(&cur)
                        .map_err(|_| ApiError::bad_request("invalid path"))?;
                    if !target.starts_with(&skill_dir_canon) {
                        return Err(ApiError::bad_request("invalid path"));
                    }
                }
            }
        }
    }
    Ok(candidate)
}

fn resolve_confined_skill_dir(skill_root: &std::path::Path, name: &str) -> ApiResult<PathBuf> {
    validate_skill_name(name)?;
    let root_canon = std::fs::canonicalize(skill_root)
        .map_err(|_| ApiError::not_found("skill root not found"))?;
    let skill_dir = root_canon.join(name);
    if !skill_dir.exists() {
        return Err(ApiError::not_found("skill not found"));
    }
    let canon = std::fs::canonicalize(&skill_dir)
        .map_err(|_| ApiError::bad_request("invalid path"))?;
    if !canon.starts_with(&root_canon) || canon == root_canon || !canon.is_dir() {
        return Err(ApiError::bad_request("invalid path"));
    }
    Ok(canon)
}

fn skill_file_path(srv: &Server, name: &str, file: &str, must_exist: bool) -> ApiResult<PathBuf> {
    resolve_confined_skill_path(&srv.skill_dir, name, file, must_exist)
}

/// Recursively collects all confined regular files under `skill_dir` as
/// forward-slash relative paths, skipping hidden files and escaping symlinks.
pub fn collect_confined_skill_files(skill_dir: &std::path::Path) -> Vec<String> {
    let Ok(root_canon) = std::fs::canonicalize(skill_dir) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut stack = vec![(root_canon.clone(), String::new())];
    while let Some((dir, prefix)) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name.starts_with('.') {
                continue;
            }
            let rel = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let Ok(canon) = std::fs::canonicalize(ent.path()) else {
                continue;
            };
            if !canon.starts_with(&root_canon) {
                continue;
            }
            if canon.is_dir() {
                stack.push((canon, rel));
            } else if canon.is_file() {
                out.push(rel);
            }
        }
    }
    out.sort();
    out
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SkillItem {
    pub name: String,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compatibility: Option<String>,
    pub mcps: Vec<String>,
    pub files: Vec<String>,
    pub calls: i64,
    pub tasks: i64,
    pub usage_agents: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_used: Option<String>,
}

/// Scans `skill_root` safely and merges DB usage stats into rich `SkillItem`s.
pub fn collect_skill_items(
    skill_root: &std::path::Path,
    stats: &[SkillStat],
) -> Vec<SkillItem> {
    let stats_by_name: HashMap<&str, &SkillStat> =
        stats.iter().map(|s| (s.skill.as_str(), s)).collect();

    if !skill_root.exists() {
        return Vec::new();
    }
    let Ok(root_canon) = std::fs::canonicalize(skill_root) else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(&root_canon) else {
        return Vec::new();
    };

    let mut items = Vec::new();
    for entry in entries.flatten() {
        let dir_name = entry.file_name().to_string_lossy().to_string();
        if dir_name.starts_with('.') || validate_skill_name(&dir_name).is_err() {
            continue;
        }
        let Ok(skill_canon) = std::fs::canonicalize(entry.path()) else {
            continue;
        };
        if !skill_canon.starts_with(&root_canon)
            || skill_canon == root_canon
            || !skill_canon.is_dir()
        {
            continue;
        }

        let files = collect_confined_skill_files(&skill_canon);
        let skill_md = skill_canon.join("SKILL.md");
        let (description, license, compatibility, mcps) = if let Ok(md_canon) =
            std::fs::canonicalize(&skill_md)
        {
            if md_canon.starts_with(&skill_canon) && md_canon.is_file() {
                if let Ok(raw) = std::fs::read_to_string(&md_canon) {
                    let (meta, _body) = parse_skill_markdown(&dir_name, &raw);
                    let license = meta
                        .extra
                        .get("license")
                        .cloned()
                        .filter(|s| !s.is_empty());
                    let compatibility = meta
                        .extra
                        .get("compatibility")
                        .cloned()
                        .filter(|s| !s.is_empty());
                    (meta.description, license, compatibility, meta.mcps)
                } else {
                    (String::new(), None, None, Vec::new())
                }
            } else {
                (String::new(), None, None, Vec::new())
            }
        } else {
            (String::new(), None, None, Vec::new())
        };

        let stat = stats_by_name.get(dir_name.as_str()).copied();
        items.push(SkillItem {
            name: dir_name,
            description,
            license,
            compatibility,
            mcps,
            files,
            calls: stat.map(|s| s.calls).unwrap_or(0),
            tasks: stat.map(|s| s.tasks).unwrap_or(0),
            usage_agents: stat.map(|s| s.agents.clone()).unwrap_or_default(),
            last_used: stat.and_then(|s| s.last_used.map(|ts| ts.to_rfc3339())),
        });
    }
    items.sort_by(|a, b| a.name.cmp(&b.name));
    items
}

pub async fn list_skills(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let stats = srv.db().skill_stats().await.unwrap_or_default();
    let skills = collect_skill_items(&srv.skill_dir, &stats);
    ok_json(json!({ "skills": skills }))
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct CreateSkillBody {
    pub name: String,
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub compatibility: Option<String>,
    #[serde(default)]
    pub mcps: Option<Vec<String>>,
    #[serde(default)]
    pub instructions: Option<String>,
}

fn yaml_scalar(v: &str) -> String {
    let trimmed = v.trim();
    if trimmed.is_empty() {
        return "\"\"".to_string();
    }
    let needs_quotes = trimmed.contains(':')
        || trimmed.contains('#')
        || trimmed.contains('\n')
        || trimmed.contains('\r')
        || trimmed.contains('"')
        || trimmed.contains('\'')
        || trimmed.starts_with('[')
        || trimmed.starts_with('{')
        || trimmed.starts_with('-')
        || trimmed.starts_with('!')
        || trimmed.starts_with('&')
        || trimmed.starts_with('*')
        || trimmed.starts_with('?');
    if needs_quotes {
        let escaped = trimmed
            .replace('\\', "\\\\")
            .replace('"', "\\\"")
            .replace('\n', "\\n")
            .replace('\r', "\\r");
        format!("\"{escaped}\"")
    } else {
        trimmed.to_string()
    }
}

/// Renders a valid `SKILL.md` document with YAML frontmatter from structured fields.
pub fn render_skill_markdown_fields(
    name: &str,
    description: &str,
    license: Option<&str>,
    compatibility: Option<&str>,
    mcps: &[String],
    extra: &BTreeMap<String, String>,
    instructions: &str,
) -> String {
    let mut out = String::new();
    out.push_str("---\n");
    out.push_str(&format!("name: {}\n", yaml_scalar(name)));
    out.push_str(&format!("description: {}\n", yaml_scalar(description)));
    if let Some(lic) = license.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str(&format!("license: {}\n", yaml_scalar(lic)));
    }
    if let Some(comp) = compatibility.map(str::trim).filter(|s| !s.is_empty()) {
        out.push_str(&format!("compatibility: {}\n", yaml_scalar(comp)));
    }
    let clean_mcps: Vec<&str> = mcps
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if !clean_mcps.is_empty() {
        out.push_str("mcps:\n");
        for m in clean_mcps {
            out.push_str(&format!("  - {}\n", yaml_scalar(m)));
        }
    }
    for (k, v) in extra {
        if matches!(k.as_str(), "name" | "description" | "license" | "compatibility" | "mcps") {
            continue;
        }
        if !v.trim().is_empty() {
            out.push_str(&format!("{k}: {}\n", yaml_scalar(v)));
        }
    }
    out.push_str("---\n");
    let body = instructions.trim_start_matches('\n');
    if !body.is_empty() {
        out.push('\n');
        out.push_str(body);
        if !body.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

/// Builds the `SKILL.md` content for `POST /api/skills`, supporting both
/// `{ name, content }` and `{ name, description, license, compatibility, mcps, instructions }`.
pub fn build_create_skill_markdown(body: &CreateSkillBody) -> String {
    let has_structured = body.description.is_some()
        || body.license.is_some()
        || body.compatibility.is_some()
        || body.mcps.is_some()
        || body.instructions.is_some();

    if let Some(ref raw_content) = body.content {
        if !has_structured {
            return raw_content.clone();
        }
    }

    let description = body.description.as_deref().unwrap_or("");
    let instructions = body
        .instructions
        .as_deref()
        .or(body.content.as_deref())
        .unwrap_or("");
    let mcps = body.mcps.as_deref().unwrap_or(&[]);
    render_skill_markdown_fields(
        body.name.trim(),
        description,
        body.license.as_deref(),
        body.compatibility.as_deref(),
        mcps,
        &BTreeMap::new(),
        instructions,
    )
}

pub async fn create_skill(
    State(srv): State<Arc<Server>>,
    Json(mut body): Json<CreateSkillBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    body.name = body.name.trim().to_string();
    validate_skill_name(&body.name)?;
    tokio::fs::create_dir_all(&srv.skill_dir)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let skill_md_path = resolve_confined_skill_path(&srv.skill_dir, &body.name, "SKILL.md", false)?;
    if let Some(parent) = skill_md_path.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    let rendered = build_create_skill_markdown(&body);
    tokio::fs::write(&skill_md_path, rendered.as_bytes())
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    created_json(json!({ "name": body.name, "ok": true }))
}

fn normalize_zip_rel_path(raw: &str) -> ApiResult<String> {
    if raw.is_empty() || raw.contains('\0') || raw.contains('\\') || raw.starts_with('/') {
        return Err(ApiError::bad_request(format!(
            "archive contains invalid path: {raw}"
        )));
    }
    let mut parts = Vec::new();
    for comp in std::path::Path::new(raw).components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::CurDir => {}
            _ => {
                return Err(ApiError::bad_request(format!(
                    "archive contains unsafe path: {raw}"
                )))
            }
        }
    }
    if parts.is_empty() {
        return Err(ApiError::bad_request("archive contains empty entry path"));
    }
    Ok(parts.join("/"))
}

/// Safely validates and extracts a zipped skill archive into `skill_root/<name>/`
/// using [`crate::skill_zip::open_skill_zip`], enforcing strict path confinement,
/// zip-bomb size limits, `SKILL.md` presence, and overwrite semantics.
pub fn unpack_skill_zip(
    skill_root: &std::path::Path,
    zip_bytes: &[u8],
    fallback_filename: Option<&str>,
    overwrite: bool,
) -> ApiResult<(String, Vec<String>)> {
    if zip_bytes.is_empty() {
        return Err(ApiError::bad_request("uploaded archive is empty"));
    }

    let (mut archive, entries) = open_skill_zip(zip_bytes).map_err(ApiError::bad_request)?;
    if entries.is_empty() {
        return Err(ApiError::bad_request("archive contains no files"));
    }
    if entries.len() > MAX_SKILL_ZIP_FILES {
        return Err(ApiError::bad_request(format!(
            "archive contains too many files (max {MAX_SKILL_ZIP_FILES})"
        )));
    }

    // Validate all entry paths up front.
    let mut normalized: Vec<(usize, String)> = Vec::with_capacity(entries.len());
    for ent in &entries {
        let clean = normalize_zip_rel_path(&ent.name)?;
        normalized.push((ent.index, clean));
    }

    // Determine whether entries are wrapped in a single top-level directory
    // containing `<top>/SKILL.md` or placed directly at archive root.
    let has_root_skill_md = normalized.iter().any(|(_, p)| p == "SKILL.md");
    let first_segments: std::collections::HashSet<&str> = normalized
        .iter()
        .filter_map(|(_, p)| p.split('/').next())
        .collect();
    let single_wrapper_dir = if !has_root_skill_md && first_segments.len() == 1 {
        let top = *first_segments.iter().next().unwrap();
        let prefix = format!("{top}/");
        if normalized.iter().all(|(_, p)| p.starts_with(&prefix))
            && normalized.iter().any(|(_, p)| p == &format!("{top}/SKILL.md"))
        {
            Some(top.to_string())
        } else {
            None
        }
    } else {
        None
    };

    if !has_root_skill_md && single_wrapper_dir.is_none() {
        return Err(ApiError::bad_request(
            "archive is missing SKILL.md at root or top-level skill directory",
        ));
    }

    // Read all file payloads into memory with strict size limits before touching disk.
    let mut total_bytes: u64 = 0;
    let mut staged: Vec<(String, Vec<u8>)> = Vec::with_capacity(normalized.len());
    let mut skill_md_bytes: Option<Vec<u8>> = None;

    for (idx, clean_path) in normalized {
        let rel_path = if let Some(ref top) = single_wrapper_dir {
            clean_path
                .strip_prefix(&format!("{top}/"))
                .unwrap_or(&clean_path)
                .to_string()
        } else {
            clean_path
        };
        if rel_path.is_empty() {
            continue;
        }
        // Re-validate stripped relative path.
        let rel_path = normalize_zip_rel_path(&rel_path)?;

        let f = archive
            .by_index(idx)
            .map_err(|e| ApiError::bad_request(format!("failed to decompress {rel_path}: {e}")))?;
        let mut buf = Vec::new();
        let limit = MAX_SKILL_ZIP_FILE_BYTES + 1;
        f.take(limit)
            .read_to_end(&mut buf)
            .map_err(|e| ApiError::bad_request(format!("failed to read {rel_path}: {e}")))?;
        if buf.len() as u64 > MAX_SKILL_ZIP_FILE_BYTES {
            return Err(ApiError::bad_request(format!(
                "file {rel_path} exceeds maximum size"
            )));
        }
        total_bytes = total_bytes.saturating_add(buf.len() as u64);
        if total_bytes > MAX_SKILL_ZIP_TOTAL_BYTES {
            return Err(ApiError::bad_request(
                "archive exceeds maximum unpacked size",
            ));
        }

        if rel_path == "SKILL.md" {
            skill_md_bytes = Some(buf.clone());
        }
        staged.push((rel_path, buf));
    }

    let skill_md_raw = skill_md_bytes
        .ok_or_else(|| ApiError::bad_request("archive is missing SKILL.md"))?;
    let skill_md_text = String::from_utf8_lossy(&skill_md_raw);
    let fallback_stem = fallback_filename
        .and_then(|f| f.rsplit(['/', '\\']).next())
        .map(|f| f.trim_end_matches(".zip").trim_end_matches(".ZIP"))
        .filter(|s| !s.is_empty());

    let dir_hint = single_wrapper_dir
        .as_deref()
        .or(fallback_stem)
        .unwrap_or("");
    let (parsed_meta, _) = parse_skill_markdown(dir_hint, &skill_md_text);
    let skill_name = if let Some(top) = single_wrapper_dir {
        top
    } else if !parsed_meta.name.trim().is_empty() {
        parsed_meta.name.trim().to_string()
    } else if let Some(stem) = fallback_stem {
        stem.to_string()
    } else {
        return Err(ApiError::bad_request(
            "could not determine skill name from archive or SKILL.md",
        ));
    };

    validate_skill_name(&skill_name)?;

    std::fs::create_dir_all(skill_root).map_err(|e| ApiError::internal(e.to_string()))?;
    let root_canon =
        std::fs::canonicalize(skill_root).map_err(|e| ApiError::internal(e.to_string()))?;
    let dest_dir = root_canon.join(&skill_name);
    if dest_dir.exists() {
        if !overwrite {
            return Err(ApiError::conflict(format!(
                "skill '{skill_name}' already exists"
            )));
        }
        let existing_canon = resolve_confined_skill_dir(skill_root, &skill_name)?;
        std::fs::remove_dir_all(&existing_canon).map_err(|e| ApiError::internal(e.to_string()))?;
    }

    std::fs::create_dir_all(&dest_dir).map_err(|e| ApiError::internal(e.to_string()))?;

    let mut written_files = Vec::with_capacity(staged.len());
    for (rel_path, bytes) in staged {
        let target = resolve_confined_skill_path(skill_root, &skill_name, &rel_path, false)?;
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent).map_err(|e| ApiError::internal(e.to_string()))?;
        }
        std::fs::write(&target, &bytes).map_err(|e| ApiError::internal(e.to_string()))?;
        written_files.push(rel_path);
    }
    written_files.sort();
    Ok((skill_name, written_files))
}

fn is_multipart_request(req: &Request) -> bool {
    req.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().starts_with("multipart/form-data"))
        .unwrap_or(false)
}

pub async fn handle_skill_upload(
    skill_root: &std::path::Path,
    overwrite: bool,
    req: Request,
) -> ApiResult<Value> {
    let (zip_bytes, fallback_name): (Vec<u8>, Option<String>) = if is_multipart_request(&req) {
        let mut multipart = Multipart::from_request(req, &())
            .await
            .map_err(|e| ApiError::bad_request(format!("invalid multipart body: {e}")))?;
        let mut found: Option<(Vec<u8>, Option<String>)> = None;
        while let Some(field) = multipart
            .next_field()
            .await
            .map_err(|e| ApiError::bad_request(format!("failed to read multipart field: {e}")))?
        {
            let name = field.name().unwrap_or("").to_string();
            let filename = field.file_name().map(str::to_string);
            if name == "file" || filename.is_some() {
                let bytes = field
                    .bytes()
                    .await
                    .map_err(|e| ApiError::bad_request(format!("failed to read upload: {e}")))?;
                found = Some((bytes.to_vec(), filename));
                break;
            }
        }
        found.ok_or_else(|| ApiError::bad_request("missing 'file' field in multipart upload"))?
    } else {
        let body = Bytes::from_request(req, &())
            .await
            .map_err(|e| ApiError::bad_request(format!("failed to read archive body: {e}")))?;
        (body.to_vec(), None)
    };

    let (name, file_list) =
        unpack_skill_zip(skill_root, &zip_bytes, fallback_name.as_deref(), overwrite)?;
    Ok(json!({
        "name": name,
        "files": file_list.len(),
        "file_list": file_list,
        "ok": true,
    }))
}

pub async fn upload_skill(
    State(srv): State<Arc<Server>>,
    Query(q): Query<SkillUploadQuery>,
    req: Request,
) -> ApiResult<Json<Value>> {
    let out = handle_skill_upload(&srv.skill_dir, q.overwrite.unwrap_or(false), req).await?;
    ok_json(out)
}

pub async fn delete_skill(
    State(srv): State<Arc<Server>>,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let dir = resolve_confined_skill_dir(&srv.skill_dir, &name)?;
    tokio::fs::remove_dir_all(&dir)
        .await
        .map_err(|e| ApiError::not_found(e.to_string()))?;
    let _ = srv.db().delete_skill_visibility(&name).await;
    ok_json(json!({ "deleted": name }))
}

pub async fn missing_skills(
    State(srv): State<Arc<Server>>,
    Query(q): Query<AgentsQuery>,
) -> ApiResult<Json<Value>> {
    let limit = q.limit.unwrap_or(20).clamp(1, 200) as usize;
    let missing = srv.db().missing_skill_stats(limit).await?;
    ok_json(json!({ "missing": missing }))
}

pub async fn skill_usage(
    State(srv): State<Arc<Server>>,
    Path(name): Path<String>,
    Query(q): Query<AgentsQuery>,
) -> ApiResult<Json<Value>> {
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let calls = srv.db().recent_skill_calls(&name, limit).await?;
    ok_json(json!({ "calls": calls }))
}

/// Applies metadata updates (`description`, `license`, `compatibility`, `mcps`)
/// to an existing `SKILL.md` string while preserving the markdown body and any
/// unrelated YAML frontmatter keys.
pub fn apply_skill_meta_update(dir_name: &str, existing_raw: &str, body: &Value) -> ApiResult<String> {
    let Some(obj) = body.as_object() else {
        return Err(ApiError::bad_request("request body must be a JSON object"));
    };
    let (mut meta, md_body) = parse_skill_markdown(dir_name, existing_raw);

    if let Some(desc) = obj.get("description") {
        meta.description = desc
            .as_str()
            .ok_or_else(|| ApiError::bad_request("description must be a string"))?
            .to_string();
    }
    if let Some(lic) = obj.get("license") {
        if lic.is_null() {
            meta.extra.remove("license");
        } else {
            let s = lic
                .as_str()
                .ok_or_else(|| ApiError::bad_request("license must be a string"))?;
            if s.trim().is_empty() {
                meta.extra.remove("license");
            } else {
                meta.extra.insert("license".to_string(), s.to_string());
            }
        }
    }
    if let Some(comp) = obj.get("compatibility") {
        if comp.is_null() {
            meta.extra.remove("compatibility");
        } else {
            let s = comp
                .as_str()
                .ok_or_else(|| ApiError::bad_request("compatibility must be a string"))?;
            if s.trim().is_empty() {
                meta.extra.remove("compatibility");
            } else {
                meta.extra
                    .insert("compatibility".to_string(), s.to_string());
            }
        }
    }
    if let Some(mcps_val) = obj.get("mcps") {
        if mcps_val.is_null() {
            meta.mcps.clear();
        } else if let Some(arr) = mcps_val.as_array() {
            let mut next = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item
                    .as_str()
                    .ok_or_else(|| ApiError::bad_request("mcps must be an array of strings"))?;
                if !s.trim().is_empty() {
                    next.push(s.trim().to_string());
                }
            }
            meta.mcps = next;
        } else {
            return Err(ApiError::bad_request("mcps must be an array of strings"));
        }
    }

    let license = meta.extra.get("license").cloned();
    let compatibility = meta.extra.get("compatibility").cloned();
    Ok(render_skill_markdown_fields(
        &meta.name,
        &meta.description,
        license.as_deref(),
        compatibility.as_deref(),
        &meta.mcps,
        &meta.extra,
        &md_body,
    ))
}

pub async fn update_skill_meta(
    State(srv): State<Arc<Server>>,
    Path(name): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    validate_skill_name(&name)?;
    let skill_md = resolve_confined_skill_path(&srv.skill_dir, &name, "SKILL.md", false)?;
    let existing_raw = tokio::fs::read_to_string(&skill_md)
        .await
        .unwrap_or_default();
    let updated = apply_skill_meta_update(&name, &existing_raw, &body)?;
    if let Some(parent) = skill_md.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    tokio::fs::write(&skill_md, updated.as_bytes())
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let _ = srv
        .db()
        .set_setting(&format!("skill.{name}.meta"), &body.to_string())
        .await;
    ok_json(json!({ "ok": true, "name": name }))
}

#[derive(Deserialize)]
pub struct CreateDirBody {
    pub path: String,
}

pub async fn create_skill_dir(
    State(srv): State<Arc<Server>>,
    Path(name): Path<String>,
    Json(body): Json<CreateDirBody>,
) -> ApiResult<Json<Value>> {
    let target = skill_file_path(&srv, &name, &body.path, false)?;
    tokio::fs::create_dir_all(&target)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "ok": true, "dir": body.path }))
}

pub async fn list_skill_files(
    State(srv): State<Arc<Server>>,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let dir = resolve_confined_skill_dir(&srv.skill_dir, &name)?;
    let files = collect_confined_skill_files(&dir);
    ok_json(json!({ "files": files }))
}

pub async fn read_skill_file(
    State(srv): State<Arc<Server>>,
    Path((name, file)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let path = skill_file_path(&srv, &name, &file, true)?;
    let content = tokio::fs::read_to_string(&path)
        .await
        .map_err(|e| ApiError::not_found(e.to_string()))?;
    ok_json(json!({ "file": file, "content": content }))
}

#[derive(Deserialize)]
pub struct WriteSkillFileBody {
    pub content: String,
}

pub async fn write_skill_file(
    State(srv): State<Arc<Server>>,
    Path((name, file)): Path<(String, String)>,
    Json(body): Json<WriteSkillFileBody>,
) -> ApiResult<Json<Value>> {
    let path = skill_file_path(&srv, &name, &file, false)?;
    if let Some(p) = path.parent() {
        tokio::fs::create_dir_all(p)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    tokio::fs::write(&path, body.content.as_bytes())
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "ok": true, "file": file }))
}

pub async fn delete_skill_path(
    State(srv): State<Arc<Server>>,
    Path((name, file)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let path = skill_file_path(&srv, &name, &file, false)?;
    if path.is_dir() {
        tokio::fs::remove_dir_all(&path)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    } else {
        tokio::fs::remove_file(&path)
            .await
            .map_err(|e| ApiError::not_found(e.to_string()))?;
    }
    ok_json(json!({ "deleted": file }))
}

// ---------------------------------------------------------------------------
// Visibility
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VisibilityToggleReq {
    Resource {
        agent_ref: String,
        kind: String,
        resource_id: i64,
        visible: bool,
    },
    Skill {
        agent_ref: String,
        skill_name: String,
        visible: bool,
    },
}

fn value_to_nonempty_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Parses `/api/visibility/toggle` and `/api/visibility/skill/toggle` payloads,
/// accepting `resource_id` / `skill_name` alongside `id`, `agent_id` as integer
/// or string (numeric ID or agent key), and `visible` / `enabled` / `on`.
pub fn parse_visibility_toggle(
    body: &Value,
    default_kind: Option<&str>,
) -> ApiResult<VisibilityToggleReq> {
    let Some(obj) = body.as_object() else {
        return Err(ApiError::bad_request("request body must be a JSON object"));
    };

    let agent_ref = obj
        .get("agent_id")
        .or_else(|| obj.get("agent"))
        .or_else(|| obj.get("agent_key"))
        .and_then(value_to_nonempty_string)
        .ok_or_else(|| ApiError::bad_request("agent_id is required"))?;

    let visible = obj
        .get("visible")
        .or_else(|| obj.get("enabled"))
        .or_else(|| obj.get("on"))
        .and_then(|v| v.as_bool())
        .ok_or_else(|| ApiError::bad_request("visible boolean is required"))?;

    let explicit_kind = obj
        .get("kind")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let kind = explicit_kind
        .or(default_kind)
        .or_else(|| {
            if obj.contains_key("skill_name") {
                Some("skill")
            } else {
                None
            }
        })
        .ok_or_else(|| ApiError::bad_request("kind is required"))?;

    if kind == "skill" {
        let skill_name = obj
            .get("skill_name")
            .or_else(|| obj.get("resource_id"))
            .or_else(|| obj.get("id"))
            .or_else(|| obj.get("name"))
            .and_then(value_to_nonempty_string)
            .ok_or_else(|| ApiError::bad_request("skill_name is required"))?;
        return Ok(VisibilityToggleReq::Skill {
            agent_ref,
            skill_name,
            visible,
        });
    }

    let resource_id = obj
        .get("resource_id")
        .or_else(|| obj.get("id"))
        .and_then(parse_optional_i64)
        .ok_or_else(|| ApiError::bad_request("resource_id must be an integer"))?;

    Ok(VisibilityToggleReq::Resource {
        agent_ref,
        kind: kind.to_string(),
        resource_id,
        visible,
    })
}

pub fn format_visibility_agents(agent_ids: Vec<i64>) -> Value {
    let agents: Vec<String> = agent_ids.into_iter().map(|id| id.to_string()).collect();
    json!({ "agents": agents })
}

async fn resolve_agent_id(srv: &Server, agent_ref: &str) -> ApiResult<i64> {
    if let Ok(id) = agent_ref.trim().parse::<i64>() {
        return Ok(id);
    }
    let agent = srv
        .db()
        .get_agent_by_key(agent_ref.trim())
        .await?
        .ok_or_else(|| ApiError::not_found("agent not found"))?;
    Ok(agent.id)
}

pub async fn get_agent_visibility(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let agent = srv
        .db()
        .get_agent_by_key(&key)
        .await?
        .ok_or_else(|| ApiError::not_found("agent not found"))?;
    let mcp = srv.db().agent_visible(agent.id, "mcp").await?;
    let skill = srv.db().agent_skill_names(agent.id).await?;
    ok_json(json!({ "mcp": mcp, "skill": skill }))
}

pub async fn set_agent_visibility(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let agent = srv
        .db()
        .get_agent_by_key(&key)
        .await?
        .ok_or_else(|| ApiError::not_found("agent not found"))?;
    if let Some(mcp_arr) = body.get("mcp").and_then(|v| v.as_array()) {
        let ids: Vec<i64> = mcp_arr.iter().filter_map(parse_optional_i64).collect();
        srv.db()
            .set_agent_visibility_kind(agent.id, "mcp", &ids)
            .await?;
    }
    if let Some(skill_arr) = body.get("skill").and_then(|v| v.as_array()) {
        let names: Vec<String> = skill_arr
            .iter()
            .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
            .filter(|s| !s.is_empty())
            .collect();
        srv.db().set_agent_skill_visibility(agent.id, &names).await?;
    }
    let mcp = srv.db().agent_visible(agent.id, "mcp").await?;
    let skill = srv.db().agent_skill_names(agent.id).await?;
    ok_json(json!({ "ok": true, "mcp": mcp, "skill": skill }))
}

pub async fn resource_visibility(
    State(srv): State<Arc<Server>>,
    Path((kind, id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    if kind == "skill" {
        return skill_visibility(State(srv), Path(id)).await;
    }
    let resource_id = id
        .trim()
        .parse::<i64>()
        .map_err(|_| ApiError::bad_request("invalid resource id"))?;
    let ids = srv.db().resource_agents(&kind, resource_id).await?;
    ok_json(format_visibility_agents(ids))
}

async fn apply_visibility_toggle(
    srv: &Server,
    body: &Value,
    default_kind: Option<&str>,
) -> ApiResult<Json<Value>> {
    let req = parse_visibility_toggle(body, default_kind)?;
    let agents: Vec<String> = match req {
        VisibilityToggleReq::Skill {
            agent_ref,
            skill_name,
            visible,
        } => {
            let agent_id = resolve_agent_id(srv, &agent_ref).await?;
            srv.db()
                .toggle_skill_visibility(agent_id, &skill_name, visible)
                .await?;
            srv.db()
                .skill_agents(&skill_name)
                .await?
                .into_iter()
                .map(|id| id.to_string())
                .collect()
        }
        VisibilityToggleReq::Resource {
            agent_ref,
            kind,
            resource_id,
            visible,
        } => {
            let agent_id = resolve_agent_id(srv, &agent_ref).await?;
            srv.db()
                .toggle_visibility(agent_id, &kind, resource_id, visible)
                .await?;
            srv.db()
                .resource_agents(&kind, resource_id)
                .await?
                .into_iter()
                .map(|id| id.to_string())
                .collect()
        }
    };
    ok_json(json!({ "ok": true, "agents": agents }))
}

pub async fn toggle_visibility(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    apply_visibility_toggle(&srv, &body, None).await
}

pub async fn skill_visibility(
    State(srv): State<Arc<Server>>,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let ids = srv.db().skill_agents(&name).await?;
    ok_json(format_visibility_agents(ids))
}

pub async fn toggle_skill_visibility(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    apply_visibility_toggle(&srv, &body, Some("skill")).await
}

pub async fn list_commands(
    State(srv): State<Arc<Server>>,
    Query(q): Query<AgentsQuery>,
) -> ApiResult<Json<Value>> {
    let list = srv
        .db()
        .list_commands(
            q.task,
            q.q.as_deref().unwrap_or(""),
            q.limit.unwrap_or(100),
            0,
        )
        .await?;
    ok_json(list)
}

pub async fn tool_stats(
    State(srv): State<Arc<Server>>,
    Query(q): Query<AgentsQuery>,
) -> ApiResult<Json<Value>> {
    let stats = srv
        .db()
        .tool_stats(q.task, q.q.as_deref().unwrap_or(""))
        .await?;
    ok_json(stats)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::StatusCode;
    use std::io::Write;
    use zip::write::SimpleFileOptions;

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut buf = std::io::Cursor::new(Vec::new());
        {
            let mut zw = zip::ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated);
            for (name, data) in entries {
                zw.start_file(*name, opts).unwrap();
                zw.write_all(data).unwrap();
            }
            zw.finish().unwrap();
        }
        buf.into_inner()
    }

    #[test]
    fn skill_file_path_confinement_allows_nested_and_blocks_escapes() {
        let tmp = tempfile::tempdir().unwrap();
        let skills_root = tmp.path().join("skills");
        let skill_dir = skills_root.join("recon");
        let sub_dir = skill_dir.join("scripts");
        std::fs::create_dir_all(&sub_dir).unwrap();
        let script = sub_dir.join("run.sh");
        std::fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();

        let outside = tmp.path().join("secret.txt");
        std::fs::write(&outside, "top-secret").unwrap();

        // Valid nested file read resolves inside skill_dir.
        let ok =
            resolve_confined_skill_path(&skills_root, "recon", "scripts/run.sh", true).unwrap();
        assert_eq!(ok, std::fs::canonicalize(&script).unwrap());

        // Traversal via .. rejected.
        let err =
            resolve_confined_skill_path(&skills_root, "recon", "../secret.txt", true).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Absolute path rejected.
        let err =
            resolve_confined_skill_path(&skills_root, "recon", "/etc/passwd", true).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // NUL byte and backslash rejected.
        let err = resolve_confined_skill_path(&skills_root, "recon", "a\0b", true).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
        let err = resolve_confined_skill_path(&skills_root, "recon", "scripts\\run.sh", true)
            .unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Invalid skill name rejected.
        let err =
            resolve_confined_skill_path(&skills_root, "../etc", "passwd", true).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Directory cannot be read as file.
        let err = resolve_confined_skill_path(&skills_root, "recon", "scripts", true).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Missing file returns 404.
        let err =
            resolve_confined_skill_path(&skills_root, "recon", "missing.md", true).unwrap_err();
        assert_eq!(err.status, StatusCode::NOT_FOUND);

        // Symlink escaping skill dir is blocked.
        #[cfg(unix)]
        {
            let link = skill_dir.join("escape.txt");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            let err =
                resolve_confined_skill_path(&skills_root, "recon", "escape.txt", true).unwrap_err();
            assert_eq!(err.status, StatusCode::BAD_REQUEST);
        }
    }

    #[test]
    fn tool_update_patch_persists_schema_and_agents_and_preserves_omitted() {
        let existing = Tool {
            key: "Read".into(),
            system: true,
            description: "Original".into(),
            schema: json!({ "type": "object", "properties": { "path": { "type": "string" } } }),
            agents: vec!["worker".into(), "planner".into()],
            enabled: true,
            kind: String::new(),
            exec: json!({}),
            deferred: false,
            calls: 0,
        };

        // Full update persists schema & agents.
        let patch = parse_tool_update_patch(
            &json!({
                "description": "Updated",
                "schema": { "type": "object", "properties": { "file_path": { "type": "string" } } },
                "agents": ["worker"],
                "enabled": false
            }),
            Some(&existing),
        )
        .unwrap();
        assert_eq!(patch.description, "Updated");
        assert_eq!(patch.schema["properties"]["file_path"]["type"], "string");
        assert_eq!(patch.agents, json!(["worker"]));
        assert!(!patch.enabled);

        // Partial update preserves existing schema & agents instead of nulling them.
        let partial = parse_tool_update_patch(&json!({ "enabled": false }), Some(&existing))
            .unwrap();
        assert_eq!(partial.description, "Original");
        assert_eq!(partial.schema, existing.schema);
        assert_eq!(partial.agents, json!(["worker", "planner"]));
        assert!(!partial.enabled);

        // Response shape wraps `{ tools }` with calls and masked secrets.
        let mut custom = existing.clone();
        custom.key = "my_http".into();
        custom.system = false;
        custom.kind = "http".into();
        custom.exec = json!({ "url": "http://example.test", "headers": { "Authorization": "Bearer secret" } });
        let mut counts = HashMap::new();
        counts.insert("my_http".to_string(), 7);
        let resp = format_tools_response(vec![custom], &counts);
        assert_eq!(resp["tools"][0]["calls"], 7);
        assert_eq!(resp["tools"][0]["exec"]["headers_set"], true);
        assert_ne!(
            resp["tools"][0]["exec"]["headers"]["Authorization"],
            "Bearer secret"
        );
    }

    #[test]
    fn test_tool_and_python_detect_payloads_and_responses() {
        let req = parse_test_tool_req(&json!({
            "key": "echo_tool",
            "kind": "command",
            "exec": { "command": "echo {msg}" },
            "params": { "msg": "hi" }
        }))
        .unwrap();
        assert_eq!(req.key, "echo_tool");
        assert_eq!(req.kind, "command");
        assert_eq!(req.params.get("msg").and_then(Value::as_str), Some("hi"));

        assert_eq!(
            parse_test_tool_req(&json!({ "kind": "invalid" }))
                .unwrap_err()
                .status,
            StatusCode::BAD_REQUEST
        );

        let py = format_python_detect_response("/usr/bin/python3", Some("Python 3.12.1"));
        assert_eq!(py["available"], true);
        assert_eq!(py["python"], "/usr/bin/python3");
        assert_eq!(py["python_interpreter"], "/usr/bin/python3");
        assert_eq!(py["version"], "Python 3.12.1");

        let no_py = format_python_detect_response("", None);
        assert_eq!(no_py["available"], false);
        assert_eq!(no_py["python_interpreter"], "");
    }

    #[test]
    fn mcp_server_parsing_and_serialization_preserve_all_config_fields() {
        let created = parse_mcp_server_body(
            &json!({
                "name": "nuclei",
                "transport": "stdio",
                "command": "/usr/local/bin/nuclei-mcp",
                "args": ["--mode", "fast"],
                "env": { "API_KEY": "tok123" },
                "timeout_seconds": 90,
                "enabled": true
            }),
            None,
        )
        .unwrap();
        assert_eq!(created.id, 0);
        assert_eq!(created.name, "nuclei");
        assert_eq!(created.command, "/usr/local/bin/nuclei-mcp");
        assert_eq!(created.args, json!(["--mode", "fast"]));
        assert_eq!(created.env, json!({ "API_KEY": "tok123" }));
        assert_eq!(created.timeout_seconds, 90);

        let mut stored = created.clone();
        stored.id = 42;
        stored.tools = vec!["scan".into()];

        // Partial update (toggling enabled) preserves command/args/env/timeout_seconds.
        let updated = parse_mcp_server_body(
            &json!({ "id": 42, "enabled": false }),
            Some(&stored),
        )
        .unwrap();
        assert_eq!(updated.id, 42);
        assert_eq!(updated.name, "nuclei");
        assert_eq!(updated.command, "/usr/local/bin/nuclei-mcp");
        assert_eq!(updated.args, json!(["--mode", "fast"]));
        assert_eq!(updated.env, json!({ "API_KEY": "tok123" }));
        assert_eq!(updated.timeout_seconds, 90);
        assert!(!updated.enabled);

        let json_val = mcp_server_to_json(&updated);
        for key in [
            "id",
            "name",
            "transport",
            "command",
            "args",
            "env",
            "url",
            "timeout_seconds",
            "enabled",
            "tools",
        ] {
            assert!(json_val.get(key).is_some(), "missing key {key}");
        }
        assert_eq!(json_val["tools"], json!(["scan"]));
    }

    #[test]
    fn skill_create_meta_update_and_rich_listing_roundtrip() {
        let tmp = tempfile::tempdir().unwrap();
        let skills_root = tmp.path().join("skills");
        std::fs::create_dir_all(&skills_root).unwrap();

        // 1. Structured payload produces valid YAML frontmatter.
        let structured = CreateSkillBody {
            name: "sqli-audit".into(),
            content: None,
            description: Some("Detect SQL injection: parameterized checks".into()),
            license: Some("MIT".into()),
            compatibility: Some("apex >= 1.0".into()),
            mcps: Some(vec!["burp".into(), "sqlmap".into()]),
            instructions: Some("# Steps\n1. Inspect query builders.".into()),
        };
        let md = build_create_skill_markdown(&structured);
        let skill_dir = skills_root.join("sqli-audit");
        std::fs::create_dir_all(skill_dir.join("refs")).unwrap();
        std::fs::write(skill_dir.join("SKILL.md"), &md).unwrap();
        std::fs::write(skill_dir.join("refs/payloads.txt"), "' OR 1=1--").unwrap();

        // 2. Raw `{ name, content }` payload preserved verbatim.
        let raw_body = CreateSkillBody {
            name: "raw-skill".into(),
            content: Some("---\nname: raw-skill\ndescription: Raw desc\n---\nBody\n".into()),
            ..Default::default()
        };
        let raw_md = build_create_skill_markdown(&raw_body);
        assert_eq!(raw_md, raw_body.content.unwrap());
        std::fs::create_dir_all(skills_root.join("raw-skill")).unwrap();
        std::fs::write(skills_root.join("raw-skill/SKILL.md"), &raw_md).unwrap();

        // 3. Rich listing parses frontmatter, files, and merges usage stats.
        let stats = vec![SkillStat {
            skill: "sqli-audit".into(),
            calls: 5,
            tasks: 2,
            agents: vec!["worker".into()],
            last_used: None,
        }];
        let items = collect_skill_items(&skills_root, &stats);
        assert_eq!(items.len(), 2);
        let sqli = items.iter().find(|s| s.name == "sqli-audit").unwrap();
        assert_eq!(sqli.description, "Detect SQL injection: parameterized checks");
        assert_eq!(sqli.license.as_deref(), Some("MIT"));
        assert_eq!(sqli.compatibility.as_deref(), Some("apex >= 1.0"));
        assert_eq!(sqli.mcps, vec!["burp", "sqlmap"]);
        assert_eq!(sqli.files, vec!["SKILL.md", "refs/payloads.txt"]);
        assert_eq!(sqli.calls, 5);
        assert_eq!(sqli.tasks, 2);
        assert_eq!(sqli.usage_agents, vec!["worker"]);

        // 4. Meta update preserves markdown body & updates mcps/license.
        let updated = apply_skill_meta_update(
            "sqli-audit",
            &md,
            &json!({ "mcps": ["nuclei"], "license": "Apache-2.0" }),
        )
        .unwrap();
        let (parsed, body_text) = parse_skill_markdown("sqli-audit", &updated);
        assert_eq!(parsed.mcps, vec!["nuclei"]);
        assert_eq!(
            parsed.extra.get("license").map(String::as_str),
            Some("Apache-2.0")
        );
        assert!(body_text.contains("Inspect query builders."));
    }

    #[tokio::test]
    async fn skill_zip_upload_unpacks_confines_and_enforces_overwrite() {
        let tmp = tempfile::tempdir().unwrap();
        let skills_root = tmp.path().join("skills");

        let good_zip = make_zip(&[
            (
                "xss-check/SKILL.md",
                b"---\nname: xss-check\ndescription: Check XSS\n---\nTest reflected payloads.\n",
            ),
            ("xss-check/scripts/check.py", b"print('ok')\n"),
            ("__MACOSX/xss-check/._SKILL.md", b"junk"),
        ]);

        // Multipart upload unpacks safely and returns `{ name, files, ok: true }`.
        let boundary = "----ApexSkillZipBoundary";
        let mut body_bytes = Vec::new();
        body_bytes.extend_from_slice(
            format!(
                "--{boundary}\r\n\
                 Content-Disposition: form-data; name=\"file\"; filename=\"xss-check.zip\"\r\n\
                 Content-Type: application/zip\r\n\r\n"
            )
            .as_bytes(),
        );
        body_bytes.extend_from_slice(&good_zip);
        body_bytes.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let req = Request::builder()
            .method("POST")
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(body_bytes))
            .unwrap();
        let resp = handle_skill_upload(&skills_root, false, req).await.unwrap();
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["name"], "xss-check");
        assert_eq!(resp["files"], 2);
        assert!(skills_root.join("xss-check/SKILL.md").is_file());
        assert!(skills_root.join("xss-check/scripts/check.py").is_file());

        // Re-uploading without overwrite returns 409 Conflict with "already exists".
        let err = unpack_skill_zip(&skills_root, &good_zip, None, false).unwrap_err();
        assert_eq!(err.status, StatusCode::CONFLICT);
        assert!(err.message.contains("already exists"));

        // Re-uploading with overwrite=true succeeds.
        let (name, files) = unpack_skill_zip(&skills_root, &good_zip, None, true).unwrap();
        assert_eq!(name, "xss-check");
        assert_eq!(files.len(), 2);

        // Traversal entry rejected.
        let bad_zip = make_zip(&[
            ("evil/SKILL.md", b"---\nname: evil\n---\n"),
            ("evil/../../pwn.txt", b"nope"),
        ]);
        let err = unpack_skill_zip(&skills_root, &bad_zip, None, false).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        // Missing SKILL.md rejected.
        let no_md_zip = make_zip(&[("orphan/readme.txt", b"hi")]);
        let err = unpack_skill_zip(&skills_root, &no_md_zip, None, false).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);
    }

    #[test]
    fn visibility_toggle_parsing_supports_resource_id_skill_name_and_id() {
        // MCP toggle using `resource_id`.
        let r1 = parse_visibility_toggle(
            &json!({ "agent_id": "3", "kind": "mcp", "resource_id": 12, "visible": true }),
            None,
        )
        .unwrap();
        assert_eq!(
            r1,
            VisibilityToggleReq::Resource {
                agent_ref: "3".into(),
                kind: "mcp".into(),
                resource_id: 12,
                visible: true,
            }
        );

        // Legacy MCP toggle using `id` and `enabled`.
        let r2 = parse_visibility_toggle(
            &json!({ "agent_id": "worker", "kind": "mcp", "id": "12", "enabled": false }),
            None,
        )
        .unwrap();
        assert_eq!(
            r2,
            VisibilityToggleReq::Resource {
                agent_ref: "worker".into(),
                kind: "mcp".into(),
                resource_id: 12,
                visible: false,
            }
        );

        // Skill toggle using `skill_name` on `/api/visibility/skill/toggle`.
        let s1 = parse_visibility_toggle(
            &json!({ "agent_id": "2", "skill_name": "sqli-audit", "visible": true }),
            Some("skill"),
        )
        .unwrap();
        assert_eq!(
            s1,
            VisibilityToggleReq::Skill {
                agent_ref: "2".into(),
                skill_name: "sqli-audit".into(),
                visible: true,
            }
        );

        // Skill toggle falling back to `id`.
        let s2 = parse_visibility_toggle(
            &json!({ "agent_id": 2, "id": "sqli-audit", "visible": false }),
            Some("skill"),
        )
        .unwrap();
        assert_eq!(
            s2,
            VisibilityToggleReq::Skill {
                agent_ref: "2".into(),
                skill_name: "sqli-audit".into(),
                visible: false,
            }
        );

        // Response shape returns `{ agents: string[] }`.
        let formatted = format_visibility_agents(vec![1, 4, 9]);
        assert_eq!(formatted, json!({ "agents": ["1", "4", "9"] }));
    }

    #[test]
    fn format_agent_detail_includes_nested_agent_and_backward_compat_fields() {
        use apex_db::config::{Agent, LLMProfile, PromptVar, PromptVersion};
        use chrono::Utc;

        let worker = Agent {
            id: 7,
            key: "worker".into(),
            name: "Worker Agent".into(),
            description: "Executes exploration intents".into(),
            role: "worker".into(),
            builtin: true,
            enabled: true,
            llm_profile_id: Some(3),
            max_turns: 40,
            run_seconds: 900,
            web_search: true,
            interactive_shell: false,
            wrapup_prompt: "Custom wrapup".into(),
            wrapup_max_turns: 2,
            task_timeout_wrapup_prompt: "Custom timeout wrapup".into(),
            task_timeout_wrapup_max_turns: 1,
            trigger_run_mode: "serial".into(),
            trigger_merge_mode: "all".into(),
            trigger_max_parallel: 5,
        };
        let vars = vec![PromptVar {
            name: "Goal".into(),
            description: "Current task objective".into(),
            example: "Audit login API".into(),
            source: "exploration".into(),
        }];
        let versions = vec![PromptVersion {
            version: 2,
            template_text: "You are the worker v2".into(),
            note: "tightened scope".into(),
            ts: Utc::now(),
        }];
        let profiles = vec![LLMProfile {
            id: 3,
            name: "Primary".into(),
            model: "claude-sonnet-4-5".into(),
            is_default: true,
            ..Default::default()
        }];

        let detail = format_agent_detail(
            &worker,
            "You are the worker v2",
            &vars,
            &versions,
            &[1, 4],
            &["api-recon".to_string(), "sqli-audit".to_string()],
            &profiles,
        );

        // Backward-compatible top-level fields.
        assert_eq!(detail["key"], json!("worker"));
        assert_eq!(detail["name"], json!("Worker Agent"));
        assert_eq!(detail["role"], json!("worker"));
        assert_eq!(detail["prompt"], json!("You are the worker v2"));
        assert_eq!(detail["enabled"], json!(true));

        // Nested `agent` DTO matching `web/src/lib/types.ts`.
        assert_eq!(detail["agent"]["id"], json!("7"));
        assert_eq!(detail["agent"]["key"], json!("worker"));
        assert_eq!(detail["agent"]["builtin"], json!(true));
        assert_eq!(detail["agent"]["llm_profile_id"], json!(3));
        assert_eq!(detail["agent"]["max_turns"], json!(40));
        assert_eq!(detail["agent"]["run_seconds"], json!(900));
        assert_eq!(detail["agent"]["mcp_count"], json!(2));
        assert_eq!(detail["agent"]["skill_count"], json!(2));

        // Aggregate detail fields.
        assert_eq!(detail["variables"].as_array().unwrap().len(), 1);
        assert_eq!(detail["variables"][0]["name"], json!("Goal"));
        assert_eq!(detail["versions"].as_array().unwrap().len(), 1);
        assert_eq!(detail["versions"][0]["version"], json!(2));
        assert_eq!(
            detail["visibility"],
            json!({ "mcp": [1, 4], "skill": ["api-recon", "sqli-audit"] })
        );
        assert_eq!(detail["llm_profiles"][0]["id"], json!(3));
        assert_eq!(detail["wrapup_prompt"], json!("Custom wrapup"));
        assert_eq!(detail["task_timeout_wrapup_supported"], json!(true));

        // Non-worker/planner agents report task_timeout_wrapup_supported = false.
        let main_agent = Agent {
            id: 2,
            key: "mainagent".into(),
            name: "Main Agent".into(),
            role: "main".into(),
            builtin: true,
            enabled: true,
            ..Default::default()
        };
        let main_detail =
            format_agent_detail(&main_agent, "Main prompt", &[], &[], &[], &[], &[]);
        assert_eq!(main_detail["task_timeout_wrapup_supported"], json!(false));
        assert_eq!(main_detail["visibility"], json!({ "mcp": [], "skill": [] }));
    }
}
