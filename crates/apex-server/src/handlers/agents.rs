use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Component, PathBuf};
use std::sync::Arc;

use crate::error::{created_json, ok_json, ApiError, ApiResult};
use crate::Server;

#[derive(Deserialize, Default)]
pub struct AgentsQuery {
    #[serde(default)]
    pub task: Option<i64>,
    #[serde(default)]
    pub q: Option<String>,
    #[serde(default)]
    pub limit: Option<i64>,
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
    sqlx::query(
        "INSERT INTO agents (key, name, role, prompt) VALUES ($1, $2, $3, $4)",
    )
    .bind(&body.key)
    .bind(&body.name)
    .bind(&body.role)
    .bind(&body.prompt)
    .execute(&srv.db().pool)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    created_json(json!({ "key": body.key, "name": body.name, "role": body.role }))
}

pub async fn get_agent(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let row: Option<(String, String, String, String, bool)> = sqlx::query_as(
        "SELECT key, name, COALESCE(role, ''), COALESCE(prompt, ''), COALESCE(enabled, true) FROM agents WHERE key = $1",
    )
    .bind(&key)
    .fetch_optional(&srv.db().pool)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    let (key, name, role, prompt, enabled) =
        row.ok_or_else(|| ApiError::not_found("agent not found"))?;
    ok_json(json!({
        "key": key,
        "name": name,
        "role": role,
        "prompt": prompt,
        "enabled": enabled,
    }))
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

pub async fn get_agent_visibility(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    let raw = srv
        .db()
        .get_setting(&format!("visibility.agent.{key}"))
        .await?
        .unwrap_or_else(|| "{}".to_string());
    let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    ok_json(val)
}

pub async fn set_agent_visibility(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .set_setting(&format!("visibility.agent.{key}"), &body.to_string())
        .await?;
    ok_json(body)
}

pub async fn list_tools(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let tools = srv.db().list_tools().await?;
    ok_json(tools)
}

pub async fn update_tool(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let desc = body
        .get("description")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let enabled = body.get("enabled").and_then(|v| v.as_bool()).unwrap_or(true);
    srv.db().update_tool(&key, desc, &Value::Null, &Value::Null, enabled).await?;
    ok_json(json!({ "ok": true, "key": key }))
}

pub async fn create_custom_tool(
    State(srv): State<Arc<Server>>,
    Json(t): Json<apex_db::tools::Tool>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    srv.db().create_custom_tool(&t).await?;
    created_json(t)
}

pub async fn test_custom_tool(
    State(_srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true, "input": body }))
}

pub async fn update_custom_tool(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
    Json(mut t): Json<apex_db::tools::Tool>,
) -> ApiResult<Json<Value>> {
    t.key = key;
    srv.db().update_custom_tool(&t).await?;
    ok_json(t)
}

pub async fn delete_custom_tool(
    State(srv): State<Arc<Server>>,
    Path(key): Path<String>,
) -> ApiResult<StatusCode> {
    srv.db().delete_custom_tool(&key).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn detect_python(State(_srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let out = tokio::process::Command::new("python3")
        .arg("--version")
        .output()
        .await;
    match out {
        Ok(o) if o.status.success() => {
            let ver = String::from_utf8_lossy(&o.stdout).trim().to_string();
            ok_json(json!({ "available": true, "python": "python3", "version": ver }))
        }
        _ => ok_json(json!({ "available": false })),
    }
}

pub async fn reset_tool(
    State(_srv): State<Arc<Server>>,
    Path(key): Path<String>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true, "key": key }))
}

pub async fn list_mcp(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let rows: Vec<(i64, String, String, bool)> = sqlx::query_as(
        "SELECT id, name, COALESCE(transport, 'stdio'), COALESCE(enabled, true) FROM mcp_servers ORDER BY id",
    )
    .fetch_all(&srv.db().pool)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    let items: Vec<Value> = rows
        .into_iter()
        .map(|(id, name, transport, enabled)| {
            json!({ "id": id, "name": name, "transport": transport, "enabled": enabled })
        })
        .collect();
    ok_json(items)
}

pub async fn save_mcp(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or_else(|| ApiError::bad_request("name is required"))?;
    let transport = body
        .get("transport")
        .and_then(|v| v.as_str())
        .unwrap_or("stdio");
    let id: i64 = sqlx::query_scalar(
        "INSERT INTO mcp_servers (name, transport) VALUES ($1, $2) RETURNING id",
    )
    .bind(name)
    .bind(transport)
    .fetch_one(&srv.db().pool)
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "id": id, "name": name, "transport": transport }))
}

pub async fn delete_mcp(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    sqlx::query("DELETE FROM mcp_servers WHERE id = $1")
        .bind(id)
        .execute(&srv.db().pool)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn mcp_tools(
    State(_srv): State<Arc<Server>>,
    Path(_id): Path<i64>,
) -> ApiResult<Json<Value>> {
    ok_json(json!([]))
}

pub async fn refresh_mcp(
    State(_srv): State<Arc<Server>>,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true, "id": id }))
}

fn skill_dir_path(srv: &Server, name: &str) -> ApiResult<PathBuf> {
    if name.is_empty()
        || name.contains("..")
        || name.contains('/')
        || name.contains('\\')
    {
        return Err(ApiError::bad_request("invalid skill name"));
    }
    Ok(srv.skill_dir.join(name))
}

fn skill_file_path(srv: &Server, name: &str, file: &str) -> ApiResult<PathBuf> {
    let base = skill_dir_path(srv, name)?;
    let mut out = base;
    for comp in std::path::Path::new(file.trim_start_matches('/')).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            _ => return Err(ApiError::bad_request("invalid skill file path")),
        }
    }
    Ok(out)
}

pub async fn list_skills(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let mut items = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(&srv.skill_dir).await {
        while let Ok(Some(ent)) = rd.next_entry().await {
            if ent.file_type().await.map(|t| t.is_dir()).unwrap_or(false) {
                items.push(json!({ "name": ent.file_name().to_string_lossy() }));
            }
        }
    }
    ok_json(items)
}

#[derive(Deserialize)]
pub struct CreateSkillBody {
    pub name: String,
    #[serde(default)]
    pub content: String,
}

pub async fn create_skill(
    State(srv): State<Arc<Server>>,
    Json(body): Json<CreateSkillBody>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let dir = skill_dir_path(&srv, &body.name)?;
    tokio::fs::create_dir_all(&dir)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if !body.content.is_empty() {
        tokio::fs::write(dir.join("SKILL.md"), body.content.as_bytes())
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    created_json(json!({ "name": body.name }))
}

pub async fn upload_skill(
    State(_srv): State<Arc<Server>>,
    _body: Bytes,
) -> ApiResult<Json<Value>> {
    ok_json(json!({ "ok": true }))
}

pub async fn delete_skill(
    State(srv): State<Arc<Server>>,
    Path(name): Path<String>,
) -> ApiResult<StatusCode> {
    let dir = skill_dir_path(&srv, &name)?;
    tokio::fs::remove_dir_all(&dir)
        .await
        .map_err(|e| ApiError::not_found(e.to_string()))?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn missing_skills(State(srv): State<Arc<Server>>) -> ApiResult<Json<Value>> {
    let stats = srv.db().missing_skill_stats(50).await?;
    ok_json(stats)
}

pub async fn skill_usage(
    State(srv): State<Arc<Server>>,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let calls = srv.db().recent_skill_calls(&name, 50).await?;
    ok_json(calls)
}

pub async fn update_skill_meta(
    State(srv): State<Arc<Server>>,
    Path(name): Path<String>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    srv.db()
        .set_setting(&format!("skill.{name}.meta"), &body.to_string())
        .await?;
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
    let target = skill_file_path(&srv, &name, &body.path)?;
    tokio::fs::create_dir_all(&target)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "ok": true }))
}

pub async fn list_skill_files(
    State(srv): State<Arc<Server>>,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let dir = skill_dir_path(&srv, &name)?;
    let mut files = Vec::new();
    if let Ok(mut rd) = tokio::fs::read_dir(&dir).await {
        while let Ok(Some(ent)) = rd.next_entry().await {
            files.push(ent.file_name().to_string_lossy().to_string());
        }
    }
    ok_json(files)
}

pub async fn read_skill_file(
    State(srv): State<Arc<Server>>,
    Path((name, file)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let path = skill_file_path(&srv, &name, &file)?;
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
    let path = skill_file_path(&srv, &name, &file)?;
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
) -> ApiResult<StatusCode> {
    let path = skill_file_path(&srv, &name, &file)?;
    if path.is_dir() {
        tokio::fs::remove_dir_all(&path)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    } else {
        tokio::fs::remove_file(&path)
            .await
            .map_err(|e| ApiError::not_found(e.to_string()))?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn resource_visibility(
    State(srv): State<Arc<Server>>,
    Path((kind, id)): Path<(String, String)>,
) -> ApiResult<Json<Value>> {
    let raw = srv
        .db()
        .get_setting(&format!("visibility.{kind}.{id}"))
        .await?
        .unwrap_or_else(|| "{}".to_string());
    let val: Value = serde_json::from_str(&raw).unwrap_or_else(|_| json!({}));
    ok_json(val)
}

pub async fn toggle_visibility(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    let kind = body.get("kind").and_then(|v| v.as_str()).unwrap_or("");
    let id = body.get("id").and_then(|v| v.as_str()).unwrap_or("");
    srv.db()
        .set_setting(&format!("visibility.{kind}.{id}"), &body.to_string())
        .await?;
    ok_json(body)
}

pub async fn skill_visibility(
    State(srv): State<Arc<Server>>,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    resource_visibility(State(srv), Path(("skill".to_string(), name))).await
}

pub async fn toggle_skill_visibility(
    State(srv): State<Arc<Server>>,
    Json(body): Json<Value>,
) -> ApiResult<Json<Value>> {
    toggle_visibility(State(srv), Json(body)).await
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
