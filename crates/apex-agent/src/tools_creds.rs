use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::core::{
    obj_schema, str_prop, ApexCoreTool, ApexExplorationStore, ApexSpecTool,
    ApexTaskCredentialInput, ApexToolResult,
};

pub fn save_task_credential_tool(
    ts: Option<Arc<ApexExplorationStore>>,
    initial_task_id: i64,
) -> Arc<dyn ApexCoreTool> {
    let mut props = Map::new();
    props.insert(
        "domain".to_string(),
        str_prop("domain or host the account belongs to (e.g. target.example.com)"),
    );
    props.insert("username".to_string(), str_prop("login name / email used"));
    props.insert(
        "password".to_string(),
        str_prop("the exact password that was set — required"),
    );
    props.insert(
        "note".to_string(),
        str_prop("optional context, e.g. which registration flow created it"),
    );
    Arc::new(ApexSpecTool {
        name: "save_task_credential".to_string(),
        description: "Record (or update) a test account for this task's target. ALWAYS call this immediately after registering an account on the target, with the exact username and password you chose, so the account is not lost. Also use it to update a known account whose password changed. Same (domain, username) is overwritten in place, not duplicated.\nReturns: {id, domain, username, source}.".to_string(),
        input_schema: obj_schema(props, &["domain", "username", "password"]),
        read_only: false,
        concurrency_safe: false,
        accepts_raw_input: false,
        run: Arc::new(move |input, _tc| {
            let Some(store) = ts.as_ref() else {
                return Ok(ApexToolResult::errorf(
                    "save_task_credential is not enabled: task store is not initialized",
                ));
            };
            let task_id = if initial_task_id > 0 {
                initial_task_id
            } else {
                store.task_id().unwrap_or(0)
            };
            if task_id <= 0 {
                return Ok(ApexToolResult::errorf(
                    "save_task_credential is only available inside a task",
                ));
            }
            let domain = input
                .get("domain")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let username = input
                .get("username")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let password = input
                .get("password")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let note = input
                .get("note")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let c = match store.upsert_task_credential(
                task_id,
                ApexTaskCredentialInput {
                    domain,
                    username,
                    password,
                    source: "agent".to_string(),
                    note,
                },
            ) {
                Ok(c) => c,
                Err(e) => {
                    return Ok(ApexToolResult::errorf(format!(
                        "save_task_credential failed: {}",
                        e
                    )));
                }
            };
            ApexToolResult::json(&json!({
                "id": c.id,
                "domain": c.domain,
                "username": c.username,
                "source": c.source,
            }))
        }),
    })
}

pub fn list_task_credentials_tool(
    ts: Option<Arc<ApexExplorationStore>>,
    initial_task_id: i64,
) -> Arc<dyn ApexCoreTool> {
    Arc::new(ApexSpecTool {
        name: "list_task_credentials".to_string(),
        description: "List this task's test accounts: user-declared accounts (e.g. program-provided aliases; a user-declared entry with an empty password means: register an account on that domain with a strong password, then record it via save_task_credential) plus accounts recorded by earlier runs. Check this BEFORE registering a new account, and use matching entries for authenticated testing.".to_string(),
        input_schema: obj_schema(Map::new(), &[]),
        read_only: false,
        concurrency_safe: false,
        accepts_raw_input: false,
        run: Arc::new(move |_input, _tc| {
            let Some(store) = ts.as_ref() else {
                return Ok(ApexToolResult::errorf(
                    "list_task_credentials is not enabled: task store is not initialized",
                ));
            };
            let task_id = if initial_task_id > 0 {
                initial_task_id
            } else {
                store.task_id().unwrap_or(0)
            };
            if task_id <= 0 {
                return Ok(ApexToolResult::errorf(
                    "list_task_credentials is only available inside a task",
                ));
            }
            let list = match store.task_credentials(task_id) {
                Ok(l) => l,
                Err(e) => {
                    return Ok(ApexToolResult::errorf(format!(
                        "list_task_credentials failed: {}",
                        e
                    )));
                }
            };
            let creds: Vec<Value> = list
                .into_iter()
                .map(|c| {
                    json!({
                        "id": c.id,
                        "domain": c.domain,
                        "username": c.username,
                        "password": c.password,
                        "source": c.source,
                        "note": c.note,
                    })
                })
                .collect();
            ApexToolResult::json(&json!({ "credentials": creds }))
        }),
    })
}

pub fn task_credential_overview(
    ts: Option<&ApexExplorationStore>,
    task_id: i64,
) -> Option<Vec<Value>> {
    let store = ts?;
    if task_id <= 0 {
        return None;
    }
    let list = store.task_credentials(task_id).ok()?;
    if list.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(list.len());
    for c in list {
        let mut m = Map::new();
        m.insert("domain".to_string(), json!(c.domain));
        m.insert("username".to_string(), json!(c.username));
        m.insert("source".to_string(), json!(c.source));
        if !c.note.is_empty() {
            m.insert("note".to_string(), json!(c.note));
        }
        if c.password.is_empty() {
            m.insert(
                "instruction".to_string(),
                json!("no password yet: register an account with this username on this domain (choose a strong unique password), then record it via save_task_credential"),
            );
        } else {
            m.insert("password".to_string(), json!(c.password));
        }
        out.push(Value::Object(m));
    }
    Some(out)
}
