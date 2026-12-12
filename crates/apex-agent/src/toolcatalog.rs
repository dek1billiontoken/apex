use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

use serde_json::{Map, Value};

use crate::core::{ApexCoreTool, ApexToolContext, ApexToolResult};
use crate::filetools::builtin_file_tool_descriptor;
use crate::tools::ApexToolSet;
use crate::webfetch::builtin_web_tool_descriptor;

#[derive(Debug, Clone)]
pub struct ApexToolSeed {
    pub key: String,
    pub desc: String,
    pub schema: Value,
    pub agents: Vec<String>,
}

/// Canonical built-in host file & web tool names exposed to live agent runs.
/// Like `Bash`, these are host tools (not DB-seeded `ApexToolSet` domain rows),
/// and `ToolRegistry::resolve` passes them through unless an operator creates
/// an explicit DB override row for the same key.
pub const BUILTIN_FILE_WEB_TOOL_NAMES: &[&str] = &[
    "Read",
    "Write",
    "Edit",
    "Glob",
    "Grep",
    "WebFetch",
    "web_search",
];

/// Look up the canonical descriptor for a built-in host file or web tool.
pub fn builtin_file_web_descriptor(name: &str) -> Option<(String, String, Value)> {
    builtin_file_tool_descriptor(name).or_else(|| builtin_web_tool_descriptor(name))
}

/// Return all canonical built-in host file and web tool descriptors in stable order.
pub fn builtin_file_web_descriptors() -> Vec<(String, String, Value)> {
    BUILTIN_FILE_WEB_TOOL_NAMES
        .iter()
        .filter_map(|n| builtin_file_web_descriptor(n))
        .collect()
}

pub type ToolResolveFunc =
    Arc<dyn Fn(&str, Vec<Arc<dyn ApexCoreTool>>) -> Vec<Arc<dyn ApexCoreTool>> + Send + Sync>;

static TOOL_RESOLVE: RwLock<Option<ToolResolveFunc>> = RwLock::new(None);

pub fn set_tool_resolve(f: Option<ToolResolveFunc>) {
    *TOOL_RESOLVE.write().unwrap() = f;
}

pub fn tool_resolve() -> Option<ToolResolveFunc> {
    TOOL_RESOLVE.read().unwrap().clone()
}

pub fn default_unbound_tools() -> HashSet<&'static str> {
    let mut s = HashSet::new();
    s.insert("goal_met");
    s
}

pub fn builtin_tools_by_agent() -> HashMap<String, Vec<Arc<dyn ApexCoreTool>>> {
    let ts = ApexToolSet::new(None, "");
    let mut m = HashMap::new();
    m.insert("mainagent".to_string(), ts.main_agent_tools());
    m.insert("planner".to_string(), ts.planner_tools());
    m.insert("worker".to_string(), ts.worker_tools());
    m.insert(
        "goals".to_string(),
        vec![ts.set_goals(), ts.set_constraints()],
    );
    m.insert(
        "auto".to_string(),
        vec![
            ts.add_finding(),
            ts.insert_assets(),
            ts.add_company_scope(),
            ts.list_assets(),
            ts.list_companies(),
            ts.set_goals(),
            ts.set_constraints(),
        ],
    );
    m.insert(
        "pentest".to_string(),
        vec![
            ts.list_assets(),
            ts.insert_assets(),
            ts.add_finding(),
            ts.list_findings(),
            ts.list_companies(),
            ts.save_task_credential(),
            ts.list_task_credentials(),
        ],
    );
    m
}

pub fn builtin_tool_seeds() -> Vec<ApexToolSeed> {
    let by_agent = builtin_tools_by_agent();
    let order = ["mainagent", "goals", "planner", "worker", "auto", "pentest"];
    let unbound = default_unbound_tools();

    struct Acc {
        tool: Arc<dyn ApexCoreTool>,
        agents: Vec<String>,
    }

    let mut map: HashMap<String, Acc> = HashMap::new();
    let mut keys: Vec<String> = Vec::new();
    for ak in order {
        if let Some(list) = by_agent.get(ak) {
            for t in list {
                let name = t.name().to_string();
                if let Some(acc) = map.get_mut(&name) {
                    acc.agents.push(ak.to_string());
                } else {
                    keys.push(name.clone());
                    map.insert(
                        name,
                        Acc {
                            tool: t.clone(),
                            agents: vec![ak.to_string()],
                        },
                    );
                }
            }
        }
    }

    let mut out = Vec::with_capacity(keys.len());
    for k in keys {
        if let Some(acc) = map.remove(&k) {
            let agents = if unbound.contains(k.as_str()) {
                Vec::new()
            } else {
                acc.agents
            };
            out.push(ApexToolSeed {
                key: k,
                desc: acc.tool.description().to_string(),
                schema: acc.tool.input_schema(),
                agents,
            });
        }
    }
    out
}

pub fn decorate_overridden_tool(
    t: Arc<dyn ApexCoreTool>,
    desc: String,
    schema: Value,
) -> Arc<dyn ApexCoreTool> {
    let final_desc = if desc.is_empty() {
        t.description().to_string()
    } else {
        desc
    };
    let final_schema = if schema.as_object().is_none_or(|o| o.is_empty()) {
        t.input_schema()
    } else {
        schema
    };
    Arc::new(ApexOverriddenTool {
        inner: t,
        desc: final_desc,
        schema: final_schema,
    })
}

pub struct ApexOverriddenTool {
    pub inner: Arc<dyn ApexCoreTool>,
    pub desc: String,
    pub schema: Value,
}

impl ApexCoreTool for ApexOverriddenTool {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn description(&self) -> &str {
        &self.desc
    }
    fn input_schema(&self) -> Value {
        self.schema.clone()
    }
    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
    fn is_concurrency_safe(&self) -> bool {
        self.inner.is_concurrency_safe()
    }
    fn accepts_raw_input(&self) -> bool {
        self.inner.accepts_raw_input()
    }
    fn call(
        &self,
        input: Value,
        tc: Option<&ApexToolContext>,
    ) -> anyhow::Result<ApexToolResult> {
        let injected = inject_defaults(input, &self.schema);
        self.inner.call(injected, tc)
    }
}

pub fn inject_defaults(input: Value, schema: &Value) -> Value {
    let defs = scalar_defaults(schema);
    if defs.is_empty() {
        return input;
    }
    let mut obj = match input {
        Value::Object(m) => m,
        Value::Null => Map::new(),
        other => return other,
    };
    for (k, dv) in defs {
        let missing_or_empty = match obj.get(&k) {
            None => true,
            Some(Value::Null) => true,
            Some(Value::String(s)) if s.is_empty() => true,
            _ => false,
        };
        if missing_or_empty {
            obj.insert(k, dv);
        }
    }
    Value::Object(obj)
}

pub fn scalar_defaults(schema: &Value) -> HashMap<String, Value> {
    let mut out = HashMap::new();
    let Some(props) = schema.get("properties").and_then(|v| v.as_object()) else {
        return out;
    };
    for (name, raw) in props {
        let Some(p) = raw.as_object() else {
            continue;
        };
        let Some(dv) = p.get("default") else {
            continue;
        };
        if dv.is_null() {
            continue;
        }
        let typ = p.get("type").and_then(|v| v.as_str()).unwrap_or("");
        if matches!(typ, "string" | "integer" | "number" | "boolean") {
            out.insert(name.clone(), dv.clone());
        }
    }
    out
}
