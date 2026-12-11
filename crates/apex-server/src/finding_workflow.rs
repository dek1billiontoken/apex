//! Finding-workflow tool seeding, finding access checks and the
//! `bind_finding_traffic` tool (port of `ARTEX/server/finding_workflow.go`).

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use apex_agent::core::{
    ApexCoreTool, ApexSpecTool, ApexToolContext, ApexToolResult, obj_schema, str_prop,
};
use apex_agent::ctx::AgentContext;
use apex_agent::finding_workflow::hint_traffic_schema;
use apex_agent::runinfo::{run_info_from, source_tasks_from};
use apex_db::error::DbError;
use apex_db::finding_traffic::{FindingTraffic, TrafficRef};
use apex_db::findings::DBFinding;
use apex_db::tasks::Task;
use apex_traffic::{TRAFFIC_GET_DESCRIPTION, TRAFFIC_SEARCH_DESCRIPTION};
use serde_json::{Map, Value, json};
use tracing::warn;

use crate::Server;
use crate::orchestration::parse_profile_id;

/// Settings key of the "agents may bind traffic automatically" switch
/// (`settingAgentTrafficBinding`).
pub const SETTING_AGENT_TRAFFIC_BINDING: &str = "agent_traffic_binding";

const HOST_SEARCH_DESCRIPTION_FLAG: &str = "finding_workflow_tools_v3_host_search_description";
const GET_REWRITE_DESCRIPTION_FLAG: &str = "traffic_get_rewrite_description_v1";
const REPORTER_FLAG: &str = "finding_workflow_tools_v2_reporter";

const LEGACY_TRAFFIC_SEARCH_DESCRIPTION: &str = "Query the target traffic already captured by the recording proxy (host is required; URL substrings or body keywords can further filter). body_contains runs a full-text search across captured request/response headers and bodies, supporting any substring and Chinese (at least 3 characters) — useful for finding passwords, keys, errors, intranet addresses, etc. in responses. Only an ultra-light index (id/method/url/status/resp_len) is returned, without any response content. By default only 3 entries are returned, at most 10 per page; use page to paginate when there are many results (page starts at 0); use traffic_get(id) to see the raw request/response of an entry. Use it first to review visited resources and find endpoints, avoiding repeated curl of the same URL.";
const LEGACY_TRAFFIC_GET_DESCRIPTION: &str = "Fetch the raw request/response of one captured traffic record by id (truncated when too large). Use together with traffic_search to avoid re-curling. A WebSocket (status 101) or SSE (text/event-stream) record shows only its handshake here; read its messages with traffic_messages.";

pub const BIND_FINDING_TRAFFIC_DESCRIPTION: &str = "Bind verified real HTTP traffic to an already-registered finding. finding_id is the standalone finding record ID; do not pass an exploration node ID. All refs in a batch succeed or fail together; duplicate refs do not overwrite existing notes. Binding marks any existing report as pending update; do not re-probe or create duplicate findings just to attach more evidence.";

const READER_AGENTS: &str = r#"["worker","reporter"]"#;

/// Idempotent, user-edit-preserving upgrade of the finding workflow tools.
/// Errors are logged and leave the relevant one-time flag unset so the next
/// startup retries (1-to-1 with `seedFindingWorkflowTools`).
pub async fn seed_finding_workflow_tools(srv: &Server) {
    let pg = srv.db();
    let flag_set = |name: &'static str| async move {
        pg.get_setting(name).await.ok().flatten().as_deref() == Some("true")
    };

    if !flag_set(HOST_SEARCH_DESCRIPTION_FLAG).await {
        // Only replace the original built-in text. A user-edited description is
        // authoritative and must survive upgrades.
        match sqlx::query(
            "UPDATE tools SET description=$1,updated_at=now() WHERE key='traffic_search' AND system AND description=$2",
        )
        .bind(TRAFFIC_SEARCH_DESCRIPTION)
        .bind(LEGACY_TRAFFIC_SEARCH_DESCRIPTION)
        .execute(&pg.pool)
        .await
        {
            // Log and leave the flag unset so the next startup retries; do not
            // return, or a transient error here would also skip the reporter
            // migration below — the two are independent.
            Err(err) => warn!(err = %err, "[evidence] upgrade traffic_search description"),
            Ok(_) => {
                let _ = pg.set_setting(HOST_SEARCH_DESCRIPTION_FLAG, "true").await;
            }
        }
    }
    if !flag_set(GET_REWRITE_DESCRIPTION_FLAG).await {
        // Same rule: only the original built-in text is replaced.
        match sqlx::query(
            "UPDATE tools SET description=$1,updated_at=now() WHERE key='traffic_get' AND system AND description=$2",
        )
        .bind(TRAFFIC_GET_DESCRIPTION)
        .bind(LEGACY_TRAFFIC_GET_DESCRIPTION)
        .execute(&pg.pool)
        .await
        {
            Err(err) => warn!(err = %err, "[evidence] upgrade traffic_get description"),
            Ok(_) => {
                let _ = pg.set_setting(GET_REWRITE_DESCRIPTION_FLAG, "true").await;
            }
        }
    }
    if flag_set(REPORTER_FLAG).await {
        return;
    }

    for key in ["report_finding", "add_hint", "add_task_hint"] {
        let row = match pg.get_tool(key).await {
            Ok(row) => row,
            Err(err) => {
                warn!(err = %err, "[evidence] load {key}");
                return;
            }
        };
        let Some(row) = row else { continue };
        if !row.system {
            continue;
        }
        let mut schema = row.schema.clone();
        match &schema {
            Value::Object(_) => {}
            Value::Null => {
                warn!("[evidence] missing object schema for {key}");
                return;
            }
            _ => {
                warn!("[evidence] invalid schema for {key}");
                return;
            }
        }
        let Some(root) = schema.as_object_mut() else {
            return;
        };
        upgrade_workflow_schema(key, root);
        let result = sqlx::query(
            "UPDATE tools SET schema=$2::jsonb,updated_at=now() WHERE key=$1 AND system AND schema=$3::jsonb",
        )
        .bind(key)
        .bind(&schema)
        .bind(&row.schema)
        .execute(&pg.pool)
        .await;
        match result {
            Err(err) => {
                warn!(err = %err, "[evidence] upgrade {key}");
                return;
            }
            // Preserve concurrent user edits.
            Ok(res) if res.rows_affected() != 1 => return,
            Ok(_) => {}
        }
    }

    // Upgrade only the original default binding. Customized lists and enabled
    // flags survive; the one-time flag also preserves future user unbinding.
    let readers: Value = serde_json::from_str(READER_AGENTS).unwrap_or_default();
    for key in [
        "traffic_search",
        "traffic_get",
        "traffic_blob",
        "traffic_messages",
    ] {
        if sqlx::query(
            "UPDATE tools SET agents=$2::jsonb WHERE key=$1 AND system AND (agents='[\"worker\"]'::jsonb OR (agents @> '[\"worker\",\"planner\",\"mainagent\",\"auto\",\"pentest\"]'::jsonb AND jsonb_array_length(agents)=5))",
        )
        .bind(key)
        .bind(&readers)
        .execute(&pg.pool)
        .await
        .is_err()
        {
            return;
        }
    }
    let all_agents = json!([
        "auto",
        "reporter",
        "worker",
        "planner",
        "mainagent",
        "pentest"
    ]);
    if sqlx::query(
        "UPDATE tools SET agents=$1::jsonb WHERE key='get_finding_traffic' AND system AND agents @> '[\"auto\",\"reporter\"]'::jsonb AND jsonb_array_length(agents)=2",
    )
    .bind(&all_agents)
    .execute(&pg.pool)
    .await
    .is_err()
    {
        return;
    }
    // Replace the previous code default only; preserve customized binding lists.
    if sqlx::query(
        "UPDATE tools SET agents='[\"reporter\"]'::jsonb WHERE key='bind_finding_traffic' AND system AND agents @> '[\"worker\",\"planner\",\"mainagent\",\"auto\",\"pentest\"]'::jsonb AND jsonb_array_length(agents)=5",
    )
    .execute(&pg.pool)
    .await
    .is_err()
    {
        return;
    }
    if pg
        .add_agent_to_tool_binding("reporter", &["bind_finding_traffic".to_string()])
        .await
        .is_err()
    {
        return;
    }
    let _ = pg.set_setting(REPORTER_FLAG, "true").await;
}

/// Adds the optional evidence/traffic properties that are missing from a
/// stored tool schema, never touching anything that already exists.
fn upgrade_workflow_schema(key: &str, schema: &mut Map<String, Value>) {
    let props = object_property(schema, "properties");
    if key == "report_finding" {
        props.entry("evidence_hint_id").or_insert_with(|| {
            json!({
                "type": "integer",
                "description": "optional: the hint ID in this task corresponding to this finding; the traffic_refs saved with that hint are bound as well; omit when there is no hint",
            })
        });
        return;
    }
    props
        .entry("traffic_refs")
        .or_insert_with(hint_traffic_schema);
    let hints = object_property(props, "hints");
    hints
        .entry("type")
        .or_insert_with(|| Value::String("array".to_string()));
    let items = object_property(hints, "items");
    items
        .entry("type")
        .or_insert_with(|| Value::String("object".to_string()));
    let item_props = object_property(items, "properties");
    item_props
        .entry("text")
        .or_insert_with(|| str_prop("hint content"));
    item_props
        .entry("asset_ids")
        .or_insert_with(|| json!({"type": "array", "items": {"type": "integer"}}));
    item_props
        .entry("traffic_refs")
        .or_insert_with(hint_traffic_schema);
}

/// Returns `parent[key]` as a mutable object, replacing a missing or
/// non-object value with an empty one (`objectProperty`).
pub fn object_property<'a>(
    parent: &'a mut Map<String, Value>,
    key: &str,
) -> &'a mut Map<String, Value> {
    let slot = parent
        .entry(key.to_string())
        .or_insert_with(|| Value::Object(Map::new()));
    if !slot.is_object() {
        *slot = Value::Object(Map::new());
    }
    match slot {
        Value::Object(map) => map,
        _ => unreachable!("slot was just made an object"),
    }
}

/// Failure of a finding access check. `NotFound` is the Go
/// `db.ErrFindingNotFound`-wrapping error.
#[derive(Debug)]
pub enum FindingAccessError {
    NotFound(String),
    Denied(String),
    Db(DbError),
}

impl fmt::Display for FindingAccessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound(m) | Self::Denied(m) => f.write_str(m),
            Self::Db(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for FindingAccessError {}

fn denied(msg: &str) -> FindingAccessError {
    FindingAccessError::Denied(msg.to_string())
}

/// `findingProvenanceInTask` (server.go): `(source_task_id, inherited, allowed)`
/// for a finding owned by `finding_task_id` seen from `context_task`. A finding
/// is allowed only when it belongs to the context task or one of its source
/// tasks; the latter is inherited (read-only).
pub fn finding_provenance_in_task(
    context_task: Option<&Task>,
    finding_task_id: Option<i64>,
) -> (String, bool, bool) {
    let (Some(task), Some(finding_task)) = (context_task, finding_task_id) else {
        return (String::new(), false, false);
    };
    if task.id == finding_task {
        return (String::new(), false, true);
    }
    if task.source_task_ids.contains(&finding_task) {
        return (finding_task.to_string(), true, true);
    }
    (String::new(), false, false)
}

/// Pure decision part of `agentFindingTrafficAccess` once the finding and the
/// caller's task (when the call runs inside a task) are loaded.
pub fn check_finding_traffic_access(
    finding_task_id: Option<i64>,
    caller_task_id: i64,
    caller_task: Option<&Task>,
    write: bool,
) -> Result<(), FindingAccessError> {
    if caller_task_id > 0 {
        let Some(task) = caller_task else {
            return Err(denied("task not found"));
        };
        let (_, inherited, allowed) = finding_provenance_in_task(Some(task), finding_task_id);
        if !allowed {
            return Err(denied("the current task cannot read this finding"));
        }
        if write && inherited {
            return Err(denied(
                "traffic evidence of an inherited finding is read-only; modify it in the source task",
            ));
        }
    }
    Ok(())
}

/// Checks that the caller may read (or, with `write`, modify) the traffic
/// evidence of the standalone finding `id`. Outside a task run (no task id in
/// the run info) the check passes, as in Go.
pub async fn agent_finding_traffic_access(
    srv: &Server,
    ctx: &AgentContext,
    id: i64,
    write: bool,
) -> Result<(), FindingAccessError> {
    if id <= 0 {
        return Err(denied(
            "finding_id must be the standalone finding record ID, not an exploration node ID",
        ));
    }
    let finding = srv
        .db()
        .get_finding(id)
        .await
        .map_err(FindingAccessError::Db)?
        .ok_or_else(|| {
            FindingAccessError::NotFound(format!(
                "{}: finding_id={id}. Evidence tools use the standalone finding record ID; read it from the finding_id field of list_task_findings / get_task_node_detail; do not pass id / finding_node_id",
                DbError::FindingNotFound
            ))
        })?;
    let task_id = run_info_from(ctx).task_id;
    let task = if task_id > 0 {
        srv.db().get_task(task_id).await.ok().flatten()
    } else {
        None
    };
    check_finding_traffic_access(finding.task_id, task_id, task.as_ref(), write)
}

/// Task ids the current tool call may act for: the task run's own task id,
/// else the task(s) whose trigger started this chat run (the server-owned
/// source tasks attached at run start). Empty means no task context at all
/// (manual chat) and callers must fail closed.
///
/// Go reads these from `context.Context`; the Rust equivalent is the
/// `AgentContext` run info / source tasks in `apex_agent::runinfo`.
pub fn finding_caller_task_ids(ctx: &AgentContext) -> Vec<i64> {
    let ri = run_info_from(ctx);
    if ri.task_id > 0 {
        return vec![ri.task_id];
    }
    source_tasks_from(ctx)
}

/// Decision part of `findingReportWritableByCaller`, with task lookup injected.
pub fn check_report_writable(
    caller_ids: &[i64],
    finding_id: i64,
    finding_task_id: Option<i64>,
    mut resolve_task: impl FnMut(i64) -> Option<Task>,
) -> Result<(), FindingAccessError> {
    if caller_ids.is_empty() {
        return Err(denied(
            "update_finding_report requires a task context; manual chats cannot write a finding's report",
        ));
    }
    let mut inherited = false;
    for &id in caller_ids {
        let Some(task) = resolve_task(id) else {
            continue;
        };
        let (_, in_task, allowed) = finding_provenance_in_task(Some(&task), finding_task_id);
        if !allowed {
            continue;
        }
        if !in_task {
            return Ok(()); // the finding belongs to this caller task
        }
        inherited = true;
    }
    if inherited {
        return Err(denied(
            "findings inherited from another task are read-only; update the report in the source task",
        ));
    }
    Err(FindingAccessError::Denied(format!(
        "the current task cannot update finding {finding_id}: it belongs to another task"
    )))
}

/// Refuses `update_finding_report` for a finding the caller's task does not
/// own: another task's finding, a finding inherited into the caller's task
/// (read-only), or an unknown caller task.
pub async fn finding_report_writable_by_caller(
    srv: &Server,
    ctx: &AgentContext,
    f: &DBFinding,
) -> Result<(), FindingAccessError> {
    let ids = finding_caller_task_ids(ctx);
    let mut tasks = Vec::with_capacity(ids.len());
    for &id in &ids {
        tasks.push((id, srv.db().get_task(id).await.ok().flatten()));
    }
    check_report_writable(&ids, f.id, f.task_id, |id| {
        tasks
            .iter()
            .find(|(tid, _)| *tid == id)
            .and_then(|(_, t)| t.clone())
    })
}

/// Same traffic list without the (large) request/response heads (`trafficSummary`).
pub fn traffic_summary(input: &FindingTraffic) -> FindingTraffic {
    let mut out = input.clone();
    for b in &mut out.bindings {
        b.snapshot.req_head.clear();
        b.snapshot.resp_head.clear();
    }
    out
}

pub type BindFuture = Pin<Box<dyn Future<Output = Result<FindingTraffic, String>> + Send>>;

/// Binds traffic refs to a finding atomically (Go: `evidenceStore().Bind`).
/// Injected so tests can run without a database; production uses
/// [`evidence_bind_fn`].
pub type BindFn = Arc<dyn Fn(i64, Vec<TrafficRef>) -> BindFuture + Send + Sync>;

/// Supplies the caller's run context for each tool call (Go: the
/// `context.Context` passed to the tool).
pub type CallerCtxFn = Arc<dyn Fn() -> AgentContext + Send + Sync>;

/// Parses `bind_finding_traffic` input: `(finding_id, traffic_refs)`.
pub fn parse_bind_args(input: &Value) -> Result<(i64, Vec<TrafficRef>), String> {
    #[derive(serde::Deserialize)]
    struct Args {
        #[serde(default)]
        finding_id: Option<Value>,
        #[serde(default)]
        traffic_refs: Vec<TrafficRef>,
    }
    let args: Args = serde_json::from_value(input.clone()).map_err(|e| e.to_string())?;
    Ok((
        parse_profile_id(args.finding_id.as_ref()),
        args.traffic_refs,
    ))
}

pub fn bind_finding_traffic_schema() -> Value {
    let mut props = Map::new();
    props.insert(
        "finding_id".to_string(),
        str_prop("standalone finding record ID, read from the finding_id field of list_task_findings / get_task_node_detail"),
    );
    props.insert("traffic_refs".to_string(), hint_traffic_schema());
    obj_schema(props, &["finding_id", "traffic_refs"])
}

pub async fn run_bind_finding_traffic(
    srv: &Server,
    ctx: &AgentContext,
    bind: &BindFn,
    input: &Value,
) -> ApexToolResult {
    if !srv
        .db()
        .get_bool(SETTING_AGENT_TRAFFIC_BINDING, false)
        .await
    {
        return ApexToolResult::errorf(
            "agent automatic traffic binding is disabled; enable it in system settings, or bind manually on the page.",
        );
    }
    let (id, refs) = match parse_bind_args(input) {
        Ok(v) => v,
        Err(e) => return ApexToolResult::errorf(e),
    };
    if let Err(e) = agent_finding_traffic_access(srv, ctx, id, true).await {
        return ApexToolResult::errorf(e.to_string());
    }
    if refs.is_empty() {
        return ApexToolResult::errorf(
            "binding requires at least one verified traffic_refs entry; no need to call this tool when there is no traffic",
        );
    }
    match bind(id, refs).await {
        Ok(list) => match serde_json::to_value(traffic_summary(&list)) {
            Ok(v) => {
                ApexToolResult::json(&v).unwrap_or_else(|e| ApexToolResult::errorf(e.to_string()))
            }
            Err(e) => ApexToolResult::errorf(e.to_string()),
        },
        Err(e) => ApexToolResult::errorf(e),
    }
}

/// The server's [`BindFn`]: `Server::evidence.bind` (Go: `s.evidenceStore().Bind`).
pub fn evidence_bind_fn(srv: &Server) -> BindFn {
    let store = srv.evidence.clone();
    Arc::new(move |finding_id, refs| {
        let store = store.clone();
        Box::pin(async move {
            store
                .bind(finding_id, refs)
                .await
                .map_err(|e| e.to_string())
        })
    })
}

/// `bind_finding_traffic` wired to the server's evidence store
/// (Go: `s.toolBindFindingTraffic()`). This is the tool to register next to the
/// other orchestration tools once the Rust server has a tool registry.
pub fn bind_finding_traffic_tool(srv: Arc<Server>, caller_ctx: CallerCtxFn) -> Arc<dyn ApexCoreTool> {
    let bind = evidence_bind_fn(&srv);
    tool_bind_finding_traffic(srv, caller_ctx, bind)
}

/// `bind_finding_traffic`: binds verified HTTP traffic to a registered finding.
pub fn tool_bind_finding_traffic(
    srv: Arc<Server>,
    caller_ctx: CallerCtxFn,
    bind: BindFn,
) -> Arc<dyn ApexCoreTool> {
    Arc::new(ApexSpecTool {
        name: "bind_finding_traffic".to_string(),
        description: BIND_FINDING_TRAFFIC_DESCRIPTION.to_string(),
        input_schema: bind_finding_traffic_schema(),
        read_only: false,
        concurrency_safe: false,
        accepts_raw_input: false,
        run: Arc::new(move |input: Value, _tc: Option<&ApexToolContext>| {
            let srv = srv.clone();
            let bind = bind.clone();
            let ctx = caller_ctx();
            let fut = async move { run_bind_finding_traffic(&srv, &ctx, &bind, &input).await };
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                Ok(tokio::task::block_in_place(|| handle.block_on(fut)))
            } else {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                Ok(rt.block_on(fut))
            }
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_agent::runinfo::{RunInfo, with_run_info, with_source_tasks};
    use apex_db::finding_traffic::FindingTrafficBinding;

    fn task(id: i64, sources: &[i64]) -> Task {
        Task {
            id,
            source_task_ids: sources.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn object_property_creates_and_replaces_non_objects() {
        let mut root = Map::new();
        object_property(&mut root, "a").insert("x".to_string(), json!(1));
        assert_eq!(root["a"], json!({"x": 1}));
        // existing object is kept
        assert_eq!(object_property(&mut root, "a").get("x"), Some(&json!(1)));
        // a non-object is replaced
        root.insert("b".to_string(), json!("text"));
        assert!(object_property(&mut root, "b").is_empty());
        assert_eq!(root["b"], json!({}));
    }

    #[test]
    fn report_finding_schema_gains_evidence_hint_id_only_when_missing() {
        let mut schema = json!({"type": "object", "properties": {"summary": {"type": "string"}}});
        upgrade_workflow_schema("report_finding", schema.as_object_mut().unwrap());
        assert_eq!(schema["properties"]["evidence_hint_id"]["type"], "integer");
        assert_eq!(schema["properties"]["summary"]["type"], "string");

        let mut custom = json!({"properties": {"evidence_hint_id": {"description": "USER"}}});
        upgrade_workflow_schema("report_finding", custom.as_object_mut().unwrap());
        assert_eq!(
            custom["properties"]["evidence_hint_id"],
            json!({"description": "USER"})
        );
    }

    #[test]
    fn hint_schemas_preserve_user_text_and_add_missing_fields() {
        let custom = json!({
            "type": "object",
            "properties": {
                "text": {"type": "string", "description": "USER TEXT"},
                "hints": {"type": "array", "items": {"type": "object", "properties": {"text": {"type": "string", "description": "USER ITEM"}}}}
            },
            "required": ["text"]
        });
        for key in ["add_hint", "add_task_hint"] {
            let mut schema = custom.clone();
            upgrade_workflow_schema(key, schema.as_object_mut().unwrap());
            let text = schema.to_string();
            assert!(text.contains("USER TEXT") && text.contains("USER ITEM"));
            assert!(schema["properties"]["traffic_refs"].is_object());
            let item = &schema["properties"]["hints"]["items"]["properties"];
            assert_eq!(item["text"]["description"], "USER ITEM");
            assert!(item["traffic_refs"].is_object());
            assert_eq!(item["asset_ids"]["items"]["type"], "integer");
        }
        // bare schemas get the structural types too
        let mut bare = json!({});
        upgrade_workflow_schema("add_hint", bare.as_object_mut().unwrap());
        assert_eq!(bare["properties"]["hints"]["type"], "array");
        assert_eq!(bare["properties"]["hints"]["items"]["type"], "object");
        // idempotent
        let before = bare.clone();
        upgrade_workflow_schema("add_hint", bare.as_object_mut().unwrap());
        assert_eq!(bare, before);
    }

    #[test]
    fn provenance_matches_own_and_source_tasks_only() {
        let t = task(5, &[2, 3]);
        assert_eq!(
            finding_provenance_in_task(Some(&t), Some(5)),
            (String::new(), false, true)
        );
        assert_eq!(
            finding_provenance_in_task(Some(&t), Some(3)),
            ("3".to_string(), true, true)
        );
        assert_eq!(
            finding_provenance_in_task(Some(&t), Some(9)),
            (String::new(), false, false)
        );
        assert_eq!(
            finding_provenance_in_task(Some(&t), None),
            (String::new(), false, false)
        );
        assert_eq!(
            finding_provenance_in_task(None, Some(5)),
            (String::new(), false, false)
        );
    }

    #[test]
    fn traffic_access_is_strict_for_tasks_and_inherited_writes() {
        // manual chat (no task id): not task-scoped
        assert!(check_finding_traffic_access(Some(1), 0, None, true).is_ok());
        let t = task(5, &[2]);
        assert!(check_finding_traffic_access(Some(5), 5, Some(&t), true).is_ok());
        // inherited: readable, never writable
        assert!(check_finding_traffic_access(Some(2), 5, Some(&t), false).is_ok());
        let err = check_finding_traffic_access(Some(2), 5, Some(&t), true).unwrap_err();
        assert!(err.to_string().contains("read-only"));
        // foreign finding, finding without task, unknown caller task
        let err = check_finding_traffic_access(Some(9), 5, Some(&t), false).unwrap_err();
        assert_eq!(err.to_string(), "the current task cannot read this finding");
        assert!(check_finding_traffic_access(None, 5, Some(&t), false).is_err());
        let err = check_finding_traffic_access(Some(5), 5, None, false).unwrap_err();
        assert_eq!(err.to_string(), "task not found");
    }

    #[test]
    fn caller_task_ids_prefer_run_info_then_source_tasks() {
        let base = AgentContext::background();
        assert!(finding_caller_task_ids(&base).is_empty());
        let chat = with_source_tasks(&base, &[7, 8]);
        assert_eq!(finding_caller_task_ids(&chat), vec![7, 8]);
        let run = with_run_info(
            &chat,
            RunInfo {
                task_id: 4,
                ..Default::default()
            },
        );
        assert_eq!(finding_caller_task_ids(&run), vec![4]);
        // run info with no task id falls back to the source tasks
        let no_task = with_run_info(&chat, RunInfo::default());
        assert_eq!(finding_caller_task_ids(&no_task), vec![7, 8]);
    }

    #[test]
    fn report_writable_requires_ownership_and_fails_closed() {
        let tasks = [task(1, &[]), task(2, &[10]), task(3, &[])];
        let lookup = |id: i64| tasks.iter().find(|t| t.id == id).cloned();

        let err = check_report_writable(&[], 42, Some(1), lookup).unwrap_err();
        assert!(err.to_string().contains("requires a task context"));

        // owning task
        assert!(check_report_writable(&[1], 42, Some(1), lookup).is_ok());
        // owned by any of several caller tasks, even after an inheriting one
        assert!(check_report_writable(&[2, 3], 42, Some(3), lookup).is_ok());
        assert!(check_report_writable(&[2, 1], 42, Some(1), lookup).is_ok());
        // inherited only: read-only
        let err = check_report_writable(&[2], 42, Some(10), lookup).unwrap_err();
        assert!(
            err.to_string()
                .contains("inherited from another task are read-only")
        );
        // another task's finding, unknown caller task, finding without a task
        let err = check_report_writable(&[1], 42, Some(3), lookup).unwrap_err();
        assert_eq!(
            err.to_string(),
            "the current task cannot update finding 42: it belongs to another task"
        );
        assert!(check_report_writable(&[99], 42, Some(1), lookup).is_err());
        assert!(check_report_writable(&[1], 42, None, lookup).is_err());
    }

    #[test]
    fn traffic_summary_drops_heads_only() {
        let mut b = FindingTrafficBinding::default();
        b.snapshot.req_head = "GET /".to_string();
        b.snapshot.resp_head = "HTTP/1.1 200".to_string();
        b.note = "keep".to_string();
        let full = FindingTraffic {
            finding_id: 1,
            version: 3,
            report_version: 2,
            bindings: vec![b],
        };
        let s = traffic_summary(&full);
        assert!(
            s.bindings[0].snapshot.req_head.is_empty()
                && s.bindings[0].snapshot.resp_head.is_empty()
        );
        assert_eq!(
            (s.version, s.report_version, s.bindings[0].note.as_str()),
            (3, 2, "keep")
        );
        assert_eq!(full.bindings[0].snapshot.req_head, "GET /");
    }

    #[test]
    fn bind_args_accept_numeric_and_string_ids() {
        let (id, refs) = parse_bind_args(
            &json!({"finding_id": "12", "traffic_refs": [{"traffic_id": "t1", "role": "proof"}]}),
        )
        .unwrap();
        assert_eq!((id, refs.len(), refs[0].role.as_str()), (12, 1, "proof"));
        assert_eq!(
            parse_bind_args(&json!({"finding_id": 7})).unwrap(),
            (7, vec![])
        );
        assert_eq!(parse_bind_args(&json!({})).unwrap().0, 0);
        assert!(parse_bind_args(&json!({"traffic_refs": "nope"})).is_err());
    }

    #[test]
    fn bind_tool_schema_requires_finding_and_refs() {
        let schema = bind_finding_traffic_schema();
        assert_eq!(schema["required"], json!(["finding_id", "traffic_refs"]));
        assert_eq!(schema["properties"]["traffic_refs"]["type"], "array");
        assert_eq!(schema["properties"]["finding_id"]["type"], "string");
    }
}
