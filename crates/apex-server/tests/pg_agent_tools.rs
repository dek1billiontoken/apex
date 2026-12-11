//! The tool registry and the Postgres-backed agent tools. Need
//! `APEX_TEST_DATABASE_URL`.

use std::sync::Arc;

use apex_db::testpg::TestDb;
use apex_server::agent_tools::{PlanState, ToolCtx, role_tools};
use apex_server::manager::Manager;
use apex_server::task_runtime::TaskHandle;
use apex_server::tool_registry::{RunScope, seed_tools};
use apex_server::{Server, ServerOptions};
use apex_support::harness::CoreTool;
use apex_support::llm::Context;
use serde_json::{Value, json};

async fn server(t: &TestDb) -> Arc<Server> {
    t.init_secrets().await.unwrap();
    let dir = std::env::temp_dir().join(format!("apex-tools-{}", uuid::Uuid::new_v4().simple()));
    std::fs::create_dir_all(&dir).unwrap();
    let mgr = Manager::from_db(Arc::new(t.db.clone()), &dir, "");
    Server::new(
        mgr,
        dir.join("skills"),
        dir.join("data"),
        dir.join("keys"),
        ServerOptions::default(),
    )
    .await
    .unwrap()
}

async fn ctx_for(srv: &Arc<Server>) -> (ToolCtx, apex_db::tasks::Task) {
    let task = srv
        .mgr
        .db
        .create_task_with_options("tools", "goal", Default::default())
        .await
        .unwrap();
    let c = ToolCtx {
        env: srv.agent_env.get().cloned().unwrap(),
        task_id: task.id,
        exp_id: task.exploration_id,
        intent_id: 0,
        worker: "worker#1".into(),
        handle: TaskHandle::new(task.id),
        plan: Arc::new(PlanState::default()),
        run_dir: std::env::temp_dir().join(format!("apex-run-{}", task.id)),
    };
    (c, task)
}

fn find(tools: &[Arc<dyn CoreTool>], name: &str) -> Arc<dyn CoreTool> {
    tools
        .iter()
        .find(|t| t.name() == name)
        .unwrap_or_else(|| panic!("tool {name} missing"))
        .clone()
}

#[tokio::test]
async fn seeding_registers_every_tool_once() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let names = |rows: Vec<apex_db::tools::Tool>| -> Vec<String> {
        let mut v: Vec<String> = rows.into_iter().map(|r| r.key).collect();
        v.sort();
        v
    };
    let first = names(srv.mgr.db.list_tools().await.unwrap());
    for want in [
        "add_intent",
        "record_fact",
        "report_finding",
        "prove_goal",
        "spawn_task",
        "list_tasks",
        "get_finding_traffic",
        "bind_finding_traffic",
    ] {
        assert!(
            first.iter().any(|n| n == want),
            "{want} not seeded: {first:?}"
        );
    }
    seed_tools(&srv).await;
    let second = names(srv.mgr.db.list_tools().await.unwrap());
    assert_eq!(first, second, "seeding twice changes nothing");
}

#[tokio::test]
async fn resolve_applies_role_bindings_and_injects_finding_tools() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let reg = srv.tools.get().cloned().expect("registry");
    let (c, _task) = ctx_for(&srv).await;

    let scope = |key: &str| RunScope {
        agent_key: key.into(),
        task_id: c.task_id,
        exploration_id: c.exp_id,
        intent_id: 0,
        session_id: "s".into(),
    };
    // A planner keeps its tools; worker-only tools bound elsewhere are dropped.
    let mut mixed = role_tools("planner", &c);
    mixed.extend(role_tools("worker", &c));
    let planner: Vec<String> = reg
        .resolve(&scope("planner"), mixed.clone())
        .await
        .iter()
        .map(|t| t.name().to_string())
        .collect();
    assert!(planner.contains(&"add_intent".to_string()), "{planner:?}");
    assert!(!planner.contains(&"record_fact".to_string()), "{planner:?}");
    // Registered finding tools are injected where the row binds them (the
    // seed binds get_finding_traffic to auto, bind_finding_traffic to the
    // reporter agent only).
    let names = |v: Vec<Arc<dyn CoreTool>>| -> Vec<String> {
        v.iter().map(|t| t.name().to_string()).collect()
    };
    let auto = names(reg.resolve(&scope("auto"), Vec::new()).await);
    assert!(
        auto.contains(&"get_finding_traffic".to_string()),
        "{auto:?}"
    );
    assert!(
        !auto.contains(&"bind_finding_traffic".to_string()),
        "{auto:?}"
    );
    let reporter = names(reg.resolve(&scope("reporter"), Vec::new()).await);
    assert!(
        reporter.contains(&"bind_finding_traffic".to_string()),
        "{reporter:?}"
    );
    assert!(
        !planner.contains(&"get_finding_traffic".to_string()),
        "{planner:?}"
    );
}

#[tokio::test]
async fn goals_need_proof_and_goal_met_refuses_open_goals() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let (c, task) = ctx_for(&srv).await;
    let exp = srv.mgr.db.exploration(task.exploration_id);
    let goal = exp
        .add_goal(&json!({"text": "get admin", "vulnclass": "authz"}), "test")
        .await
        .unwrap();
    let planner = role_tools("planner", &c);
    let worker = role_tools("worker", &c);
    let ctx = Context::background();

    let met = find(&planner, "goal_met");
    let err = met
        .execute(&ctx, json!({"reason": "done"}))
        .await
        .unwrap_err();
    assert!(err.contains("still open"), "{err}");
    assert!(!c.plan.met());

    // a finding without bound traffic never closes a goal
    let out = find(&worker, "report_finding")
        .execute(
            &ctx,
            json!({"vulnclass": "authz", "name": "n", "severity": "high",
                   "summary": "admin reachable", "evidence": "GET /admin 200"}),
        )
        .await
        .unwrap();
    assert!(out.starts_with("finding recorded:"), "{out}");
    let node: i64 = out
        .lines()
        .next()
        .unwrap()
        .trim_start_matches("finding recorded:")
        .trim()
        .parse()
        .unwrap();
    let err = find(&planner, "prove_goal")
        .execute(
            &ctx,
            json!({"goal_id": goal, "evidence_id": node, "reason": "r"}),
        )
        .await
        .unwrap_err();
    assert!(err.contains("prove_goal refused"), "{err}");
    assert_eq!(exp.get_node(goal).await.unwrap().unwrap().state, "open");

    // a fact that is not tied to a recorded activity never closes it either
    let fact = find(&worker, "record_fact")
        .execute(&ctx, json!({"summary": "admin page reachable", "source": "tool_output", "confidence": "observed"}))
        .await
        .unwrap();
    let fid: i64 = fact
        .trim_start_matches("fact recorded:")
        .trim()
        .parse()
        .unwrap();
    let err = find(&planner, "prove_goal")
        .execute(&ctx, json!({"goal_id": goal, "evidence_id": fid}))
        .await
        .unwrap_err();
    assert!(err.contains("unverified"), "{err}");
}

#[tokio::test]
async fn add_intent_links_parents_and_wakes_the_planner() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let (c, task) = ctx_for(&srv).await;
    let exp = srv.mgr.db.exploration(task.exploration_id);
    let planner = role_tools("planner", &c);
    let ctx = Context::background();
    let add = find(&planner, "add_intent");

    let out = add
        .execute(&ctx, json!({"summary": "check /admin", "priority": 8}))
        .await
        .unwrap();
    assert!(out.starts_with("intent created: "), "{out}");
    let id: i64 = out.trim_start_matches("intent created: ").parse().unwrap();
    let n = exp.get_node(id).await.unwrap().unwrap();
    assert_eq!(
        (n.kind.as_str(), n.state.as_str(), n.priority),
        ("intent", "open", 8)
    );
    assert_eq!(n.origin, "planner");

    // a parent must be a fact or a finding
    let err = add
        .execute(&ctx, json!({"summary": "x", "parent_ids": [id]}))
        .await
        .unwrap_err();
    assert!(err.contains("not a fact or finding"), "{err}");

    // batch mode reports per-item errors
    let out = add
        .execute(
            &ctx,
            json!({"intents": [{"summary": "a"}, {"summary": ""}]}),
        )
        .await
        .unwrap();
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["ids"].as_array().unwrap().len(), 2);
    assert!(v["errors"]["1"].is_string());
}

#[tokio::test]
async fn bash_is_sandbox_gated_and_fails_closed() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let (c, _task) = ctx_for(&srv).await;
    let bash = find(&role_tools("worker", &c), "Bash");
    let ctx = Context::background();

    // required (or unset) with no sandbox client: refused, never run on the host
    srv.runtime.set_sandbox(None, "required");
    let err = bash
        .execute(&ctx, json!({"command": "echo host"}))
        .await
        .unwrap_err();
    assert!(err.contains("sandbox is required"), "{err}");
    srv.runtime.set_sandbox(None, "");
    let err = bash
        .execute(&ctx, json!({"command": "echo host"}))
        .await
        .unwrap_err();
    assert!(err.contains("sandbox is required"), "{err}");

    // explicitly off: runs locally, non-zero exit is an error
    srv.runtime.set_sandbox(None, "off");
    let out = bash
        .execute(&ctx, json!({"command": "echo hi"}))
        .await
        .unwrap();
    assert_eq!(out.trim(), "hi");
    let err = bash
        .execute(&ctx, json!({"command": "echo no >&2; exit 3"}))
        .await
        .unwrap_err();
    assert!(err.contains("exit code 3") && err.contains("no"), "{err}");
    let err = bash
        .execute(&ctx, json!({"command": "sleep 5", "timeout": 1}))
        .await
        .unwrap_err();
    assert!(err.contains("timed out"), "{err}");
}
