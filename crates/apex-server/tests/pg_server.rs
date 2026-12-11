//! PostgreSQL-backed server tests, ported from Go `server/*_test.go`:
//! `TestResetSettledRunReseedsBudgetFromUsage`,
//! `TestFindingWorkflowMigrationPreservesUserConfiguration` and
//! `TestChatBridgeAPI`. Need `APEX_TEST_DATABASE_URL`.

use std::sync::Arc;

use apex_agent::budget::new_budget;
use apex_db::llm_usage::LLMUsage;
use apex_db::testpg::TestDb;
use apex_server::engine::Engine;
use apex_server::manager::Manager;
use apex_server::{Server, ServerOptions};
use axum::body::Body;
use axum::extract::{Path, State};
use serde_json::{Value, json};

async fn server(t: &TestDb) -> Arc<Server> {
    t.init_secrets().await.unwrap();
    let dir = std::env::temp_dir().join(format!("apex-test-srv-{}", uuid::Uuid::new_v4().simple()));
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

// With Postgres, reset_settled_run drops the ledger and the next one is seeded
// again from llm_usage; in-memory spend that was never written does not come back.
#[tokio::test]
async fn reset_settled_run_reseeds_budget_from_usage() {
    let t = apex_db::require_pg!();
    let mgr = Manager::from_db(Arc::new(t.db.clone()), std::env::temp_dir(), "");
    let e = Engine::new(mgr);
    e.set_budget_source(Arc::new(|| (new_budget(100_000, 0), new_budget(0, 0))));

    let task_id = 4242i64;
    // 100000 - wrap-up reserve (max(5%, 20000)) = 80000. One planner row.
    t.db.insert_llm_usage(&LLMUsage {
        task_id: task_id.to_string(),
        worker: "planner".into(),
        input_tokens: 80_000,
        status: "ok".into(),
        ..Default::default()
    })
    .await
    .unwrap();

    let l = e.budget_for(task_id).await.expect("ledger");
    let st = l.state();
    assert_eq!((st.spent.tokens, st.spent.turns), (80_000, 1), "seed spent");
    assert_eq!(st.remaining.tokens, st.margin.tokens);
    assert!(st.at_margin && !st.dispatch, "restored task near the cap");
    assert_eq!(
        st.estimate.tokens,
        apex_agent::budget::DEFAULT_WORKER_ESTIMATE_TOKENS
    );
    assert_eq!(
        st.estimate.turns,
        apex_agent::budget::DEFAULT_WORKER_ESTIMATE_TURNS
    );

    l.record(&apex_support::llm::Usage {
        input_tokens: 1000,
        ..Default::default()
    });
    l.begin_wrapup();
    e.reset_settled_run(task_id).await;
    assert!(!e.is_settling(task_id));
    let again = e.budget_for(task_id).await.expect("ledger");
    assert!(!Arc::ptr_eq(&l, &again), "revive reused the deleted ledger");
    let got = again.state();
    assert_eq!(
        (got.spent.tokens, got.spent.turns),
        (80_000, 1),
        "reseed must be the usage row, not the in-memory extra"
    );
    assert!(got.remaining.tokens == got.margin.tokens && !got.dispatch);
}

#[tokio::test]
async fn finding_workflow_migration_preserves_user_configuration() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let pg = srv.db();
    let old = |extra: Value| json!({"type":"object","properties":extra});
    for (key, desc, schema, agents) in [
        (
            "report_finding",
            "builtin report_finding",
            old(json!({"summary":{"type":"string"}})),
            json!(["worker"]),
        ),
        (
            "add_hint",
            "builtin add_hint",
            old(json!({"text":{"type":"string"}})),
            json!(["worker"]),
        ),
        (
            "add_task_hint",
            "builtin add_task_hint",
            old(json!({"text":{"type":"string"}})),
            json!(["planner"]),
        ),
        (
            "traffic_search",
            apex_traffic::TRAFFIC_SEARCH_DESCRIPTION,
            old(json!({})),
            json!(["worker"]),
        ),
        (
            "traffic_get",
            apex_traffic::TRAFFIC_GET_DESCRIPTION,
            old(json!({})),
            json!(["worker"]),
        ),
        ("traffic_blob", "blob", old(json!({})), json!(["worker"])),
        (
            "bind_finding_traffic",
            "bind",
            old(json!({})),
            json!(["worker", "planner", "mainagent", "auto", "pentest"]),
        ),
        (
            "get_finding_traffic",
            "get",
            old(json!({})),
            json!(["auto", "reporter"]),
        ),
    ] {
        pg.seed_tool(key, desc, &schema, &agents).await.unwrap();
    }

    let custom = json!({"type":"object","properties":{"text":{"type":"string","description":"USER TEXT"},"hints":{"type":"array","items":{"type":"object","properties":{"text":{"type":"string","description":"USER ITEM"}}}}},"required":["text"]});
    for key in ["report_finding", "add_hint", "add_task_hint"] {
        pg.update_tool(
            key,
            "USER DESCRIPTION",
            &custom,
            &json!(["custom-agent"]),
            false,
        )
        .await
        .unwrap();
    }
    for key in ["traffic_search", "traffic_get"] {
        let row = pg.get_tool(key).await.unwrap().unwrap();
        let bindings = if key == "traffic_search" {
            json!(["worker"])
        } else {
            json!(["custom-agent"])
        };
        pg.update_tool(key, &row.description, &row.schema, &bindings, false)
            .await
            .unwrap();
    }
    pg.set_setting("finding_workflow_tools_v2_reporter", "false")
        .await
        .unwrap();

    apex_server::finding_workflow::seed_finding_workflow_tools(&srv).await;

    for key in ["report_finding", "add_hint", "add_task_hint"] {
        let row = pg.get_tool(key).await.unwrap().unwrap();
        assert!(
            !row.enabled && row.description == "USER DESCRIPTION" && row.agents == ["custom-agent"],
            "changed user tool configuration {key}"
        );
        let schema = row.schema.to_string();
        assert!(
            schema.contains("USER TEXT") && schema.contains("USER ITEM"),
            "changed user schema {key}"
        );
        let field = if key == "report_finding" {
            "evidence_hint_id"
        } else {
            "traffic_refs"
        };
        assert!(
            schema.contains(field),
            "missing optional field {field} in {key}"
        );
    }
    let search = pg.get_tool("traffic_search").await.unwrap().unwrap();
    let get = pg.get_tool("traffic_get").await.unwrap().unwrap();
    assert!(
        search
            .description
            .contains("accepts a bare host, host:port, or full URL"),
        "traffic_search description missing host/port guidance"
    );
    assert!(
        !search.enabled
            && search.agents.iter().any(|a| a == "reporter")
            && !get.enabled
            && get.agents == ["custom-agent"],
        "default/custom reader binding migration incorrect: {:?} {:?}",
        search.agents,
        get.agents
    );

    pg.remove_agent_from_tool("reporter", "traffic_search")
        .await
        .unwrap();
    apex_server::finding_workflow::seed_finding_workflow_tools(&srv).await;
    let search = pg.get_tool("traffic_search").await.unwrap().unwrap();
    assert!(
        !search.agents.iter().any(|a| a == "reporter"),
        "one-time migration undid later unbinding"
    );
}

async fn save(
    srv: &Arc<Server>,
    kind: &str,
    body: Value,
) -> Result<Value, apex_server::error::ApiError> {
    apex_server::chatbridge_api::chat_bridge_save(
        State(srv.clone()),
        Path(kind.to_string()),
        Body::from(body.to_string()),
    )
    .await
    .map(|j| j.0)
}

#[tokio::test]
async fn chat_bridge_api() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let token = "123456789:AAapi-test-token-abcdefghij";

    let list = apex_server::chatbridge_api::chat_bridge_list(State(srv.clone()))
        .await
        .unwrap()
        .0;
    let tg = &list.as_array().unwrap()[0];
    assert_eq!(
        (tg["kind"].as_str(), tg["configured"].as_bool()),
        (Some("telegram"), Some(false)),
        "{list}"
    );

    // Enabling with an empty allowlist is allowed.
    let r = save(
        &srv,
        "telegram",
        json!({"enabled":true,"config":{"bot_token":token}}),
    )
    .await
    .unwrap();
    assert_eq!(r["allowed_chats"], json!([]), "{r}");
    // A malformed chat id is refused.
    let e = save(&srv, "telegram", json!({"allowed_chats":["@me"]}))
        .await
        .unwrap_err();
    assert_eq!(e.status.as_u16(), 400);
    // Allowed users are normalized; a chat id as a user id is refused; saving other fields keeps them.
    let r = save(&srv, "telegram", json!({"allowed_users":["7"," 7 ","8"]}))
        .await
        .unwrap();
    assert_eq!(r["allowed_users"], json!(["7", "8"]));
    assert_eq!(
        save(&srv, "telegram", json!({"allowed_users":["-100"]}))
            .await
            .unwrap_err()
            .status
            .as_u16(),
        400
    );
    let r = save(&srv, "telegram", json!({"enabled":true}))
        .await
        .unwrap();
    assert_eq!(r["allowed_users"], json!(["7", "8"]));
    // Excerpts are off until turned on, and other saves keep the choice.
    assert_eq!(r["share_text"], json!(false));
    assert_eq!(
        save(&srv, "telegram", json!({"share_text":true}))
            .await
            .unwrap()["share_text"],
        json!(true)
    );
    assert_eq!(
        save(&srv, "telegram", json!({"enabled":true}))
            .await
            .unwrap()["share_text"],
        json!(true)
    );
    assert_eq!(
        save(&srv, "carrier-pigeon", json!({}))
            .await
            .unwrap_err()
            .status
            .as_u16(),
        404
    );

    let r = save(
        &srv,
        "telegram",
        json!({"enabled":false,"config":{"bot_token":token},"allowed_chats":["100"," 100 ","-1001"]}),
    )
    .await
    .unwrap();
    assert!(
        !r.to_string().contains("AAapi-test"),
        "the token leaked into the response: {r}"
    );
    let masked = r["config"]["bot_token"].as_str().unwrap().to_string();
    assert!(
        r["configured"] == json!(true)
            && r["allowed_chats"] == json!(["100", "-1001"])
            && masked.starts_with("__masked__"),
        "{r}"
    );

    // Sending the masked token back keeps the stored one and enables the bridge.
    save(
        &srv,
        "telegram",
        json!({"enabled":true,"config":{"bot_token":masked}}),
    )
    .await
    .unwrap();
    let b = srv.db().chat_bridge_by_kind("telegram").await.unwrap();
    assert!(b.enabled && b.config.to_string().contains(token), "{b:?}");

    // Changing the API address with the masked token is refused.
    let e = save(
        &srv,
        "telegram",
        json!({"config":{"bot_token":masked,"base_url":"https://tg.example.com"}}),
    )
    .await
    .unwrap_err();
    assert!(
        e.status.as_u16() == 400 && e.message.contains("bot token again"),
        "{} {}",
        e.status,
        e.message
    );

    // A new token clears the update cursor.
    srv.db()
        .set_chat_bridge_offset("telegram", b.config_version, 500)
        .await
        .unwrap();
    save(
        &srv,
        "telegram",
        json!({"config":{"bot_token":"987654321:AAanother-token-abcdefghij"}}),
    )
    .await
    .unwrap();
    assert_eq!(
        srv.db()
            .chat_bridge_by_kind("telegram")
            .await
            .unwrap()
            .poll_offset,
        0
    );
}
