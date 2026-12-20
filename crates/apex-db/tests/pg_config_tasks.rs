//! Ports of Go db/{task_rotation,bedrock_gateway,customtool,
//! chat_bridge_chat_type_backfill,dashboard_usage_indexes}_test.go.
//! Need `APEX_TEST_DATABASE_URL`.

use apex_db::config::LLMProfile;
use apex_db::llm_usage::LLMUsage;
use apex_db::migrate::embedded_migration_sql;
use apex_db::secrets::SECRET_PREFIX;
use apex_db::tasks::TaskCreateOptions;
use apex_db::tools::Tool;
use serde_json::json;
use sqlx::Row;

fn profile(name: &str) -> LLMProfile {
    LLMProfile {
        name: name.into(),
        format: "openai".into(),
        model: "test".into(),
        api_key: "test-key".into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn task_rotation_persistence_and_failover() {
    let t = apex_db::require_pg!();
    t.init_secrets().await.unwrap();
    let d = &t.db;
    let mut ids = vec![];
    for i in 0..2 {
        ids.push(
            d.save_profile(&mut profile(&format!("rotation-{i}")))
                .await
                .unwrap(),
        );
    }
    let task = d
        .create_task_with_options(
            "rotation",
            "test",
            TaskCreateOptions {
                llm_profile_ids: ids.clone(),
                llm_rotate: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(task.llm_rotate, "create response lost rotation");

    // Starting at the last profile still permits an earlier healthy provider.
    d.replace_task_llm_profiles(task.id, &ids, ids[1], None)
        .await
        .unwrap();
    let got = d.get_task(task.id).await.unwrap().unwrap();
    assert!(got.llm_rotate, "legacy update lost persisted rotation");

    let tr = d
        .mark_task_llm_profile_quota_exhausted(task.id, ids[1], "insufficient_quota")
        .await
        .unwrap();
    assert_eq!(
        tr.next_profile_id,
        Some(ids[0]),
        "healthy earlier provider skipped: {tr:?}"
    );
    assert!(!tr.chain_exhausted);
    let got = d.get_task(task.id).await.unwrap().unwrap();
    assert_eq!(got.ready_llm_profile_ids, vec![ids[0]]);

    let reordered = vec![ids[1], ids[0]];
    d.replace_task_llm_profiles(task.id, &reordered, 0, Some(false))
        .await
        .unwrap();
    let got = d.get_task(task.id).await.unwrap().unwrap();
    assert!(!got.llm_rotate);
    assert_eq!(got.llm_profile_ids, reordered);
    assert_eq!(got.ready_llm_profile_ids.len(), 2);
}

#[tokio::test]
async fn bedrock_gateway_headers_encrypted_and_write_only() {
    let t = apex_db::require_pg!();
    t.init_secrets().await.unwrap();
    let d = &t.db;
    let headers = "X-Example-Route: synthetic-secret";
    let mut p = LLMProfile {
        name: "t-bedrock".into(),
        format: "bedrock-gateway".into(),
        base_url: "https://gateway.example.com/bedrock".into(),
        model: "test.model".into(),
        api_key: "synthetic-token".into(),
        custom_headers: headers.into(),
        ..Default::default()
    };
    let id = d.save_profile(&mut p).await.unwrap();
    let stored: String = sqlx::query_scalar("SELECT custom_headers FROM llm_profiles WHERE id=$1")
        .bind(id)
        .fetch_one(&d.pool)
        .await
        .unwrap();
    assert!(
        stored.starts_with(SECRET_PREFIX) && !stored.contains("synthetic-secret"),
        "headers stored in plaintext"
    );
    let p = d.profile_by_id(id).await.unwrap().unwrap();
    assert_eq!(p.custom_headers, headers, "keyed load failed");

    for item in d
        .list_profiles()
        .await
        .unwrap()
        .iter()
        .filter(|i| i.id == id)
    {
        let b = serde_json::to_string(item).unwrap();
        assert!(
            !b.contains("synthetic-secret") && !b.contains("synthetic-token"),
            "profile list leaked a secret"
        );
    }
    let base = |p: &LLMProfile| LLMProfile {
        id,
        name: p.name.clone(),
        format: p.format.clone(),
        base_url: p.base_url.clone(),
        model: p.model.clone(),
        ..Default::default()
    };
    d.save_profile(&mut base(&p)).await.unwrap();
    let p2 = d.profile_by_id(id).await.unwrap().unwrap();
    assert_eq!(
        p2.custom_headers, headers,
        "blank update did not preserve headers"
    );

    let mut clear = base(&p2);
    clear.clear_custom_headers = true;
    d.save_profile(&mut clear).await.unwrap();
    let p3 = d.profile_by_id(id).await.unwrap().unwrap();
    assert_eq!(p3.custom_headers, "", "clear did not remove headers");

    let mut again = base(&p3);
    again.api_key = "synthetic-token".into();
    again.custom_headers = headers.into();
    d.save_profile(&mut again).await.unwrap();
    let mut other = base(&p3);
    other.base_url = "https://other.example.com/bedrock".into();
    d.save_profile(&mut other).await.unwrap();
    let p4 = d.profile_by_id(id).await.unwrap().unwrap();
    assert!(
        p4.api_key.is_empty() && p4.custom_headers.is_empty(),
        "direct endpoint edit retained gateway credentials"
    );
}

#[tokio::test]
async fn custom_tool_crud() {
    let t = apex_db::require_pg!();
    t.init_secrets().await.unwrap();
    let d = &t.db;
    let key = "ct_test_tool";
    let mut tool = Tool {
        key: key.into(),
        description: "test".into(),
        schema: json!({"type":"object","properties":{"x":{"type":"string"}}}),
        agents: vec!["worker".into()],
        enabled: true,
        kind: "script".into(),
        exec: json!({"code":"print(1)"}),
        deferred: true,
        system: false,
        calls: 0,
    };
    d.create_custom_tool(&tool).await.unwrap();
    let got = d.get_tool(key).await.unwrap().expect("get after create");
    assert!(
        !got.system && got.kind == "script" && got.deferred && got.agents.len() == 1,
        "{got:?}"
    );
    assert_eq!(got.exec, json!({"code":"print(1)"}));

    let customs = d.list_custom_tools().await.unwrap();
    let c = customs
        .iter()
        .find(|c| c.key == key)
        .expect("created tool not in list_custom_tools");
    assert!(!c.system);

    tool.kind = "command".into();
    tool.exec = json!({"command":"echo hi"});
    tool.enabled = false;
    tool.agents = vec!["worker".into(), "planner".into()];
    tool.deferred = false;
    d.update_custom_tool(&tool).await.unwrap();
    let g2 = d.get_tool(key).await.unwrap().unwrap();
    assert!(
        g2.kind == "command" && !g2.enabled && !g2.deferred && g2.agents.len() == 2,
        "{g2:?}"
    );

    d.delete_custom_tool(key).await.unwrap();
    assert!(
        d.get_tool(key).await.unwrap().is_none(),
        "tool still present after delete"
    );
}

// Migration 0020 backfills chat_type for Telegram chats saved before 0019.
#[tokio::test]
async fn chat_bridge_chat_type_backfill() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let other = "t-backfill-other";
    let had: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM chat_bridges WHERE kind='telegram')")
            .fetch_one(&d.pool)
            .await
            .unwrap();
    if !had {
        sqlx::query("INSERT INTO chat_bridges(kind) VALUES('telegram')")
            .execute(&d.pool)
            .await
            .unwrap();
    }
    sqlx::query("INSERT INTO chat_bridges(kind) VALUES($1) ON CONFLICT DO NOTHING")
        .bind(other)
        .execute(&d.pool)
        .await
        .unwrap();
    let task = d
        .create_task("chat type backfill", "", None, 0, 0)
        .await
        .unwrap();
    let rows = [
        ("telegram", "7340012001", "", "private"),
        ("telegram", "-1007340012002", "", "group"),
        ("telegram", "-7340012003", "", "group"),
        ("telegram", "7340012004", "supergroup", "supergroup"),
        ("telegram", "x7340012005", "", ""),
        ("telegram", "-07340012006", "", ""),
        (other, "7340012007", "", ""),
    ];
    for (kind, chat, before, _) in rows {
        sqlx::query(
            "INSERT INTO chat_bridge_chats(kind, chat_id, task_id, chat_type) VALUES($1,$2,$3,$4)",
        )
        .bind(kind)
        .bind(chat)
        .bind(task.id)
        .bind(before)
        .execute(&d.pool)
        .await
        .unwrap();
    }
    d.create_intercept_pending(
        0,
        0,
        &task.id.to_string(),
        "worker-1",
        "bash",
        json!({"command":"id"}),
        "rule says ask",
        None,
    )
    .await
    .unwrap();
    let chats = vec!["7340012001".to_string()];
    let before = d
        .chat_bridge_approvals_to_push("telegram", &chats, false, 10)
        .await
        .unwrap();
    assert!(before.is_empty(), "before backfill: {before:?}");

    let sql = embedded_migration_sql("0020_chat_bridge_chat_type_backfill.sql").unwrap();
    for _ in 0..2 {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&d.pool).await.unwrap();
    }
    for (kind, chat, _, want) in rows {
        let got: String = sqlx::query_scalar(
            "SELECT chat_type FROM chat_bridge_chats WHERE kind=$1 AND chat_id=$2",
        )
        .bind(kind)
        .bind(chat)
        .fetch_one(&d.pool)
        .await
        .unwrap();
        assert_eq!(got, want, "{kind} chat {chat}");
    }
    let chats = vec!["7340012001".to_string(), "-1007340012002".to_string()];
    let got = d
        .chat_bridge_approvals_to_push("telegram", &chats, false, 10)
        .await
        .unwrap();
    assert!(
        got.len() == 1 && got[0].chat_id == "7340012001" && got[0].chat_type == "private",
        "{got:?}"
    );
}

#[tokio::test]
async fn dashboard_usage_indexes_migration_0010() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    for (name, table, pred) in [
        ("idx_act_result_created", "activity", "kind = 'result'"),
        (
            "idx_conv_act_result",
            "conversation_activities",
            "kind = 'result'",
        ),
        ("idx_llm_usage_judge_ts", "llm_usage", "worker = 'judge'"),
    ] {
        let row = sqlx::query(
            "SELECT i.indisvalid, i.indisready, pg_get_indexdef(i.indexrelid)
FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public' AND c.relname = $1",
        )
        .bind(name)
        .fetch_optional(&d.pool)
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("index public.{name} missing after open"));
        let (valid, ready, def): (bool, bool, String) = (row.get(0), row.get(1), row.get(2));
        assert!(valid && ready, "{name} ({def})");
        assert!(def.contains(table) && def.contains(pred), "{name}: {def}");
    }
    let usage = |task: &str, worker: &str, model: &str, i, o| LLMUsage {
        task_id: task.into(),
        worker: worker.into(),
        model: model.into(),
        profile_name: "idx".into(),
        input_tokens: i,
        output_tokens: o,
        status: "ok".into(),
        ..Default::default()
    };
    d.insert_llm_usage(&usage("idx-task", "worker", "claude-sonnet-4", 1000, 200))
        .await
        .unwrap();
    d.insert_llm_usage(&usage("", "chat", "gpt-5", 500, 100))
        .await
        .unwrap();
    let got = d.token_by_model("idx-task").await.unwrap();
    assert!(
        got.len() == 1
            && got[0].model == "claude-sonnet-4"
            && got[0].input_tokens == 1000
            && got[0].output_tokens == 200,
        "{got:?}"
    );
    let empty = d.token_by_model("").await.unwrap();
    assert!(
        empty
            .iter()
            .any(|m| m.model == "gpt-5" && m.input_tokens >= 500),
        "token_by_model(\"\") missed the empty task_id row: {empty:?}"
    );
}
