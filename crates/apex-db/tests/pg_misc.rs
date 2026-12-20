//! Ports of Go db/{activity_outbox,config_max_tokens,traffic_tamper_hooks,
//! llm_records_migrate,task_scope}_test.go. Need `APEX_TEST_DATABASE_URL`.

use apex_db::activity_outbox::ACTIVITY_OUTBOX_MAX_ATTEMPTS;
use apex_db::config::LLMProfile;
use apex_db::exploration::Activity;
use apex_db::migrate::embedded_migration_sql;
use apex_db::secrets::{SEALED_JSON_KEY, SECRET_PREFIX};
use apex_db::traffic_tamper_hooks::TrafficTamperHook;
use serde_json::json;
use sqlx::Connection;

#[tokio::test]
async fn flush_activity_outbox_replays_once() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let exp = d.create_exploration("outbox", "replay").await.unwrap();
    let es = d.exploration(exp);
    let a = Activity {
        worker: "worker".into(),
        kind: "text".into(),
        summary: "kept".into(),
        detail: "body".into(),
        ..Default::default()
    };
    es.enqueue_activity(&a, "insert failed").await.unwrap();
    assert_eq!(es.flush_activity_outbox().await.unwrap(), 1);
    let count = |sql: &'static str| async move {
        sqlx::query_scalar::<_, i64>(sql)
            .bind(exp)
            .fetch_one(&d.pool)
            .await
            .unwrap()
    };
    assert_eq!(
        count("SELECT count(*) FROM activity WHERE exploration_id=$1 AND summary='kept'").await,
        1
    );
    assert_eq!(
        count("SELECT count(*) FROM activity_outbox WHERE exploration_id=$1").await,
        0
    );
    assert_eq!(es.flush_activity_outbox().await.unwrap(), 0);
    assert_eq!(
        count("SELECT count(*) FROM activity WHERE exploration_id=$1 AND summary='kept'").await,
        1
    );
}

#[tokio::test]
async fn flush_activity_outbox_drops_stuck_row() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let missing = 9_000_000_000_001i64;
    let es = d.exploration(missing);
    let a = Activity {
        worker: "worker".into(),
        kind: "text".into(),
        summary: "stuck".into(),
        ..Default::default()
    };
    es.enqueue_activity(&a, "no parent").await.unwrap();
    let queued = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM activity_outbox WHERE exploration_id=$1")
            .bind(missing)
            .fetch_one(&d.pool)
            .await
            .unwrap()
    };
    for attempt in 1..ACTIVITY_OUTBOX_MAX_ATTEMPTS {
        assert_eq!(
            es.flush_activity_outbox().await.unwrap(),
            0,
            "attempt {attempt}"
        );
        assert_eq!(
            queued().await,
            1,
            "attempt {attempt}: stuck row must be kept"
        );
    }
    assert_eq!(es.flush_activity_outbox().await.unwrap(), 0);
    assert_eq!(
        queued().await,
        0,
        "stuck row must be dropped after the last attempt"
    );
}

// Both column lists (list vs keyed loads) and the keep-key update branch carry
// the output-cap columns.
#[tokio::test]
async fn profile_max_tokens_round_trip() {
    let t = apex_db::require_pg!();
    t.init_secrets().await.unwrap();
    let d = &t.db;
    let mut p = LLMProfile {
        name: "t-maxtok".into(),
        format: "openai".into(),
        model: "m".into(),
        api_key: "k".into(),
        max_tokens: 8192,
        max_tokens_field: "max_completion_tokens".into(),
        ..Default::default()
    };
    let id = d.save_profile(&mut p).await.unwrap();
    let mut p = d.profile_by_id(id).await.unwrap().expect("keyed load");
    assert_eq!(
        (p.max_tokens, p.max_tokens_field.as_str()),
        (8192, "max_completion_tokens")
    );
    let list = d.list_profiles().await.unwrap();
    let found = list
        .iter()
        .find(|x| x.id == id)
        .expect("missing from list_profiles");
    assert_eq!(
        (found.max_tokens, found.max_tokens_field.as_str()),
        (8192, "max_completion_tokens")
    );

    p.api_key.clear();
    p.max_tokens = 4096;
    p.max_tokens_field.clear();
    d.save_profile(&mut p).await.unwrap();
    let after = d.profile_by_id(id).await.unwrap().unwrap();
    assert_eq!(
        (after.max_tokens, after.max_tokens_field.as_str()),
        (4096, "")
    );
    assert_eq!(
        after.api_key, "k",
        "blank key on update must keep the stored one"
    );
}

#[tokio::test]
async fn profile_max_tokens_defaults() {
    let t = apex_db::require_pg!();
    t.init_secrets().await.unwrap();
    let d = &t.db;
    let mut p = LLMProfile {
        name: "t-maxtok-default".into(),
        format: "openai".into(),
        model: "m".into(),
        api_key: "k".into(),
        ..Default::default()
    };
    let id = d.save_profile(&mut p).await.unwrap();
    let p = d.profile_by_id(id).await.unwrap().unwrap();
    assert_eq!((p.max_tokens, p.max_tokens_field.as_str()), (0, ""));
}

#[tokio::test]
async fn traffic_tamper_hook_crud_sealed_and_versions() {
    let t = apex_db::require_pg!();
    t.init_secrets().await.unwrap();
    let d = &t.db;
    let src_v1 = "package hook\nconst apiSecret = \"super-secret-hmac-key-v1\"\nfunc OnRequest(req *Request) error { req.SetHeader(\"X-V\", \"1\"); return nil }";
    let src_v2 = src_v1.replace("key-v1", "key-v2").replace("\"1\"", "\"2\"");
    let h = d
        .create_traffic_tamper_hook(TrafficTamperHook {
            name: "t-hook-sealed".into(),
            enabled: true, // create always forces disabled
            phase: "request".into(),
            priority: 5,
            matchers: json!({"host":"api.example.test"}),
            source: src_v1.into(),
            note: "v1".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!h.enabled && h.version == 1 && h.source == src_v1, "{h:?}");

    for (table, filter) in [
        ("traffic_tamper_hooks", "id=$1"),
        ("traffic_tamper_hook_versions", "hook_id=$1 AND version=1"),
    ] {
        let (raw_src, raw_matchers): (String, String) = sqlx::query_as(sqlx::AssertSqlSafe(format!(
            "SELECT source, matchers::text FROM {table} WHERE {filter}"
        )))
        .bind(h.id)
        .fetch_one(&d.pool)
        .await
        .unwrap();
        assert!(
            raw_src.starts_with(SECRET_PREFIX) && !raw_src.contains("super-secret-hmac-key"),
            "{table}.source not sealed: {raw_src}"
        );
        assert!(
            raw_matchers.contains(SEALED_JSON_KEY) && !raw_matchers.contains("api.example.test"),
            "{table}.matchers not sealed: {raw_matchers}"
        );
    }

    let v2 = d
        .update_traffic_tamper_hook(h.id, |mut stored| {
            stored.source = src_v2.clone();
            stored.note = "v2".into();
            Ok(stored)
        })
        .await
        .unwrap();
    assert!(v2.version == 2 && v2.source == src_v2, "{v2:?}");
    d.toggle_traffic_tamper_hook(h.id, true).await.unwrap();
    let got = d.get_traffic_tamper_hook(h.id).await.unwrap();
    assert!(got.enabled && got.version == 2);

    let v3 = d.rollback_traffic_tamper_hook(h.id, 1).await.unwrap();
    assert!(
        v3.version == 3 && v3.source == src_v1 && v3.enabled,
        "{v3:?}"
    );
    let vers = d.list_traffic_tamper_hook_versions(h.id).await.unwrap();
    assert!(
        vers.len() == 3 && vers[0].version == 3 && vers[2].version == 1,
        "{vers:?}"
    );

    d.delete_traffic_tamper_hook(h.id).await.unwrap();
    assert!(matches!(
        d.get_traffic_tamper_hook(h.id).await,
        Err(apex_db::error::DbError::Sqlx(sqlx::Error::RowNotFound))
    ));
}

// Runs the real migration on a table stripped back to its pre-upgrade shape,
// inside a transaction that is always rolled back.
#[tokio::test]
async fn llm_records_migrate_adds_raw_columns_to_old_table() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    d.ensure_llm_records_table().await.unwrap();
    let sql = embedded_migration_sql(apex_db::migrate::LLM_RECORDS_MIGRATION).unwrap();
    let mut conn = d.pool.acquire().await.unwrap();
    let mut tx = conn.begin().await.unwrap();
    sqlx::query("ALTER TABLE llm_records DROP COLUMN IF EXISTS raw_request, DROP COLUMN IF EXISTS raw_response")
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(&mut *tx).await.unwrap();
    for col in ["raw_request", "raw_response"] {
        let n: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM information_schema.columns WHERE table_name='llm_records' AND column_name=$1",
        )
        .bind(col)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
        assert_eq!(n, 1, "column {col} missing after migrate");
    }
    sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
        .execute(&mut *tx)
        .await
        .expect("migration must be idempotent");
    let got: String = sqlx::query_scalar(
        "INSERT INTO llm_records(model, raw_request, raw_response) VALUES ('m','{\"a\":1}','data: x') RETURNING raw_response",
    )
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    assert_eq!(got, "data: x");
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn coverage_enabled_without_or_missing_task_stays_on() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    assert!(d.assets().coverage_enabled(0).await.unwrap());
    assert!(
        d.assets()
            .coverage_enabled(9_000_000_000_001)
            .await
            .unwrap(),
        "missing task row stays on"
    );
    let again = t.open_again().await.unwrap();
    again.close().await;
    assert!(
        again.assets().coverage_enabled(1).await.is_err(),
        "a failed query is an error"
    );
}
