//! Ports of Go db/{tool_usage,task_llm_spend,llm_usage_ts_index,skill_usage,
//! task_queue,conversation_pin}_test.go. Need `APEX_TEST_DATABASE_URL`.

use apex_db::conversation::ConversationPatch;
use apex_db::llm_usage::LLMUsage;
use apex_db::skill_usage::SkillUsage;
use apex_db::tool_usage::ToolUsage;
use sqlx::Row;

#[tokio::test]
async fn tool_usage_ledger() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let rows = [
        ToolUsage {
            tool_key: "a".into(),
            agent_key: "worker".into(),
            task_id: 991,
            exploration_id: 5,
            intent_id: 7,
            ..Default::default()
        },
        ToolUsage {
            tool_key: "a".into(),
            agent_key: "planner".into(),
            task_id: 992,
            exploration_id: 6,
            ..Default::default()
        },
        ToolUsage {
            tool_key: "a".into(),
            agent_key: "chatbot".into(),
            session_id: "conv-1".into(),
            ..Default::default()
        },
        ToolUsage {
            tool_key: "b".into(),
            agent_key: "worker".into(),
            task_id: 991,
            ..Default::default()
        },
    ];
    for r in &rows {
        d.insert_tool_usage(r).await.unwrap();
    }
    let counts = d.tool_usage_counts().await.unwrap();
    assert_eq!(counts.get("a"), Some(&3));
    assert_eq!(counts.get("b"), Some(&1));
}

// Judge calls count toward the task cap; chat rows for the same task do not.
#[tokio::test]
async fn task_llm_spend_counts_judge_not_chat() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    for (worker, i, o) in [("judge", 30, 10), ("chat", 1000, 1000)] {
        d.insert_llm_usage(&LLMUsage {
            task_id: "spend-1".into(),
            worker: worker.into(),
            input_tokens: i,
            output_tokens: o,
            status: "ok".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    }
    let (tokens, turns) = d.task_llm_spend("spend-1").await.unwrap();
    assert_eq!((tokens, turns), (40, 1), "judge row only");
    assert_eq!(d.task_llm_spend("").await.unwrap(), (0, 0));
}

// Migration 0004 leaves a valid, ready btree index on llm_usage(ts).
#[tokio::test]
async fn llm_usage_ts_index() {
    let t = apex_db::require_pg!();
    let row = sqlx::query(
        "SELECT i.indisvalid, i.indisready, pg_get_indexdef(i.indexrelid)
FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname='public' AND c.relname='idx_llm_usage_ts'",
    )
    .fetch_optional(&t.db.pool)
    .await
    .unwrap()
    .expect("public.idx_llm_usage_ts missing after open");
    let (valid, ready, def): (bool, bool, String) = (row.get(0), row.get(1), row.get(2));
    assert!(valid && ready, "{def}");
    assert!(def.contains("USING btree (ts)"), "{def}");
}

#[tokio::test]
async fn skill_usage_ledger() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let su = |skill: &str,
              agent: &str,
              task: i64,
              exp: i64,
              intent: i64,
              sess: &str,
              args: i32,
              found: bool| SkillUsage {
        skill: skill.into(),
        agent_key: agent.into(),
        task_id: task,
        exploration_id: exp,
        intent_id: intent,
        session_id: sess.into(),
        args_len: args,
        found,
    };
    let (a, missing) = ("zz-skill-a", "zz-skill-missing");
    let rows = [
        su(a, "worker", 991, 5, 7, "", 12, true),
        su(a, "worker", 991, 5, 0, "", 0, true),
        su(a, "planner", 992, 6, 0, "", 0, true),
        su(a, "chatbot", 0, 0, 0, "conv-1", 0, true),
        su(missing, "worker", 991, 0, 0, "", 0, false),
        su(missing, "worker", 991, 0, 0, "", 0, false),
    ];
    for r in &rows {
        d.insert_skill_usage(r).await.unwrap();
    }
    let stats = d.skill_stats().await.unwrap();
    assert!(
        stats.iter().all(|s| s.skill != missing),
        "misses must not appear in skill_stats"
    );
    let got = stats.iter().find(|s| s.skill == a).expect("skill absent");
    assert_eq!(got.calls, 4);
    assert_eq!(got.tasks, 2, "chat row has NULL task_id");
    assert_eq!(got.agents.len(), 3, "{:?}", got.agents);
    assert!(got.last_used.is_some());

    let miss = d.missing_skill_stats(10).await.unwrap();
    assert_eq!(
        miss.iter().find(|m| m.skill == missing).map(|m| m.calls),
        Some(2)
    );

    let calls = d.recent_skill_calls(a, 10).await.unwrap();
    assert_eq!(calls.len(), 4);
    for w in calls.windows(2) {
        assert!(w[1].ts <= w[0].ts, "not newest-first");
    }
    let by_task = d.skill_calls_by_task(991).await.unwrap();
    assert_eq!(
        by_task.iter().find(|s| s.skill == a).map(|s| s.calls),
        Some(2)
    );
    assert!(by_task.iter().all(|s| s.skill != missing));
}

// A repeated enqueue keeps the bootstrap mode and FIFO position; a requeue after
// pausing goes to the tail.
#[tokio::test]
async fn task_queue_preserves_bootstrap_and_fifo_position() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let task = d
        .create_task("queue metadata", "keep first-run mode", None, 0, 0)
        .await
        .unwrap();
    d.enqueue(task.id, "bootstrap").await.unwrap();
    let first = d.get_task(task.id).await.unwrap().unwrap();
    let first_at = first.queued_at.expect("queued_at");
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    d.enqueue(task.id, "resume").await.unwrap();
    let second = d.get_task(task.id).await.unwrap().unwrap();
    assert_eq!(second.queue_mode, "bootstrap");
    assert_eq!(
        second.queued_at,
        Some(first_at),
        "repeated enqueue moved FIFO position"
    );

    d.dequeue(task.id, false).await.unwrap();
    let paused = d.get_task(task.id).await.unwrap().unwrap();
    assert!(!paused.queued);
    assert_eq!(paused.queue_mode, "bootstrap");
    tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    d.enqueue(task.id, "bootstrap").await.unwrap();
    let requeued = d.get_task(task.id).await.unwrap().unwrap();
    assert!(
        requeued.queued_at.unwrap() > first_at,
        "requeue must go to the tail"
    );
}

#[tokio::test]
async fn conversation_pin_ordering_and_patch() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let first = d
        .create_conversation("mainagent", "pin-first", None)
        .await
        .unwrap();
    let second = d
        .create_conversation("mainagent", "pin-second", None)
        .await
        .unwrap();
    let pin = ConversationPatch {
        pinned: Some(true),
        ..Default::default()
    };
    let first = d
        .update_conversation(first.id, &pin)
        .await
        .unwrap()
        .unwrap();
    assert!(first.pinned);
    let first_pinned_at = first.pinned_at.expect("pinned_at");
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let second = d
        .update_conversation(second.id, &pin)
        .await
        .unwrap()
        .unwrap();
    assert!(second.pinned);

    let renamed = d
        .update_conversation(
            first.id,
            &ConversationPatch {
                title: Some("renamed while pinned".into()),
                pinned: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(renamed.title, "renamed while pinned");
    assert_eq!(
        renamed.pinned_at,
        Some(first_pinned_at),
        "repeat pin should preserve pin time"
    );

    let list = d.list_conversations().await.unwrap();
    let pos = |id| list.iter().position(|c| c.id == id).unwrap();
    assert!(pos(second.id) < pos(first.id), "newer pin must sort first");

    let unpinned = d
        .update_conversation(
            first.id,
            &ConversationPatch {
                pinned: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .unwrap();
    assert!(!unpinned.pinned && unpinned.pinned_at.is_none());
}
