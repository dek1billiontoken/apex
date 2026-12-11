//! Ports of Go db/tasks_test.go (lifecycle, cascade delete, relations and the
//! LLM failover chain). Need `APEX_TEST_DATABASE_URL`.

use apex_db::assets::UpsertRootDomainReq;
use apex_db::config::LLMProfile;
use apex_db::findings::SEVERITY_HIGH;
use apex_db::tasks::TaskCreateOptions;
use serde_json::{Map, json};

fn profile(name: &str, model: &str) -> LLMProfile {
    LLMProfile {
        name: name.into(),
        format: "openai".into(),
        model: model.into(),
        api_key: "test-key".into(),
        ..Default::default()
    }
}

#[tokio::test]
async fn task_lifecycle_and_delete_cascade() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let tk = d
        .create_task("migration test", "goal X", None, 0, 0)
        .await
        .unwrap();
    let es = d.exploration(tk.exploration_id);
    let mut payload = Map::new();
    payload.insert("summary".into(), json!("x"));
    es.add_intent(&payload, 5, &[], "planner").await.unwrap();

    d.set_paused(tk.id, true).await.unwrap();
    let got = d.get_task(tk.id).await.unwrap().expect("task");
    assert!(got.paused, "paused not persisted");
    assert!(!got.queued, "new task should not be queued");
    d.set_queued(tk.id, true).await.unwrap();
    assert!(
        d.get_task(tk.id).await.unwrap().unwrap().queued,
        "queued not persisted"
    );
    d.set_queued(tk.id, false).await.unwrap();
    assert!(
        !d.get_task(tk.id).await.unwrap().unwrap().queued,
        "queued not cleared"
    );
    assert!(d.list_tasks().await.unwrap().iter().any(|x| x.id == tk.id));

    d.delete_task(tk.id).await.unwrap();
    assert!(
        d.get_task(tk.id).await.unwrap().is_none(),
        "task should be gone"
    );
    let nodes: i64 =
        sqlx::query_scalar("SELECT count(*) FROM exploration_nodes WHERE exploration_id=$1")
            .bind(tk.exploration_id)
            .fetch_one(&d.pool)
            .await
            .unwrap();
    assert_eq!(nodes, 0, "exploration nodes should be cascade-deleted");
    let exps: i64 = sqlx::query_scalar("SELECT count(*) FROM explorations WHERE id=$1")
        .bind(tk.exploration_id)
        .fetch_one(&d.pool)
        .await
        .unwrap();
    assert_eq!(exps, 0, "exploration should be deleted");
}

#[tokio::test]
async fn task_delete_cascade_assets() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let first = d
        .create_task("cascade delete test", "goal A", None, 0, 0)
        .await
        .unwrap();
    let second = d
        .create_task("shared asset retention test", "goal B", None, 0, 0)
        .await
        .unwrap();
    let assets = d.assets();
    let req = |domain: String, task_id: i64| UpsertRootDomainReq {
        domain,
        task_id,
        ..Default::default()
    };

    let exclusive_domain = format!("delete-{}.example.test", first.id);
    let exclusive = assets
        .upsert_root_domain(req(exclusive_domain.clone(), first.id))
        .await
        .unwrap();
    let shared_domain = format!("shared-{}.example.test", first.id);
    let shared = assets
        .upsert_root_domain(req(shared_domain.clone(), first.id))
        .await
        .unwrap();
    assets
        .upsert_root_domain(req(shared_domain.clone(), second.id))
        .await
        .unwrap();
    let anchor_only_domain = format!("anchor-only-{}.example.test", first.id);
    let anchor_only = assets
        .upsert_root_domain(req(anchor_only_domain.clone(), 0))
        .await
        .unwrap();
    let first_origin = d
        .exploration(first.exploration_id)
        .origin_fact_id()
        .await
        .unwrap();
    assert!(first_origin != 0, "first origin");
    d.exploration(first.exploration_id)
        .anchor(first_origin, anchor_only)
        .await
        .unwrap();
    let protected_domain = format!("other-anchor-{}.example.test", first.id);
    let protected = assets
        .upsert_root_domain(req(protected_domain.clone(), first.id))
        .await
        .unwrap();
    let second_origin = d
        .exploration(second.exploration_id)
        .origin_fact_id()
        .await
        .unwrap();
    assert!(second_origin != 0, "second origin");
    d.exploration(second.exploration_id)
        .anchor(second_origin, protected)
        .await
        .unwrap();

    let hosts = assets.hosts_by_task(first.id).await.unwrap();
    assert!(
        hosts.contains(&exclusive_domain) && hosts.contains(&shared_domain),
        "task hosts missing cascade fixtures: {hosts:?}"
    );
    let deletable = assets
        .hosts_for_task_deletion(first.id, first.exploration_id)
        .await
        .unwrap();
    assert!(
        deletable.contains(&exclusive_domain) && deletable.contains(&anchor_only_domain),
        "exclusive or anchor-only cleanup host missing: {deletable:?}"
    );
    assert!(
        !deletable.contains(&shared_domain) && !deletable.contains(&protected_domain),
        "shared host was not protected from traffic cleanup: {deletable:?}"
    );

    let finding = d
        .add_finding(
            first.id,
            0,
            "__task_delete_cascade__",
            "",
            SEVERITY_HIGH,
            "summary",
            "evidence",
            "tester",
            &[exclusive],
        )
        .await
        .unwrap();
    let result = d
        .delete_task_cascade(first.id, true, true, false)
        .await
        .unwrap();
    assert!(
        result.assets_deleted >= 2 && result.assets_detached >= 2,
        "{result:?}"
    );
    assert_eq!(result.findings_deleted, 1, "{result:?}");
    assert!(
        d.get_finding(finding).await.unwrap().is_none(),
        "finding should be deleted"
    );

    let remaining = assets
        .get_by_ids(&[exclusive, shared, anchor_only, protected])
        .await
        .unwrap();
    assert_eq!(
        remaining.len(),
        2,
        "only shared and other-anchored assets should remain, got {remaining:?}"
    );
    let by_id = |id: i64| remaining.iter().find(|a| a.id == id);
    let s = by_id(shared).expect("shared asset");
    assert_eq!(
        s.task_ids,
        vec![second.id],
        "deleted task should be detached from shared asset"
    );
    let p = by_id(protected).expect("protected asset");
    assert!(
        p.task_ids.is_empty(),
        "other task's anchor should preserve the asset after detaching ownership: {p:?}"
    );
}

#[tokio::test]
async fn task_relations_and_llm_failover_chain() {
    let t = apex_db::require_pg!();
    t.init_secrets().await.unwrap();
    let d = &t.db;
    let mut ids = vec![];
    for i in 0..3 {
        ids.push(
            d.save_profile(&mut profile(
                &format!("task-chain-{i}"),
                &format!("model-{i}"),
            ))
            .await
            .unwrap(),
        );
    }
    let source_a = d
        .create_task("source A", "goal A", None, 0, 0)
        .await
        .unwrap();
    let source_b = d
        .create_task("source B", "goal B", None, 0, 0)
        .await
        .unwrap();
    let child = d
        .create_task_with_options(
            "child",
            "new goal",
            TaskCreateOptions {
                source_task_ids: vec![source_a.id, source_b.id],
                llm_profile_ids: ids.clone(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let got = d.get_task(child.id).await.unwrap().unwrap();
    assert_eq!(
        got.source_task_ids,
        vec![source_a.id, source_b.id],
        "unexpected direct sources"
    );
    assert!(
        got.llm_profile_ids == ids && got.active_llm_profile_id == Some(ids[0]),
        "unexpected initial chain: {got:?}"
    );
    let initial_revision = got.llm_chain_revision;

    d.replace_task_llm_profiles(child.id, &ids, ids[0], None)
        .await
        .unwrap();
    let stale = d
        .mark_task_llm_profile_quota_exhausted_at_revision(
            child.id,
            ids[0],
            initial_revision,
            "late quota from prior generation",
        )
        .await
        .unwrap();
    assert!(
        stale.stale && !stale.advanced && !stale.chain_exhausted,
        "old chain revision changed replacement chain: {stale:?}"
    );
    let got = d.get_task(child.id).await.unwrap().unwrap();
    assert!(
        got.llm_chain_revision > initial_revision && got.active_llm_profile_id == Some(ids[0]),
        "replacement revision/cursor not preserved: {got:?}"
    );
    let replacement_revision = got.llm_chain_revision;

    let tr = d
        .mark_task_llm_profile_quota_exhausted(child.id, ids[0], "insufficient_quota")
        .await
        .unwrap();
    assert!(
        tr.advanced && !tr.chain_exhausted && tr.next_profile_id == Some(ids[1]),
        "unexpected first transition: {tr:?}"
    );
    let got = d.get_task(child.id).await.unwrap().unwrap();
    assert_eq!(
        got.llm_chain_revision,
        replacement_revision + 1,
        "automatic cursor advance did not increment revision"
    );
    let late = d
        .mark_task_llm_profile_quota_exhausted(child.id, ids[0], "late duplicate")
        .await
        .unwrap();
    assert!(
        !late.advanced && late.next_profile_id == Some(ids[1]),
        "late failure advanced past current profile: {late:?}"
    );
    d.mark_task_llm_profile_quota_exhausted(child.id, ids[1], "quota_exceeded")
        .await
        .unwrap();
    let last = d
        .mark_task_llm_profile_quota_exhausted(child.id, ids[2], "insufficient balance")
        .await
        .unwrap();
    assert!(
        last.advanced && last.chain_exhausted && last.next_profile_id.is_none(),
        "unexpected exhausted transition: {last:?}"
    );
    let dup = d
        .mark_task_llm_profile_quota_exhausted(child.id, ids[2], "late final duplicate")
        .await
        .unwrap();
    assert!(
        !dup.advanced && dup.chain_exhausted && dup.next_profile_id.is_none(),
        "duplicate final failure must be idempotent: {dup:?}"
    );
    let got = d.get_task(child.id).await.unwrap().unwrap();
    assert!(
        got.active_llm_profile_id.is_none() && got.llm_failover_state == "chain_exhausted",
        "chain exhaustion was not persisted: {got:?}"
    );

    // Two requests can observe the same last active profile. Only the transaction
    // that clears the cursor may report an advance; the late one is idempotent.
    d.replace_task_llm_profiles(child.id, &[ids[2]], ids[2], None)
        .await
        .unwrap();
    let (a, b) = tokio::join!(
        d.mark_task_llm_profile_quota_exhausted(child.id, ids[2], "concurrent final quota"),
        d.mark_task_llm_profile_quota_exhausted(child.id, ids[2], "concurrent final quota"),
    );
    let (a, b) = (a.unwrap(), b.unwrap());
    assert!(
        a.chain_exhausted && b.chain_exhausted,
        "concurrent final transition must report exhausted chain: {a:?} {b:?}"
    );
    assert_eq!(
        a.advanced as u8 + b.advanced as u8,
        1,
        "last profile must advance exactly once: {a:?} {b:?}"
    );

    // Starting manually from the middle consumes only candidates after that cursor.
    d.replace_task_llm_profiles(child.id, &[ids[2], ids[0], ids[1]], ids[0], None)
        .await
        .unwrap();
    let step = d
        .mark_task_llm_profile_quota_exhausted(child.id, ids[0], "middle quota")
        .await
        .unwrap();
    assert_eq!(
        step.next_profile_id,
        Some(ids[1]),
        "middle cursor did not advance to its successor: {step:?}"
    );
    let end = d
        .mark_task_llm_profile_quota_exhausted(child.id, ids[1], "tail quota")
        .await
        .unwrap();
    assert!(
        end.chain_exhausted,
        "tail did not exhaust manual chain: {end:?}"
    );
    let got = d.get_task(child.id).await.unwrap().unwrap();
    assert!(
        got.active_llm_profile_id.is_none() && got.llm_failover_state == "chain_exhausted",
        "hydration revived a profile before the manual cursor: {got:?}"
    );

    let unrelated = d
        .save_profile(&mut profile("task-chain-unrelated", "other"))
        .await
        .unwrap();
    d.delete_profile(unrelated).await.unwrap();
    let got = d.get_task(child.id).await.unwrap().unwrap();
    assert!(
        got.active_llm_profile_id.is_none() && got.llm_failover_state == "chain_exhausted",
        "deleting an unrelated profile revived an exhausted chain: {got:?}"
    );

    // A call that finishes after its profile was removed from the chain is stale.
    d.replace_task_llm_profiles(child.id, &[ids[2], ids[1]], ids[2], None)
        .await
        .unwrap();
    let stale = d
        .mark_task_llm_profile_quota_exhausted(child.id, ids[0], "obsolete in-flight quota")
        .await
        .expect("removed in-flight profile returned an internal error");
    assert!(
        !stale.advanced && !stale.chain_exhausted && stale.next_profile_id.is_none(),
        "removed in-flight profile changed the replacement chain: {stale:?}"
    );
    let got = d.get_task(child.id).await.unwrap().unwrap();
    assert_eq!(
        got.active_llm_profile_id,
        Some(ids[2]),
        "stale failure changed active replacement profile"
    );

    d.replace_task_llm_profiles(child.id, &[ids[2], ids[0], ids[1]], ids[0], None)
        .await
        .unwrap();
    let got = d.get_task(child.id).await.unwrap().unwrap();
    assert!(
        got.active_llm_profile_id == Some(ids[0])
            && got.llm_failover_state == "ready"
            && got.llm_failover_reason.is_empty(),
        "chain reset did not clear failure state: {got:?}"
    );

    d.delete_profile(ids[0]).await.unwrap();
    let got = d.get_task(child.id).await.unwrap().unwrap();
    assert_eq!(
        got.active_llm_profile_id,
        Some(ids[1]),
        "deleting active profile did not select next ready entry"
    );
    d.delete_profile(ids[1]).await.unwrap();
    let got = d.get_task(child.id).await.unwrap().unwrap();
    assert!(
        got.active_llm_profile_id.is_none()
            && got.llm_profile_ids.is_empty()
            && got.llm_failover_state == "default",
        "deleting active chain tail must fall back instead of wrapping: {got:?}"
    );

    d.delete_task(source_a.id).await.unwrap();
    let got = d.get_task(child.id).await.unwrap().unwrap();
    assert_eq!(
        got.source_task_ids,
        vec![source_b.id],
        "source delete did not cascade only its relation"
    );
}
