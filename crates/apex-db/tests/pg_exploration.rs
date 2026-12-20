//! Ports of Go db/exploration_test.go. Need `APEX_TEST_DATABASE_URL`.

use apex_db::assets::UpsertRootDomainReq;
use apex_db::exploration::{Activity, NodeFilter};
use serde_json::{Map, Value, json};

fn obj(v: Value) -> Map<String, Value> {
    v.as_object().cloned().unwrap()
}

#[tokio::test]
async fn exploration_flow() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let exp = d
        .create_exploration("test", "take down the test target")
        .await
        .unwrap();
    let es = d.exploration(exp);
    let goal = es
        .add_goal(&json!({"text":"getadmin","vulnclass":"authz"}), "human")
        .await
        .unwrap();
    es.add_intent(
        &obj(json!({"summary":"enumerate endpoints"})),
        5,
        &[],
        "planner",
    )
    .await
    .unwrap();
    let i2 = es
        .add_intent(&obj(json!({"summary":"test idor"})), 8, &[], "planner")
        .await
        .unwrap();

    // frontier ordered by priority desc: i2(8) before i1(5)
    let fr = es.frontier(10).await.unwrap();
    assert!(
        fr.len() == 2 && fr[0].id == i2,
        "frontier order wrong: {fr:?}"
    );
    assert!(es.claim_intent(i2, "worker-1").await.unwrap());
    assert!(
        !es.claim_intent(i2, "worker-2").await.unwrap(),
        "double-claim should fail"
    );

    let find = es
        .add_node(
            "finding",
            &json!({"vulnclass":"idor","severity":"high"}),
            9,
            "confirmed",
            "worker-1",
            &[],
        )
        .await
        .unwrap();
    es.link(i2, "yields", find).await.unwrap();
    es.link(find, "proves", goal).await.unwrap();
    es.set_node_state(goal, "met").await.unwrap();

    // lineage: ancestors of the finding traced backward ({i2, find}); the proves->goal
    // edge is downstream and the unrelated intent is not on any path to the finding.
    let (ln_nodes, ln_edges) = es.finding_lineage(find).await.unwrap();
    let ids: Vec<i64> = ln_nodes.iter().map(|n| n.id).collect();
    assert!(
        ln_nodes.len() == 2 && ids.contains(&find) && ids.contains(&i2),
        "lineage nodes: {ids:?}"
    );
    assert!(!ids.contains(&goal), "lineage must exclude the proved goal");
    assert!(
        ln_edges.len() == 1
            && ln_edges[0].from == i2
            && ln_edges[0].to == find
            && ln_edges[0].rel == "yields",
        "{ln_edges:?}"
    );

    let id1 = es
        .append_activity(&Activity {
            worker: "worker-1".into(),
            kind: "tool_use".into(),
            tool: "Bash".into(),
            summary: "ran curl".into(),
            detail: "full output".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let (items, cursor) = es.activity_list(None, 0, 100).await.unwrap();
    assert!(
        items.len() == 1 && cursor == id1,
        "activity list: {} {cursor}",
        items.len()
    );
    assert_eq!(es.activity_detail(id1).await.unwrap(), "full output");
    let (items2, _) = es.activity_list(None, cursor, 100).await.unwrap();
    assert!(items2.is_empty(), "incremental poll should be empty");
    let st = es.stats().await.unwrap();
    assert!(
        st["intent"] == 2 && st["goal"] == 1 && st["finding"] == 1,
        "{st:?}"
    );
}

#[tokio::test]
async fn intent_pause_resume_and_cancel_cleanup() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let exp = d
        .create_exploration("test", "worker control cleanup")
        .await
        .unwrap();
    let es = d.exploration(exp);
    let asset = d
        .assets()
        .upsert_root_domain(UpsertRootDomainReq {
            domain: format!("cancel-intent-{exp}.invalid"),
            ..Default::default()
        })
        .await
        .unwrap();
    let other_intent = es
        .add_intent(&obj(json!({"summary":"keep intent"})), 1, &[], "planner")
        .await
        .unwrap();
    let intent = es
        .add_intent(&obj(json!({"summary":"cancel intent"})), 10, &[], "planner")
        .await
        .unwrap();
    assert!(
        es.claim_intent(intent, "worker-control-test")
            .await
            .unwrap(),
        "initial claim"
    );
    es.set_intent_state(intent, "paused").await.unwrap();
    assert!(
        es.frontier(10)
            .await
            .unwrap()
            .iter()
            .all(|n| n.id != intent),
        "paused intent must not enter frontier"
    );
    assert!(
        !es.claim_intent(intent, "worker-while-paused")
            .await
            .unwrap(),
        "paused intent claim"
    );
    es.set_intent_state(intent, "open").await.unwrap();
    assert!(
        es.claim_intent(intent, "worker-after-resume")
            .await
            .unwrap(),
        "resumed intent claim"
    );
    es.set_intent_state(intent, "paused").await.unwrap();

    let direct_fact = es
        .add_node(
            "fact",
            &json!({"summary":"remove fact"}),
            0,
            "confirmed",
            "worker",
            &[asset],
        )
        .await
        .unwrap();
    let direct_finding = es
        .add_node(
            "finding",
            &json!({"summary":"remove finding"}),
            0,
            "confirmed",
            "worker",
            &[],
        )
        .await
        .unwrap();
    let kept_fact = es
        .add_node(
            "fact",
            &json!({"summary":"keep fact"}),
            0,
            "confirmed",
            "other-worker",
            &[],
        )
        .await
        .unwrap();
    es.link(intent, "yields", direct_fact).await.unwrap();
    es.link(intent, "yields", direct_finding).await.unwrap();
    let finding_row = es
        .add_standalone_finding(
            None,
            Some(direct_finding),
            "test",
            "cancelled finding",
            "high",
            "summary",
            "evidence",
            "worker",
            &[asset],
        )
        .await
        .unwrap();
    let activity = es
        .append_activity(&Activity {
            node_id: Some(intent),
            worker: "worker".into(),
            kind: "result".into(),
            summary: "remove activity".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let kept_activity = es
        .append_activity(&Activity {
            node_id: Some(other_intent),
            worker: "other-worker".into(),
            kind: "result".into(),
            summary: "keep activity".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let cleanup = es.cancel_intent(intent).await.unwrap();
    assert!(
        cleanup.intents == 1
            && cleanup.facts == 1
            && cleanup.findings == 1
            && cleanup.activities == 1,
        "unexpected cleanup counts: {cleanup:?}"
    );
    for id in [intent, direct_fact, direct_finding] {
        assert!(
            es.get_node(id).await.unwrap().is_none(),
            "node {id} survived intent cancellation"
        );
    }
    for id in [other_intent, kept_fact] {
        assert!(
            es.get_node(id).await.unwrap().is_some(),
            "unrelated node {id} removed"
        );
    }
    let count = |q: &'static str, a: i64, b: Option<i64>| {
        let pool = d.pool.clone();
        async move {
            let mut qq = sqlx::query_scalar::<_, i64>(sqlx::AssertSqlSafe(q)).bind(a);
            if let Some(b) = b {
                qq = qq.bind(b);
            }
            qq.fetch_one(&pool).await.unwrap()
        }
    };
    assert_eq!(
        count(
            "SELECT COUNT(*) FROM findings WHERE id=$1",
            finding_row,
            None
        )
        .await,
        0
    );
    assert_eq!(
        count("SELECT COUNT(*) FROM activity WHERE id=$1", activity, None).await,
        0
    );
    assert_eq!(
        count(
            "SELECT COUNT(*) FROM activity WHERE id=$1",
            kept_activity,
            None
        )
        .await,
        1
    );
    assert_eq!(count("SELECT COUNT(*) FROM exploration_edges WHERE exploration_id=$1 AND (src_id=$2 OR dst_id=$2)", exp, Some(intent)).await, 0);
    assert_eq!(
        count(
            "SELECT COUNT(*) FROM exploration_anchors WHERE node_id=$1",
            direct_fact,
            None
        )
        .await,
        0
    );
    assert_eq!(
        count("SELECT COUNT(*) FROM assets WHERE id=$1", asset, None).await,
        1
    );
}

// The broadcast board search filters on node id (bare number and "#id") in addition to payload/origin.
#[tokio::test]
async fn nodes_page_query_matches_id() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let exp = d.create_exploration("test", "id search").await.unwrap();
    let es = d.exploration(exp);
    let target = es
        .add_node(
            "fact",
            &json!({"summary":"needle-alpha"}),
            0,
            "confirmed",
            "worker-a",
            &[],
        )
        .await
        .unwrap();
    let other = es
        .add_node(
            "fact",
            &json!({"summary":"unrelated-beta"}),
            0,
            "confirmed",
            "worker-b",
            &[],
        )
        .await
        .unwrap();
    for (label, q) in [
        ("bare id", target.to_string()),
        ("hash id", format!("#{target}")),
        ("payload still works", "needle-alpha".to_string()),
    ] {
        let (nodes, total) = es
            .nodes_page(
                &NodeFilter {
                    query: q.clone(),
                    ..Default::default()
                },
                1,
                50,
            )
            .await
            .unwrap();
        assert!(
            total == 1 && nodes.len() == 1 && nodes[0].id == target,
            "{label}: q={q:?} total={total}"
        );
    }
    let (nodes, total) = es
        .nodes_page(
            &NodeFilter {
                query: (target + other + 1000).to_string(),
                ..Default::default()
            },
            1,
            50,
        )
        .await
        .unwrap();
    assert!(
        total == 0 && nodes.is_empty(),
        "non-existent id: total={total}"
    );
}
