//! Ports of Go db/findings_test.go. Need `APEX_TEST_DATABASE_URL`.

use apex_db::constants::KIND_FINDING;
use apex_db::findings::{
    FINDING_CONFIRMED, FINDING_FALSE_POSITIVE, FINDING_PENDING, FINDING_REPORT_ACCEPTED,
    FINDING_REPORT_NONE, FINDING_REPORT_SUBMITTED, FindingFilter, SEVERITY_HIGH,
};
use serde_json::{Value, json};

fn flt(set: impl FnOnce(&mut FindingFilter)) -> FindingFilter {
    let mut f = FindingFilter::default();
    set(&mut f);
    f
}

async fn node_payload(d: &apex_db::DB, node_id: i64) -> Value {
    sqlx::query_scalar("SELECT payload FROM exploration_nodes WHERE id=$1")
        .bind(node_id)
        .fetch_one(&d.pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn delete_finding() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let tk = d
        .create_task("delete finding test", "goal", None, 0, 0)
        .await
        .unwrap();
    let es = d.exploration(tk.exploration_id);
    let node = es
        .add_node(
            KIND_FINDING,
            &json!({"summary":"x","severity":"high"}),
            5,
            "confirmed",
            "worker",
            &[],
        )
        .await
        .unwrap();
    let fid = d
        .add_finding(
            tk.id,
            node,
            "XSS",
            "reflected XSS",
            "high",
            "summary",
            "poc",
            "worker",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(d.delete_finding(fid).await.unwrap(), 1);
    assert!(
        d.get_finding(fid).await.unwrap().is_none(),
        "finding row should be gone"
    );
    let cnt: i64 = sqlx::query_scalar("SELECT count(*) FROM exploration_nodes WHERE id=$1")
        .bind(node)
        .fetch_one(&d.pool)
        .await
        .unwrap();
    assert_eq!(cnt, 0, "originating finding node should be deleted");
    assert_eq!(
        d.delete_finding(fid).await.unwrap(),
        0,
        "deleting a missing finding is a no-op"
    );
}

#[tokio::test]
async fn set_finding_status_mirrors_node_payload() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let tk = d
        .create_task("finding status node sync", "goal", None, 0, 0)
        .await
        .unwrap();
    let es = d.exploration(tk.exploration_id);
    let node = es
        .add_node(
            KIND_FINDING,
            &json!({"summary":"x","severity":"high"}),
            5,
            "confirmed",
            "worker",
            &[],
        )
        .await
        .unwrap();
    let fid = d
        .add_finding(
            tk.id,
            node,
            "XSS",
            "reflected XSS",
            "high",
            "summary",
            "poc",
            "worker",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        d.set_finding_status(fid, FINDING_FALSE_POSITIVE)
            .await
            .unwrap(),
        1
    );
    let (status, state): (String, String) =
        sqlx::query_as("SELECT f.status, n.state FROM findings f JOIN exploration_nodes n ON n.id=f.node_id WHERE f.id=$1")
            .bind(fid)
            .fetch_one(&d.pool)
            .await
            .unwrap();
    assert_eq!(status, FINDING_FALSE_POSITIVE);
    assert_eq!(state, "confirmed", "node state changed");
    assert_eq!(
        node_payload(d, node).await["status"],
        FINDING_FALSE_POSITIVE
    );

    let r = d
        .set_finding_status_with_notify(fid, FINDING_CONFIRMED)
        .await
        .unwrap();
    assert!(r.1, "set_finding_status_with_notify: found");
    assert_eq!(
        node_payload(d, node).await["status"],
        FINDING_CONFIRMED,
        "tx path payload status"
    );
}

#[tokio::test]
async fn finding_report_state() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let tk = d
        .create_task("finding report state", "goal", None, 0, 0)
        .await
        .unwrap();
    let es = d.exploration(tk.exploration_id);
    let node = es
        .add_node(
            KIND_FINDING,
            &json!({"summary":"x","severity":"high"}),
            5,
            "confirmed",
            "worker",
            &[],
        )
        .await
        .unwrap();
    let fid = d
        .add_finding(
            tk.id,
            node,
            "XSS",
            "reflected XSS",
            "high",
            "summary",
            "poc",
            "worker",
            &[],
        )
        .await
        .unwrap();
    let second = d
        .add_finding(
            tk.id,
            0,
            "XSS",
            "other",
            "low",
            "summary",
            "poc",
            "worker",
            &[],
        )
        .await
        .unwrap();

    let one = d.get_finding(fid).await.unwrap().unwrap();
    assert_eq!(one.report_state, FINDING_REPORT_NONE);
    assert_eq!(
        d.set_finding_report_state(fid, FINDING_REPORT_SUBMITTED)
            .await
            .unwrap(),
        1
    );
    let one = d.get_finding(fid).await.unwrap().unwrap();
    assert_eq!(one.report_state, FINDING_REPORT_SUBMITTED);
    assert_eq!(one.status, FINDING_PENDING, "triage status changed");
    assert_eq!(
        node_payload(d, node).await["report_state"],
        FINDING_REPORT_SUBMITTED
    );

    let f = flt(|f| {
        f.task_id = tk.id.to_string();
        f.report_state = FINDING_REPORT_SUBMITTED.into();
    });
    let (listed, total) = d.list_findings_page(f, 1, 20).await.unwrap();
    assert!(
        total == 1 && listed.len() == 1 && listed[0].id == fid,
        "filter submitted: total={total}"
    );
    assert!(
        d.finding_stats().await.unwrap().submitted >= 1,
        "stats submitted undercount"
    );

    let missing = 999_999_999i64;
    let results = d
        .set_finding_report_states(&[fid, second, missing], FINDING_REPORT_ACCEPTED)
        .await
        .unwrap();
    assert_eq!(results.len(), 3);
    assert!(
        results[0].found && results[0].changed && results[0].from == FINDING_REPORT_SUBMITTED,
        "{:?}",
        results[0]
    );
    assert!(
        results[1].found && results[1].changed && results[1].from == FINDING_REPORT_NONE,
        "{:?}",
        results[1]
    );
    assert!(!results[2].found && !results[2].changed, "{:?}", results[2]);
    let again = d
        .set_finding_report_states(&[fid], FINDING_REPORT_ACCEPTED)
        .await
        .unwrap();
    assert!(
        again.len() == 1 && !again[0].changed,
        "noop batch: {again:?}"
    );

    let events: i64 =
        sqlx::query_scalar("SELECT count(*) FROM notification_events WHERE finding_id IN ($1,$2)")
            .bind(fid)
            .bind(second)
            .fetch_one(&d.pool)
            .await
            .unwrap();
    assert_eq!(events, 0, "report_state must not write notification_events");
    let one = d.get_finding(fid).await.unwrap().unwrap();
    assert_eq!(
        one.status, FINDING_PENDING,
        "bulk report_state mutated triage"
    );
    assert_eq!(one.report_state, FINDING_REPORT_ACCEPTED);
    assert!(
        d.finding_stats().await.unwrap().accepted >= 2,
        "stats accepted undercount"
    );
}

#[tokio::test]
async fn findings_page_and_stats() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let vc = "__test_vc_pagination__";
    // 1 critical, 3 high, 2 low; 2 pending. The critical row carries a name.
    let seed = [
        ("critical", "pending", "Critical Vulnerability Title"),
        ("high", "resolved", ""),
        ("high", "resolved", ""),
        ("high", "pending", ""),
        ("low", "resolved", ""),
        ("low", "resolved", ""),
    ];
    let mut ids = vec![];
    for (sev, status, name) in seed {
        let id = d
            .add_finding(0, 0, vc, name, sev, "summary", "poc", "tester", &[])
            .await
            .unwrap();
        d.set_finding_status(id, status).await.unwrap();
        ids.push(id);
    }
    let filter = |q: &str| {
        flt(|f| {
            f.vuln_class = vc.into();
            f.query = q.into();
        })
    };

    let (p1, total) = d
        .list_findings_page(
            flt(|f| {
                f.vuln_class = vc.into();
                f.sort = "severity".into();
            }),
            1,
            2,
        )
        .await
        .unwrap();
    assert_eq!((total, p1.len()), (6, 2));
    assert_eq!(p1[0].severity, "critical");
    assert_eq!(p1[0].name, "Critical Vulnerability Title");
    assert_eq!(p1[1].severity, "high");

    let (pend, total) = d
        .list_findings_page(
            flt(|f| {
                f.vuln_class = vc.into();
                f.status = FINDING_PENDING.into();
            }),
            1,
            50,
        )
        .await
        .unwrap();
    assert_eq!((total, pend.len()), (2, 2));
    let (_, total) = d
        .list_findings_page(
            flt(|f| {
                f.vuln_class = vc.into();
                f.severity = "high".into();
            }),
            1,
            50,
        )
        .await
        .unwrap();
    assert_eq!(total, 3);

    let st = d.finding_stats().await.unwrap();
    assert!(st.critical >= 1, "{st:?}");
    assert!(
        st.total >= 6 && st.high >= 3 && st.low >= 2 && st.pending >= 2,
        "stats undercount: {st:?}"
    );
    assert!(
        st.vulnclasses.iter().any(|v| v == vc),
        "stats vulnclasses missing {vc}"
    );

    let one = d.get_finding(ids[0]).await.unwrap().expect("finding");
    assert!(
        one.id == ids[0]
            && one.severity == "critical"
            && one.name == "Critical Vulnerability Title"
    );
    assert_eq!(one.report_state, FINDING_REPORT_NONE);
    assert_eq!(one.report, "");
    sqlx::query("UPDATE findings SET report=$1 WHERE id=$2")
        .bind("# Report\nBody")
        .bind(ids[0])
        .execute(&d.pool)
        .await
        .unwrap();
    assert_eq!(
        d.get_finding(ids[0]).await.unwrap().unwrap().report,
        "# Report\nBody"
    );

    for (name, query, want) in [
        ("name", "Critical Vulnerability Title".to_string(), 1),
        ("summary", "summary".into(), 6),
        ("evidence", "poc".into(), 6),
        ("report", "Body".into(), 1),
        ("case insensitive vulnclass", vc.to_uppercase(), 6),
    ] {
        let (matches, total) = d.list_findings_page(filter(&query), 1, 20).await.unwrap();
        assert!(
            total == want && matches.len() as i64 == want,
            "query {name} ({query:?}): len={} total={total}, want {want}",
            matches.len()
        );
    }
    sqlx::query("UPDATE findings SET name=$1 WHERE id=$2")
        .bind("literal %_ marker")
        .bind(ids[1])
        .execute(&d.pool)
        .await
        .unwrap();
    let (matches, total) = d.list_findings_page(filter("%_"), 1, 20).await.unwrap();
    assert!(
        total == 1 && matches.len() == 1 && matches[0].id == ids[1],
        "query wildcards must be literal: {total}"
    );
    assert!(d.get_finding(-1).await.unwrap().is_none());

    assert_eq!(d.set_finding_severity(ids[0], "high").await.unwrap(), 1);
    assert_eq!(
        d.get_finding(ids[0]).await.unwrap().unwrap().severity,
        "high"
    );
    assert_eq!(d.set_finding_severity(-1, "low").await.unwrap(), 0);
}

#[tokio::test]
async fn list_findings_page_uses_stable_id_tie_breaker() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let vc = "__test_finding_stable_page__";
    let mut ids = vec![];
    for i in 0..7 {
        ids.push(
            d.add_finding(
                0,
                0,
                vc,
                "",
                SEVERITY_HIGH,
                &format!("finding {i}"),
                "",
                "test",
                &[],
            )
            .await
            .unwrap(),
        );
    }
    let shared = chrono::DateTime::parse_from_rfc3339("2026-08-21T08:30:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    sqlx::query("UPDATE findings SET created_at=$1 WHERE vulnclass=$2")
        .bind(shared)
        .bind(vc)
        .execute(&d.pool)
        .await
        .unwrap();
    let want: Vec<i64> = ids.iter().rev().copied().collect();
    for sort in ["time", "severity"] {
        let mut got = vec![];
        for page in 1..=3 {
            let (items, total) = d
                .list_findings_page(
                    flt(|f| {
                        f.vuln_class = vc.into();
                        f.sort = sort.into();
                    }),
                    page,
                    3,
                )
                .await
                .unwrap();
            assert_eq!(total, ids.len() as i64, "{sort} page {page}");
            got.extend(items.iter().map(|i| i.id));
        }
        assert_eq!(got, want, "{sort}: same-timestamp pagination was unstable");
    }
}

#[tokio::test]
async fn finding_groups_and_unassigned_paging() {
    use apex_db::findings::{
        FINDING_RESOLVED, FINDING_UNASSIGNED_TASK, FindingGroup, SEVERITY_CRITICAL, SEVERITY_LOW,
        SEVERITY_MEDIUM,
    };
    let t = apex_db::require_pg!();
    let d = &t.db;
    let vc = "__test_finding_groups__";
    let task_a = d.create_task("group A", "goal", None, 0, 0).await.unwrap();
    let task_b = d.create_task("group B", "goal", None, 0, 0).await.unwrap();
    let seed = [
        (task_a.id, SEVERITY_CRITICAL, FINDING_PENDING),
        (task_a.id, SEVERITY_HIGH, FINDING_RESOLVED),
        (task_b.id, SEVERITY_LOW, FINDING_PENDING),
        (0, SEVERITY_MEDIUM, FINDING_PENDING),
    ];
    for (i, (task_id, severity, status)) in seed.iter().enumerate() {
        let id = d
            .add_finding(
                *task_id,
                0,
                vc,
                "",
                severity,
                &format!("summary {i}"),
                "",
                "test",
                &[],
            )
            .await
            .unwrap();
        d.set_finding_status(id, status).await.unwrap();
    }
    let vcf = |f: &mut FindingFilter| f.vuln_class = vc.into();

    let (groups, group_total, finding_total) = d
        .list_finding_groups(
            flt(|f| {
                vcf(f);
                f.query = "summary 0".into();
            }),
            1,
            10,
        )
        .await
        .unwrap();
    assert!(
        group_total == 1
            && finding_total == 1
            && groups.len() == 1
            && groups[0].task_id == Some(task_a.id),
        "query-filtered groups: {groups:?} {group_total} {finding_total}"
    );

    // Retained findings from deleted tasks join the same bucket as findings created without any task.
    d.delete_task(task_b.id).await.unwrap();
    let (page, group_total, finding_total) = d
        .list_finding_groups(
            flt(|f| {
                vcf(f);
                f.sort = "severity".into();
            }),
            1,
            1,
        )
        .await
        .unwrap();
    assert!(
        page.len() == 1 && group_total == 2 && finding_total == 4,
        "page totals: {} {group_total} {finding_total}",
        page.len()
    );
    let (groups, _, _) = d.list_finding_groups(flt(vcf), 1, 10).await.unwrap();
    let live = groups
        .iter()
        .find(|g| g.task_id == Some(task_a.id))
        .expect("live group");
    let unassigned = groups
        .iter()
        .find(|g| g.task_id.is_none())
        .expect("unassigned group");
    assert!(
        live.count == 2
            && live.critical == 1
            && live.high == 1
            && live.task_description == "group A",
        "{live:?}"
    );
    assert!(
        unassigned.count == 2 && unassigned.medium == 1 && unassigned.low == 1,
        "{unassigned:?}"
    );

    let status_of = |groups: &[FindingGroup]| {
        groups
            .iter()
            .find(|g| g.task_id == Some(task_a.id))
            .map(|g| g.task_status.clone())
    };
    d.set_paused(task_a.id, true).await.unwrap();
    let (groups, _, _) = d.list_finding_groups(flt(vcf), 1, 10).await.unwrap();
    assert_eq!(status_of(&groups).as_deref(), Some("paused"));
    d.set_paused(task_a.id, false).await.unwrap();
    d.enqueue(task_a.id, "resume").await.unwrap();
    let (groups, _, _) = d.list_finding_groups(flt(vcf), 1, 10).await.unwrap();
    assert_eq!(status_of(&groups).as_deref(), Some("queued"));
    d.set_status(task_a.id, "done").await.unwrap();
    let (groups, _, _) = d.list_finding_groups(flt(vcf), 1, 10).await.unwrap();
    assert_eq!(
        status_of(&groups).as_deref(),
        Some("done"),
        "terminal task status must win over queued flag"
    );

    let (orphans, total) = d
        .list_findings_page(
            flt(|f| {
                vcf(f);
                f.task_id = FINDING_UNASSIGNED_TASK.into();
            }),
            1,
            10,
        )
        .await
        .unwrap();
    assert!(
        total == 2 && orphans.len() == 2,
        "unassigned page: {} {total}",
        orphans.len()
    );
    let max_page = i64::MAX;
    let (far, far_total) = d.list_findings_page(flt(vcf), max_page, 200).await.unwrap();
    assert!(
        far_total == seed.len() as i64 && far.is_empty(),
        "far finding page: {} {far_total}",
        far.len()
    );
    let (far_groups, fg_total, ff_total) = d
        .list_finding_groups(flt(vcf), max_page, 100)
        .await
        .unwrap();
    assert!(
        fg_total == 2 && ff_total == seed.len() as i64 && far_groups.is_empty(),
        "far group page: {} {fg_total} {ff_total}",
        far_groups.len()
    );
    let (filtered, fg, ff) = d
        .list_finding_groups(
            flt(|f| {
                vcf(f);
                f.status = FINDING_RESOLVED.into();
            }),
            1,
            10,
        )
        .await
        .unwrap();
    assert!(
        fg == 1 && ff == 1 && filtered.len() == 1 && filtered[0].high == 1,
        "filtered groups: {filtered:?}"
    );
}

#[tokio::test]
async fn add_finding_follow_up_intent() {
    use apex_db::assets::UpsertRootDomainReq;
    use apex_db::exploration::Activity;
    let t = apex_db::require_pg!();
    let d = &t.db;
    let task = d
        .create_task("finding follow-up", "goal", None, 0, 0)
        .await
        .unwrap();
    let asset = d
        .assets()
        .upsert_root_domain(UpsertRootDomainReq {
            domain: "follow-up.example.test".into(),
            task_id: task.id,
            ..Default::default()
        })
        .await
        .unwrap();
    let store = d.exploration(task.exploration_id);
    let node = store
        .add_node(
            KIND_FINDING,
            &json!({"summary":"source"}),
            5,
            "confirmed",
            "worker",
            &[asset],
        )
        .await
        .unwrap();
    let finding = d
        .add_finding(
            task.id,
            node,
            "test",
            "source",
            SEVERITY_HIGH,
            "source",
            "",
            "worker",
            &[asset],
        )
        .await
        .unwrap();

    let audit_input = Activity {
        worker: "system".into(),
        kind: "text".into(),
        summary: "Manually submitted vulnerability deep-exploitation intent".into(),
        detail: "Verify exploitability and build an evidence chain".into(),
        ..Default::default()
    };
    let (intent, audit) = store
        .add_finding_follow_up_intent(
            finding,
            node,
            "Verify exploitability and build an evidence chain",
            audit_input.clone(),
        )
        .await
        .unwrap();
    let second_audit = Activity {
        detail: "Go deeper via another path".into(),
        ..audit_input.clone()
    };
    let (second, _) = store
        .add_finding_follow_up_intent(finding, node, "Go deeper via another path", second_audit)
        .await
        .unwrap();
    assert_ne!(
        second, intent,
        "repeated follow-up submissions must create distinct intents"
    );
    let expected = format!("{} #{intent}", audit_input.summary);
    assert!(
        audit.id > 0 && audit.node_id == Some(intent) && audit.summary == expected,
        "persisted audit mismatch: {audit:?}"
    );

    let n = store.get_node(intent).await.unwrap().expect("node");
    assert!(
        n.kind == "intent" && n.priority == 10 && n.state == "open" && n.origin == "human",
        "{n:?}"
    );
    let anchors: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2",
    )
    .bind(intent)
    .bind(asset)
    .fetch_one(&d.pool)
    .await
    .unwrap();
    let edges: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel='derived_from' AND dst_id=$3")
        .bind(task.exploration_id)
        .bind(node)
        .bind(intent)
        .fetch_one(&d.pool)
        .await
        .unwrap();
    assert_eq!((anchors, edges), (1, 1), "follow-up lineage");
    let persisted: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM activity WHERE id=$1 AND exploration_id=$2 AND node_id=$3 AND worker='system' AND summary=$4")
        .bind(audit.id)
        .bind(task.exploration_id)
        .bind(intent)
        .bind(&expected)
        .fetch_one(&d.pool)
        .await
        .unwrap();
    assert_eq!(persisted, 1, "atomic audit count");

    // Go also rolls back on an invalid metadata blob; a serde_json::Value cannot be
    // invalid, so only the missing-source-node path is ported.
    sqlx::query("DELETE FROM exploration_nodes WHERE id=$1")
        .bind(node)
        .execute(&d.pool)
        .await
        .unwrap();
    let r = store
        .add_finding_follow_up_intent(finding, node, "should fail", audit_input)
        .await;
    assert!(
        matches!(r, Err(apex_db::error::DbError::FindingOriginUnavailable)),
        "{r:?}"
    );
}
