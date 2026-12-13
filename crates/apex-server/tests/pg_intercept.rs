//! PostgreSQL-backed interceptor tests, ported from Go
//! `server/intercept_batch_decide_test.go`, `intercept_always_allow_pg_test.go`,
//! `intercept_decided_by_test.go` and the chat-bridge approval decide path. Need
//! `APEX_TEST_DATABASE_URL`.

use std::sync::Arc;

use apex_db::testpg::TestDb;
use apex_intercept as ic;
use apex_server::auth::SessionClaims;
use apex_server::chatbridge_approvals::{ApprovalBackend, DecideOutcome};
use apex_server::chatbridge_commands::DbBridgeBackend;
use apex_server::handlers::intercept as h;
use apex_server::manager::Manager;
use apex_server::{Server, ServerOptions};
use axum::extract::{Path, State};
use axum::http::HeaderMap;
use axum::{Extension, Json};
use ic::InterceptDb;
use serde_json::{json, Value};

async fn server(t: &TestDb) -> Arc<Server> {
    t.init_secrets().await.unwrap();
    let dir = std::env::temp_dir().join(format!("apex-test-ic-{}", uuid::Uuid::new_v4().simple()));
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

fn claims() -> Extension<SessionClaims> {
    Extension(SessionClaims {
        pwd: 0,
        iss: String::new(),
        aud: Vec::new(),
        sub: "alice".into(),
        jti: String::new(),
        exp: i64::MAX,
        iat: 0,
        role: "admin".into(),
        uid: 0,
        epoch: 0,
    })
}

async fn pending(srv: &Server, scope: &str, cmd: &str) -> i64 {
    let input = serde_json::to_vec(&json!({ "command": cmd })).unwrap();
    let db = ic_db(srv);
    db.create_intercept_pending(
        0,
        0,
        scope,
        "test",
        "Bash",
        &input,
        "fixture",
        &ic::InterceptAudit::default(),
    )
    .await
    .unwrap()
}

fn ic_db(srv: &Server) -> apex_server::intercept_db::PgInterceptDb {
    apex_server::intercept_db::PgInterceptDb::new(srv.mgr.db.clone())
}

async fn batch(srv: &Arc<Server>, body: Value) -> Result<Value, apex_server::error::ApiError> {
    h::intercept_batch_decide(
        State(srv.clone()),
        claims(),
        HeaderMap::new(),
        Json(serde_json::from_value(body).unwrap()),
    )
    .await
    .map(|j| j.0)
}

// Go TestInterceptBatchDecideHTTP.
#[tokio::test]
async fn pending_list_batch_decide_and_empty_target_pin() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let scope = "approval-http-batch-decide";
    let id1 = pending(&srv, scope, "ls").await;
    let id2 = pending(&srv, scope, "nmap -sV target.example").await;
    let id3 = pending(&srv, scope, "sudo rm -rf / ; cat /etc/shadow").await;

    // The pending JSON keeps the row fields and adds risk.
    let list = h::intercept_list_pending(State(srv.clone()))
        .await
        .unwrap()
        .0;
    let mut levels = std::collections::HashMap::new();
    for item in list["pending"].as_array().unwrap() {
        let id = item["id"].as_i64().unwrap();
        for key in [
            "id",
            "status",
            "tool_name",
            "tool_input",
            "created_at",
            "decided_by",
        ] {
            assert!(item.get(key).is_some(), "field {key} missing from {item}");
        }
        let risk = &item["risk"];
        assert!(
            risk["level"].is_string() && risk["score"].is_number() && risk["reasons"].is_array(),
            "{item}"
        );
        levels.insert(id, risk["level"].as_str().unwrap().to_string());
    }
    assert_eq!(
        (
            levels[&id1].as_str(),
            levels[&id2].as_str(),
            levels[&id3].as_str()
        ),
        ("low", "medium", "high"),
        "{levels:?}"
    );
    let one = h::intercept_get_one(State(srv.clone()), Path(id3))
        .await
        .unwrap()
        .0;
    assert_eq!(one["risk"]["level"], "high");

    // Duplicates are decided once.
    let out = batch(&srv, json!({"ids":[id1,id2,id1],"decision":"allowed"}))
        .await
        .unwrap();
    assert_eq!(
        (out["decided"].clone(), out["failed"].clone()),
        (json!(2), json!(0)),
        "{out}"
    );
    assert_eq!(
        out["results"],
        json!([{"id":id1,"ok":true},{"id":id2,"ok":true}])
    );

    // An already decided id fails alone; the rest of the batch is decided.
    let out = batch(&srv, json!({"ids":[id1,id3],"decision":"denied"}))
        .await
        .unwrap();
    assert_eq!(
        (out["decided"].clone(), out["failed"].clone()),
        (json!(1), json!(1)),
        "{out}"
    );
    assert_eq!(out["results"][0]["ok"], false);
    assert!(
        out["results"][0]["error"]
            .as_str()
            .unwrap()
            .contains("already"),
        "{out}"
    );
    assert_eq!(out["results"][1], json!({"id":id3,"ok":true}));
    for (id, want) in [(id1, "allowed"), (id2, "allowed"), (id3, "denied")] {
        let p = srv.db().get_intercept_pending(id).await.unwrap().unwrap();
        assert_eq!(
            (p.status.as_str(), p.decided_by.as_str()),
            (want, "human"),
            "row {id}"
        );
        assert!(p.decided_at.is_some());
    }

    // A target request without an address cannot be approved: it stays pending
    // (422 on the single route), the other id in the batch is still approved.
    let on = Some(true);
    let task = srv
        .db()
        .create_task_with_options(
            "approval batch decide",
            "target request fixture",
            apex_db::tasks::TaskCreateOptions {
                target_gate: on,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (empty, created) = srv
        .db()
        .find_or_create_target_request(apex_db::target_pins::TargetRequest {
            scope: apex_db::target_pins::TargetScopeRef {
                task_id: task.id,
                conversation_id: 0,
            },
            host: "empty.example.com".into(),
            port: 443,
            tool_name: "WebFetch".into(),
            tool_input: br#"{"url":"https://empty.example.com/"}"#.to_vec(),
            reason: "test".into(),
            audit: Some(apex_db::intercept_detail::InterceptAudit {
                targets: vec![apex_db::intercept_detail::InterceptTarget {
                    host: "empty.example.com".into(),
                    port: 443,
                    outcome: "requested".into(),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(created);
    let id4 = pending(&srv, scope, "echo ok").await;
    let out = batch(&srv, json!({"ids":[empty,id4],"decision":"allowed"}))
        .await
        .unwrap();
    assert_eq!(
        (out["decided"].clone(), out["failed"].clone()),
        (json!(1), json!(1)),
        "{out}"
    );
    assert_eq!(out["results"][0]["ok"], false);
    assert_eq!(out["results"][1], json!({"id":id4,"ok":true}));
    let e = h::intercept_decide(
        State(srv.clone()),
        claims(),
        HeaderMap::new(),
        Path(empty),
        Json(serde_json::from_value(json!({"decision":"allowed"})).unwrap()),
    )
    .await
    .unwrap_err();
    assert_eq!(e.status.as_u16(), 422);
    let p = srv
        .db()
        .get_intercept_pending(empty)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(p.status, "pending");
    // Denying it works and unlocks nothing.
    let _ = h::intercept_decide(
        State(srv.clone()),
        claims(),
        HeaderMap::new(),
        Path(empty),
        Json(serde_json::from_value(json!({"decision":"denied"})).unwrap()),
    )
    .await
    .unwrap();
    assert_eq!(
        srv.db()
            .get_intercept_pending(empty)
            .await
            .unwrap()
            .unwrap()
            .status,
        "denied"
    );
    assert!(srv
        .db()
        .list_target_pins(apex_db::target_pins::TargetScopeRef {
            task_id: task.id,
            conversation_id: 0
        })
        .await
        .unwrap()
        .is_empty());

    // Bad requests.
    for body in [
        json!({"ids":[],"decision":"allowed"}),
        json!({"decision":"allowed"}),
        json!({"ids":(1..=101).collect::<Vec<i64>>(),"decision":"allowed"}),
        json!({"ids":[0],"decision":"allowed"}),
        json!({"ids":[-3],"decision":"denied"}),
        json!({"ids":[id4],"decision":"maybe"}),
    ] {
        let e = batch(&srv, body.clone()).await.unwrap_err();
        assert_eq!(e.status.as_u16(), 400, "{body}");
    }
}

// Go TestInterceptAlwaysAllow*: the rule comes from the stored row.
#[tokio::test]
async fn always_allow_creates_one_argv_rule_and_refreshes_the_interceptor() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let id = pending(&srv, "always-allow", "nmap -sV target.example").await;
    let call = br#"{"command":"nmap -sV other.example"}"#;
    // Warm the rule cache: no rule yet, so nothing matches nmap.
    assert!(srv
        .interceptor
        .match_call("Bash", call)
        .await
        .is_none_or(|d| d.action != "allow"));

    let first = h::intercept_always_allow(State(srv.clone()), Path(id))
        .await
        .unwrap()
        .0;
    assert_eq!(first["created"], true, "{first}");
    assert_eq!(first["rule"]["pattern"], "nmap -sV");
    assert_eq!(first["rule"]["priority"], -1000);
    // The cached rules were invalidated, so the new rule is live at once.
    let d = srv
        .interceptor
        .match_call("Bash", call)
        .await
        .expect("rule matches");
    assert_eq!(d.action, "allow");
    // A second press creates nothing.
    let second = h::intercept_always_allow(State(srv.clone()), Path(id))
        .await
        .unwrap()
        .0;
    assert_eq!(second["created"], false);
    let rules = srv.db().list_intercept_rules().await.unwrap();
    assert_eq!(
        rules
            .iter()
            .filter(|r| r.name.starts_with("always-allow"))
            .count(),
        1
    );

    // A denylisted program, a non-Bash call and a decided row are refused.
    let shell = pending(&srv, "always-allow", "bash -c id").await;
    let e = h::intercept_always_allow(State(srv.clone()), Path(shell))
        .await
        .unwrap_err();
    assert_eq!(e.status.as_u16(), 400);
    let input = serde_json::to_vec(&json!({"path":"/x"})).unwrap();
    let write = ic_db(&srv)
        .create_intercept_pending(
            0,
            0,
            "always-allow",
            "t",
            "Write",
            &input,
            "r",
            &ic::InterceptAudit::default(),
        )
        .await
        .unwrap();
    let e = h::intercept_always_allow(State(srv.clone()), Path(write))
        .await
        .unwrap_err();
    assert_eq!(e.status.as_u16(), 400);
    srv.db()
        .decide_intercept_pending(id, "denied")
        .await
        .unwrap();
    let e = h::intercept_always_allow(State(srv.clone()), Path(id))
        .await
        .unwrap_err();
    assert_eq!(e.status.as_u16(), 409);
    let e = h::intercept_always_allow(State(srv.clone()), Path(999_999))
        .await
        .unwrap_err();
    assert_eq!(e.status.as_u16(), 404);
}

#[tokio::test]
async fn rule_validation_matches_go() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let mk = |v: Value| -> h::InterceptRuleReq { serde_json::from_value(v).unwrap() };
    let ok = json!({"name":"n","match_target":"tool_input","match_type":"regex","pattern":"rm\\s","action":"deny"});
    assert!(h::validate_intercept_rule_req(&mk(ok.clone())).is_ok());
    let bad = |patch: Value| {
        let mut v = ok.clone();
        for (k, val) in patch.as_object().unwrap() {
            v[k] = val.clone();
        }
        h::validate_intercept_rule_req(&mk(v)).unwrap_err()
    };
    bad(json!({"name":""}));
    bad(json!({"match_target":"x"}));
    bad(json!({"match_type":"glob"}));
    bad(json!({"pattern":""}));
    bad(json!({"action":"maybe"}));
    bad(json!({"pattern":"("}));
    bad(json!({"match_type":"argv","match_target":"tool_name","pattern":"ls"}));
    // An allow rule over a shell is held to the always-allow denylist.
    bad(json!({"match_type":"argv","pattern":"bash","action":"allow"}));
    assert!(h::validate_intercept_rule_req(&mk(
        json!({"name":"n","match_target":"tool_input","match_type":"argv","pattern":"nmap","action":"allow"})
    ))
    .is_ok());

    // Creating a rule through the handler refreshes the interceptor.
    let call = br#"{"command":"curl http://x"}"#;
    assert!(srv.interceptor.match_call("Bash", call).await.is_none());
    let _ = h::intercept_create_rule(
        State(srv.clone()),
        Json(mk(json!({"name":"no curl","enabled":true,"match_target":"tool_input","match_type":"regex","pattern":"curl","action":"deny"}))),
    )
    .await
    .unwrap();
    assert_eq!(
        srv.interceptor
            .match_call("Bash", call)
            .await
            .unwrap()
            .action,
        "deny"
    );
}

// The adapter round-trips what the interceptor writes: audit, detail, resolve, complete.
#[tokio::test]
async fn adapter_audit_round_trip_and_resolution() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let db = ic_db(&srv);
    let audit = ic::InterceptAudit {
        run_id: "run-1".into(),
        tool_use_id: "tu-1".into(),
        correlation: "exact".into(),
        input_digest: "d".into(),
        initial_action: "ask".into(),
        initial_reason: "r".into(),
        execution_status: "pending".into(),
        judge_answers: vec![ic::JudgeAnswer {
            id: "q1".into(),
            answer: "no".into(),
            evidence: "e".into(),
        }],
        ..Default::default()
    };
    let id = db
        .create_intercept_pending(
            0,
            0,
            "77",
            "agent-x",
            "Bash",
            br#"{"command":"ls"}"#,
            "[model] looks fine",
            &audit,
        )
        .await
        .unwrap();
    let d = db.get_intercept_detail(id).await.unwrap().unwrap();
    assert_eq!(
        (d.row.status.as_str(), d.row.decision_source.as_str()),
        ("pending", "model")
    );
    assert_eq!(d.row.agent_name.as_deref(), Some("agent-x"));
    assert_eq!(d.row.tool_input, br#"{"command":"ls"}"#.to_vec());
    let a = d.audit.unwrap();
    assert_eq!((a.run_id.as_str(), a.judge_answers.len()), ("run-1", 1));

    assert!(db
        .resolve_intercept_by(id, "allowed", "allow", "ok", "human", "alice", "1.2.3.4")
        .await
        .unwrap());
    // Deciding twice reports false, never overwrites.
    assert!(!db
        .resolve_intercept_by(id, "denied", "deny", "no", "human", "bob", "")
        .await
        .unwrap());
    let a = db
        .get_intercept_detail(id)
        .await
        .unwrap()
        .unwrap()
        .audit
        .unwrap();
    assert_eq!(
        (
            a.approver.as_str(),
            a.approver_addr.as_str(),
            a.effective_action.as_str()
        ),
        ("alice", "1.2.3.4", "allow")
    );
    assert_eq!(a.execution_status, "awaiting_result");
    db.complete_intercept(id, "run-1", "tu-1", "ok", "output", false)
        .await
        .unwrap();
    let a = db
        .get_intercept_detail(id)
        .await
        .unwrap()
        .unwrap()
        .audit
        .unwrap();
    assert_eq!(
        (a.execution_status.as_str(), a.output.as_str()),
        ("ok", "output")
    );

    // Non-JSON tool input is refused, like Postgres would in Go.
    assert!(db
        .create_intercept_pending(
            0,
            0,
            "77",
            "a",
            "Bash",
            b"not json",
            "r",
            &ic::InterceptAudit::default()
        )
        .await
        .is_err());
    // Settling a target request is a system deny.
    let id2 = db
        .create_intercept_pending(
            0,
            0,
            "77",
            "a",
            "Bash",
            b"{}",
            "r",
            &ic::InterceptAudit::default(),
        )
        .await
        .unwrap();
    assert!(db
        .settle_target_request(id2, "denied", "gate off")
        .await
        .unwrap());
    let p = srv.db().get_intercept_pending(id2).await.unwrap().unwrap();
    assert_eq!(
        (p.status.as_str(), p.decided_by.as_str()),
        ("denied", "system")
    );
}

// The chat bridge presses decide through the server's interceptor: a waiting
// ask is released, a second press reports already decided.
#[tokio::test]
async fn chat_bridge_backend_decides_with_the_interceptor() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let handle = tokio::runtime::Handle::current();
    let bare = DbBridgeBackend::new(srv.mgr.db.clone(), srv.chatbridge.clone(), handle.clone());
    assert!(!bare.can_decide(), "no interceptor attached");

    let backend = Arc::new(
        DbBridgeBackend::new(srv.mgr.db.clone(), srv.chatbridge.clone(), handle)
            .with_interceptor(srv.interceptor.clone()),
    );
    assert!(backend.can_decide());

    srv.db()
        .create_intercept_rule(
            "ask ls",
            "tool_input",
            "regex",
            "^\\{\"command\":\"ls",
            "ask",
            "needs a look",
            10,
            true,
            false,
            0,
            "deny",
        )
        .await
        .unwrap();
    srv.interceptor.invalidate();
    let input = br#"{"command":"ls -la"}"#.to_vec();
    let dec = srv
        .interceptor
        .match_call("Bash", &input)
        .await
        .expect("ask rule");
    assert_eq!(dec.action, "ask");

    let ictx = ic::InterceptContext::default().with_task_context("55", "worker", None);
    let waiter = {
        let srv = srv.clone();
        let input = input.clone();
        tokio::spawn(async move {
            srv.interceptor
                .handle_ask(&ictx, 0, &dec, "Bash", &input)
                .await
        })
    };
    let id = loop {
        if let Some(p) = srv.db().list_pending_intercepts().await.unwrap().first() {
            break p.id;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };

    let b = backend.clone();
    let out = tokio::task::spawn_blocking(move || b.decide(id, true, "tg:42", "chat telegram:100"))
        .await
        .unwrap();
    assert!(matches!(out, DecideOutcome::Decided), "{out:?}");
    assert!(
        waiter.await.unwrap(),
        "the waiting call was released as allowed"
    );
    let d = srv.db().get_intercept_detail(id).await.unwrap().unwrap();
    assert_eq!(
        (
            d.row.pending.status.as_str(),
            d.row.pending.decided_by.as_str()
        ),
        ("allowed", "human")
    );
    let a = d.audit.unwrap();
    assert_eq!(
        (a.approver.as_str(), a.approver_addr.as_str()),
        ("tg:42", "chat telegram:100")
    );

    let b = backend.clone();
    let again =
        tokio::task::spawn_blocking(move || b.decide(id, false, "tg:43", "chat telegram:100"))
            .await
            .unwrap();
    assert!(matches!(again, DecideOutcome::AlreadyDecided), "{again:?}");
}

// The judge's reason prefix is what the database recognises as a model decision.
#[test]
fn judge_reason_prefix_is_the_database_model_prefix() {
    assert_eq!(
        ic::MODEL_REASON_PREFIX,
        apex_db::intercept::MODEL_REASON_PREFIX
    );
    assert!(apex_db::intercept::is_model_reason(
        &ic::intercept::judge_reason("deny", "")
    ));
}
