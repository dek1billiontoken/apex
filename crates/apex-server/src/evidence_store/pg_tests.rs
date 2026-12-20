//! Postgres-backed evidence tests. They run only when `APEX_TEST_DATABASE_URL`
//! points at a Postgres server the tests may create databases on (each test
//! uses its own throwaway database, dropped at the end); otherwise they skip.
//!
//! ```text
//! APEX_TEST_DATABASE_URL=postgres://postgres@127.0.0.1:54329/postgres \
//!     cargo test -p apex-server evidence_store::pg_tests
//! ```

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, Ordering};

use apex_db::DB;
use apex_db::DbError;
use apex_db::finding_traffic::{RecordFindingInput, TrafficRef};
use apex_db::tasks::TaskCreateOptions;
use apex_traffic::ApexTraffic;
use axum::extract::{Path as AxPath, Query, State};
use axum::http::Method;
use chrono::Utc;
use serde_json::{Value, json};
use tempfile::TempDir;

use super::*;
use crate::handlers::exploration as h;
use crate::manager::Manager;
use crate::{Server, ServerOptions};

const TEST_SECRET_KEY: &str = "q83mBzV1k0c9u8Zr3o2L5nPx7YwT4eHsJd6AaFgRbIE=";
static SEQ: AtomicU32 = AtomicU32::new(0);

struct Fixture {
    db: Arc<DB>,
    admin_url: String,
    db_name: String,
    tmp: TempDir,
    traffic: Arc<ApexTraffic>,
    store: EvidenceStore,
}

impl Fixture {
    async fn new() -> Option<Self> {
        let url = std::env::var("APEX_TEST_DATABASE_URL")
            .ok()
            .filter(|u| !u.trim().is_empty())?;
        let mut u = url::Url::parse(&url).expect("APEX_TEST_DATABASE_URL");
        let db_name = format!(
            "apex_ev_{}_{}_{}",
            std::process::id(),
            Utc::now().timestamp_millis(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        );
        u.set_path(&format!("/{db_name}"));
        let db = Arc::new(DB::open(u.as_str()).await.expect("open test database"));
        let tmp = TempDir::new().unwrap();
        let keys = tmp.path().join("keys");
        std::fs::create_dir_all(&keys).unwrap();
        std::fs::write(keys.join("secret.key"), format!("{TEST_SECRET_KEY}\n")).unwrap();
        db.init_secrets(&keys).await.expect("init secrets");
        let traffic = ApexTraffic::open(tmp.path().join("traffic"), "").unwrap();
        let store = EvidenceStore::new(
            db.clone(),
            Some(traffic.clone()),
            tmp.path().join("evidence"),
        );
        Some(Self {
            db,
            admin_url: url,
            db_name,
            tmp,
            traffic,
            store,
        })
    }

    /// A task and its exploration id.
    async fn task(&self, sources: Vec<i64>) -> (i64, i64) {
        let t = self
            .db
            .create_task_with_options(
                "evidence test",
                "goal",
                TaskCreateOptions {
                    source_task_ids: sources,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        (t.id, t.exploration_id)
    }

    fn exchange(&self, id: &str, host: &str, req: &[u8], resp: &[u8]) {
        let rb = self.traffic.spill(req, "text/plain");
        let pb = self.traffic.spill(resp, "text/plain");
        self.traffic
            .insert_exchange(
                id,
                1_700_000_000,
                host,
                "POST",
                "/login",
                &format!("https://{host}/login?a=<1>&b=2"),
                200,
                "text/plain",
                req.len() as i64,
                resp.len() as i64,
                "POST /login HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer abc\r\n\r\n",
                &rb,
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n",
                &pb,
            )
            .unwrap();
    }

    async fn finding(&self, task: (i64, i64), refs: Vec<TrafficRef>) -> RecordedFinding {
        self.store
            .record(
                RecordFindingInput {
                    task_id: task.0,
                    exploration_id: task.1,
                    vuln_class: "sqli".into(),
                    name: "SQLi".into(),
                    severity: "High".into(),
                    summary: "s".into(),
                    worker: "worker".into(),
                    ..Default::default()
                },
                refs,
            )
            .await
            .expect("record finding")
    }

    async fn finish(self) {
        let Fixture {
            db,
            admin_url,
            db_name,
            tmp,
            store,
            ..
        } = self;
        drop(store);
        db.pool.close().await;
        if let Ok(mut u) = url::Url::parse(&admin_url) {
            u.set_path("/postgres");
            if let Ok(pool) = sqlx::PgPool::connect(u.as_str()).await {
                let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                    "DROP DATABASE IF EXISTS \"{db_name}\" WITH (FORCE)"
                )))
                .execute(&pool)
                .await;
            }
        }
        drop(tmp);
    }
}

fn tref(id: &str, role: &str, note: &str) -> TrafficRef {
    TrafficRef {
        traffic_id: id.into(),
        role: role.into(),
        note: note.into(),
    }
}

macro_rules! fixture {
    () => {
        match Fixture::new().await {
            Some(f) => f,
            None => {
                eprintln!("skipped: APEX_TEST_DATABASE_URL not set");
                return;
            }
        }
    };
}

fn blob_exists(dir: &Path, hash: &str) -> bool {
    evidence_hash_path(dir, hash).unwrap().exists()
}

#[tokio::test]
async fn record_then_bind_is_idempotent_and_versioned() {
    let f = fixture!();
    f.exchange("t1", "app.example.com", b"user=a&pw=b", b"welcome <b>");
    f.exchange("t2", "app.example.com", b"", &vec![7u8; 100_000]); // blob-spilled response
    let task = f.task(vec![]).await;

    let rec = f
        .finding(task, vec![tref("t1", "proof", "the login")])
        .await;
    let tr = rec.traffic.as_ref().unwrap();
    assert_eq!(tr.version, 1);
    assert_eq!(tr.bindings.len(), 1);
    let b = &tr.bindings[0];
    assert_eq!(
        (b.role.as_str(), b.note.as_str(), b.position),
        ("proof", "the login", 0)
    );
    // Heads survive the sealed column round trip; ids are content-derived.
    assert!(b.snapshot.req_head.contains("Authorization: Bearer abc"));
    assert_eq!(b.snapshot.id, traffic_snapshot_id(&b.snapshot));
    assert!(blob_exists(&f.store.dir, &b.snapshot.resp_hash));

    // Duplicate t1 keeps its original note; t2 is appended; version bumps once.
    let out = f
        .store
        .bind(
            rec.finding_id,
            vec![
                tref("t1", "supporting", "overwrite?"),
                tref("t2", "", "big"),
            ],
        )
        .await
        .unwrap();
    assert_eq!(out.version, 2);
    assert_eq!(out.bindings.len(), 2);
    assert_eq!(out.bindings[0].note, "the login");
    assert_eq!(
        (out.bindings[1].role.as_str(), out.bindings[1].position),
        ("supporting", 1)
    );

    // Re-binding the same refs changes nothing, not even the version.
    let again = f
        .store
        .bind(rec.finding_id, vec![tref("t2", "", "")])
        .await
        .unwrap();
    assert_eq!(again.version, 2);

    // Bodies come back byte for byte, verified against the snapshot.
    let (mut file, len) = f
        .store
        .open_body(&out.bindings[1].snapshot, "response")
        .unwrap();
    let mut got = Vec::new();
    std::io::Read::read_to_end(&mut file, &mut got).unwrap();
    assert_eq!((len, got.len()), (100_000, 100_000));
    assert!(got.iter().all(|b| *b == 7));
    f.finish().await;
}

#[tokio::test]
async fn bind_is_atomic_and_rejects_bad_input() {
    let f = fixture!();
    f.exchange("t1", "a.example.com", b"a", b"b");
    let task = f.task(vec![]).await;
    let rec = f.finding(task, vec![]).await;
    assert_eq!(rec.traffic.as_ref().unwrap().version, 0);

    // One unknown ref fails the whole batch: nothing is bound, version unchanged.
    let err = f
        .store
        .bind(
            rec.finding_id,
            vec![tref("t1", "proof", ""), tref("nope", "proof", "")],
        )
        .await
        .unwrap_err();
    assert!(err.to_string().contains("traffic nope"), "{err}");
    let list = f.db.get_finding_traffic(rec.finding_id).await.unwrap();
    assert_eq!((list.bindings.len(), list.version), (0, 0));

    assert!(matches!(
        f.store
            .bind(rec.finding_id, vec![tref("t1", "bogus", "")])
            .await,
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        f.store
            .bind(rec.finding_id, vec![tref("  ", "proof", "")])
            .await,
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        f.store.bind(999_999, vec![tref("t1", "proof", "")]).await,
        Err(DbError::FindingNotFound)
    ));
    // No capture store: refusing beats pretending.
    let no_traffic = EvidenceStore::new(f.db.clone(), None, f.tmp.path().join("evidence"));
    let err = no_traffic
        .bind(rec.finding_id, vec![tref("t1", "proof", "")])
        .await
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("traffic recording store unavailable")
    );
    assert!(no_traffic.traffic_exists("t1").await.is_err());
    assert!(f.store.traffic_exists("t1").await.unwrap());
    assert!(!f.store.traffic_exists("zz").await.unwrap());
    f.finish().await;
}

#[tokio::test]
async fn bind_refuses_findings_of_deleted_or_archived_tasks() {
    let f = fixture!();
    f.exchange("t1", "a.example.com", b"a", b"b");
    let task = f.task(vec![]).await;
    let rec = f.finding(task, vec![]).await;
    sqlx::query("UPDATE tasks SET deleted_at=now() WHERE id=$1")
        .bind(task.0)
        .execute(&f.db.pool)
        .await
        .unwrap();
    assert!(matches!(
        f.store
            .bind(rec.finding_id, vec![tref("t1", "proof", "")])
            .await,
        Err(DbError::TaskArchiveState)
    ));
    f.finish().await;
}

#[tokio::test]
async fn binding_lookup_and_tampered_blob() {
    let f = fixture!();
    f.exchange("t1", "a.example.com", b"req", b"resp");
    let task = f.task(vec![]).await;
    let rec = f.finding(task, vec![tref("t1", "proof", "")]).await;
    let bid = rec.traffic.as_ref().unwrap().bindings[0].id;
    let b = f.store.binding(rec.finding_id, bid).await.unwrap();
    assert_eq!(b.snapshot.source_traffic_id, "t1");
    assert!(matches!(
        f.store.binding(rec.finding_id, bid + 100).await,
        Err(DbError::EvidenceNotFound)
    ));
    let seen = f
        .store
        .with_binding(rec.finding_id, bid, |b| async move { Ok(b.id) })
        .await
        .unwrap();
    assert_eq!(seen, bid);

    std::fs::write(
        evidence_hash_path(&f.store.dir, &b.snapshot.resp_hash).unwrap(),
        b"RESP",
    )
    .unwrap();
    assert!(f.store.open_body(&b.snapshot, "response").is_err());
    f.finish().await;
}

#[tokio::test]
async fn collect_reaps_unreferenced_snapshots_after_grace() {
    let f = fixture!();
    f.exchange("t1", "a.example.com", b"req-body", b"resp-body");
    let task = f.task(vec![]).await;
    let rec = f.finding(task, vec![tref("t1", "proof", "")]).await;
    let tr = rec.traffic.unwrap();
    let (bid, snap) = (tr.bindings[0].id, tr.bindings[0].snapshot.clone());

    // Referenced: nothing is marked or removed, even far in the future.
    let far = Utc::now() + chrono::Duration::days(30);
    f.store.collect(far).await.unwrap();
    assert!(blob_exists(&f.store.dir, &snap.resp_hash));
    let marked: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM traffic_evidence_snapshots WHERE unreferenced_at IS NOT NULL",
    )
    .fetch_one(&f.db.pool)
    .await
    .unwrap();
    assert_eq!(marked, 0);

    // Unbind: the next pass only marks it, the pass 25h later deletes row and blobs.
    f.db.edit_finding_traffic(rec.finding_id, bid, tr.version, None, None, true, None)
        .await
        .unwrap();
    let now = Utc::now();
    f.store.collect(now).await.unwrap();
    let rows = || async {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM traffic_evidence_snapshots")
            .fetch_one(&f.db.pool)
            .await
            .unwrap()
    };
    assert_eq!(rows().await, 1);
    assert!(blob_exists(&f.store.dir, &snap.resp_hash));
    f.store
        .collect(now + chrono::Duration::hours(25))
        .await
        .unwrap();
    assert_eq!(rows().await, 0);
    assert!(!blob_exists(&f.store.dir, &snap.resp_hash));
    assert!(!blob_exists(&f.store.dir, &snap.req_hash));
    f.finish().await;
}

#[tokio::test]
async fn export_staging_and_archive_install_roundtrip() {
    let f = fixture!();
    f.exchange("t1", "a.example.com", b"req-body", b"resp-body");
    let task = f.task(vec![]).await;
    let rec = f.finding(task, vec![tref("t1", "proof", "")]).await;
    sqlx::query("UPDATE findings SET report='the report' WHERE id=$1")
        .bind(rec.finding_id)
        .execute(&f.db.pool)
        .await
        .unwrap();
    let finding = f.db.get_finding(rec.finding_id).await.unwrap().unwrap();

    let stage = f.tmp.path().join("stage");
    let staged = f
        .store
        .stage_findings_export(vec![finding], stage.clone(), true)
        .await
        .unwrap();
    assert_eq!(staged[0].traffic_count, 1);
    assert_eq!(staged[0].report, "the report");
    assert_eq!(staged[0].evidence_version, 1);
    let snap = staged[0].traffic_bindings[0].snapshot.clone();
    assert!(blob_exists(&stage, &snap.req_hash));

    // A fresh store dir accepts the archived bodies only with intact metadata.
    let other = EvidenceStore::new(f.db.clone(), None, f.tmp.path().join("evidence2"));
    let mut forged = snap.clone();
    forged.url = "https://elsewhere/".into();
    assert!(
        other
            .install_snapshots(vec![forged], stage.clone())
            .await
            .unwrap_err()
            .to_string()
            .contains("metadata hash mismatch")
    );
    let restored = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = restored.clone();
    other
        .with_installed_snapshots(vec![snap.clone()], stage.clone(), || async move {
            flag.store(true, Ordering::SeqCst);
            Ok(())
        })
        .await
        .unwrap();
    assert!(restored.load(Ordering::SeqCst));
    assert!(blob_exists(&other.dir, &snap.resp_hash));

    // copy_snapshots makes private copies elsewhere.
    let dest = f.tmp.path().join("copy");
    f.store
        .copy_snapshots(vec![snap.clone()], dest.clone())
        .await
        .unwrap();
    assert!(blob_exists(&dest, &snap.resp_hash));
    f.finish().await;
}

async fn server(f: &Fixture) -> Arc<Server> {
    let mgr = Arc::new(Manager {
        db: f.db.clone(),
        traffic: Some(f.traffic.clone()),
        data_dir: f.tmp.path().to_path_buf(),
        proxy_addr: String::new(),
        workers: 1,
    });
    Server::new(
        mgr,
        f.tmp.path().join("skills"),
        f.tmp.path().to_path_buf(),
        f.tmp.path().join("keys2"),
        ServerOptions::default(),
    )
    .await
    .expect("server")
}

fn q(context_task: Option<i64>) -> Query<h::FindingTrafficQuery> {
    Query(h::FindingTrafficQuery {
        context_task: context_task.map(|t| t.to_string()),
        ..Default::default()
    })
}

fn bytes(v: Value) -> axum::body::Bytes {
    axum::body::Bytes::from(v.to_string())
}

#[tokio::test]
async fn http_handlers_follow_the_go_contract() {
    let f = fixture!();
    let srv = server(&f).await;
    f.exchange(
        "t1",
        "a.example.com",
        b"req-body",
        "Привет <wörld>".as_bytes(),
    );
    f.exchange("t2", "a.example.com", b"", b"second");
    let (parent, parent_exp) = f.task(vec![]).await;
    let (child, _) = f.task(vec![parent]).await;
    let (stranger, _) = f.task(vec![]).await;
    let rec = f.finding((parent, parent_exp), vec![]).await;
    let id = rec.finding_id;

    // Bind validation.
    let err = h::bind_finding_traffic(
        State(srv.clone()),
        AxPath(id),
        q(None),
        bytes(json!({"traffic_refs": []})),
    )
    .await
    .unwrap_err();
    assert_eq!(
        (err.status.as_u16(), err.message.as_str()),
        (400, "no traffic selected")
    );
    let err = h::bind_finding_traffic(State(srv.clone()), AxPath(id), q(None), "not json".into())
        .await
        .unwrap_err();
    assert_eq!(err.status.as_u16(), 400);
    let err = h::bind_finding_traffic(State(srv.clone()), AxPath(0), q(None), bytes(json!({})))
        .await
        .unwrap_err();
    assert_eq!(
        (err.status.as_u16(), err.message.as_str()),
        (400, "invalid finding id")
    );
    let err = h::bind_finding_traffic(
        State(srv.clone()),
        AxPath(424242),
        q(None),
        bytes(json!({"traffic_refs":[{"traffic_id":"t1"}]})),
    )
    .await
    .unwrap_err();
    assert_eq!(
        (err.status.as_u16(), err.message.as_str()),
        (404, "finding not found")
    );
    let err = h::bind_finding_traffic(
        State(srv.clone()),
        AxPath(id),
        q(None),
        bytes(json!({"traffic_refs":[{"traffic_id":"ghost"}]})),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status.as_u16(), 422, "{}", err.message);

    // Context-task access: unrelated task cannot see it, inheriting task is read-only.
    for (task, status) in [(stranger, 404), (child, 403)] {
        let err = h::bind_finding_traffic(
            State(srv.clone()),
            AxPath(id),
            q(Some(task)),
            bytes(json!({"traffic_refs":[{"traffic_id":"t1"}]})),
        )
        .await
        .unwrap_err();
        assert_eq!(err.status.as_u16(), status, "{}", err.message);
    }
    let err = h::get_finding_traffic(State(srv.clone()), AxPath(id), q(Some(stranger)))
        .await
        .unwrap_err();
    assert_eq!(
        (err.status.as_u16(), err.message.as_str()),
        (404, "finding not available in task context")
    );
    let err = h::get_finding_traffic(State(srv.clone()), AxPath(id), q(Some(987_654)))
        .await
        .unwrap_err();
    assert_eq!(
        (err.status.as_u16(), err.message.as_str()),
        (404, "context task not found")
    );
    // Reading through the inheriting task is fine.
    let _ = h::get_finding_traffic(State(srv.clone()), AxPath(id), q(Some(child)))
        .await
        .unwrap();

    // Successful bind from the owning task; the summary drops heads, ids are strings.
    let out = h::bind_finding_traffic(
        State(srv.clone()),
        AxPath(id),
        q(Some(parent)),
        bytes(json!({"traffic_refs":[{"traffic_id":"t1","role":"proof","note":"n"},{"traffic_id":"t2"}]})),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(out["version"], 1);
    assert_eq!(out["finding_id"], id.to_string());
    let b0 = &out["bindings"][0];
    assert!(b0["id"].is_string());
    assert!(b0["snapshot"].get("req_head").is_none() && b0["snapshot"].get("resp_head").is_none());
    let bid1: i64 = b0["id"].as_str().unwrap().parse().unwrap();
    let bid2: i64 = out["bindings"][1]["id"].as_str().unwrap().parse().unwrap();

    // Detail: previews plus the binding with its heads.
    let d = h::get_finding_traffic_detail(State(srv.clone()), AxPath((id, bid1)), q(None))
        .await
        .unwrap()
        .0;
    assert_eq!(d["response"]["content"], "Привет <wörld>");
    assert_eq!(d["request"]["content"], "req-body");
    assert!(
        d["binding"]["snapshot"]["req_head"]
            .as_str()
            .unwrap()
            .contains("POST /login")
    );
    let err = h::get_finding_traffic_detail(State(srv.clone()), AxPath((id, 999_999)), q(None))
        .await
        .unwrap_err();
    assert_eq!(err.status.as_u16(), 404);

    // Body preview + download.
    let body_q = |side: &str, extra: &dyn Fn(&mut h::FindingTrafficQuery)| {
        let mut qq = h::FindingTrafficQuery {
            side: Some(side.into()),
            ..Default::default()
        };
        extra(&mut qq);
        Query(qq)
    };
    let p = h::get_finding_traffic_body(
        State(srv.clone()),
        AxPath((id, bid2)),
        body_q("response", &|q| {
            q.offset = Some("2".into());
            q.length = Some("3".into());
        }),
    )
    .await
    .unwrap();
    let p: Value =
        serde_json::from_slice(&axum::body::to_bytes(p.into_body(), 1 << 20).await.unwrap())
            .unwrap();
    assert_eq!(
        (
            p["content"].as_str().unwrap(),
            p["next_offset"].as_i64().unwrap(),
            p["truncated"].as_bool().unwrap()
        ),
        ("con", 5, true)
    );
    let err = h::get_finding_traffic_body(
        State(srv.clone()),
        AxPath((id, bid2)),
        body_q("response", &|q| q.offset = Some("x".into())),
    )
    .await
    .unwrap_err();
    assert_eq!(err.status.as_u16(), 422);
    let err =
        h::get_finding_traffic_body(State(srv.clone()), AxPath((id, bid2)), body_q("", &|_| {}))
            .await
            .unwrap_err();
    assert_eq!(err.status.as_u16(), 422);
    let dl = h::get_finding_traffic_body(
        State(srv.clone()),
        AxPath((id, bid2)),
        body_q("response", &|q| q.download = Some("1".into())),
    )
    .await
    .unwrap();
    assert_eq!(dl.headers()["content-type"], "application/octet-stream");
    assert_eq!(dl.headers()["x-content-type-options"], "nosniff");
    assert_eq!(
        dl.headers()["content-disposition"],
        format!("attachment; filename=\"evidence-{bid2}-response.bin\"")
    );
    assert_eq!(dl.headers()["content-length"], "6");
    assert_eq!(
        &axum::body::to_bytes(dl.into_body(), 1 << 20).await.unwrap()[..],
        b"second"
    );

    // Edit: stale version conflicts (409), the inherited task may not edit (403), then
    // role/note, reorder and delete bump the version.
    let edit = |method: Method, bid: i64, task: Option<i64>, body: Value| {
        let srv = srv.clone();
        async move {
            h::edit_finding_traffic(State(srv), method, AxPath((id, bid)), q(task), bytes(body))
                .await
        }
    };
    assert_eq!(
        edit(
            Method::PATCH,
            bid1,
            None,
            json!({"version": 99, "note": "x"})
        )
        .await
        .unwrap_err()
        .status
        .as_u16(),
        409
    );
    assert_eq!(
        edit(
            Method::PATCH,
            bid1,
            Some(child),
            json!({"version": 1, "note": "x"})
        )
        .await
        .unwrap_err()
        .status
        .as_u16(),
        403
    );
    assert_eq!(
        edit(Method::PATCH, bid1, None, json!({"note": "x"}))
            .await
            .unwrap_err()
            .status
            .as_u16(),
        400
    );
    assert_eq!(
        edit(
            Method::PATCH,
            bid1,
            None,
            json!({"version": 1, "role": "weird"})
        )
        .await
        .unwrap_err()
        .status
        .as_u16(),
        422
    );
    let out = edit(
        Method::PATCH,
        bid1,
        None,
        json!({"version": 1, "role": "verification", "note": "edited"}),
    )
    .await
    .unwrap()
    .0;
    assert_eq!(
        (out["version"].as_i64(), out["bindings"][0]["note"].as_str()),
        (Some(2), Some("edited"))
    );
    let reorder = |version: i64, ids: Value| {
        let srv = srv.clone();
        async move {
            h::reorder_finding_traffic(
                State(srv),
                Method::PUT,
                AxPath(id),
                q(None),
                bytes(json!({"version": version, "binding_ids": ids})),
            )
            .await
        }
    };
    assert_eq!(
        reorder(2, json!(["x"])).await.unwrap_err().status.as_u16(),
        400
    );
    assert_eq!(
        reorder(2, json!([bid2.to_string()]))
            .await
            .unwrap_err()
            .status
            .as_u16(),
        409
    ); // incomplete order
    let out = reorder(2, json!([bid2.to_string(), bid1.to_string()]))
        .await
        .unwrap()
        .0;
    assert_eq!(out["version"], 3);
    assert_eq!(out["bindings"][0]["id"], bid2.to_string());
    let out = edit(Method::DELETE, bid2, None, json!({"version": 3}))
        .await
        .unwrap()
        .0;
    assert_eq!(
        (
            out["version"].as_i64(),
            out["bindings"].as_array().unwrap().len()
        ),
        (Some(4), 1)
    );
    assert_eq!(
        edit(Method::DELETE, bid2, None, json!({"version": 4}))
            .await
            .unwrap_err()
            .status
            .as_u16(),
        404
    );
    f.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bind_finding_traffic_tool_end_to_end() {
    use apex_agent::core::ApexCoreTool;
    use apex_agent::ctx::AgentContext;
    use apex_agent::runinfo::{RunInfo, with_run_info};

    let f = fixture!();
    let srv = server(&f).await;
    f.exchange("t1", "a.example.com", b"req", b"resp");
    let (task, exp) = f.task(vec![]).await;
    let (other_task, _) = f.task(vec![]).await;
    let rec = f.finding((task, exp), vec![]).await;
    let id = rec.finding_id;

    let run_as = |task_id: i64| -> Arc<dyn ApexCoreTool> {
        let ctx = with_run_info(
            &AgentContext::background(),
            RunInfo {
                task_id,
                ..Default::default()
            },
        );
        crate::finding_workflow::bind_finding_traffic_tool(
            srv.clone(),
            Arc::new(move || ctx.clone()),
        )
    };
    let call = |tool: &Arc<dyn ApexCoreTool>, input: Value| {
        let tool = tool.clone();
        async move {
            tokio::task::spawn_blocking(move || tool.call(input, None).unwrap())
                .await
                .unwrap()
        }
    };
    let input = json!({"finding_id": id.to_string(), "traffic_refs": [{"traffic_id": "t1", "role": "proof"}]});

    // The switch is off by default.
    let r = call(&run_as(task), input.clone()).await;
    assert!(
        r.is_error
            && r.text
                .contains("agent automatic traffic binding is disabled"),
        "{}",
        r.text
    );
    srv.db()
        .set_bool(crate::finding_workflow::SETTING_AGENT_TRAFFIC_BINDING, true)
        .await
        .unwrap();

    // Access stays as strict as Go: another task's finding is refused, nothing is bound.
    let r = call(&run_as(other_task), input.clone()).await;
    assert!(
        r.is_error && r.text.contains("the current task cannot read this finding"),
        "{}",
        r.text
    );
    assert_eq!(
        f.db.get_finding_traffic(id).await.unwrap().bindings.len(),
        0
    );

    let r = call(
        &run_as(task),
        json!({"finding_id": id.to_string(), "traffic_refs": []}),
    )
    .await;
    assert!(
        r.is_error
            && r.text
                .contains("requires at least one verified traffic_refs"),
        "{}",
        r.text
    );

    let r = call(&run_as(task), input).await;
    assert!(!r.is_error, "{}", r.text);
    let v: Value = serde_json::from_str(&r.text).unwrap();
    assert_eq!(v["version"], 1);
    assert!(v["bindings"][0]["snapshot"].get("req_head").is_none());
    f.finish().await;
}

#[tokio::test]
async fn startup_seed_is_safe_on_a_fresh_database() {
    let f = fixture!();
    let srv = server(&f).await;
    // Seeding ran inside Server::new; running it again is a no-op.
    crate::finding_workflow::seed_finding_workflow_tools(&srv).await;
    assert_eq!(
        srv.db()
            .get_setting("finding_workflow_tools_v2_reporter")
            .await
            .unwrap()
            .as_deref(),
        Some("true")
    );
    f.finish().await;
}
