//! PostgreSQL-backed ports of the Go findings-export and task-delete response
//! checks: `finding_traffic_test.go` (export formats, scope/id validation) and
//! `core_test.go` (`DELETE /api/tasks/{id}` returns the delete-result body).
//! Need `APEX_TEST_DATABASE_URL`.

use std::sync::Arc;

use apex_db::constants::KIND_FINDING;
use apex_db::testpg::TestDb;
use apex_server::handlers::exploration::{FindingsExportQuery, findings_export};
use apex_server::handlers::tasks::delete_task;
use apex_server::manager::Manager;
use apex_server::{Server, ServerOptions};
use axum::Json;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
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

/// Two findings on one task: a high "Alpha" and a low "Beta".
async fn seed(srv: &Server) -> (i64, i64, i64) {
    let d = srv.db();
    let task = d
        .create_task("findings export test", "goal", None, 0, 0)
        .await
        .unwrap();
    let es = d.exploration(task.exploration_id);
    let mut ids = Vec::new();
    for (name, severity) in [("Alpha", "high"), ("Beta", "low")] {
        let node = es
            .add_node(
                KIND_FINDING,
                &json!({"summary": name, "severity": severity}),
                5,
                "confirmed",
                "worker",
                &[],
            )
            .await
            .unwrap();
        let fid = d
            .add_finding(
                task.id,
                node,
                "xss",
                name,
                severity,
                "summary",
                "poc",
                "worker",
                &[],
            )
            .await
            .unwrap();
        ids.push(fid);
    }
    (task.id, ids[0], ids[1])
}

async fn export(
    srv: &Arc<Server>,
    q: FindingsExportQuery,
) -> Result<Response, (StatusCode, String)> {
    match findings_export(State(srv.clone()), Query(q)).await {
        Ok(r) => Ok(r),
        Err(e) => Err((e.status, e.message)),
    }
}

async fn body(resp: Response) -> Vec<u8> {
    axum::body::to_bytes(resp.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec()
}

fn header(h: &HeaderMap, name: &str) -> String {
    h.get(name).unwrap().to_str().unwrap().to_string()
}

fn selected(ids: &str, format: &str) -> FindingsExportQuery {
    FindingsExportQuery {
        scope: Some("selected".into()),
        ids: Some(ids.into()),
        format: Some(format.into()),
        ..Default::default()
    }
}

#[tokio::test]
async fn findings_export_formats_and_validation() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let (_task, alpha, beta) = seed(&srv).await;
    let ids = format!("{alpha},{beta}");

    // Validation, same messages and statuses as Go findingsExport.
    let err = export(
        &srv,
        FindingsExportQuery {
            scope: Some("selected".into()),
            format: Some("json".into()),
            ..Default::default()
        },
    )
    .await
    .err()
    .unwrap();
    assert_eq!(
        (err.0, err.1.as_str()),
        (StatusCode::BAD_REQUEST, "no findings selected")
    );
    let err = export(&srv, selected(" 12,abc ", "json"))
        .await
        .err()
        .unwrap();
    assert_eq!(
        (err.0, err.1.as_str()),
        (StatusCode::BAD_REQUEST, "bad finding id: abc")
    );
    let err = export(&srv, selected("0", "json")).await.err().unwrap();
    assert_eq!(err.0, StatusCode::BAD_REQUEST);
    let err = export(
        &srv,
        FindingsExportQuery {
            scope: Some("nope".into()),
            ..Default::default()
        },
    )
    .await
    .err()
    .unwrap();
    assert_eq!(
        (err.0, err.1.as_str()),
        (StatusCode::BAD_REQUEST, "bad scope: nope")
    );
    let err = export(&srv, selected(&ids, "xlsx")).await.err().unwrap();
    assert_eq!(
        (err.0, err.1.as_str()),
        (StatusCode::BAD_REQUEST, "bad format: xlsx")
    );

    // md-single: text/markdown attachment with the finding in it.
    let r = export(&srv, selected(&ids, "md-single")).await.unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert_eq!(
        header(r.headers(), "content-type"),
        "text/markdown; charset=utf-8"
    );
    let cd = header(r.headers(), "content-disposition");
    assert!(
        cd.starts_with("attachment; filename=\"findings-") && cd.ends_with(".md\""),
        "{cd}"
    );
    let md = String::from_utf8(body(r).await).unwrap();
    assert!(md.contains("Alpha") && md.contains("Beta"), "{md}");

    // csv
    let r = export(&srv, selected(&ids, "csv")).await.unwrap();
    assert_eq!(
        header(r.headers(), "content-type"),
        "text/csv; charset=utf-8"
    );
    assert!(header(r.headers(), "content-disposition").ends_with(".csv\""));
    let csv = String::from_utf8(body(r).await).unwrap();
    assert!(csv.contains("Alpha"), "{csv}");

    // json: Go FindingDTO keys, ids as strings, sorted by severity.
    let r = export(&srv, selected(&ids, "json")).await.unwrap();
    assert_eq!(
        header(r.headers(), "content-type"),
        "application/json; charset=utf-8"
    );
    assert!(header(r.headers(), "content-disposition").ends_with(".json\""));
    let raw = body(r).await;
    assert!(raw.ends_with(b"\n"));
    let arr: Vec<Value> = serde_json::from_slice(&raw).unwrap();
    assert_eq!(arr.len(), 2);
    assert_eq!(arr[0]["name"], "Alpha", "high sorts before low");
    assert_eq!(arr[0]["id"], alpha.to_string());
    assert_eq!(arr[0]["finding_id"], alpha.to_string());
    assert_eq!(arr[0]["status"], "pending");
    assert_eq!(arr[0]["report_state"], "none");
    assert_eq!(arr[0]["vulnclass"], "xss");
    assert_eq!(arr[0]["report_stale"], false);
    assert!(arr[0].get("ts").is_some());

    // md-zip: a zip archive (magic PK) served as application/zip.
    let r = export(&srv, selected(&ids, "md-zip")).await.unwrap();
    assert_eq!(header(r.headers(), "content-type"), "application/zip");
    assert!(header(r.headers(), "content-disposition").ends_with(".zip\""));
    let zip = body(r).await;
    assert!(zip.starts_with(b"PK"), "not a zip");

    // scope=filtered applies the list filters; scope=all ignores ids.
    let r = export(
        &srv,
        FindingsExportQuery {
            scope: Some("filtered".into()),
            severity: Some("high".into()),
            format: Some("json".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let arr: Vec<Value> = serde_json::from_slice(&body(r).await).unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["name"], "Alpha");
    let r = export(
        &srv,
        FindingsExportQuery {
            scope: Some("all".into()),
            format: Some("json".into()),
            severity: Some("all".into()),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let arr: Vec<Value> = serde_json::from_slice(&body(r).await).unwrap();
    assert!(arr.len() >= 2);
}

#[tokio::test]
async fn delete_task_returns_delete_result_body() {
    let t = apex_db::require_pg!();
    let srv = server(&t).await;
    let task = srv
        .db()
        .create_task("delete response test", "goal", None, 0, 0)
        .await
        .unwrap();
    let Json(out) = delete_task(State(srv.clone()), Path(task.id))
        .await
        .unwrap();
    let v = serde_json::to_value(&out).unwrap();
    assert_eq!(v["deleted"], task.id.to_string());
    for key in [
        "assets_deleted",
        "assets_detached",
        "traffic_deleted",
        "findings_deleted",
        "llm_records_deleted",
    ] {
        assert_eq!(v[key], 0, "{key} in {v}");
    }
    assert_eq!(v["files_deleted"], false);
    assert!(
        v.get("cleanup_warning").is_none(),
        "omitted when empty: {v}"
    );
    assert!(srv.db().get_task(task.id).await.unwrap().is_none());
}
