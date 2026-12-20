use apex_db::sqlite::SqliteDB;

#[test]
fn sqlite_lite_store_roundtrip_and_reopen_idempotency() {
    let dir = tempfile::tempdir().unwrap();
    let db_path = dir.path().join("apex-lite.db");

    let db = SqliteDB::open(&db_path).expect("open sqlite lite");
    db.ping().expect("ping");

    db.set_setting("mode", "lite").unwrap();
    assert_eq!(db.get_setting("mode").unwrap().as_deref(), Some("lite"));

    let task = db.create_task("lab-scan", "Assess authorized lab").unwrap();
    db.add_scope(task.id, "domain", "lab.local", "authorized").unwrap();
    let f = db
        .insert_finding(task.id, "SQLi in /login", "critical", "verified", "Confirmed")
        .unwrap();
    assert_eq!(f.task_id, task.id);

    // Reopen same file to confirm idempotent schema bootstrap & persistence
    drop(db);
    let db2 = SqliteDB::open(&db_path).expect("reopen sqlite lite");
    let findings = db2.list_findings(task.id).unwrap();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].name, "SQLi in /login");
    assert_eq!(findings[0].severity, "critical");
}

#[test]
fn sqlite_lite_health_check_and_file_open() {
    let tmp = std::env::temp_dir().join(format!(
        "apex-lite-health-{}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&tmp);
    let db = SqliteDB::open(&tmp).expect("open file sqlite");
    assert!(db.health_check().expect("health check"));
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(format!("{}-wal", tmp.display()));
    let _ = std::fs::remove_file(format!("{}-shm", tmp.display()));
}
