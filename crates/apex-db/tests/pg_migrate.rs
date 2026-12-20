//! Ports of Go db/migrate_test.go DB tests and db/settings_insert_test.go.
//! Need `APEX_TEST_DATABASE_URL`.

use apex_db::db::DB;
use apex_db::migrate::{EMBEDDED_MIGRATIONS, embedded_migration_sql};
use apex_db::users::NewUser;
use sqlx::Row;

const PROBE: &str = "
CREATE TABLE migration_probe (applied_before INTEGER);
INSERT INTO migration_probe SELECT count(*) FROM schema_migrations;
";

fn first_two() -> Vec<(&'static str, &'static str)> {
    EMBEDDED_MIGRATIONS[..2].to_vec()
}

#[derive(Debug, Clone, PartialEq)]
struct Applied {
    version: i32,
    name: String,
    checksum: String,
    applied_at: chrono::DateTime<chrono::Utc>,
}

async fn read_applied(d: &DB) -> Vec<Applied> {
    sqlx::query(
        "SELECT version, name, checksum, applied_at FROM schema_migrations ORDER BY version",
    )
    .fetch_all(&d.pool)
    .await
    .unwrap()
    .iter()
    .map(|r| Applied {
        version: r.get(0),
        name: r.get(1),
        checksum: r.get(2),
        applied_at: r.get(3),
    })
    .collect()
}

async fn assert_embedded_applied(d: &DB) -> Vec<Applied> {
    let got = read_applied(d).await;
    assert_eq!(got.len(), EMBEDDED_MIGRATIONS.len(), "applied {got:?}");
    for (g, (name, _)) in got.iter().zip(EMBEDDED_MIGRATIONS) {
        assert_eq!(&g.name, name);
        assert_eq!(g.checksum.len(), 64);
    }
    got
}

async fn assert_reopen_is_noop(dsn: &str, applied: &[Applied]) {
    let d = DB::open(dsn).await.unwrap();
    assert_eq!(
        read_applied(&d).await,
        applied,
        "reopen changed schema_migrations"
    );
    d.close().await;
}

#[tokio::test]
async fn open_migrates_fresh_database() {
    let s = apex_db::require_scratch_pg!();
    let d = DB::open(&s.dsn).await.unwrap();
    let applied = assert_embedded_applied(&d).await;
    d.close().await;
    assert_reopen_is_noop(&s.dsn, &applied).await;
}

#[tokio::test]
async fn open_records_embedded_migrations_twice() {
    let t = apex_db::require_pg!();
    let applied = assert_embedded_applied(&t.db).await;
    assert_reopen_is_noop(&t.dsn, &applied).await;
}

// An install that predates schema_migrations already has both tables. Open must
// adopt them: run 0001/0002 over them and record both.
#[tokio::test]
async fn open_adopts_existing_tables_without_schema_migrations() {
    let s = apex_db::require_scratch_pg!();
    let d = DB::open_with_migrations(&s.dsn, &[]).await.unwrap();
    d.ensure_llm_records_table().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(embedded_migration_sql(apex_db::migrate::LLM_USAGE_MIGRATION).unwrap()))
        .execute(&d.pool)
        .await
        .unwrap();
    for q in [
        "ALTER TABLE llm_records DROP COLUMN raw_request, DROP COLUMN raw_response",
        "INSERT INTO llm_records(model) VALUES ('legacy')",
        "INSERT INTO llm_usage(model, status) VALUES ('legacy', 'ok')",
        "DROP TABLE schema_migrations",
    ] {
        sqlx::query(sqlx::AssertSqlSafe(q))
            .execute(&d.pool)
            .await
            .unwrap_or_else(|e| panic!("{q}: {e}"));
    }
    d.close().await;

    let d = DB::open(&s.dsn).await.expect("open on existing tables");
    let applied = assert_embedded_applied(&d).await;
    let records: i64 = sqlx::query_scalar("SELECT count(*) FROM llm_records WHERE model='legacy'")
        .fetch_one(&d.pool)
        .await
        .unwrap();
    let usage: i64 = sqlx::query_scalar("SELECT count(*) FROM llm_usage WHERE model='legacy'")
        .fetch_one(&d.pool)
        .await
        .unwrap();
    let raw: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns WHERE table_name='llm_records' AND column_name IN ('raw_request','raw_response')",
    )
    .fetch_one(&d.pool)
    .await
    .unwrap();
    assert_eq!((records, usage, raw), (1, 1, 2));
    d.close().await;
    assert_reopen_is_noop(&s.dsn, &applied).await;
}

fn with_probe(extra: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    let mut v = first_two();
    v.extend_from_slice(extra);
    v
}

#[tokio::test]
async fn migrations_apply_new_version_once_in_order() {
    let s = apex_db::require_scratch_pg!();
    let files = with_probe(&[("0003_probe.sql", PROBE)]);
    for pass in 1..=2 {
        let d = DB::open_with_migrations(&s.dsn, &files).await.unwrap();
        let applied = read_applied(&d).await;
        assert!(
            applied.len() == 3 && applied[2].version == 3 && applied[2].name == "0003_probe.sql",
            "pass {pass}: {applied:?}"
        );
        let (runs, before): (i64, i32) =
            sqlx::query_as("SELECT count(*), max(applied_before) FROM migration_probe")
                .fetch_one(&d.pool)
                .await
                .unwrap();
        assert_eq!((runs, before), (1, 2), "pass {pass}");
        d.close().await;
    }
}

#[tokio::test]
async fn migrations_fail_closed() {
    let s = apex_db::require_scratch_pg!();
    let d = DB::open_with_migrations(&s.dsn, &with_probe(&[("0003_probe.sql", PROBE)]))
        .await
        .unwrap();
    d.close().await;

    let edited: &'static str = Box::leak(format!("-- edited\n{PROBE}").into_boxed_str());
    type Case<'a> = (&'a str, Vec<(&'a str, &'a str)>, Vec<&'a str>);
    let cases: Vec<Case> = vec![
        (
            "checksum changed",
            with_probe(&[("0003_probe.sql", edited)]),
            vec!["0003", "0003_probe.sql", "checksum"],
        ),
        (
            "version missing from binary",
            first_two(),
            vec!["0003", "0003_probe.sql", "missing from this binary"],
        ),
        (
            "name changed",
            with_probe(&[("0003_renamed.sql", PROBE)]),
            vec!["0003", "0003_probe.sql", "0003_renamed.sql"],
        ),
    ];
    for (name, files, want) in cases {
        let err = match DB::open_with_migrations(&s.dsn, &files).await {
            Ok(d) => {
                d.close().await;
                panic!("{name}: open succeeded, want error");
            }
            Err(e) => e.to_string(),
        };
        for w in want {
            assert!(
                err.contains(w),
                "{name}: error {err:?} does not mention {w:?}"
            );
        }
    }
}

#[tokio::test]
async fn failing_migration_rolls_back_and_blocks_open() {
    let s = apex_db::require_scratch_pg!();
    let broken = "CREATE TABLE migration_broken (x INTEGER);\nSELECT 1/0;\n";
    let files = with_probe(&[("0003_probe.sql", PROBE), ("0004_broken.sql", broken)]);
    let err = match DB::open_with_migrations(&s.dsn, &files).await {
        Ok(d) => {
            d.close().await;
            panic!("open succeeded with a failing migration");
        }
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains("0004") && err.contains("0004_broken.sql"),
        "{err}"
    );

    let d = DB::open_with_migrations(&s.dsn, &with_probe(&[("0003_probe.sql", PROBE)]))
        .await
        .unwrap();
    let applied = read_applied(&d).await;
    assert!(applied.len() == 3 && applied[2].version == 3, "{applied:?}");
    let exists: bool = sqlx::query_scalar("SELECT to_regclass('migration_broken') IS NOT NULL")
        .fetch_one(&d.pool)
        .await
        .unwrap();
    assert!(
        !exists,
        "migration_broken exists: the failed migration was not rolled back"
    );
    d.close().await;
}

// A database already at 0003 must refuse a binary that adds 0002 below it,
// before writing anything.
#[tokio::test]
async fn migrations_refuse_out_of_order_version() {
    let s = apex_db::require_scratch_pg!();
    let d = DB::open_with_migrations(&s.dsn, &[EMBEDDED_MIGRATIONS[0], ("0003_probe.sql", PROBE)])
        .await
        .unwrap();
    let before = read_applied(&d).await;
    d.close().await;
    assert!(
        before.len() == 2 && before[0].version == 1 && before[1].version == 3,
        "{before:?}"
    );

    let err =
        match DB::open_with_migrations(&s.dsn, &with_probe(&[("0003_probe.sql", PROBE)])).await {
            Ok(d) => {
                d.close().await;
                panic!("open succeeded with 0002 pending below applied 0003");
            }
            Err(e) => e.to_string(),
        };
    for w in [
        "0002_llm_usage.sql",
        "(0002)",
        "0003_probe.sql",
        "(0003)",
        "never inserted",
    ] {
        assert!(err.contains(w), "error {err:?} does not mention {w:?}");
    }
    let raw = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect(&s.dsn)
        .await
        .unwrap();
    let after: Vec<(i32, String)> =
        sqlx::query_as("SELECT version, checksum FROM schema_migrations ORDER BY version")
            .fetch_all(&raw)
            .await
            .unwrap();
    assert_eq!(after.len(), before.len());
    let usage: bool = sqlx::query_scalar("SELECT to_regclass('llm_usage') IS NOT NULL")
        .fetch_one(&raw)
        .await
        .unwrap();
    assert!(!usage, "llm_usage exists: the refused 0002 migration ran");
}

// A database from before withdrawn_at has lesson evidence and no 0012 row.
#[tokio::test]
async fn lesson_withdrawn_migration_keeps_existing_evidence() {
    let s = apex_db::require_scratch_pg!();
    let d = DB::open(&s.dsn).await.unwrap();
    let name = "0012_lesson_withdrawn.sql";
    let mig = embedded_migration_sql(name).unwrap();
    for q in [
        "DROP INDEX IF EXISTS uq_rsi_lesson_evidence_live",
        "ALTER TABLE rsi_lesson_evidence DROP COLUMN withdrawn_at",
        mig,
        "ALTER TABLE rsi_lesson_evidence DROP COLUMN withdrawn_at",
        "DELETE FROM schema_migrations WHERE version >= 12",
        "INSERT INTO rsi_lessons(dedupe_key,kind,cue,action,status) VALUES ('legacy-lesson','positive','xss','Confirmed xss: legacy','adopted')",
        "INSERT INTO rsi_lesson_evidence(lesson_id,source_kind,source_id,detail)
         SELECT id,'finding',101,'legacy' FROM rsi_lessons WHERE dedupe_key='legacy-lesson'
         UNION ALL
         SELECT id,'retest',202,'legacy' FROM rsi_lessons WHERE dedupe_key='legacy-lesson'",
    ] {
        sqlx::raw_sql(sqlx::AssertSqlSafe(q))
            .execute(&d.pool)
            .await
            .unwrap_or_else(|e| panic!("{q}: {e}"));
    }
    d.close().await;

    async fn check(d: &DB) {
        let row = sqlx::query(
            "SELECT is_nullable, data_type, column_default IS NOT NULL FROM information_schema.columns
             WHERE table_name='rsi_lesson_evidence' AND column_name='withdrawn_at'",
        )
        .fetch_one(&d.pool)
        .await
        .unwrap();
        let (nullable, ty, has_default): (String, String, bool) =
            (row.get(0), row.get(1), row.get(2));
        assert!(
            nullable == "YES" && ty == "timestamp with time zone" && !has_default,
            "{nullable} {ty} {has_default}"
        );
        let row = sqlx::query(
            "SELECT l.status, COUNT(e.*), COUNT(e.*) FILTER (WHERE e.withdrawn_at IS NULL)
             FROM rsi_lessons l JOIN rsi_lesson_evidence e ON e.lesson_id=l.id
             WHERE l.dedupe_key='legacy-lesson' GROUP BY l.status",
        )
        .fetch_one(&d.pool)
        .await
        .unwrap();
        let (status, rows, live): (String, i64, i64) = (row.get(0), row.get(1), row.get(2));
        assert_eq!((status.as_str(), rows, live), ("adopted", 2, 2));
    }

    let d = DB::open(&s.dsn)
        .await
        .expect("open on the pre-0012 database");
    check(&d).await;
    let before = read_applied(&d).await;
    assert!(
        before.iter().any(|m| m.version == 12 && m.name == name),
        "missing 0012: {before:?}"
    );
    d.close().await;
    let d = DB::open(&s.dsn).await.expect("second open");
    check(&d).await;
    assert_eq!(
        read_applied(&d).await,
        before,
        "second open changed schema_migrations"
    );
}

// ---- settings_insert_test.go ----

#[tokio::test]
async fn insert_setting_if_absent_does_not_overwrite() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    assert!(
        d.insert_setting_if_absent("test.insert_if_absent", "first")
            .await
            .unwrap()
    );
    assert!(
        !d.insert_setting_if_absent("test.insert_if_absent", "second")
            .await
            .unwrap()
    );
    assert_eq!(
        d.get_setting("test.insert_if_absent")
            .await
            .unwrap()
            .as_deref(),
        Some("first")
    );
}

#[tokio::test]
async fn rotate_password_rolls_back_hash_when_version_cannot_increment() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    d.set_setting("test.rotate_hash", "old-hash").await.unwrap();
    d.set_setting("test.rotate_version", "not-a-number")
        .await
        .unwrap();
    assert!(
        d.rotate_password("test.rotate_hash", "new-hash", "test.rotate_version", "")
            .await
            .is_err()
    );
    assert_eq!(
        d.get_setting("test.rotate_hash").await.unwrap().as_deref(),
        Some("old-hash")
    );
    assert_eq!(
        d.get_setting("test.rotate_version")
            .await
            .unwrap()
            .as_deref(),
        Some("not-a-number")
    );
    assert_eq!(
        d.rotate_password("test.rotate_hash", "new-hash", "test.rotate_fresh", "")
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        d.rotate_password("test.rotate_hash", "newer-hash", "test.rotate_fresh", "")
            .await
            .unwrap(),
        2
    );
}

#[tokio::test]
async fn password_writes_revoke_user_sessions() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let name = "Rotate-User";
    let u = d
        .create_user(NewUser {
            username: name.into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let other = d
        .create_user(NewUser {
            username: format!("{name}-other"),
            ..Default::default()
        })
        .await
        .unwrap();
    let exp = chrono::Utc::now() + chrono::Duration::hours(1);
    let new_session = |user: i64, id: &'static str| async move {
        d.create_session(id, user, exp, "", "").await.unwrap();
    };
    let revoked = |id: &'static str| async move {
        d.get_session(id)
            .await
            .unwrap()
            .expect("session")
            .revoked_at
            .is_some()
    };
    let (hash, ver) = ("test.revoke_hash", "test.revoke_version");

    new_session(u.id, "init-mine").await;
    new_session(other.id, "init-other").await;
    let (_, inserted) = d
        .insert_password(hash, "h1", ver, &name.to_lowercase())
        .await
        .unwrap();
    assert!(inserted);
    assert!(
        revoked("init-mine").await && !revoked("init-other").await,
        "insert_password must revoke exactly the user's sessions"
    );

    new_session(u.id, "rot-mine").await;
    new_session(other.id, "rot-other").await;
    d.rotate_password(hash, "h2", ver, name).await.unwrap();
    assert!(
        revoked("rot-mine").await && !revoked("rot-other").await,
        "rotate_password must revoke exactly the user's sessions"
    );
}

#[tokio::test]
async fn insert_password_keeps_version_increasing() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let (hash, ver) = ("test.reinit_hash", "test.reinit_version");
    assert_eq!(
        d.insert_password(hash, "h1", ver, "").await.unwrap(),
        (1, true)
    );
    assert_eq!(d.rotate_password(hash, "h2", ver, "").await.unwrap(), 2);
    assert!(
        !d.insert_password(hash, "h3", ver, "").await.unwrap().1,
        "insert over a hash must not insert"
    );
    sqlx::query("DELETE FROM settings WHERE key=$1")
        .bind(hash)
        .execute(&d.pool)
        .await
        .unwrap();
    assert_eq!(
        d.insert_password(hash, "h4", ver, "").await.unwrap(),
        (3, true)
    );
}
