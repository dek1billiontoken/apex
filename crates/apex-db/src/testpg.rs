//! PostgreSQL test harness (port of the Go `db/testpg.go` skip helpers plus the
//! per-test isolation the Go suite got from a throwaway database).
//!
//! DB-backed tests read `APEX_TEST_DATABASE_URL` (a normal `postgres://` URL
//! whose role may `CREATE DATABASE`). Each test gets its own database
//! `apex_test_<random>`, created from that server, migrated through the real
//! [`DB::open`] path (schema, embedded migrations, builtin seed) and dropped
//! afterwards. When the variable is unset the test skips cleanly:
//!
//! ```ignore
//! #[tokio::test]
//! async fn my_db_test() {
//!     let t = apex_db::require_pg!();
//!     let db = &t.db;
//!     // ...
//! }
//! ```
//!
//! `scripts/test-pg.sh` starts a throwaway cluster and runs the workspace with
//! the variable exported.

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use url::Url;

use crate::db::{DB, create_database_sql};
use crate::error::{DbError, Result};

/// Environment variable naming the Postgres server used by DB-backed tests.
pub const TEST_DATABASE_URL_ENV: &str = "APEX_TEST_DATABASE_URL";

/// The configured admin URL, or `None` (skip) when unset or blank.
pub fn test_database_url() -> Option<String> {
    std::env::var(TEST_DATABASE_URL_ENV)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

/// Uniform skip notice (mirrors Go `SkipNoPG`).
pub fn skip_notice(test: &str) {
    eprintln!("skipping {test}: postgres unavailable ({TEST_DATABASE_URL_ENV} not set)");
}

fn with_db_name(admin: &str, name: &str) -> Result<String> {
    let mut u = Url::parse(admin)
        .map_err(|e| DbError::InvalidArgument(format!("{TEST_DATABASE_URL_ENV}: {e}")))?;
    u.set_path(&format!("/{name}"));
    Ok(u.to_string())
}

async fn admin_pool(admin: &str) -> Result<sqlx::PgPool> {
    // Always connect to the maintenance database so CREATE/DROP DATABASE work
    // regardless of which database the URL names.
    let url = with_db_name(admin, "postgres")?;
    let opts: PgConnectOptions = url
        .parse()
        .map_err(|e| DbError::InvalidArgument(format!("{TEST_DATABASE_URL_ENV}: {e}")))?;
    Ok(PgPoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await?)
}

/// `let t = apex_db::require_pg!();` yields a [`TestDb`] or returns from the
/// enclosing test (after a skip notice) when `APEX_TEST_DATABASE_URL` is unset.
#[macro_export]
macro_rules! require_pg {
    () => {
        match $crate::testpg::TestDb::try_new().await {
            Some(t) => t,
            None => {
                $crate::testpg::skip_notice(module_path!());
                return;
            }
        }
    };
}

/// An empty private database (no schema, no migrations), dropped on drop. For
/// tests that drive [`DB::open_with_migrations`] themselves.
pub struct ScratchDb {
    pub dsn: String,
    name: String,
    admin_url: String,
}

impl ScratchDb {
    /// `None` (skip) when `APEX_TEST_DATABASE_URL` is unset.
    pub async fn try_new() -> Option<ScratchDb> {
        let admin_url = test_database_url()?;
        Some(Self::create(&admin_url).await.unwrap_or_else(|e| {
            panic!(
                "{TEST_DATABASE_URL_ENV} is set but the scratch database could not be created: {e}"
            )
        }))
    }

    async fn create(admin_url: &str) -> Result<ScratchDb> {
        let name = format!("apex_test_{}", uuid::Uuid::new_v4().simple());
        let admin = admin_pool(admin_url).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(create_database_sql(&name)))
            .execute(&admin)
            .await?;
        admin.close().await;
        Ok(ScratchDb {
            dsn: with_db_name(admin_url, &name)?,
            name,
            admin_url: admin_url.to_string(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }
}

impl Drop for ScratchDb {
    fn drop(&mut self) {
        let admin = self.admin_url.clone();
        let name = self.name.clone();
        let _ = std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                rt.block_on(drop_database(&admin, &name));
            }
        })
        .join();
    }
}

/// `let s = apex_db::require_scratch_pg!();` - like [`require_pg!`] for an empty database.
#[macro_export]
macro_rules! require_scratch_pg {
    () => {
        match $crate::testpg::ScratchDb::try_new().await {
            Some(t) => t,
            None => {
                $crate::testpg::skip_notice(module_path!());
                return;
            }
        }
    };
}

/// An isolated, migrated database that is dropped when the value is dropped.
pub struct TestDb {
    pub db: DB,
    /// DSN of this test's private database (for code that opens its own pool).
    pub dsn: String,
    name: String,
    admin_url: String,
}

impl TestDb {
    /// Create and migrate a private database. `None` when the env var is unset
    /// (the caller returns, skipping the test). Panics when the variable is set
    /// but the server is unusable: a configured-but-broken database must fail
    /// loudly, not silently skip.
    pub async fn try_new() -> Option<TestDb> {
        let admin_url = test_database_url()?;
        Some(Self::create(&admin_url).await.unwrap_or_else(|e| {
            panic!(
                "{TEST_DATABASE_URL_ENV} is set but the test database could not be prepared: {e}"
            )
        }))
    }

    async fn create(admin_url: &str) -> Result<TestDb> {
        let name = format!("apex_test_{}", uuid::Uuid::new_v4().simple());
        let admin = admin_pool(admin_url).await?;
        sqlx::raw_sql(sqlx::AssertSqlSafe(create_database_sql(&name)))
            .execute(&admin)
            .await?;
        admin.close().await;
        let dsn = with_db_name(admin_url, &name)?;
        let db = match DB::open(&dsn).await {
            Ok(db) => db,
            Err(e) => {
                drop_database(admin_url, &name).await;
                return Err(e);
            }
        };
        Ok(TestDb {
            db,
            dsn,
            name,
            admin_url: admin_url.to_string(),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Install the process-wide secret box with a fixed test key (written to a
    /// throwaway key file) and seal any plaintext secrets already present. The
    /// box is global to the test process, so every test using it shares one key;
    /// tests that rotate keys belong in their own test binary.
    pub async fn init_secrets(&self) -> Result<()> {
        let dir =
            std::env::temp_dir().join(format!("apex-test-key-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir)?;
        let key = base64_key();
        std::fs::write(
            dir.join(crate::secrets::SECRET_KEY_FILE),
            format!("{key}\n"),
        )?;
        let r = self.db.init_secrets(&dir).await;
        let _ = std::fs::remove_dir_all(&dir);
        r
    }

    /// A second connection pool on the same database.
    pub async fn open_again(&self) -> Result<DB> {
        DB::open(&self.dsn).await
    }
}

/// Fixed 32-byte test key, base64.
fn base64_key() -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD.encode([0x5au8; 32])
}

async fn drop_database(admin_url: &str, name: &str) {
    let Ok(admin) = admin_pool(admin_url).await else {
        return;
    };
    let sql = format!(
        "DROP DATABASE IF EXISTS \"{}\" WITH (FORCE)",
        name.replace('"', "\"\"")
    );
    let _ = sqlx::raw_sql(sqlx::AssertSqlSafe(sql.as_str())).execute(&admin).await;
    admin.close().await;
}

impl Drop for TestDb {
    fn drop(&mut self) {
        // Drop runs inside a (possibly current-thread) runtime, so the cleanup
        // gets its own thread and runtime and is joined before returning. The
        // pool is deliberately not closed here: its connections are returned to
        // it by tasks of the test's runtime, which this thread blocks, so waiting
        // for them would deadlock. `DROP DATABASE ... WITH (FORCE)` terminates
        // them server-side instead.
        let admin = self.admin_url.clone();
        let name = self.name.clone();
        let _ = std::thread::spawn(move || {
            if let Ok(rt) = tokio::runtime::Builder::new_current_thread().enable_all().build() {
                rt.block_on(drop_database(&admin, &name));
            }
        })
        .join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn isolated_migrated_database() {
        let Some(t) = TestDb::try_new().await else {
            skip_notice("isolated_migrated_database");
            return;
        };
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM schema_migrations")
            .fetch_one(&t.db.pool)
            .await
            .unwrap();
        assert!(n >= 30, "migrations applied: {n}");
        let u = test_database_url().unwrap();
        let admin = admin_pool(&u).await.unwrap();
        let name = t.name().to_string();
        drop(t);
        let exists: Option<bool> =
            sqlx::query_scalar("SELECT true FROM pg_database WHERE datname=$1")
                .bind(&name)
                .fetch_optional(&admin)
                .await
                .unwrap();
        assert!(exists.is_none(), "database must be dropped with the TestDb");
    }
}
