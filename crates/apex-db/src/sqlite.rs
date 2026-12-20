//! Embedded SQLite store for APEX Lite Mode (`APEX_MODE=lite`).
//!
//! Configures WAL journaling, `busy_timeout=5000`, `foreign_keys=ON`, and
//! `synchronous=NORMAL`, and bootstraps the core Lite Mode tables without
//! requiring an external PostgreSQL server.

use rusqlite::{params, Connection};
use std::path::Path;
use std::sync::{Arc, Mutex};

pub const SQLITE_CORE_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    checksum TEXT NOT NULL,
    applied_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS tasks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL DEFAULT '',
    description TEXT NOT NULL DEFAULT '',
    goal TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    target_gate INTEGER NOT NULL DEFAULT 1,
    turbo INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now')),
    updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS task_scope (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    vuln_class TEXT NOT NULL DEFAULT '',
    severity TEXT NOT NULL DEFAULT 'info',
    status TEXT NOT NULL DEFAULT 'open',
    verification_status TEXT NOT NULL DEFAULT 'unverified',
    summary TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ','now'))
);

CREATE INDEX IF NOT EXISTS idx_task_scope_task_id ON task_scope(task_id);
CREATE INDEX IF NOT EXISTS idx_findings_task_id ON findings(task_id);
"#;

#[derive(Clone, Debug)]
pub struct SqliteDB {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LiteTask {
    pub id: i64,
    pub name: String,
    pub goal: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LiteScope {
    pub id: i64,
    pub task_id: i64,
    pub kind: String,
    pub value: String,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LiteFinding {
    pub id: i64,
    pub task_id: i64,
    pub name: String,
    pub severity: String,
    pub verification_status: String,
}

impl SqliteDB {
    /// Opens (or creates) a SQLite Lite database at `path`, applies PRAGMAs, and initializes schema.
    pub fn open(path: &Path) -> rusqlite::Result<Self> {
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let conn = Connection::open(path)?;
        Self::init_conn(conn)
    }

    /// Environment variable overriding the Lite Mode SQLite file path.
    pub const ENV_SQLITE_PATH: &'static str = "APEX_SQLITE_PATH";
    /// Default SQLite database path when `APEX_SQLITE_PATH` is unset.
    pub const DEFAULT_SQLITE_PATH: &'static str = "data/apex-lite.db";

    /// Resolves the Lite Mode SQLite path from `APEX_SQLITE_PATH` (or default `data/apex-lite.db`).
    pub fn resolve_path_from_env() -> std::path::PathBuf {
        match std::env::var(Self::ENV_SQLITE_PATH) {
            Ok(v) if !v.trim().is_empty() => std::path::PathBuf::from(v.trim()),
            _ => std::path::PathBuf::from(Self::DEFAULT_SQLITE_PATH),
        }
    }

    /// Opens the Lite Mode SQLite database using `APEX_SQLITE_PATH` (supports `:memory:`).
    pub fn open_from_env() -> rusqlite::Result<Self> {
        let path = Self::resolve_path_from_env();
        if path.as_os_str() == ":memory:" {
            Self::open_in_memory()
        } else {
            Self::open(&path)
        }
    }

    /// Executes a lightweight `SELECT 1` liveness probe and returns `Ok(true)` if healthy.
    pub fn health_check(&self) -> rusqlite::Result<bool> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let one: i64 = conn.query_row("SELECT 1", [], |row| row.get(0))?;
        Ok(one == 1)
    }

    /// Opens an in-memory SQLite Lite database (useful for tests and ephemeral CLI runs).
    pub fn open_in_memory() -> rusqlite::Result<Self> {
        let conn = Connection::open_in_memory()?;
        Self::init_conn(conn)
    }

    fn init_conn(conn: Connection) -> rusqlite::Result<Self> {
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 5000;
             PRAGMA foreign_keys = ON;
             PRAGMA temp_store = MEMORY;",
        )?;
        conn.execute_batch(SQLITE_CORE_SCHEMA)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn ping(&self) -> rusqlite::Result<()> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let one: i64 = guard.query_row("SELECT 1", [], |r| r.get(0))?;
        debug_assert_eq!(one, 1);
        Ok(())
    }

    pub fn set_setting(&self, key: &str, value: &str) -> rusqlite::Result<()> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        guard.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value,
             updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now')",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> rusqlite::Result<Option<String>> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = guard.prepare("SELECT value FROM settings WHERE key = ?1")?;
        let mut rows = stmt.query(params![key])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }

    pub fn create_task(&self, name: &str, goal: &str) -> rusqlite::Result<LiteTask> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        guard.execute(
            "INSERT INTO tasks (name, goal, status) VALUES (?1, ?2, 'running')",
            params![name, goal],
        )?;
        let id = guard.last_insert_rowid();
        Ok(LiteTask {
            id,
            name: name.to_string(),
            goal: goal.to_string(),
            status: "running".to_string(),
        })
    }

    pub fn add_scope(&self, task_id: i64, kind: &str, value: &str, note: &str) -> rusqlite::Result<i64> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        guard.execute(
            "INSERT INTO task_scope (task_id, kind, value, note) VALUES (?1, ?2, ?3, ?4)",
            params![task_id, kind, value, note],
        )?;
        Ok(guard.last_insert_rowid())
    }

    pub fn insert_finding(
        &self,
        task_id: i64,
        name: &str,
        severity: &str,
        verification_status: &str,
        summary: &str,
    ) -> rusqlite::Result<LiteFinding> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        guard.execute(
            "INSERT INTO findings (task_id, name, severity, verification_status, summary)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![task_id, name, severity, verification_status, summary],
        )?;
        let id = guard.last_insert_rowid();
        Ok(LiteFinding {
            id,
            task_id,
            name: name.to_string(),
            severity: severity.to_string(),
            verification_status: verification_status.to_string(),
        })
    }

    pub fn list_findings(&self, task_id: i64) -> rusqlite::Result<Vec<LiteFinding>> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = guard.prepare(
            "SELECT id, task_id, name, severity, verification_status
             FROM findings WHERE task_id = ?1 ORDER BY id ASC",
        )?;
        let iter = stmt.query_map(params![task_id], |r| {
            Ok(LiteFinding {
                id: r.get(0)?,
                task_id: r.get(1)?,
                name: r.get(2)?,
                severity: r.get(3)?,
                verification_status: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for item in iter {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn list_tasks(&self) -> rusqlite::Result<Vec<LiteTask>> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt =
            guard.prepare("SELECT id, name, goal, status FROM tasks ORDER BY id DESC")?;
        let iter = stmt.query_map([], |r| {
            Ok(LiteTask {
                id: r.get(0)?,
                name: r.get(1)?,
                goal: r.get(2)?,
                status: r.get(3)?,
            })
        })?;
        let mut out = Vec::new();
        for item in iter {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn get_task(&self, task_id: i64) -> rusqlite::Result<Option<LiteTask>> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt =
            guard.prepare("SELECT id, name, goal, status FROM tasks WHERE id = ?1")?;
        let mut rows = stmt.query(params![task_id])?;
        if let Some(r) = rows.next()? {
            Ok(Some(LiteTask {
                id: r.get(0)?,
                name: r.get(1)?,
                goal: r.get(2)?,
                status: r.get(3)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn list_all_findings(&self) -> rusqlite::Result<Vec<LiteFinding>> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = guard.prepare(
            "SELECT id, task_id, name, severity, verification_status
             FROM findings ORDER BY id ASC",
        )?;
        let iter = stmt.query_map([], |r| {
            Ok(LiteFinding {
                id: r.get(0)?,
                task_id: r.get(1)?,
                name: r.get(2)?,
                severity: r.get(3)?,
                verification_status: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for item in iter {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn list_scopes(&self, task_id: i64) -> rusqlite::Result<Vec<LiteScope>> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = guard.prepare(
            "SELECT id, task_id, kind, value, note FROM task_scope WHERE task_id = ?1 ORDER BY id ASC",
        )?;
        let iter = stmt.query_map(params![task_id], |r| {
            Ok(LiteScope {
                id: r.get(0)?,
                task_id: r.get(1)?,
                kind: r.get(2)?,
                value: r.get(3)?,
                note: r.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for item in iter {
            out.push(item?);
        }
        Ok(out)
    }

    pub fn update_task_status(&self, task_id: i64, status: &str) -> rusqlite::Result<bool> {
        let guard = self.conn.lock().expect("sqlite mutex poisoned");
        let changed = guard.execute(
            "UPDATE tasks SET status = ?1, updated_at = strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE id = ?2",
            params![status, task_id],
        )?;
        Ok(changed > 0)
    }
}
