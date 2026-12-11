use parking_lot::Mutex;
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub fn parse_exp_id(s: &str) -> i64 {
    s.trim().parse::<i64>().unwrap_or(0)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LLMRecord {
    pub id: i64,
    pub session_id: String,
    pub task_id: String,
    pub worker: String,
    pub model: String,
    pub profile_name: String,
    pub latency_ms: i32,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read: i64,
    pub cache_write: i64,
    pub status: String,
    pub error: String,
    pub request_body: String,
    pub response_body: String,
    pub raw_request: String,
    pub raw_response: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LLMUsage {
    pub id: i64,
    pub task_id: String,
    pub exploration_id: i64,
    pub worker: String,
    pub model: String,
    pub profile_name: String,
    pub latency_ms: i32,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read: i64,
    pub cache_write: i64,
    pub status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LLMContext {
    pub id: i64,
    pub task_id: String,
    pub worker: String,
    pub model: String,
    pub profile: String,
    pub tool_count: usize,
    pub message_count: usize,
    pub system_static_bytes: i64,
    pub system_dynamic_bytes: i64,
    pub tools_bytes: i64,
    pub messages_user_bytes: i64,
    pub messages_assistant_bytes: i64,
    pub messages_other_bytes: i64,
    pub tool_result_bytes: i64,
    pub last_message_bytes: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read: i64,
    pub cache_write: i64,
    pub status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Task {
    pub id: String,
    pub name: String,
    pub target: String,
    pub status: String,
    pub notes: String,
    pub summary: String,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Finding {
    pub id: i64,
    pub task_id: String,
    pub title: String,
    pub severity: String,
    pub category: String,
    pub endpoint: String,
    pub description: String,
    pub evidence: String,
    pub remediation: String,
    pub confidence: String,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Exploration {
    pub id: i64,
    pub task_id: String,
    pub target: String,
    pub status: String,
    pub summary: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub id: i64,
    pub task_id: String,
    pub title: String,
    pub format: String,
    pub content: String,
    pub created_at: String,
}

pub struct DB {
    conn: Mutex<Connection>,
}

impl DB {
    pub fn open_in_memory() -> Result<Arc<Self>, rusqlite::Error> {
        let conn = Connection::open_in_memory()?;
        Self::init(conn)
    }

    pub fn open_path(path: &str) -> Result<Arc<Self>, rusqlite::Error> {
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> Result<Arc<Self>, rusqlite::Error> {
        conn.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS llm_records (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT, task_id TEXT, worker TEXT, model TEXT, profile_name TEXT,
                latency_ms INTEGER, input_tokens INTEGER, output_tokens INTEGER,
                cache_read INTEGER, cache_write INTEGER, status TEXT, error TEXT,
                request_body TEXT, response_body TEXT, raw_request TEXT, raw_response TEXT
            );
            CREATE TABLE IF NOT EXISTS llm_usage (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT, exploration_id INTEGER, worker TEXT, model TEXT, profile_name TEXT,
                latency_ms INTEGER, input_tokens INTEGER, output_tokens INTEGER,
                cache_read INTEGER, cache_write INTEGER, status TEXT
            );
            CREATE TABLE IF NOT EXISTS llm_context (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT, worker TEXT, model TEXT, profile TEXT,
                tool_count INTEGER, message_count INTEGER,
                system_static_bytes INTEGER, system_dynamic_bytes INTEGER, tools_bytes INTEGER,
                messages_user_bytes INTEGER, messages_assistant_bytes INTEGER, messages_other_bytes INTEGER,
                tool_result_bytes INTEGER, last_message_bytes INTEGER,
                input_tokens INTEGER, output_tokens INTEGER, cache_read INTEGER, cache_write INTEGER,
                status TEXT
            );
            CREATE TABLE IF NOT EXISTS tasks (
                id TEXT PRIMARY KEY, name TEXT, target TEXT, status TEXT, notes TEXT, summary TEXT,
                created_at TEXT, updated_at TEXT
            );
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT, title TEXT, severity TEXT, category TEXT, endpoint TEXT,
                description TEXT, evidence TEXT, remediation TEXT, confidence TEXT, status TEXT,
                created_at TEXT
            );
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                task_id TEXT, title TEXT, format TEXT, content TEXT, created_at TEXT
            );
            ",
        )?;
        Ok(Arc::new(Self {
            conn: Mutex::new(conn),
        }))
    }

    pub fn insert_llm_record(&self, rec: &LLMRecord) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO llm_records (session_id, task_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, error, request_body, response_body, raw_request, raw_response)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            rusqlite::params![
                rec.session_id, rec.task_id, rec.worker, rec.model, rec.profile_name,
                rec.latency_ms, rec.input_tokens, rec.output_tokens, rec.cache_read, rec.cache_write,
                rec.status, rec.error, rec.request_body, rec.response_body, rec.raw_request, rec.raw_response
            ],
        )?;
        Ok(())
    }

    pub fn list_llm_records(&self) -> Result<Vec<LLMRecord>, rusqlite::Error> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, session_id, task_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status, error, request_body, response_body, raw_request, raw_response FROM llm_records ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(LLMRecord {
                id: r.get(0)?,
                session_id: r.get(1)?,
                task_id: r.get(2)?,
                worker: r.get(3)?,
                model: r.get(4)?,
                profile_name: r.get(5)?,
                latency_ms: r.get(6)?,
                input_tokens: r.get(7)?,
                output_tokens: r.get(8)?,
                cache_read: r.get(9)?,
                cache_write: r.get(10)?,
                status: r.get(11)?,
                error: r.get(12)?,
                request_body: r.get(13)?,
                response_body: r.get(14)?,
                raw_request: r.get(15)?,
                raw_response: r.get(16)?,
            })
        })?;
        rows.collect()
    }

    pub fn insert_llm_usage(&self, u: &LLMUsage) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO llm_usage (task_id, exploration_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            rusqlite::params![
                u.task_id, u.exploration_id, u.worker, u.model, u.profile_name,
                u.latency_ms, u.input_tokens, u.output_tokens, u.cache_read, u.cache_write, u.status
            ],
        )?;
        Ok(())
    }

    pub fn list_llm_usage(&self) -> Result<Vec<LLMUsage>, rusqlite::Error> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, task_id, exploration_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status FROM llm_usage ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(LLMUsage {
                id: r.get(0)?,
                task_id: r.get(1)?,
                exploration_id: r.get(2)?,
                worker: r.get(3)?,
                model: r.get(4)?,
                profile_name: r.get(5)?,
                latency_ms: r.get(6)?,
                input_tokens: r.get(7)?,
                output_tokens: r.get(8)?,
                cache_read: r.get(9)?,
                cache_write: r.get(10)?,
                status: r.get(11)?,
            })
        })?;
        rows.collect()
    }

    pub fn insert_llm_context(&self, c: &LLMContext) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO llm_context (task_id, worker, model, profile, tool_count, message_count, system_static_bytes, system_dynamic_bytes, tools_bytes, messages_user_bytes, messages_assistant_bytes, messages_other_bytes, tool_result_bytes, last_message_bytes, input_tokens, output_tokens, cache_read, cache_write, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19)",
            rusqlite::params![
                c.task_id, c.worker, c.model, c.profile, c.tool_count as i64, c.message_count as i64,
                c.system_static_bytes, c.system_dynamic_bytes, c.tools_bytes,
                c.messages_user_bytes, c.messages_assistant_bytes, c.messages_other_bytes,
                c.tool_result_bytes, c.last_message_bytes, c.input_tokens, c.output_tokens,
                c.cache_read, c.cache_write, c.status
            ],
        )?;
        Ok(())
    }

    pub fn list_llm_context(&self) -> Result<Vec<LLMContext>, rusqlite::Error> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, task_id, worker, model, profile, tool_count, message_count, system_static_bytes, system_dynamic_bytes, tools_bytes, messages_user_bytes, messages_assistant_bytes, messages_other_bytes, tool_result_bytes, last_message_bytes, input_tokens, output_tokens, cache_read, cache_write, status FROM llm_context ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([], |r| {
            let tc: i64 = r.get(5)?;
            let mc: i64 = r.get(6)?;
            Ok(LLMContext {
                id: r.get(0)?,
                task_id: r.get(1)?,
                worker: r.get(2)?,
                model: r.get(3)?,
                profile: r.get(4)?,
                tool_count: tc as usize,
                message_count: mc as usize,
                system_static_bytes: r.get(7)?,
                system_dynamic_bytes: r.get(8)?,
                tools_bytes: r.get(9)?,
                messages_user_bytes: r.get(10)?,
                messages_assistant_bytes: r.get(11)?,
                messages_other_bytes: r.get(12)?,
                tool_result_bytes: r.get(13)?,
                last_message_bytes: r.get(14)?,
                input_tokens: r.get(15)?,
                output_tokens: r.get(16)?,
                cache_read: r.get(17)?,
                cache_write: r.get(18)?,
                status: r.get(19)?,
            })
        })?;
        rows.collect()
    }

    pub fn insert_task(&self, t: &Task) -> Result<(), rusqlite::Error> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT OR REPLACE INTO tasks (id, name, target, status, notes, summary, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![t.id, t.name, t.target, t.status, t.notes, t.summary, t.created_at, t.updated_at],
        )?;
        Ok(())
    }

    pub fn get_task(&self, id: &str) -> Result<Option<Task>, rusqlite::Error> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare("SELECT id, name, target, status, notes, summary, created_at, updated_at FROM tasks WHERE id = ?1")?;
        let mut rows = stmt.query_map([id], |r| {
            Ok(Task {
                id: r.get(0)?,
                name: r.get(1)?,
                target: r.get(2)?,
                status: r.get(3)?,
                notes: r.get(4)?,
                summary: r.get(5)?,
                created_at: r.get(6)?,
                updated_at: r.get(7)?,
            })
        })?;
        match rows.next() {
            Some(r) => Ok(Some(r?)),
            None => Ok(None),
        }
    }

    pub fn insert_finding(&self, f: &Finding) -> Result<i64, rusqlite::Error> {
        let conn = self.conn.lock();
        conn.execute(
            "INSERT INTO findings (task_id, title, severity, category, endpoint, description, evidence, remediation, confidence, status, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            rusqlite::params![
                f.task_id, f.title, f.severity, f.category, f.endpoint,
                f.description, f.evidence, f.remediation, f.confidence, f.status, f.created_at
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    pub fn list_findings_by_task(&self, task_id: &str) -> Result<Vec<Finding>, rusqlite::Error> {
        let conn = self.conn.lock();
        let mut stmt = conn.prepare(
            "SELECT id, task_id, title, severity, category, endpoint, description, evidence, remediation, confidence, status, created_at FROM findings WHERE task_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map([task_id], |r| {
            Ok(Finding {
                id: r.get(0)?,
                task_id: r.get(1)?,
                title: r.get(2)?,
                severity: r.get(3)?,
                category: r.get(4)?,
                endpoint: r.get(5)?,
                description: r.get(6)?,
                evidence: r.get(7)?,
                remediation: r.get(8)?,
                confidence: r.get(9)?,
                status: r.get(10)?,
                created_at: r.get(11)?,
            })
        })?;
        rows.collect()
    }
}

pub const VERIFICATION_UNVERIFIED: &str = "unverified";
pub const VERIFICATION_VERIFIED: &str = "verified";
pub const VERIFICATION_BLOCKED: &str = "blocked";
pub const VERIFICATION_NOT_ASSESSED: &str = "not_assessed";
pub const VERIFICATION_FALSE_POSITIVE: &str = "false_positive";

pub fn finding_status_invalidates_goal(status: &str) -> bool {
    matches!(
        status.trim().to_ascii_lowercase().as_str(),
        "false_positive" | "duplicate" | "ignored"
    )
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficSnapshot {
    pub method: String,
    pub url: String,
    pub status: u16,
}

/// Binding ids arrive as JSON strings from `apex_db` (Go's `json:",string"`).
fn i64_from_str_or_num<'de, D: serde::Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Either {
        Num(i64),
        Str(String),
    }
    match Either::deserialize(d)? {
        Either::Num(n) => Ok(n),
        Either::Str(s) => s.trim().parse().map_err(serde::de::Error::custom),
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TrafficBinding {
    #[serde(deserialize_with = "i64_from_str_or_num")]
    pub id: i64,
    pub role: String,
    pub note: String,
    pub snapshot: TrafficSnapshot,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DBFinding {
    pub id: i64,
    pub name: String,
    pub vuln_class: String,
    pub severity: String,
    pub status: String,
    pub report_state: String,
    pub task_description: String,
    pub summary: String,
    pub evidence: String,
    pub report: String,
    pub poe_level: i32,
    pub verification_status: String,
    pub verification_note: String,
    pub confidence_rationale: String,
    pub counterevidence: String,
    pub traffic_count: usize,
    pub evidence_version: i64,
    pub report_evidence_version: i64,
    #[serde(default)]
    pub traffic_bindings: Vec<TrafficBinding>,
    pub created_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingQuality {
    pub id: i64,
    pub status: String,
    pub poe_level: i32,
    pub verification_status: String,
    pub verification_note: String,
    pub confidence_rationale: String,
    pub counterevidence: String,
    pub traffic_count: usize,
    pub report: String,
    pub evidence_version: i64,
    pub report_evidence_version: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Node {
    pub id: i64,
    pub node_type: String,
    pub label: String,
    pub payload: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Completeness {
    pub state: String,
    pub caveat: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageLedger {
    pub completeness: Option<Completeness>,
    pub entries: Vec<serde_json::Value>,
    pub gaps: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UpsertIPReq {
    pub ip: String,
    pub bound_domains: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UpsertSubdomainReq {
    pub domain: String,
    pub record_type: String,
    pub record_value: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct UpsertHTTPServiceReq {
    pub url: String,
    pub status_code: Option<u16>,
    pub content_length: Option<i64>,
    pub page_title: String,
}

#[derive(Default)]
pub struct AssetStore {
    pub ips: Mutex<Vec<UpsertIPReq>>,
    pub subdomains: Mutex<Vec<UpsertSubdomainReq>>,
    pub http_services: Mutex<Vec<UpsertHTTPServiceReq>>,
}

impl AssetStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn upsert_ip(&self, req: UpsertIPReq) -> Result<(), String> {
        self.ips.lock().push(req);
        Ok(())
    }

    pub fn upsert_subdomain(&self, req: UpsertSubdomainReq) -> Result<(), String> {
        self.subdomains.lock().push(req);
        Ok(())
    }

    pub fn upsert_http_service(&self, req: UpsertHTTPServiceReq) -> Result<(), String> {
        self.http_services.lock().push(req);
        Ok(())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ConstraintRow {
    pub id: i64,
    pub kind: String,
    pub text: String,
}

#[derive(Debug, Clone, Default)]
pub struct ExplorationStore {
    pub id: i64,
    pub task_id: String,
    constraints: Arc<Mutex<Vec<ConstraintRow>>>,
    nodes: Arc<Mutex<Vec<Node>>>,
}

impl ExplorationStore {
    pub fn new(id: i64, task_id: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            id,
            task_id: task_id.into(),
            constraints: Arc::new(Mutex::new(Vec::new())),
            nodes: Arc::new(Mutex::new(Vec::new())),
        })
    }

    pub fn id(&self) -> i64 {
        self.id
    }

    pub fn list_constraints(&self) -> Result<Vec<ConstraintRow>, String> {
        Ok(self.constraints.lock().clone())
    }

    pub fn add_constraint(&self, kind: impl Into<String>, text: impl Into<String>) -> i64 {
        let mut lock = self.constraints.lock();
        let id = (lock.len() as i64) + 1;
        lock.push(ConstraintRow {
            id,
            kind: kind.into(),
            text: text.into(),
        });
        id
    }

    pub fn list_nodes(&self) -> Result<Vec<Node>, String> {
        Ok(self.nodes.lock().clone())
    }

    pub fn add_node(&self, node_type: impl Into<String>, label: impl Into<String>, payload: Vec<u8>) -> i64 {
        let mut lock = self.nodes.lock();
        let id = (lock.len() as i64) + 1;
        lock.push(Node {
            id,
            node_type: node_type.into(),
            label: label.into(),
            payload,
        });
        id
    }
}
