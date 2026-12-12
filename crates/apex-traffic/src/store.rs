use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::fts_queue::{FtsJob, FtsQueue, FTS_PENDING_SCHEMA};
use crate::rewrite::{self, HeaderMap, TraceLine};
use crate::rewrite_hooks::HookSet;

pub const MAX_INLINE_BODY: usize = 256 * 1024;
pub const MAX_STREAM_PAYLOAD: usize = 1024 * 1024;
pub const MAX_STREAM_MESSAGES: usize = 10_000;
pub const MAX_STREAM_BYTES: usize = 32 * 1024 * 1024;
pub const BLOB_PREVIEW: usize = 8 * 1024;
pub const MAX_INDEX_BODY: usize = 4 * 1024 * 1024;
pub const MIN_TRIGRAM: usize = 3;
pub const MAX_BLOB_READ: usize = 8 * 1024;
pub const AUTO_VACUUM_INCREMENTAL: i32 = 2;
pub const RECLAIM_CHUNK_PAGES: i32 = 8192;
pub const RECLAIM_MERGE_PAGES: i32 = 256;
pub const RECLAIM_MERGE_STEPS: usize = 16;
pub const RECLAIM_MAX_STEPS: usize = 512;
pub const RECLAIM_BUDGET: Duration = Duration::from_secs(300);

pub const TRAFFIC_SEARCH_DESCRIPTION: &str = "Query the target traffic the recording proxy has captured (host is required; accepts a bare host, host:port, or full URL, optionally filtered further by URL substring or body keyword).";
pub const TRAFFIC_GET_DESCRIPTION: &str = "Fetch the raw request/response of one captured traffic record by id (truncated when too large).";

const INDEX_SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS exchanges (
  id           TEXT PRIMARY KEY,
  ts           INTEGER,
  host         TEXT,
  method       TEXT,
  url_template TEXT,
  url          TEXT,
  status       INTEGER,
  content_type TEXT,
  req_len      INTEGER,
  resp_len     INTEGER,
  path         TEXT
);
CREATE INDEX IF NOT EXISTS idx_ex_host_ts ON exchanges(host, ts);
DROP INDEX IF EXISTS idx_ex_host;
CREATE INDEX IF NOT EXISTS idx_ex_tmpl ON exchanges(host, url_template);
CREATE INDEX IF NOT EXISTS idx_ex_ts   ON exchanges(ts);
CREATE INDEX IF NOT EXISTS idx_ex_status ON exchanges(status);
CREATE INDEX IF NOT EXISTS idx_ex_resp   ON exchanges(resp_len);

CREATE TABLE IF NOT EXISTS exchange_bodies (
  id        TEXT PRIMARY KEY,
  req_head  TEXT NOT NULL DEFAULT '',
  req_body  BLOB,
  req_blob  TEXT,
  resp_head TEXT NOT NULL DEFAULT '',
  resp_body BLOB,
  resp_blob TEXT
);

CREATE TABLE IF NOT EXISTS blob_refs (
  hash        TEXT NOT NULL,
  exchange_id TEXT NOT NULL,
  PRIMARY KEY (hash, exchange_id)
);
CREATE INDEX IF NOT EXISTS idx_blob_refs_ex ON blob_refs(exchange_id);

CREATE TABLE IF NOT EXISTS stream_messages (
  exchange_id  TEXT NOT NULL,
  seq          INTEGER NOT NULL,
  ts           INTEGER NOT NULL,
  direction    TEXT NOT NULL,
  kind         INTEGER NOT NULL,
  event        TEXT NOT NULL DEFAULT '',
  event_id     TEXT NOT NULL DEFAULT '',
  retry        INTEGER NOT NULL DEFAULT 0,
  size         INTEGER NOT NULL,
  payload      BLOB,
  payload_blob TEXT,
  truncated    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (exchange_id, seq)
);
CREATE INDEX IF NOT EXISTS idx_stream_messages_ex ON stream_messages(exchange_id, seq);

CREATE TABLE IF NOT EXISTS exchange_rewrites (
  exchange_id   TEXT NOT NULL,
  seq           INTEGER NOT NULL,
  phase         TEXT NOT NULL,
  source_kind   TEXT NOT NULL DEFAULT 'rule',
  rule_id       INTEGER,
  hook_id       INTEGER,
  hook_version  INTEGER,
  rule_snapshot TEXT,
  action        TEXT,
  field         TEXT,
  outcome       TEXT NOT NULL,
  reason        TEXT NOT NULL DEFAULT '',
  before_hash   TEXT,
  after_hash    TEXT,
  after_inline  BLOB,
  after_blob    TEXT,
  PRIMARY KEY (exchange_id, seq)
);

CREATE TABLE IF NOT EXISTS raw_tcp_streams (
  id          TEXT PRIMARY KEY,
  protocol    TEXT NOT NULL DEFAULT 'tcp',
  host        TEXT NOT NULL,
  port        INTEGER NOT NULL,
  started_at  INTEGER NOT NULL,
  ended_at    INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL,
  c2s_bytes   INTEGER NOT NULL DEFAULT 0,
  s2c_bytes   INTEGER NOT NULL DEFAULT 0,
  truncated   INTEGER NOT NULL DEFAULT 0,
  c2s_preview BLOB,
  c2s_blob    TEXT,
  s2c_preview BLOB,
  s2c_blob    TEXT
);
CREATE INDEX IF NOT EXISTS idx_raw_tcp_host    ON raw_tcp_streams(host);
CREATE INDEX IF NOT EXISTS idx_raw_tcp_started ON raw_tcp_streams(started_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS raw_udp_datagrams (
  id             TEXT PRIMARY KEY,
  association_id TEXT NOT NULL,
  protocol       TEXT NOT NULL DEFAULT 'udp',
  host           TEXT NOT NULL,
  port           INTEGER NOT NULL,
  direction      TEXT NOT NULL,
  ts             INTEGER NOT NULL,
  size           INTEGER NOT NULL DEFAULT 0,
  preview        BLOB,
  blob           TEXT
);
CREATE INDEX IF NOT EXISTS idx_raw_udp_assoc ON raw_udp_datagrams(association_id, ts);
CREATE INDEX IF NOT EXISTS idx_raw_udp_host  ON raw_udp_datagrams(host);
CREATE INDEX IF NOT EXISTS idx_raw_udp_ts    ON raw_udp_datagrams(ts DESC, id DESC);
"#;

const FTS_SCHEMA: &str = r#"CREATE VIRTUAL TABLE IF NOT EXISTS ex_fts USING fts5(
  content, tokenize='trigram', content='', contentless_delete=1
);"#;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExchangeSummary {
    pub id: String,
    pub ts: i64,
    pub host: String,
    pub method: String,
    pub url_template: String,
    pub url: String,
    pub status: i32,
    pub content_type: String,
    pub req_len: i64,
    pub resp_len: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExchangeDetail {
    pub summary: ExchangeSummary,
    pub req_head: String,
    pub req_body: Vec<u8>,
    pub req_blob: String,
    pub resp_head: String,
    pub resp_body: Vec<u8>,
    pub resp_blob: String,
    pub rewritten: bool,
    pub rewrite_rule_ids: Vec<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct FilterOptions {
    pub host: String,
    pub method: String,
    pub status: String,
    pub url_substr: String,
    pub body_contains: String,
    pub rewritten_only: bool,
    pub page: usize,
    pub per_page: usize,
}

#[derive(Debug, Clone, Default)]
pub struct StoredBody {
    pub inline: Vec<u8>,
    pub hash: String,
    pub index: String,
}

pub struct ApexTraffic {
    pub dir: PathBuf,
    pub addr: String,
    pub db: Mutex<Connection>,
    pub wmu: Mutex<()>,
    pub seq: AtomicI64,
    pub fts: bool,
    pub ftsq: OnceLock<Arc<FtsQueue>>,
    pub incremental_vacuum: bool,
    pub reclaiming: AtomicBool,
    pub closed: AtomicBool,
    pub upstream: RwLock<Option<String>>,
    pub rewrite_rules: RwLock<Option<Arc<rewrite::Set>>>,
    pub tamper_hooks: RwLock<Option<Arc<HookSet>>>,
    pub pass: Mutex<HashMap<String, std::time::Instant>>,
    pub proxy_handle: Mutex<Option<crate::mitm_proxy::ProxyHandle>>,
}

impl ApexTraffic {
    pub fn open(dir: impl AsRef<Path>, addr: &str) -> anyhow::Result<Arc<Self>> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(dir.join("_index"))?;
        fs::create_dir_all(dir.join("_ca"))?;
        fs::create_dir_all(dir.join("_blobs"))?;

        let index_path = dir.join("_index").join("index.sqlite");
        let conn = Connection::open(&index_path)?;
        conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA busy_timeout=5000;")?;

        let tables: i64 = conn.query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='table'",
            [],
            |r| r.get(0),
        )?;
        if tables == 0 {
            conn.execute_batch("PRAGMA auto_vacuum=incremental; VACUUM;")?;
        }
        let mode: i32 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
        conn.execute_batch(INDEX_SCHEMA)?;

        let mut fts = false;
        if conn.execute_batch(FTS_SCHEMA).is_ok() {
            conn.execute_batch(FTS_PENDING_SCHEMA)?;
            fts = true;
        }

        let traffic = Arc::new(Self {
            dir,
            addr: addr.to_string(),
            db: Mutex::new(conn),
            wmu: Mutex::new(()),
            seq: AtomicI64::new(0),
            fts,
            ftsq: OnceLock::new(),
            incremental_vacuum: mode == AUTO_VACUUM_INCREMENTAL,
            reclaiming: AtomicBool::new(false),
            closed: AtomicBool::new(false),
            upstream: RwLock::new(None),
            rewrite_rules: RwLock::new(None),
            tamper_hooks: RwLock::new(None),
            pass: Mutex::new(HashMap::new()),
            proxy_handle: Mutex::new(None),
        });
        if traffic.fts {
            let q = FtsQueue::new(Arc::downgrade(&traffic));
            let _ = traffic.ftsq.set(Arc::clone(&q));
            q.resume();
        }
        Ok(traffic)
    }

    pub fn set_upstream_proxy(&self, proxy_url: Option<String>) {
        *self.upstream.write() = proxy_url;
    }

    pub fn upstream_proxy(&self) -> Option<String> {
        self.upstream.read().clone()
    }

    pub fn set_rewrite_rules(&self, set: Option<Arc<rewrite::Set>>) {
        *self.rewrite_rules.write() = set;
    }

    pub fn rewrite_rules(&self) -> Option<Arc<rewrite::Set>> {
        self.rewrite_rules.read().clone()
    }

    pub fn set_tamper_hooks(&self, hs: Option<Arc<HookSet>>) {
        *self.tamper_hooks.write() = hs;
    }

    pub fn tamper_hooks(&self) -> Option<Arc<HookSet>> {
        self.tamper_hooks.read().clone()
    }

    pub fn fts_queue(&self) -> Option<Arc<FtsQueue>> {
        self.ftsq.get().cloned()
    }

    pub async fn start_proxy(self: &Arc<Self>) -> anyhow::Result<std::net::SocketAddr> {
        self.start_proxy_with_config(&self.addr, crate::mitm_proxy::ProxyConfig::default())
            .await
    }

    pub async fn start_proxy_with_config(
        self: &Arc<Self>,
        addr: &str,
        cfg: crate::mitm_proxy::ProxyConfig,
    ) -> anyhow::Result<std::net::SocketAddr> {
        let handle = crate::mitm_proxy::start_proxy_with_config(Arc::clone(self), addr, cfg).await?;
        let bound = handle.local_addr();
        let prev = self.proxy_handle.lock().replace(handle);
        if let Some(old) = prev {
            old.shutdown();
        }
        Ok(bound)
    }

    pub fn proxy_local_addr(&self) -> Option<std::net::SocketAddr> {
        self.proxy_handle.lock().as_ref().map(|h| h.local_addr())
    }

    pub fn stop_proxy(&self) {
        if let Some(h) = self.proxy_handle.lock().take() {
            h.shutdown();
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
        self.stop_proxy();
        if let Some(q) = self.ftsq.get() {
            q.close();
        }
    }

    pub fn spill(&self, body: &[u8], content_type: &str) -> StoredBody {
        if body.len() <= MAX_INLINE_BODY {
            let idx = if is_binary_body(content_type, body) {
                String::new()
            } else {
                let n = body.len().min(MAX_INDEX_BODY);
                String::from_utf8_lossy(&body[..n]).to_string()
            };
            return StoredBody {
                inline: body.to_vec(),
                hash: String::new(),
                index: idx,
            };
        }
        let mut h = Sha256::new();
        h.update(body);
        let hash = hex::encode(h.finalize());
        if let Ok(path) = self.blob_path(&hash) {
            if !path.exists() {
                if let Some(parent) = path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::write(&path, body);
            }
        }
        let preview_len = body.len().min(BLOB_PREVIEW);
        let idx = if is_binary_body(content_type, body) {
            String::new()
        } else {
            let n = body.len().min(MAX_INDEX_BODY);
            String::from_utf8_lossy(&body[..n]).to_string()
        };
        StoredBody {
            inline: body[..preview_len].to_vec(),
            hash,
            index: idx,
        }
    }

    pub fn blob_path(&self, hash: &str) -> anyhow::Result<PathBuf> {
        if !is_valid_blob_hash(hash) {
            anyhow::bail!("invalid blob hash {:?}", hash);
        }
        Ok(self
            .dir
            .join("_blobs")
            .join("sha256")
            .join(&hash[..2])
            .join(format!("{hash}.bin")))
    }

    pub fn read_blob_range(&self, hash: &str, offset: u64, limit: usize) -> anyhow::Result<(Vec<u8>, u64)> {
        let p = self.blob_path(hash)?;
        let mut f = fs::File::open(p)?;
        let total = f.metadata()?.len();
        if offset >= total {
            return Ok((Vec::new(), total));
        }
        f.seek(SeekFrom::Start(offset))?;
        let cap = limit.min(MAX_BLOB_READ);
        let mut buf = vec![0u8; cap];
        let n = f.read(&mut buf)?;
        buf.truncate(n);
        Ok((buf, total))
    }

    pub fn insert_exchange(
        &self,
        id: &str,
        ts: i64,
        host: &str,
        method: &str,
        url_template: &str,
        raw_url: &str,
        status: i32,
        content_type: &str,
        req_len: i64,
        resp_len: i64,
        req_head: &str,
        req_b: &StoredBody,
        resp_head: &str,
        resp_b: &StoredBody,
    ) -> anyhow::Result<()> {
        let mut conn = self.db.lock();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM exchange_rewrites WHERE exchange_id=?", [id])?;
        tx.execute(
            "INSERT OR REPLACE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
             VALUES(?,?,?,?,?,?,?,?,?,?,'')",
            params![id, ts, host, method, url_template, raw_url, status, content_type, req_len, resp_len],
        )?;
        let rowid = tx.last_insert_rowid();
        tx.execute(
            "INSERT OR REPLACE INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
             VALUES(?,?,?,?,?,?,?)",
            params![
                id,
                req_head,
                req_b.inline,
                null_if_empty(&req_b.hash),
                resp_head,
                resp_b.inline,
                null_if_empty(&resp_b.hash)
            ],
        )?;
        for h in [&req_b.hash, &resp_b.hash] {
            if !h.is_empty() {
                tx.execute(
                    "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                    params![h, id],
                )?;
            }
        }
        let mut fts_job = None;
        if self.fts {
            let idx = format!("{raw_url}\n{req_head}\n{}\n{resp_head}\n{}", req_b.index, resp_b.index);
            if self.ftsq.get().is_some() {
                tx.execute(
                    "INSERT OR REPLACE INTO ex_fts_pending(rowid,id,content) VALUES(?,?,?)",
                    params![rowid, id, idx],
                )?;
                fts_job = Some(FtsJob {
                    rowid,
                    id: id.to_string(),
                });
            } else {
                tx.execute(
                    "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
                    params![rowid, idx],
                )?;
            }
        }
        tx.commit()?;
        drop(conn);
        if let (Some(job), Some(q)) = (fts_job, self.ftsq.get()) {
            q.add(job);
        }
        Ok(())
    }

    pub fn record_rewrite_trace(&self, exchange_id: &str, lines: &[TraceLine]) -> anyhow::Result<()> {
        if lines.is_empty() {
            return Ok(());
        }
        let mut conn = self.db.lock();
        let tx = conn.transaction()?;
        for (seq, l) in lines.iter().enumerate() {
            let source_kind = if l.source_kind.is_empty() {
                "rule"
            } else {
                l.source_kind.as_str()
            };
            let rule_id = if l.rule_id == 0 { None } else { Some(l.rule_id) };
            let hook_id = if l.hook_id == 0 { None } else { Some(l.hook_id) };
            let hook_ver = if l.hook_version == 0 { None } else { Some(l.hook_version) };
            tx.execute(
                "INSERT OR REPLACE INTO exchange_rewrites
                 (exchange_id,seq,phase,source_kind,rule_id,hook_id,hook_version,rule_snapshot,action,field,outcome,reason,before_hash,after_hash,after_inline,after_blob)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)",
                params![
                    exchange_id,
                    seq as i64,
                    l.phase.as_str(),
                    source_kind,
                    rule_id,
                    hook_id,
                    hook_ver,
                    null_if_empty(&l.rule_snapshot),
                    null_if_empty(&l.action),
                    null_if_empty(&l.field),
                    l.outcome,
                    l.reason,
                    null_if_empty(&l.before_hash),
                    null_if_empty(&l.after_hash),
                    l.after.as_deref()
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn rewrite_info(&self, id: &str) -> anyhow::Result<(bool, Vec<i64>)> {
        let conn = self.db.lock();
        let mut stmt = conn.prepare(
            "SELECT DISTINCT rule_id FROM exchange_rewrites WHERE exchange_id=? AND outcome='applied' ORDER BY rule_id",
        )?;
        let mut rows = stmt.query([id])?;
        let mut rewritten = false;
        let mut rule_ids = Vec::new();
        while let Some(r) = rows.next()? {
            rewritten = true;
            if let Some(rid) = r.get::<_, Option<i64>>(0)? {
                rule_ids.push(rid);
            }
        }
        Ok((rewritten, rule_ids))
    }

    pub fn hosts(&self) -> anyhow::Result<Vec<(String, i64)>> {
        let conn = self.db.lock();
        let mut stmt = conn.prepare(
            "SELECT host, COUNT(*) FROM exchanges GROUP BY host ORDER BY COUNT(*) DESC, host ASC",
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn filter(&self, opts: &FilterOptions) -> anyhow::Result<(Vec<ExchangeSummary>, i64)> {
        if !opts.body_contains.is_empty()
            && self.fts
            && opts.body_contains.chars().count() >= MIN_TRIGRAM
        {
            if let Some(q) = self.ftsq.get() {
                q.wait();
            }
        }
        let conn = self.db.lock();
        let mut conds = Vec::new();
        let mut args: Vec<rusqlite::types::Value> = Vec::new();
        if !opts.host.is_empty() {
            conds.push("lower(host)=lower(?)".to_string());
            args.push(opts.host.clone().into());
        }
        if !opts.method.is_empty() {
            conds.push("upper(method)=upper(?)".to_string());
            args.push(opts.method.clone().into());
        }
        if !opts.url_substr.is_empty() {
            conds.push("instr(lower(url), lower(?)) > 0".to_string());
            args.push(opts.url_substr.clone().into());
        }
        if !opts.body_contains.is_empty() {
            if self.fts && opts.body_contains.chars().count() >= MIN_TRIGRAM {
                conds.push("rowid IN (SELECT rowid FROM ex_fts WHERE ex_fts MATCH ?)".to_string());
                let escaped = format!("\"{}\"", opts.body_contains.replace('"', "\"\""));
                args.push(escaped.into());
            } else {
                conds.push("id IN (SELECT id FROM exchange_bodies WHERE instr(lower(req_head), lower(?))>0 OR instr(lower(resp_head), lower(?))>0 OR instr(lower(CAST(req_body AS TEXT)), lower(?))>0 OR instr(lower(CAST(resp_body AS TEXT)), lower(?))>0)".to_string());
                for _ in 0..4 {
                    args.push(opts.body_contains.clone().into());
                }
            }
        }
        if opts.rewritten_only {
            conds.push("id IN (SELECT DISTINCT exchange_id FROM exchange_rewrites WHERE outcome='applied')".to_string());
        }
        let where_sql = if conds.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conds.join(" AND "))
        };
        let count_sql = format!("SELECT COUNT(*) FROM exchanges{where_sql}");
        let total: i64 = conn.query_row(
            &count_sql,
            rusqlite::params_from_iter(args.iter()),
            |r| r.get(0),
        )?;

        let per_page = if opts.per_page == 0 { 50 } else { opts.per_page.min(500) };
        let page = opts.page.max(1);
        let offset = ((page - 1) * per_page) as i64;
        let query_sql = format!(
            "SELECT id,ts,host,method,url_template,url,status,content_type,req_len,resp_len
             FROM exchanges{where_sql} ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?"
        );
        let mut q_args = args;
        q_args.push((per_page as i64).into());
        q_args.push(offset.into());
        let mut stmt = conn.prepare(&query_sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(q_args.iter()), |r| {
            Ok(ExchangeSummary {
                id: r.get(0)?,
                ts: r.get(1)?,
                host: r.get(2)?,
                method: r.get(3)?,
                url_template: r.get(4)?,
                url: r.get(5)?,
                status: r.get(6)?,
                content_type: r.get(7)?,
                req_len: r.get(8)?,
                resp_len: r.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok((out, total))
    }

    pub fn detail(&self, id: &str) -> anyhow::Result<Option<ExchangeDetail>> {
        let conn = self.db.lock();
        let summary = conn
            .query_row(
                "SELECT id,ts,host,method,url_template,url,status,content_type,req_len,resp_len FROM exchanges WHERE id=?",
                [id],
                |r| {
                    Ok(ExchangeSummary {
                        id: r.get(0)?,
                        ts: r.get(1)?,
                        host: r.get(2)?,
                        method: r.get(3)?,
                        url_template: r.get(4)?,
                        url: r.get(5)?,
                        status: r.get(6)?,
                        content_type: r.get(7)?,
                        req_len: r.get(8)?,
                        resp_len: r.get(9)?,
                    })
                },
            )
            .optional()?;
        let Some(summary) = summary else {
            return Ok(None);
        };
        let bodies: Option<(String, Vec<u8>, Option<String>, String, Vec<u8>, Option<String>)> = conn
            .query_row(
                "SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?",
                [id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get::<_, Option<Vec<u8>>>(1)?.unwrap_or_default(),
                        r.get(2)?,
                        r.get(3)?,
                        r.get::<_, Option<Vec<u8>>>(4)?.unwrap_or_default(),
                        r.get(5)?,
                    ))
                },
            )
            .optional()?;
        drop(conn);
        let (req_head, req_body, req_blob, resp_head, resp_body, resp_blob) =
            bodies.unwrap_or_default();
        let (rewritten, rewrite_rule_ids) = self.rewrite_info(id)?;
        Ok(Some(ExchangeDetail {
            summary,
            req_head,
            req_body,
            req_blob: req_blob.unwrap_or_default(),
            resp_head,
            resp_body,
            resp_blob: resp_blob.unwrap_or_default(),
            rewritten,
            rewrite_rule_ids,
        }))
    }

    pub fn delete_host(&self, host: &str) -> anyhow::Result<usize> {
        let _w = self.wmu.lock();
        let mut conn = self.db.lock();
        let tx = conn.transaction()?;
        let mut stmt = tx.prepare("SELECT id, rowid FROM exchanges WHERE lower(host)=lower(?)")?;
        let ids: Vec<(String, i64)> = stmt
            .query_map([host], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        drop(stmt);
        for (id, rowid) in &ids {
            if self.fts {
                let _ = tx.execute("DELETE FROM ex_fts WHERE rowid=?", [rowid]);
                let _ = tx.execute("DELETE FROM ex_fts_pending WHERE rowid=?", [rowid]);
            }
            tx.execute("DELETE FROM exchange_bodies WHERE id=?", [id])?;
            tx.execute("DELETE FROM exchange_rewrites WHERE exchange_id=?", [id])?;
            tx.execute("DELETE FROM stream_messages WHERE exchange_id=?", [id])?;
            tx.execute("DELETE FROM blob_refs WHERE exchange_id=?", [id])?;
            tx.execute("DELETE FROM exchanges WHERE id=?", [id])?;
        }
        tx.commit()?;
        Ok(ids.len())
    }
}

impl Drop for ApexTraffic {
    fn drop(&mut self) {
        self.close();
    }
}

pub fn null_if_empty(s: &str) -> Option<&str> {
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

pub fn is_valid_blob_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn is_binary_body(ct: &str, body: &[u8]) -> bool {
    let ct_low = ct.to_ascii_lowercase();
    if ct_low.starts_with("image/")
        || ct_low.starts_with("video/")
        || ct_low.starts_with("audio/")
        || ct_low.starts_with("font/")
        || ct_low.contains("octet-stream")
        || ct_low.contains("pdf")
        || ct_low.contains("zip")
    {
        return true;
    }
    let n = body.len().min(512);
    body[..n].contains(&0)
}

pub fn valid_header_name(s: &str) -> bool {
    rewrite::is_valid_token(s)
}

pub fn header_lines(h: &HeaderMap) -> String {
    let mut out = String::new();
    for (k, vs) in h {
        for v in vs {
            out.push_str(k);
            out.push_str(": ");
            out.push_str(v);
            out.push('\n');
        }
    }
    out
}

pub fn to_header_map(flat: &BTreeMap<String, String>) -> HeaderMap {
    let mut m = HeaderMap::new();
    for (k, v) in flat {
        m.insert(k.clone(), vec![v.clone()]);
    }
    m
}

pub fn template_path(path: &str) -> String {
    let mut out = String::new();
    for seg in path.split('/') {
        if !out.is_empty() {
            out.push('/');
        }
        if !seg.is_empty() && seg.bytes().all(|b| b.is_ascii_digit()) {
            out.push_str("{id}");
        } else {
            out.push_str(seg);
        }
    }
    if out.is_empty() {
        "/".to_string()
    } else {
        out
    }
}
