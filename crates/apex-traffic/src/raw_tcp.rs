use std::sync::atomic::Ordering;

use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::store::{null_if_empty, ApexTraffic, MAX_INLINE_BODY};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawTcpStream {
    pub id: String,
    pub protocol: String,
    pub host: String,
    pub port: i32,
    pub started_at: i64,
    pub ended_at: i64,
    pub duration_ms: i64,
    pub c2s_bytes: i64,
    pub s2c_bytes: i64,
    pub truncated: bool,
    pub c2s_preview: Vec<u8>,
    pub c2s_blob: String,
    pub s2c_preview: Vec<u8>,
    pub s2c_blob: String,
}

impl ApexTraffic {
    pub fn record_raw_tcp(
        &self,
        host: &str,
        port: u16,
        started_at_ms: i64,
        ended_at_ms: i64,
        c2s: &[u8],
        s2c: &[u8],
        truncated: bool,
    ) -> anyhow::Result<String> {
        let n = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let id = format!("tcp-{}-{:04}", Utc::now().timestamp_millis(), n % 10000);
        let duration_ms = (ended_at_ms - started_at_ms).max(0);
        let _w = self.wmu.lock();

        let c2s_b = if c2s.len() > MAX_INLINE_BODY {
            self.spill(c2s, "application/octet-stream")
        } else {
            crate::store::StoredBody {
                inline: c2s.to_vec(),
                hash: String::new(),
                index: String::new(),
            }
        };
        let s2c_b = if s2c.len() > MAX_INLINE_BODY {
            self.spill(s2c, "application/octet-stream")
        } else {
            crate::store::StoredBody {
                inline: s2c.to_vec(),
                hash: String::new(),
                index: String::new(),
            }
        };

        let mut conn = self.db.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO raw_tcp_streams
             (id,protocol,host,port,started_at,ended_at,duration_ms,c2s_bytes,s2c_bytes,truncated,c2s_preview,c2s_blob,s2c_preview,s2c_blob)
             VALUES(?,'tcp',?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                id,
                host,
                port as i32,
                started_at_ms,
                ended_at_ms,
                duration_ms,
                c2s.len() as i64,
                s2c.len() as i64,
                if truncated { 1 } else { 0 },
                c2s_b.inline,
                null_if_empty(&c2s_b.hash),
                s2c_b.inline,
                null_if_empty(&s2c_b.hash)
            ],
        )?;
        for h in [&c2s_b.hash, &s2c_b.hash] {
            if !h.is_empty() {
                tx.execute(
                    "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                    params![h, id],
                )?;
            }
        }
        tx.commit()?;
        Ok(id)
    }

    pub fn list_raw_tcp(&self, host: Option<&str>, limit: usize) -> anyhow::Result<Vec<RawTcpStream>> {
        let conn = self.db.lock();
        let limit = limit.clamp(1, 500) as i64;
        let (sql, args): (&str, Vec<rusqlite::types::Value>) = match host.filter(|h| !h.is_empty()) {
            Some(h) => (
                "SELECT id,protocol,host,port,started_at,ended_at,duration_ms,c2s_bytes,s2c_bytes,truncated,c2s_preview,c2s_blob,s2c_preview,s2c_blob
                 FROM raw_tcp_streams WHERE lower(host)=lower(?) ORDER BY started_at DESC, id DESC LIMIT ?",
                vec![h.to_string().into(), limit.into()],
            ),
            None => (
                "SELECT id,protocol,host,port,started_at,ended_at,duration_ms,c2s_bytes,s2c_bytes,truncated,c2s_preview,c2s_blob,s2c_preview,s2c_blob
                 FROM raw_tcp_streams ORDER BY started_at DESC, id DESC LIMIT ?",
                vec![limit.into()],
            ),
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |r| {
            Ok(RawTcpStream {
                id: r.get(0)?,
                protocol: r.get(1)?,
                host: r.get(2)?,
                port: r.get(3)?,
                started_at: r.get(4)?,
                ended_at: r.get(5)?,
                duration_ms: r.get(6)?,
                c2s_bytes: r.get(7)?,
                s2c_bytes: r.get(8)?,
                truncated: r.get::<_, i32>(9)? != 0,
                c2s_preview: r.get::<_, Option<Vec<u8>>>(10)?.unwrap_or_default(),
                c2s_blob: r.get::<_, Option<String>>(11)?.unwrap_or_default(),
                s2c_preview: r.get::<_, Option<Vec<u8>>>(12)?.unwrap_or_default(),
                s2c_blob: r.get::<_, Option<String>>(13)?.unwrap_or_default(),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}
