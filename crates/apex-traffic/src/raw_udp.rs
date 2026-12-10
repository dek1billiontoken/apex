use std::sync::atomic::Ordering;

use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::store::{null_if_empty, ApexTraffic, MAX_INLINE_BODY};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RawUdpDatagram {
    pub id: String,
    pub association_id: String,
    pub protocol: String,
    pub host: String,
    pub port: i32,
    pub direction: String,
    pub ts: i64,
    pub size: i64,
    pub preview: Vec<u8>,
    pub blob: String,
}

impl ApexTraffic {
    pub fn record_raw_udp(
        &self,
        association_id: &str,
        host: &str,
        port: u16,
        direction: &str,
        payload: &[u8],
    ) -> anyhow::Result<String> {
        let n = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let ts = Utc::now().timestamp_millis();
        let id = format!("udp-{ts}-{:04}", n % 10000);
        let _w = self.wmu.lock();

        let sb = if payload.len() > MAX_INLINE_BODY {
            self.spill(payload, "application/octet-stream")
        } else {
            crate::store::StoredBody {
                inline: payload.to_vec(),
                hash: String::new(),
                index: String::new(),
            }
        };

        let mut conn = self.db.lock();
        let tx = conn.transaction()?;
        tx.execute(
            "INSERT OR REPLACE INTO raw_udp_datagrams
             (id,association_id,protocol,host,port,direction,ts,size,preview,blob)
             VALUES(?,?,'udp',?,?,?,?,?,?,?)",
            params![
                id,
                association_id,
                host,
                port as i32,
                direction,
                ts,
                payload.len() as i64,
                sb.inline,
                null_if_empty(&sb.hash)
            ],
        )?;
        if !sb.hash.is_empty() {
            tx.execute(
                "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                params![sb.hash, id],
            )?;
        }
        tx.commit()?;
        Ok(id)
    }

    pub fn list_raw_udp(&self, association_id: Option<&str>, limit: usize) -> anyhow::Result<Vec<RawUdpDatagram>> {
        let conn = self.db.lock();
        let limit = limit.clamp(1, 500) as i64;
        let (sql, args): (&str, Vec<rusqlite::types::Value>) = match association_id.filter(|a| !a.is_empty()) {
            Some(a) => (
                "SELECT id,association_id,protocol,host,port,direction,ts,size,preview,blob
                 FROM raw_udp_datagrams WHERE association_id=? ORDER BY ts DESC, id DESC LIMIT ?",
                vec![a.to_string().into(), limit.into()],
            ),
            None => (
                "SELECT id,association_id,protocol,host,port,direction,ts,size,preview,blob
                 FROM raw_udp_datagrams ORDER BY ts DESC, id DESC LIMIT ?",
                vec![limit.into()],
            ),
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args.iter()), |r| {
            Ok(RawUdpDatagram {
                id: r.get(0)?,
                association_id: r.get(1)?,
                protocol: r.get(2)?,
                host: r.get(3)?,
                port: r.get(4)?,
                direction: r.get(5)?,
                ts: r.get(6)?,
                size: r.get(7)?,
                preview: r.get::<_, Option<Vec<u8>>>(8)?.unwrap_or_default(),
                blob: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}
