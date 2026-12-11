use std::fs;
use std::io::Read;

use rusqlite::OptionalExtension;
use sha2::{Digest, Sha256};

use crate::store::ApexTraffic;

#[derive(Debug, Clone)]
pub struct EvidenceExchange {
    pub id: String,
    pub url: String,
    pub method: String,
    pub content_type: String,
    pub ts: i64,
    pub status: i32,
    pub req_head: String,
    pub resp_head: String,
    pub req_len: i64,
    pub resp_len: i64,
    pub req_hash: String,
    pub resp_hash: String,
    pub request: Vec<u8>,
    pub response: Vec<u8>,
}

impl ApexTraffic {
    pub fn exchange_exists(&self, id: &str) -> anyhow::Result<bool> {
        let conn = self.db.lock();
        let found: Option<i32> = conn
            .query_row("SELECT 1 FROM exchanges WHERE id=?", [id], |r| r.get(0))
            .optional()?;
        Ok(found.is_some())
    }

    pub fn read_evidence<F>(&self, ids: &[String], mut consume: F) -> anyhow::Result<()>
    where
        F: FnMut(EvidenceExchange) -> anyhow::Result<()>,
    {
        let _w = self.wmu.lock();
        for id in ids {
            // Go wraps both lookup and consumer failures as "traffic <id>: ...".
            let ex = self
                .read_one_evidence(id)
                .map_err(|e| anyhow::anyhow!("traffic {id}: {e}"))?;
            consume(ex).map_err(|e| anyhow::anyhow!("traffic {id}: {e}"))?;
        }
        Ok(())
    }

    fn read_one_evidence(&self, id: &str) -> anyhow::Result<EvidenceExchange> {
        let conn = self.db.lock();
        let (ts, url, method, status, content_type, req_len, resp_len): (
            i64,
            String,
            String,
            i32,
            String,
            i64,
            i64,
        ) = conn.query_row(
            "SELECT ts,url,method,status,content_type,req_len,resp_len FROM exchanges WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?)),
        )?;
        let (req_head, req_body, req_blob, resp_head, resp_body, resp_blob): (
            String,
            Option<Vec<u8>>,
            Option<String>,
            String,
            Option<Vec<u8>>,
            Option<String>,
        ) = conn.query_row(
            "SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
        )?;
        drop(conn);

        let mut req_hash = String::new();
        let request = if let Some(ref h) = req_blob.filter(|s| !s.is_empty()) {
            req_hash = h.clone();
            fs::read(self.blob_path(h)?)?
        } else {
            req_body.unwrap_or_default()
        };

        let mut resp_hash = String::new();
        let response = if let Some(ref h) = resp_blob.filter(|s| !s.is_empty()) {
            resp_hash = h.clone();
            fs::read(self.blob_path(h)?)?
        } else {
            resp_body.unwrap_or_default()
        };

        Ok(EvidenceExchange {
            id: id.to_string(),
            url,
            method,
            content_type,
            ts,
            status,
            req_head,
            resp_head,
            req_len,
            resp_len,
            req_hash,
            resp_hash,
            request,
            response,
        })
    }

    pub fn latest_probe_response(
        &self,
        host: &str,
        path: &str,
        since_ts: i64,
    ) -> anyhow::Result<Option<(i32, i64, String)>> {
        let host = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let path = path.trim();
        if host.is_empty() || path.is_empty() {
            return Ok(None);
        }
        let conn = self.db.lock();
        let mut stmt = conn.prepare(
            "SELECT id, url, status, resp_len FROM exchanges WHERE lower(host)=? AND ts>=? ORDER BY ts DESC LIMIT 25",
        )?;
        let rows = stmt.query_map(params![host, since_ts], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i32>(2)?,
                r.get::<_, i64>(3)?,
            ))
        })?;
        let mut matched: Option<(String, i32, i64)> = None;
        for row in rows {
            let (id, raw_url, st, ln) = row?;
            if let Ok(u) = url::Url::parse(&raw_url) {
                let p = if u.path().is_empty() { "/" } else { u.path() };
                if p == path {
                    matched = Some((id, st, ln));
                    break;
                }
            }
        }
        drop(stmt);
        let Some((match_id, status, length)) = matched else {
            return Ok(None);
        };
        let body: Option<(Option<Vec<u8>>, Option<String>)> = conn
            .query_row(
                "SELECT resp_body, resp_blob FROM exchange_bodies WHERE id=?",
                [&match_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        drop(conn);
        let mut hasher = Sha256::new();
        if let Some((inline, blob)) = body {
            if let Some(ref b) = blob.filter(|s| !s.is_empty()) {
                if let Ok(p) = self.blob_path(b) {
                    if let Ok(mut f) = fs::File::open(p) {
                        let mut buf = [0u8; 8192];
                        while let Ok(n) = f.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            hasher.update(&buf[..n]);
                        }
                        return Ok(Some((status, length, hex::encode(hasher.finalize()))));
                    }
                }
            }
            hasher.update(&inline.unwrap_or_default());
        }
        Ok(Some((status, length, hex::encode(hasher.finalize()))))
    }
}

use rusqlite::params;
