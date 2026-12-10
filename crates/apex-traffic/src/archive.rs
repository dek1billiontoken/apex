use std::collections::HashSet;
use std::fs;
use std::path::Path;

use rusqlite::params;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::store::{is_valid_blob_hash, null_if_empty, ApexTraffic};

pub const ARCHIVE_VERSION_V1: i32 = 1;
pub const ARCHIVE_VERSION_V2: i32 = 2;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveSnapshot {
    pub version: i32,
    #[serde(default)]
    pub exchanges: Vec<ArchiveExchange>,
    #[serde(default)]
    pub blobs: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ArchiveExchange {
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
    pub req_head: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub req_body: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub req_blob: String,
    pub resp_head: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resp_body: Vec<u8>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resp_blob: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rewritten: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrite_rule_ids: Vec<i64>,
}

impl ApexTraffic {
    pub fn export_hosts(&self, hosts: &[String], dir: impl AsRef<Path>) -> anyhow::Result<i64> {
        if hosts.is_empty() {
            return Ok(0);
        }
        let dir = dir.as_ref();
        fs::create_dir_all(dir.join("blobs"))?;
        let _w = self.wmu.lock();

        let mut unique: Vec<String> = Vec::new();
        let mut seen = HashSet::new();
        for h in hosts {
            let h = h.trim().to_string();
            if !h.is_empty() && seen.insert(h.clone()) {
                unique.push(h);
            }
        }
        if unique.is_empty() {
            return Ok(0);
        }
        let placeholders = vec!["?"; unique.len()].join(",");
        let sql = format!(
            "SELECT id,ts,host,method,url_template,url,status,content_type,req_len,resp_len FROM exchanges WHERE host IN ({placeholders}) ORDER BY ts,id"
        );
        let conn = self.db.lock();
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(unique.iter()), |r| {
            Ok(ArchiveExchange {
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
                ..Default::default()
            })
        })?;
        let mut snapshot = ArchiveSnapshot {
            version: ARCHIVE_VERSION_V2,
            ..Default::default()
        };
        let mut blobs = HashSet::new();
        for row in rows {
            let mut item = row?;
            let (req_head, req_body, req_blob, resp_head, resp_body, resp_blob): (
                String,
                Option<Vec<u8>>,
                Option<String>,
                String,
                Option<Vec<u8>>,
                Option<String>,
            ) = conn.query_row(
                "SELECT req_head,req_body,req_blob,resp_head,resp_body,resp_blob FROM exchange_bodies WHERE id=?",
                [&item.id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?)),
            )?;
            item.req_head = req_head;
            item.req_body = req_body.unwrap_or_default();
            item.req_blob = req_blob.unwrap_or_default();
            item.resp_head = resp_head;
            item.resp_body = resp_body.unwrap_or_default();
            item.resp_blob = resp_blob.unwrap_or_default();
            for h in [&item.req_blob, &item.resp_blob] {
                if !h.is_empty() {
                    blobs.insert(h.clone());
                }
            }
            snapshot.exchanges.push(item);
        }
        drop(stmt);
        drop(conn);

        for ex in &mut snapshot.exchanges {
            let (rewritten, rule_ids) = self.rewrite_info(&ex.id)?;
            if rewritten {
                ex.rewritten = true;
                ex.rewrite_rule_ids = rule_ids;
            }
        }

        let mut blob_list: Vec<String> = blobs.into_iter().collect();
        blob_list.sort();
        for hash in &blob_list {
            let src = self.blob_path(hash)?;
            let data = fs::read(src)?;
            fs::write(dir.join("blobs").join(format!("{hash}.bin")), data)?;
        }
        snapshot.blobs = blob_list;
        let raw = serde_json::to_vec(&snapshot)?;
        fs::write(dir.join("traffic.json"), raw)?;
        Ok(snapshot.exchanges.len() as i64)
    }

    pub fn import_archive(&self, dir: impl AsRef<Path>) -> anyhow::Result<i64> {
        let dir = dir.as_ref();
        let manifest_path = dir.join("traffic.json");
        if !manifest_path.exists() {
            return Ok(0);
        }
        let raw = fs::read(&manifest_path)?;
        let snapshot: ArchiveSnapshot = serde_json::from_slice(&raw)?;
        if snapshot.version != ARCHIVE_VERSION_V1 && snapshot.version != ARCHIVE_VERSION_V2 {
            anyhow::bail!("unsupported traffic archive version {}", snapshot.version);
        }
        let _w = self.wmu.lock();
        for hash in &snapshot.blobs {
            if !is_valid_blob_hash(hash) {
                anyhow::bail!("invalid archived traffic blob {:?}", hash);
            }
            let data = fs::read(dir.join("blobs").join(format!("{hash}.bin")))?;
            let mut hasher = Sha256::new();
            hasher.update(&data);
            if hex::encode(hasher.finalize()) != *hash {
                anyhow::bail!("traffic blob checksum mismatch: {hash}");
            }
            let dest = self.blob_path(hash)?;
            if !dest.exists() {
                if let Some(p) = dest.parent() {
                    fs::create_dir_all(p)?;
                }
                fs::write(dest, data)?;
            }
        }

        let mut conn = self.db.lock();
        let tx = conn.transaction()?;
        let mut imported = 0i64;
        for item in &snapshot.exchanges {
            let n = tx.execute(
                "INSERT OR IGNORE INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path)
                 VALUES(?,?,?,?,?,?,?,?,?,?,'')",
                params![
                    item.id,
                    item.ts,
                    item.host,
                    item.method,
                    item.url_template,
                    item.url,
                    item.status,
                    item.content_type,
                    item.req_len,
                    item.resp_len
                ],
            )?;
            if n == 0 {
                continue;
            }
            tx.execute(
                "INSERT INTO exchange_bodies(id,req_head,req_body,req_blob,resp_head,resp_body,resp_blob)
                 VALUES(?,?,?,?,?,?,?)",
                params![
                    item.id,
                    item.req_head,
                    item.req_body,
                    null_if_empty(&item.req_blob),
                    item.resp_head,
                    item.resp_body,
                    null_if_empty(&item.resp_blob)
                ],
            )?;
            for hash in [&item.req_blob, &item.resp_blob] {
                if !hash.is_empty() {
                    tx.execute(
                        "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                        params![hash, item.id],
                    )?;
                }
            }
            if snapshot.version >= ARCHIVE_VERSION_V2 && item.rewritten {
                let ids = if item.rewrite_rule_ids.is_empty() {
                    vec![None]
                } else {
                    item.rewrite_rule_ids.iter().map(|id| Some(*id)).collect()
                };
                for (seq, rid) in ids.into_iter().enumerate() {
                    tx.execute(
                        "INSERT INTO exchange_rewrites(exchange_id,seq,phase,rule_id,rule_snapshot,outcome)
                         VALUES(?,?,'archived',?,NULL,'applied')",
                        params![item.id, seq as i64, rid],
                    )?;
                }
            }
            if self.fts {
                let rowid: i64 = tx.query_row(
                    "SELECT rowid FROM exchanges WHERE id=?",
                    [&item.id],
                    |r| r.get(0),
                )?;
                let content = format!(
                    "{}\n{}\n{}\n{}\n{}",
                    item.url,
                    item.req_head,
                    String::from_utf8_lossy(&item.req_body),
                    item.resp_head,
                    String::from_utf8_lossy(&item.resp_body)
                );
                tx.execute(
                    "INSERT INTO ex_fts(rowid,content) VALUES(?,?)",
                    params![rowid, content],
                )?;
            }
            imported += 1;
        }
        tx.commit()?;
        Ok(imported)
    }
}
