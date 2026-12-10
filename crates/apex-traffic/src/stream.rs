use chrono::Utc;
use rusqlite::params;
use serde::{Deserialize, Serialize};

use crate::store::{null_if_empty, ApexTraffic, MAX_STREAM_BYTES, MAX_STREAM_MESSAGES, MAX_STREAM_PAYLOAD};

pub const STREAM_DIR_C2S: &str = "c2s";
pub const STREAM_DIR_S2C: &str = "s2c";
pub const STREAM_DIR_META: &str = "meta";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StreamMessage {
    pub exchange_id: String,
    pub seq: i64,
    pub ts: i64,
    pub direction: String,
    pub kind: i32,
    pub event: String,
    pub event_id: String,
    pub retry: i64,
    pub size: i64,
    pub payload: Vec<u8>,
    pub payload_blob: String,
    pub truncated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SseEvent {
    pub event: String,
    pub id: String,
    pub retry: i64,
    pub data: Vec<u8>,
}

/// Parses raw SSE stream bytes into discrete events.
pub fn parse_sse_events(raw: &[u8]) -> Vec<SseEvent> {
    let text = String::from_utf8_lossy(raw);
    let mut events = Vec::new();
    let mut cur = SseEvent::default();
    let mut data_lines: Vec<String> = Vec::new();

    for line in text.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            if !data_lines.is_empty() || !cur.event.is_empty() || !cur.id.is_empty() {
                cur.data = data_lines.join("\n").into_bytes();
                events.push(std::mem::take(&mut cur));
                data_lines.clear();
            }
            continue;
        }
        if line.starts_with(':') {
            continue;
        }
        let (field, val) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "event" => cur.event = val.to_string(),
            "data" => data_lines.push(val.to_string()),
            "id" if !val.contains('\0') => cur.id = val.to_string(),
            "retry" => {
                if let Ok(r) = val.parse::<i64>() {
                    if r >= 0 {
                        cur.retry = r;
                    }
                }
            }
            _ => {}
        }
    }
    if !data_lines.is_empty() || !cur.event.is_empty() || !cur.id.is_empty() {
        cur.data = data_lines.join("\n").into_bytes();
        events.push(cur);
    }
    events
}

/// Minimal RFC 6455 WebSocket frame parser (unmasked/masked single-frame slice).
#[derive(Debug, Clone)]
pub struct WsFrame {
    pub fin: bool,
    pub opcode: u8,
    pub payload: Vec<u8>,
}

pub fn parse_ws_frame(buf: &[u8]) -> Option<(WsFrame, usize)> {
    if buf.len() < 2 {
        return None;
    }
    let fin = (buf[0] & 0x80) != 0;
    let opcode = buf[0] & 0x0f;
    let masked = (buf[1] & 0x80) != 0;
    let mut len = (buf[1] & 0x7f) as usize;
    let mut off = 2usize;
    if len == 126 {
        if buf.len() < off + 2 {
            return None;
        }
        len = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
        off += 2;
    } else if len == 127 {
        if buf.len() < off + 8 {
            return None;
        }
        len = u64::from_be_bytes(buf[off..off + 8].try_into().ok()?) as usize;
        off += 8;
    }
    let mask = if masked {
        if buf.len() < off + 4 {
            return None;
        }
        let m = [buf[off], buf[off + 1], buf[off + 2], buf[off + 3]];
        off += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < off.saturating_add(len) {
        return None;
    }
    let mut payload = buf[off..off + len].to_vec();
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i % 4];
        }
    }
    Some((WsFrame { fin, opcode, payload }, off + len))
}

impl ApexTraffic {
    pub fn record_stream_messages(
        &self,
        exchange_id: &str,
        msgs: &[StreamMessage],
    ) -> anyhow::Result<()> {
        if msgs.is_empty() {
            return Ok(());
        }
        let _w = self.wmu.lock();
        let mut total_bytes = 0usize;
        let mut stored = 0usize;
        let mut dropped_msgs = 0usize;
        let mut dropped_bytes = 0usize;

        let mut prepared = Vec::new();
        for (i, m) in msgs.iter().enumerate() {
            let orig_len = m.payload.len();
            let (slice, trunc) = if orig_len > MAX_STREAM_PAYLOAD {
                (&m.payload[..MAX_STREAM_PAYLOAD], true)
            } else {
                (m.payload.as_slice(), m.truncated)
            };
            if stored >= MAX_STREAM_MESSAGES || total_bytes + slice.len() > MAX_STREAM_BYTES {
                dropped_msgs += 1;
                dropped_bytes += orig_len;
                continue;
            }
            stored += 1;
            total_bytes += slice.len();
            let sb = self.spill(slice, "");
            prepared.push((
                i as i64,
                if m.ts == 0 { Utc::now().timestamp() } else { m.ts },
                m.direction.clone(),
                m.kind,
                m.event.clone(),
                m.event_id.clone(),
                m.retry,
                orig_len as i64,
                sb,
                trunc,
            ));
        }

        let mut conn = self.db.lock();
        let tx = conn.transaction()?;
        for (seq, ts, dir, kind, ev, ev_id, retry, size, sb, trunc) in prepared {
            tx.execute(
                "INSERT OR REPLACE INTO stream_messages
                 (exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated)
                 VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                params![
                    exchange_id,
                    seq,
                    ts,
                    dir,
                    kind,
                    ev,
                    ev_id,
                    retry,
                    size,
                    sb.inline,
                    null_if_empty(&sb.hash),
                    if trunc { 1 } else { 0 }
                ],
            )?;
            if !sb.hash.is_empty() {
                tx.execute(
                    "INSERT OR IGNORE INTO blob_refs(hash,exchange_id) VALUES(?,?)",
                    params![sb.hash, exchange_id],
                )?;
            }
        }
        if dropped_msgs > 0 {
            let meta = format!("dropped {dropped_msgs} messages ({dropped_bytes} bytes)");
            tx.execute(
                "INSERT OR REPLACE INTO stream_messages
                 (exchange_id,seq,ts,direction,kind,size,payload,truncated)
                 VALUES(?,?,?,?,0,?,?,0)",
                params![
                    exchange_id,
                    stored as i64,
                    Utc::now().timestamp(),
                    STREAM_DIR_META,
                    meta.len() as i64,
                    meta.as_bytes()
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn stream_messages(&self, exchange_id: &str) -> anyhow::Result<Vec<StreamMessage>> {
        let conn = self.db.lock();
        let mut stmt = conn.prepare(
            "SELECT exchange_id,seq,ts,direction,kind,event,event_id,retry,size,payload,payload_blob,truncated
             FROM stream_messages WHERE exchange_id=? ORDER BY seq ASC",
        )?;
        let rows = stmt.query_map([exchange_id], |r| {
            Ok(StreamMessage {
                exchange_id: r.get(0)?,
                seq: r.get(1)?,
                ts: r.get(2)?,
                direction: r.get(3)?,
                kind: r.get(4)?,
                event: r.get(5)?,
                event_id: r.get(6)?,
                retry: r.get(7)?,
                size: r.get(8)?,
                payload: r.get::<_, Option<Vec<u8>>>(9)?.unwrap_or_default(),
                payload_blob: r.get::<_, Option<String>>(10)?.unwrap_or_default(),
                truncated: r.get::<_, i32>(11)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}
