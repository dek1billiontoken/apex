use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock};
use tokio::sync::broadcast;

const MAX_LOG_ENTRIES: usize = 2000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: i64,
    pub ts: DateTime<Utc>,
    pub level: String,
    pub msg: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub raw: String,
}

pub struct LogSink {
    entries: Mutex<VecDeque<LogEntry>>,
    seq: AtomicI64,
    tx: broadcast::Sender<LogEntry>,
}

impl Default for LogSink {
    fn default() -> Self {
        Self::new()
    }
}

impl LogSink {
    pub fn new() -> Self {
        let (tx, _) = broadcast::channel(512);
        Self {
            entries: Mutex::new(VecDeque::with_capacity(MAX_LOG_ENTRIES)),
            seq: AtomicI64::new(0),
            tx,
        }
    }

    pub fn push(&self, level: impl Into<String>, msg: impl Into<String>, raw: impl Into<String>) {
        let seq = self.seq.fetch_add(1, Ordering::SeqCst) + 1;
        let entry = LogEntry {
            seq,
            ts: Utc::now(),
            level: level.into(),
            msg: msg.into(),
            raw: raw.into(),
        };
        {
            let mut guard = self.entries.lock();
            if guard.len() >= MAX_LOG_ENTRIES {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }
        let _ = self.tx.send(entry);
    }

    pub fn list(&self, since_seq: i64, level: Option<&str>, limit: usize) -> Vec<LogEntry> {
        let guard = self.entries.lock();
        let iter = guard
            .iter()
            .filter(|e| e.seq > since_seq)
            .filter(|e| {
                level
                    .map(|lvl| lvl.is_empty() || e.level.eq_ignore_ascii_case(lvl))
                    .unwrap_or(true)
            });
        let mut out: Vec<LogEntry> = iter.cloned().collect();
        if limit > 0 && out.len() > limit {
            let start = out.len() - limit;
            out = out.split_off(start);
        }
        out
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LogEntry> {
        self.tx.subscribe()
    }
}

static GLOBAL_LOG_SINK: OnceLock<Arc<LogSink>> = OnceLock::new();

pub fn global_log_sink() -> Arc<LogSink> {
    GLOBAL_LOG_SINK
        .get_or_init(|| Arc::new(LogSink::new()))
        .clone()
}

pub fn start_log_capture() {
    let sink = global_log_sink();
    sink.push("INFO", "log capture started", "");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logsink_push_list_filter_and_subscribe() {
        let sink = LogSink::new();
        let mut rx = sink.subscribe();

        sink.push("INFO", "first message", "");
        sink.push("WARN", "second message", "raw-2");
        sink.push("ERROR", "third message", "");

        let all = sink.list(0, None, 10);
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].seq, 1);
        assert_eq!(all[2].seq, 3);

        let since_1 = sink.list(1, None, 10);
        assert_eq!(since_1.len(), 2);
        assert_eq!(since_1[0].msg, "second message");

        let warns = sink.list(0, Some("warn"), 10);
        assert_eq!(warns.len(), 1);
        assert_eq!(warns[0].raw, "raw-2");

        let limited = sink.list(0, None, 2);
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].seq, 2);
        assert_eq!(limited[1].seq, 3);

        let received = rx.try_recv().expect("broadcast entry");
        assert_eq!(received.seq, 1);
    }
}
