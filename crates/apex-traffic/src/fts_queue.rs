use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rusqlite::params;

use crate::store::ApexTraffic;

/// Holds index text that is committed with its exchange but not yet in `ex_fts`.
/// A crash or kill loses nothing: `ApexTraffic::open` queues what is left.
pub const FTS_PENDING_SCHEMA: &str = r#"CREATE TABLE IF NOT EXISTS ex_fts_pending (
  rowid   INTEGER PRIMARY KEY,
  id      TEXT NOT NULL,
  content TEXT NOT NULL
);"#;

/// Bounds how long a search waits for the indexer, e.g. while a backlog left by
/// a crash is being indexed after start. Past it the search runs on what is
/// indexed so far.
pub const FTS_WAIT_LIMIT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FtsJob {
    pub rowid: i64,
    pub id: String,
}

#[derive(Default)]
struct QueueState {
    jobs: VecDeque<FtsJob>,
    queued: u64,
    done: u64,
    closed: bool,
}

/// Writes the full-text index on one background thread. Trigram indexing is
/// almost all of the cost of recording a large text body, and the proxy records
/// before it replies, so inline indexing held the client for it. The text waits
/// in `ex_fts_pending`, so jobs are only `(rowid, id)`. Body search calls
/// `wait`, so a search still sees every exchange recorded before it.
pub struct FtsQueue {
    traffic: Weak<ApexTraffic>,
    state: Mutex<QueueState>,
    cond: Condvar,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl FtsQueue {
    pub fn new(traffic: Weak<ApexTraffic>) -> Arc<Self> {
        let q = Arc::new(Self {
            traffic,
            state: Mutex::new(QueueState::default()),
            cond: Condvar::new(),
            worker: Mutex::new(None),
        });
        let worker_q = Arc::clone(&q);
        let handle = thread::Builder::new()
            .name("apex-traffic-fts".to_string())
            .spawn(move || worker_q.run())
            .expect("spawn apex-traffic-fts worker");
        *q.worker.lock().unwrap() = Some(handle);
        q
    }

    /// Queues the entries a previous process committed to `ex_fts_pending` but
    /// never indexed.
    pub fn resume(&self) {
        let Some(t) = self.traffic.upgrade() else {
            return;
        };
        let jobs = {
            let conn = t.db.lock();
            let mut stmt = match conn.prepare("SELECT rowid, id FROM ex_fts_pending ORDER BY rowid")
            {
                Ok(s) => s,
                Err(err) => {
                    tracing::error!(%err, "[traffic] failed to read pending full-text entries");
                    return;
                }
            };
            let rows = match stmt.query_map([], |r| {
                Ok(FtsJob {
                    rowid: r.get(0)?,
                    id: r.get(1)?,
                })
            }) {
                Ok(r) => r,
                Err(err) => {
                    tracing::error!(%err, "[traffic] failed to read pending full-text entries");
                    return;
                }
            };
            let mut out = Vec::new();
            for row in rows {
                if let Ok(job) = row {
                    out.push(job);
                }
            }
            out
        };
        if !jobs.is_empty() {
            tracing::info!(
                count = jobs.len(),
                "[traffic] indexing exchanges left unindexed by the last run"
            );
        }
        for job in jobs {
            self.add(job);
        }
    }

    /// Enqueues a pending exchange for background FTS5 indexing.
    pub fn add(&self, job: FtsJob) {
        let mut st = self.state.lock().unwrap();
        if st.closed {
            return; // still in ex_fts_pending; the next Open indexes it
        }
        st.jobs.push_back(job);
        st.queued += 1;
        self.cond.notify_all();
    }

    /// Returns once every job queued before the call has been indexed, the
    /// queue is closed, or `FTS_WAIT_LIMIT` has passed.
    pub fn wait(&self) {
        let _ = self.wait_timeout(FTS_WAIT_LIMIT);
    }

    /// Like `wait`, with an explicit timeout. Returns `true` if caught up (or
    /// closed), `false` if the timeout expired with pending jobs remaining.
    pub fn wait_timeout(&self, limit: Duration) -> bool {
        let mut st = self.state.lock().unwrap();
        let target = st.queued;
        if st.done >= target || st.closed {
            return true;
        }
        let deadline = Instant::now() + limit;
        while st.done < target && !st.closed {
            let now = Instant::now();
            if now >= deadline {
                tracing::warn!(
                    pending = target - st.done,
                    "[traffic] search ran before the full-text index caught up"
                );
                return false;
            }
            let (guard, timeout_res) = self.cond.wait_timeout(st, deadline - now).unwrap();
            st = guard;
            if timeout_res.timed_out() && st.done < target && !st.closed {
                tracing::warn!(
                    pending = target - st.done,
                    "[traffic] search ran before the full-text index caught up"
                );
                return false;
            }
        }
        true
    }

    /// Stops the worker after the entry it is writing. Queued entries stay in
    /// `ex_fts_pending`, so shutdown time does not grow with the backlog.
    pub fn close(&self) {
        {
            let mut st = self.state.lock().unwrap();
            st.closed = true;
            self.cond.notify_all();
        }
        let handle = self.worker.lock().unwrap().take();
        if let Some(h) = handle {
            if h.thread().id() != thread::current().id() {
                let _ = h.join();
            }
        }
    }

    fn run(&self) {
        loop {
            let job = {
                let mut st = self.state.lock().unwrap();
                while st.jobs.is_empty() && !st.closed {
                    st = self.cond.wait(st).unwrap();
                }
                if st.closed {
                    return;
                }
                match st.jobs.pop_front() {
                    Some(j) => j,
                    None => continue,
                }
            };

            self.index(&job);

            let mut st = self.state.lock().unwrap();
            st.done += 1;
            self.cond.notify_all();
        }
    }

    /// Moves one entry from `ex_fts_pending` into `ex_fts`. The join skips an
    /// exchange deleted after it was queued, or whose rowid now belongs to
    /// another exchange.
    pub fn index(&self, job: &FtsJob) {
        let Some(t) = self.traffic.upgrade() else {
            return;
        };
        let _w = t.wmu.lock();
        let mut conn = t.db.lock();
        let tx = match conn.transaction() {
            Ok(tx) => tx,
            Err(err) => {
                tracing::error!(exchange = %job.id, %err, "[traffic] failed to write full-text index");
                return;
            }
        };
        if let Err(err) = tx.execute(
            "INSERT INTO ex_fts(rowid,content)
             SELECT p.rowid, p.content FROM ex_fts_pending p
             JOIN exchanges e ON e.rowid=p.rowid AND e.id=p.id
             WHERE p.rowid=? AND p.id=?",
            params![job.rowid, job.id],
        ) {
            tracing::error!(exchange = %job.id, %err, "[traffic] failed to write full-text index");
            return;
        }
        if let Err(err) = tx.execute(
            "DELETE FROM ex_fts_pending WHERE rowid=? AND id=?",
            params![job.rowid, job.id],
        ) {
            tracing::error!(exchange = %job.id, %err, "[traffic] failed to clear pending full-text entry");
            return;
        }
        if let Err(err) = tx.commit() {
            tracing::error!(exchange = %job.id, %err, "[traffic] failed to write full-text index");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::{FilterOptions, StoredBody};
    use tempfile::TempDir;

    fn record_sample(tr: &ApexTraffic, id: &str, host: &str, path: &str, body: &[u8]) {
        let req_b = StoredBody::default();
        let resp_b = tr.spill(body, "application/javascript");
        tr.insert_exchange(
            id,
            1_700_000_000,
            host,
            "GET",
            path,
            &format!("https://{host}{path}"),
            200,
            "application/javascript",
            0,
            body.len() as i64,
            "GET / HTTP/1.1\n",
            &req_b,
            "HTTP/1.1 200 OK\nContent-Type: application/javascript\n",
            &resp_b,
        )
        .expect("insert_exchange");
    }

    #[test]
    fn test_body_search_sees_just_recorded_exchange() {
        let dir = TempDir::new().unwrap();
        let tr = ApexTraffic::open(dir.path(), "127.0.0.1:0").unwrap();
        if !tr.fts {
            return;
        }
        for i in 0..20 {
            let mut body = b"filler text ".repeat(500);
            if i == 19 {
                body.extend_from_slice(b"apiKey=AKIAEXAMPLE123");
            }
            record_sample(&tr, &format!("ex-{i}"), "app.example", "/static/app.js", &body);
        }
        let (got, total) = tr
            .filter(&FilterOptions {
                body_contains: "AKIAEXAMPLE123".to_string(),
                per_page: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, "ex-19");
        tr.close();
    }

    #[test]
    fn test_queued_index_skips_deleted_exchange() {
        let dir = TempDir::new().unwrap();
        let tr = ApexTraffic::open(dir.path(), "127.0.0.1:0").unwrap();
        if !tr.fts {
            return;
        }
        {
            let conn = tr.db.lock();
            conn.execute(
                "INSERT INTO ex_fts_pending(rowid,id,content) VALUES(4242,'gone','orphan-marker-xyz')",
                [],
            )
            .unwrap();
        }
        let q = tr.fts_queue().expect("fts queue");
        q.index(&FtsJob {
            rowid: 4242,
            id: "gone".to_string(),
        });
        let conn = tr.db.lock();
        let indexed: i64 = conn
            .query_row(
                "SELECT count(*) FROM ex_fts WHERE ex_fts MATCH '\"orphan-marker-xyz\"'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let pending: i64 = conn
            .query_row("SELECT count(*) FROM ex_fts_pending", [], |r| r.get(0))
            .unwrap();
        drop(conn);
        assert_eq!(indexed, 0);
        assert_eq!(pending, 0);
        tr.close();
    }

    #[test]
    fn test_pending_index_survives_restart() {
        let dir = TempDir::new().unwrap();
        {
            let tr = ApexTraffic::open(dir.path(), "127.0.0.1:0").unwrap();
            if !tr.fts {
                return;
            }
            // Stop the worker, simulating a kill before indexing completes.
            tr.fts_queue().unwrap().close();
            record_sample(
                &tr,
                "ex-restart",
                "app.example",
                "/config.js",
                b"var key = 'restart-marker-77';",
            );
            tr.close();
        }

        let tr = ApexTraffic::open(dir.path(), "127.0.0.1:0").unwrap();
        let (got, total) = tr
            .filter(&FilterOptions {
                body_contains: "restart-marker-77".to_string(),
                per_page: 10,
                ..Default::default()
            })
            .unwrap();
        assert_eq!(total, 1);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].id, "ex-restart");
        tr.close();
    }
}
