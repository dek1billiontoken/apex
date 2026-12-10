//! Background full-text indexer (port of Go `traffic/fts_queue.go`).
//!
//! Index text is committed with its exchange into `ex_fts_pending`; one worker
//! thread moves it into `ex_fts`. A crash loses nothing: `pending_jobs` lists
//! what is left so the next open can queue it again.

use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use rusqlite::{params, Connection};

/// Bounds how long a search waits for the indexer.
pub const FTS_WAIT_LIMIT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FtsJob {
    pub rowid: i64,
    pub id: String,
}

#[derive(Default)]
struct Inner {
    jobs: std::collections::VecDeque<FtsJob>,
    queued: i64,
    done: i64,
    closed: bool,
}

type Indexer = Arc<dyn Fn(&FtsJob) + Send + Sync>;

/// Writes the full-text index on one background thread.
pub struct FtsQueue {
    state: Arc<(Mutex<Inner>, Condvar)>,
    worker: Mutex<Option<JoinHandle<()>>>,
}

impl FtsQueue {
    /// Starts the worker; `indexer` is called for each job (normally
    /// `index_job` under the store's write lock).
    pub fn new(indexer: Indexer) -> Self {
        let state = Arc::new((Mutex::new(Inner::default()), Condvar::new()));
        let st = state.clone();
        let worker = std::thread::spawn(move || {
            let (m, cv) = &*st;
            loop {
                let job = {
                    let mut g = m.lock().unwrap();
                    while g.jobs.is_empty() && !g.closed {
                        g = cv.wait(g).unwrap();
                    }
                    if g.closed {
                        return;
                    }
                    g.jobs.pop_front().unwrap()
                };
                indexer(&job);
                let mut g = m.lock().unwrap();
                g.done += 1;
                cv.notify_all();
            }
        });
        Self { state, worker: Mutex::new(Some(worker)) }
    }

    /// Queues the entries a previous process committed but never indexed.
    pub fn resume(&self, conn: &Connection) {
        match pending_jobs(conn) {
            Ok(jobs) => {
                if !jobs.is_empty() {
                    tracing::info!(count = jobs.len(), "[traffic] indexing exchanges left unindexed by the last run");
                }
                for j in jobs {
                    self.add(j);
                }
            }
            Err(e) => tracing::error!(err = %e, "[traffic] failed to read pending full-text entries"),
        }
    }

    pub fn add(&self, j: FtsJob) {
        let (m, cv) = &*self.state;
        let mut g = m.lock().unwrap();
        if g.closed {
            return; // still in ex_fts_pending; the next open indexes it
        }
        g.jobs.push_back(j);
        g.queued += 1;
        cv.notify_all();
    }

    /// Returns once every job queued before the call is indexed, the queue is
    /// closed, or `FTS_WAIT_LIMIT` has passed.
    pub fn wait(&self) {
        self.wait_for(FTS_WAIT_LIMIT)
    }

    pub fn wait_for(&self, limit: Duration) {
        let (m, cv) = &*self.state;
        let mut g = m.lock().unwrap();
        let target = g.queued;
        let deadline = Instant::now() + limit;
        while g.done < target && !g.closed {
            let now = Instant::now();
            if now >= deadline {
                tracing::warn!(pending = target - g.done, "[traffic] search ran before the full-text index caught up");
                return;
            }
            g = cv.wait_timeout(g, deadline - now).unwrap().0;
        }
    }

    /// Stops the worker after the entry it is writing. Queued entries stay in
    /// `ex_fts_pending`.
    pub fn close(&self) {
        {
            let (m, cv) = &*self.state;
            m.lock().unwrap().closed = true;
            cv.notify_all();
        }
        if let Some(h) = self.worker.lock().unwrap().take() {
            let _ = h.join();
        }
    }
}

impl Drop for FtsQueue {
    fn drop(&mut self) {
        self.close();
    }
}

/// Lists `ex_fts_pending` entries in rowid order.
pub fn pending_jobs(conn: &Connection) -> rusqlite::Result<Vec<FtsJob>> {
    let mut st = conn.prepare("SELECT rowid, id FROM ex_fts_pending ORDER BY rowid")?;
    let rows = st.query_map([], |r| Ok(FtsJob { rowid: r.get(0)?, id: r.get(1)? }))?;
    Ok(rows.filter_map(Result::ok).collect())
}

/// Moves one entry from `ex_fts_pending` into `ex_fts`. The join skips an
/// exchange deleted after it was queued, or whose rowid now belongs to another.
pub fn index_job(conn: &mut Connection, j: &FtsJob) -> rusqlite::Result<()> {
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO ex_fts(rowid,content)
SELECT p.rowid, p.content FROM ex_fts_pending p JOIN exchanges e ON e.rowid=p.rowid AND e.id=p.id
WHERE p.rowid=? AND p.id=?",
        params![j.rowid, j.id],
    )?;
    tx.execute("DELETE FROM ex_fts_pending WHERE rowid=? AND id=?", params![j.rowid, j.id])?;
    tx.commit()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn db() -> Option<Connection> {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE exchanges(rowid INTEGER PRIMARY KEY, id TEXT);
             CREATE TABLE ex_fts_pending(rowid INTEGER PRIMARY KEY, id TEXT NOT NULL, content TEXT NOT NULL);",
        )
        .unwrap();
        c.execute_batch("CREATE VIRTUAL TABLE ex_fts USING fts5(content, tokenize='trigram', content='', contentless_delete=1);")
            .ok()?;
        Some(c)
    }

    // TestQueuedIndexSkipsDeletedExchange
    #[test]
    fn queued_index_skips_deleted_exchange() {
        let Some(mut c) = db() else { return };
        c.execute("INSERT INTO ex_fts_pending(rowid,id,content) VALUES(4242,'gone','orphan-marker-xyz')", []).unwrap();
        index_job(&mut c, &FtsJob { rowid: 4242, id: "gone".into() }).unwrap();
        let n: i64 = c
            .query_row("SELECT count(*) FROM ex_fts WHERE ex_fts MATCH '\"orphan-marker-xyz\"'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
        let p: i64 = c.query_row("SELECT count(*) FROM ex_fts_pending", [], |r| r.get(0)).unwrap();
        assert_eq!(p, 0);
    }

    #[test]
    fn indexes_live_exchange_and_resume_lists_pending() {
        let Some(mut c) = db() else { return };
        c.execute("INSERT INTO exchanges(rowid,id) VALUES(1,'a')", []).unwrap();
        c.execute("INSERT INTO ex_fts_pending VALUES(1,'a','restart-marker-77')", []).unwrap();
        assert_eq!(pending_jobs(&c).unwrap(), vec![FtsJob { rowid: 1, id: "a".into() }]);
        index_job(&mut c, &FtsJob { rowid: 1, id: "a".into() }).unwrap();
        let n: i64 = c
            .query_row("SELECT count(*) FROM ex_fts WHERE ex_fts MATCH '\"restart-marker-77\"'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 1);
    }

    #[test]
    fn wait_sees_queued_jobs_and_close_keeps_rest() {
        let hits = Arc::new(AtomicUsize::new(0));
        let h = hits.clone();
        let q = FtsQueue::new(Arc::new(move |_j: &FtsJob| {
            h.fetch_add(1, Ordering::SeqCst);
        }));
        for i in 0..20 {
            q.add(FtsJob { rowid: i, id: i.to_string() });
        }
        q.wait();
        assert_eq!(hits.load(Ordering::SeqCst), 20);
        q.close();
        q.add(FtsJob { rowid: 99, id: "x".into() });
        q.wait();
        assert_eq!(hits.load(Ordering::SeqCst), 20);
    }
}
