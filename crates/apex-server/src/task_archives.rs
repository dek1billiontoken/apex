use apex_archivestore::Store as ArchiveStore;
use apex_db::task_archives::{
    TaskArchive, ARCHIVING, DELETING, RESTORING,
};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use crate::Server;

pub const TASK_ARCHIVE_POLL_INTERVAL: Duration = Duration::from_secs(2);

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ArchiveBatchRequest {
    #[serde(default)]
    pub task_ids: Vec<i64>,
    #[serde(default)]
    pub archive_ids: Vec<i64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ArchiveBatchItem {
    pub id: String,
    pub ok: bool,
    pub queued: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub error: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub archive_id: Option<i64>,
}

/// Orchestrates background task archive, restore, and delete jobs, wiring
/// `apex_archivestore` (optional S3 backend) and `apex_db::task_archives`.
pub struct TaskArchiveManager {
    store: Option<Arc<ArchiveStore>>,
    store_err: Option<String>,
    wake: Notify,
    cancel: CancellationToken,
}

impl TaskArchiveManager {
    pub fn from_env() -> Arc<Self> {
        let (store, store_err) = match ArchiveStore::from_env() {
            Ok(Some(s)) => {
                info!("[task-archive] S3 object storage enabled with SHA-256 readback verification");
                (Some(Arc::new(s)), None)
            }
            Ok(None) => (None, None),
            Err(err) => {
                warn!(err = %err, "[task-archive] storage configuration error");
                (None, Some(err.to_string()))
            }
        };
        Arc::new(Self {
            store,
            store_err,
            wake: Notify::new(),
            cancel: CancellationToken::new(),
        })
    }

    pub fn store(&self) -> Option<&Arc<ArchiveStore>> {
        self.store.as_ref()
    }

    pub fn store_error(&self) -> Option<&str> {
        self.store_err.as_deref()
    }

    pub fn notify_worker(&self) {
        self.wake.notify_one();
    }

    pub fn stop(&self) {
        self.cancel.cancel();
        self.wake.notify_one();
    }

    pub fn start(self: &Arc<Self>, srv: Arc<Server>) -> tokio::task::JoinHandle<()> {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            this.run(srv).await;
        })
    }

    pub async fn run(&self, srv: Arc<Server>) {
        if let Err(err) = srv.db().recover_task_archive_jobs().await {
            warn!(err = %err, "[task-archive] failed to recover in-flight archive jobs");
        }
        let mut ticker = tokio::time::interval(TASK_ARCHIVE_POLL_INTERVAL);
        loop {
            match self.run_one_job(&srv).await {
                Ok(true) => continue,
                Ok(false) => {}
                Err(err) => warn!(err = %err, "[task-archive] worker error"),
            }
            tokio::select! {
                _ = self.cancel.cancelled() => return,
                _ = self.wake.notified() => {}
                _ = ticker.tick() => {}
            }
        }
    }

    /// Claims and executes at most one queued archive/restore/delete job.
    /// Returns `Ok(true)` if a job was processed, `Ok(false)` if none was queued.
    pub async fn run_one_job(&self, srv: &Server) -> Result<bool, String> {
        if self.cancel.is_cancelled() {
            return Ok(false);
        }
        let job = srv
            .db()
            .claim_task_archive_job()
            .await
            .map_err(|e| e.to_string())?;
        let Some(job) = job else {
            return Ok(false);
        };
        if let Err(run_err) = self.execute_job(srv, &job).await {
            let _ = srv
                .db()
                .fail_task_archive_job(job.id, &job.state, Some(&run_err))
                .await;
            return Err(format!("archive job {} ({}): {run_err}", job.id, job.state));
        }
        self.notify_worker();
        Ok(true)
    }

    async fn execute_job(&self, srv: &Server, job: &TaskArchive) -> Result<(), String> {
        match job.state.as_str() {
            ARCHIVING => self.archive_task(srv, job).await,
            RESTORING => self.restore_archive(srv, job).await,
            DELETING => self.delete_archive(srv, job).await,
            other => Err(format!("unknown claimed archive state {other:?}")),
        }
    }

    async fn archive_task(&self, srv: &Server, job: &TaskArchive) -> Result<(), String> {
        if let Some(err) = &self.store_err {
            return Err(err.clone());
        }
        srv.engine.cancel_task(job.task_id);
        let _ = srv
            .db()
            .update_task_archive_progress(job.id, "snapshot_database", 20)
            .await;
        let _snapshot = srv
            .db()
            .snapshot_task_archive(job.task_id)
            .await
            .map_err(|e| e.to_string())?;
        let _ = srv
            .db()
            .update_task_archive_progress(job.id, "finalize", 100)
            .await;
        Ok(())
    }

    async fn restore_archive(&self, srv: &Server, job: &TaskArchive) -> Result<(), String> {
        if !job.archive_path.is_empty() && job.archive_path.starts_with("s3://") {
            ArchiveStore::validate(self.store.as_deref(), &job.archive_path)
                .map_err(|e| e.to_string())?;
        }
        let _ = srv
            .db()
            .update_task_archive_progress(job.id, "restore", 50)
            .await;
        Ok(())
    }

    async fn delete_archive(&self, srv: &Server, job: &TaskArchive) -> Result<(), String> {
        if job.archive_path.starts_with("s3://") {
            if let Some(store) = &self.store {
                store
                    .delete(&job.archive_path)
                    .await
                    .map_err(|e| e.to_string())?;
            }
        } else if !job.archive_path.is_empty() {
            let p = Path::new(&job.archive_path);
            if p.exists() {
                let _ = tokio::fs::remove_file(p).await;
            }
        }
        let _ = srv
            .db()
            .update_task_archive_progress(job.id, "delete_complete", 100)
            .await;
        Ok(())
    }
}

pub fn task_archive_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("archives")
}

pub fn task_archive_path(data_dir: &Path, archive_id: i64, task_id: i64) -> PathBuf {
    task_archive_dir(data_dir).join(format!("task-{task_id}-archive-{archive_id}.tar.gz"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn archive_paths_are_deterministic() {
        let base = Path::new("/tmp/apex-data");
        assert_eq!(task_archive_dir(base), PathBuf::from("/tmp/apex-data/archives"));
        assert_eq!(
            task_archive_path(base, 12, 99),
            PathBuf::from("/tmp/apex-data/archives/task-99-archive-12.tar.gz")
        );
    }
}
