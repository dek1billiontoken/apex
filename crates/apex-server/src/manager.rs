use apex_db::DB;
use apex_traffic::ApexTraffic;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::warn;

pub struct Manager {
    pub db: Arc<DB>,
    pub traffic: Option<Arc<ApexTraffic>>,
    pub data_dir: PathBuf,
    pub proxy_addr: String,
    pub workers: usize,
}

impl Manager {
    pub async fn new(data_dir: impl Into<PathBuf>, proxy_addr: impl Into<String>) -> anyhow::Result<Arc<Self>> {
        let data_dir = data_dir.into();
        let proxy_addr = proxy_addr.into();
        std::fs::create_dir_all(&data_dir)?;

        let (dsn, _source) = apex_config::postgres_dsn()?;
        let db = Arc::new(DB::open(&dsn).await?);

        // Before anything reads or writes a stored secret: load the at-rest key
        // and encrypt any legacy plaintext (Go: manager InitSecrets at startup).
        db.init_secrets(&apex_config::key_dir())
            .await
            .map_err(|e| anyhow::anyhow!("secrets at rest: {e}"))?;

        let traffic = if !proxy_addr.trim().is_empty() {
            match ApexTraffic::open(&data_dir, &proxy_addr) {
                Ok(t) => Some(t),
                Err(e) => {
                    warn!(err = %e, "[manager] traffic store unavailable");
                    None
                }
            }
        } else {
            None
        };

        Ok(Arc::new(Self {
            db,
            traffic,
            data_dir,
            proxy_addr,
            workers: 4,
        }))
    }

    pub fn from_db(db: Arc<DB>, data_dir: impl Into<PathBuf>, proxy_addr: impl Into<String>) -> Arc<Self> {
        Arc::new(Self {
            db,
            traffic: None,
            data_dir: data_dir.into(),
            proxy_addr: proxy_addr.into(),
            workers: 4,
        })
    }

    pub fn pg(&self) -> &DB {
        &self.db
    }

    pub fn traffic(&self) -> Option<&Arc<ApexTraffic>> {
        self.traffic.as_ref()
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn workers(&self) -> usize {
        self.workers
    }

    pub async fn close(&self) {
        self.db.close().await;
    }
}
