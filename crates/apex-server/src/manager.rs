use apex_db::DB;
use apex_traffic::ApexTraffic;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{info, warn};

pub struct Manager {
    pub db: Arc<DB>,
    pub traffic: Option<Arc<ApexTraffic>>,
    pub data_dir: PathBuf,
    pub proxy_addr: String,
    pub workers: usize,
}

pub(crate) async fn init_traffic_with_proxy(
    data_dir: &Path,
    proxy_addr: &str,
) -> Option<Arc<ApexTraffic>> {
    if proxy_addr.trim().is_empty() {
        return None;
    }
    match ApexTraffic::open(data_dir, proxy_addr) {
        Ok(t) => {
            match t.start_proxy().await {
                Ok(bound) => {
                    info!(
                        addr = %bound,
                        configured = %proxy_addr,
                        "[manager] live HTTP/HTTPS MITM capture proxy listening"
                    );
                }
                Err(e) => {
                    warn!(
                        addr = %proxy_addr,
                        err = %e,
                        "[manager] failed to bind live capture proxy; continuing with traffic store only"
                    );
                }
            }
            Some(t)
        }
        Err(e) => {
            warn!(err = %e, "[manager] traffic store unavailable");
            None
        }
    }
}

impl Manager {
    pub async fn new(
        data_dir: impl Into<PathBuf>,
        proxy_addr: impl Into<String>,
    ) -> anyhow::Result<Arc<Self>> {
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

        let traffic = init_traffic_with_proxy(&data_dir, &proxy_addr).await;

        Ok(Arc::new(Self {
            db,
            traffic,
            data_dir,
            proxy_addr,
            workers: 4,
        }))
    }

    pub fn from_db(
        db: Arc<DB>,
        data_dir: impl Into<PathBuf>,
        proxy_addr: impl Into<String>,
    ) -> Arc<Self> {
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
        if let Some(t) = &self.traffic {
            t.close();
        }
        self.db.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn manager_init_traffic_starts_live_proxy_on_non_empty_addr() {
        let dir = tempfile::tempdir().unwrap();
        let traffic = init_traffic_with_proxy(dir.path(), "127.0.0.1:0")
            .await
            .expect("traffic store opened");
        let bound = traffic
            .proxy_local_addr()
            .expect("live capture proxy should be bound");
        assert!(bound.port() > 0);
        // Verify the listener actually accepts connections.
        let conn = tokio::net::TcpStream::connect(bound).await;
        assert!(conn.is_ok(), "proxy should accept TCP connections");
        traffic.close();
        assert!(traffic.proxy_local_addr().is_none());
    }

    #[tokio::test]
    async fn manager_init_traffic_skips_when_addr_empty() {
        let dir = tempfile::tempdir().unwrap();
        assert!(init_traffic_with_proxy(dir.path(), "   ").await.is_none());
    }

    #[tokio::test]
    async fn manager_init_traffic_warns_without_crashing_on_bind_failure() {
        let dir = tempfile::tempdir().unwrap();
        // Invalid port forces bind failure; startup must still succeed with traffic store intact.
        let traffic = init_traffic_with_proxy(dir.path(), ":notaport")
            .await
            .expect("traffic store should still open on proxy bind error");
        assert!(traffic.proxy_local_addr().is_none());
        traffic.close();
    }
}
