//! `apex-archive-check` tests the configured object store without touching tasks.

use anyhow::{Context, Result, bail};
use apex_archivestore::Store;
use chrono::Utc;
use sha2::{Digest, Sha256};
use std::fs;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio_util::sync::CancellationToken;

#[tokio::main]
async fn main() {
    if let Err(err) = check().await {
        eprintln!("{err:#}");
        std::process::exit(1);
    }
}

async fn check() -> Result<()> {
    let store = Store::from_env().context("init archive store")?;
    let Some(store) = store else {
        bail!("S3 archive storage is not configured");
    };

    let dir = tempfile::Builder::new()
        .prefix("apex-archive-check-")
        .tempdir()
        .context("create temp dir")?;

    let data = format!(
        "APEX object storage connectivity check {}",
        Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
    );
    let data_bytes = data.as_bytes();
    let checksum = hex::encode(Sha256::digest(data_bytes));

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64;
    let uri = store.uri(0, nanos, &checksum);

    let file = dir.path().join("check");
    fs::write(&file, data_bytes).context("write check file")?;

    let cancel = CancellationToken::new();
    let download_path = dir.path().join("download");
    let res = tokio::time::timeout(Duration::from_secs(120), async {
        store.upload(&cancel, &uri, &file, &checksum).await?;
        store
            .download(
                &cancel,
                &uri,
                &download_path,
                &checksum,
                data_bytes.len(),
            )
            .await?;
        store.delete(&uri).await?;
        Ok::<(), apex_archivestore::ArchiveError>(())
    })
    .await;

    match res {
        Ok(Ok(())) => {
            println!("S3 upload, full SHA-256 verification, download and delete passed");
            Ok(())
        }
        Ok(Err(err)) => {
            // Best-effort cleanup of test object.
            let _ = tokio::time::timeout(Duration::from_secs(30), store.delete(&uri)).await;
            Err(err.into())
        }
        Err(_) => {
            let _ = tokio::time::timeout(Duration::from_secs(30), store.delete(&uri)).await;
            bail!("archive connectivity check timed out after 2m");
        }
    }
}
