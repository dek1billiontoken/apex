//! Postgres-backed finding evidence store (port of `ARTEX/evidence/store.go`).
//!
//! Evidence is preserved independently of the disposable capture store: a bind
//! copies the exchange's bodies into a content-addressed blob directory and
//! writes an immutable snapshot row plus a binding row, all under the global
//! evidence advisory lock (`apex_db::finding_traffic::with_evidence_tx`).
//! The SQL lives in `apex_db::finding_traffic`; this module owns the blobs and
//! the order of operations (lock, prepare, write rows).

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::future::Future;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use apex_db::DB;
use apex_db::error::{DbError, Result};
use apex_db::finding_traffic::{
    FindingTraffic, FindingTrafficBinding, PreparedTrafficEvidence, RecordFindingInput,
    RecordedFinding, TrafficEvidenceSnapshot, TrafficRef, add_finding_traffic_tx,
    finding_traffic_tx, lock_finding_evidence_tx, lock_task_evidence_tx, normalize_traffic_refs,
    record_finding_tx, traffic_snapshot_id, with_evidence_tx,
};
use apex_db::findings::DBFinding;
use apex_traffic::ApexTraffic;
use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use sqlx::{Postgres, Transaction};
use tokio_util::sync::CancellationToken;
use tracing::error;

use crate::finding_traffic_export::{evidence_hash_path, open_evidence_body, verify_evidence_file};

/// Unreferenced snapshots and orphan blobs survive this long before GC reaps them.
const GC_GRACE: Duration = Duration::from_secs(24 * 60 * 60);

fn other(e: impl std::fmt::Display) -> DbError {
    DbError::Other(e.to_string())
}

#[derive(Clone)]
pub struct EvidenceStore {
    pub db: Arc<DB>,
    pub traffic: Option<Arc<ApexTraffic>>,
    pub dir: PathBuf,
}

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Writes a body into the content-addressed store and returns its hash. A new
/// body becomes visible only after a durable write; a failed SQL commit may
/// leave unreferenced files, which GC reaps after the grace period.
pub fn write_body<R: Read>(
    dir: &Path,
    r: &mut R,
    expected_length: i64,
    expected_hash: &str,
) -> Result<String> {
    let stage = dir.join(".staging");
    create_private_dir_all(&stage)?;
    let tmp_path = stage.join(format!(
        "body-{}-{}-{}",
        std::process::id(),
        Utc::now().timestamp_nanos_opt().unwrap_or(0),
        STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let res = write_body_staged(dir, &tmp_path, r, expected_length, expected_hash);
    // After a successful rename the temp path no longer exists; this is a no-op.
    let _ = fs::remove_file(&tmp_path);
    res
}

fn write_body_staged<R: Read>(
    dir: &Path,
    tmp_path: &Path,
    r: &mut R,
    expected_length: i64,
    expected_hash: &str,
) -> Result<String> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(tmp_path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32 * 1024];
    let mut n_total: i64 = 0;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            break;
        }
        f.write_all(&buf[..n])?;
        hasher.update(&buf[..n]);
        n_total += n as i64;
    }
    let hash = hex::encode(hasher.finalize());
    if n_total != expected_length {
        return Err(other(format!(
            "incomplete body: expected {expected_length} bytes, read {n_total} bytes"
        )));
    }
    if !expected_hash.is_empty() && expected_hash != hash {
        return Err(other("original traffic body hash mismatch"));
    }
    f.sync_all()?;
    drop(f);

    let path = evidence_hash_path(dir, &hash).map_err(other)?;
    if path.exists() {
        verify_evidence_file(&path, &hash, n_total).map_err(other)?;
        // Refresh the grace period for a restored but not-yet-committed body.
        OpenOptions::new()
            .write(true)
            .open(&path)?
            .set_modified(SystemTime::now())?;
        return Ok(hash);
    }
    let parent = path
        .parent()
        .ok_or_else(|| other("invalid evidence blob path"))?;
    create_private_dir_all(parent)?;
    fs::rename(tmp_path, &path)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(hash)
}

fn create_private_dir_all(p: &Path) -> io::Result<()> {
    let mut b = fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(p)
}

/// Copies every body of `snapshots` into `dest` (same layout), creating real
/// copies and never links. An already present identical blob is verified.
pub fn copy_snapshot_bodies(
    dir: &Path,
    snapshots: &[TrafficEvidenceSnapshot],
    dest: &Path,
) -> Result<()> {
    for v in snapshots {
        for side in ["request", "response"] {
            let (mut f, length) = open_evidence_body(dir, v, side).map_err(other)?;
            let hash = if side == "response" {
                &v.resp_hash
            } else {
                &v.req_hash
            };
            let target = evidence_hash_path(dest, hash).map_err(other)?;
            if let Some(parent) = target.parent() {
                create_private_dir_all(parent)?;
            }
            let mut opts = OpenOptions::new();
            opts.create_new(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            match opts.open(&target) {
                Ok(mut out) => {
                    io::copy(&mut f, &mut out)?;
                    out.sync_all()?;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                    verify_evidence_file(&target, hash, length).map_err(other)?;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(())
}

/// Reads the exchanges' complete bodies from the capture store, stores them as
/// blobs and builds the snapshots. Runs under the traffic writer lock (Go:
/// `Traffic.ReadEvidence`), so rewrite provenance is read only after it returns.
pub fn prepare_blocking(
    dir: &Path,
    traffic: &ApexTraffic,
    refs: Vec<TrafficRef>,
) -> Result<Vec<PreparedTrafficEvidence>> {
    let refs = normalize_traffic_refs(&refs)?;
    if refs.is_empty() {
        return Ok(Vec::new());
    }
    let ids: Vec<String> = refs.iter().map(|r| r.traffic_id.clone()).collect();
    let by_id: std::collections::HashMap<&str, &TrafficRef> =
        refs.iter().map(|r| (r.traffic_id.as_str(), r)).collect();

    let mut out: Vec<PreparedTrafficEvidence> = Vec::with_capacity(refs.len());
    traffic
        .read_evidence(&ids, |e| {
            let rh = write_body(
                dir,
                &mut io::Cursor::new(&e.request),
                e.req_len,
                &e.req_hash,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            let ph = write_body(
                dir,
                &mut io::Cursor::new(&e.response),
                e.resp_len,
                &e.resp_hash,
            )
            .map_err(|e| anyhow::anyhow!("{e}"))?;
            // Raw wire bytes: normalize once so the id, the stored row and every
            // downstream consumer see the same text.
            let mut v = TrafficEvidenceSnapshot {
                id: String::new(),
                source_traffic_id: e.id.clone(),
                captured_at: e.ts,
                url: e.url,
                method: e.method,
                status: e.status,
                content_type: e.content_type,
                req_head: e.req_head,
                resp_head: e.resp_head,
                req_hash: rh,
                resp_hash: ph,
                req_len: e.req_len,
                resp_len: e.resp_len,
                rewritten: false,
                rewrite_rule_ids: Vec::new(),
                created_at: DateTime::<Utc>::default(),
            }
            .normalize();
            v.id = traffic_snapshot_id(&v);
            let r = by_id
                .get(e.id.as_str())
                .map(|r| (*r).clone())
                .unwrap_or_default();
            out.push(PreparedTrafficEvidence {
                r#ref: r,
                snapshot: v,
            });
            Ok(())
        })
        .map_err(other)?;

    for item in &mut out {
        let (rewritten, rule_ids) = traffic
            .rewrite_info(&item.snapshot.source_traffic_id)
            .map_err(|e| {
                other(format!(
                    "read rewrite provenance for {}: {e}",
                    item.snapshot.source_traffic_id
                ))
            })?;
        if rewritten {
            item.snapshot.rewritten = true;
            if !rule_ids.is_empty() {
                let mut ids = rule_ids;
                ids.sort_unstable();
                ids.dedup();
                item.snapshot.rewrite_rule_ids = ids;
            }
        }
    }
    Ok(out)
}

/// Removes files under `roots` that no snapshot references and that are older
/// than the grace period.
pub fn sweep_blobs(roots: &[PathBuf], refs: &HashSet<String>, now: SystemTime) -> Result<()> {
    fn walk(root: &Path, refs: &HashSet<String>, now: SystemTime) -> io::Result<()> {
        let rd = match fs::read_dir(root) {
            Ok(rd) => rd,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        for entry in rd {
            let entry = entry?;
            let path = entry.path();
            // file_type() does not follow symlinks: a link is removed, never entered.
            if entry.file_type()?.is_dir() {
                walk(&path, refs, now)?;
                continue;
            }
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if refs.contains(name.strip_suffix(".bin").unwrap_or(&name)) {
                continue;
            }
            let age = now
                .duration_since(entry.metadata()?.modified()?)
                .unwrap_or_default();
            if age < GC_GRACE {
                continue;
            }
            fs::remove_file(&path)?;
        }
        Ok(())
    }
    for root in roots {
        walk(root, refs, now)?;
    }
    Ok(())
}

/// One page of a stored body for the evidence viewer (Go: `evidencePreview`).
#[derive(Debug, Clone, serde::Serialize, PartialEq, Eq)]
pub struct EvidencePreview {
    pub content: String,
    pub offset: i64,
    pub total: i64,
    pub next_offset: i64,
    pub truncated: bool,
    pub binary: bool,
}

/// Longest page the viewer serves.
pub const MAX_PREVIEW_LEN: i64 = 8192;

/// Reads `length` bytes (default and maximum 8192) of one side's body at
/// `offset` (Go: `readEvidencePreview`).
pub fn read_evidence_preview(
    dir: &Path,
    snapshot: &TrafficEvidenceSnapshot,
    side: &str,
    offset: i64,
    length: i64,
) -> Result<EvidencePreview> {
    use std::io::{Seek, SeekFrom};
    if offset < 0 || length < 0 {
        return Err(other("offset / length must not be negative"));
    }
    let length = if length == 0 || length > MAX_PREVIEW_LEN {
        MAX_PREVIEW_LEN
    } else {
        length
    };
    let (mut f, total) = open_evidence_body(dir, snapshot, side).map_err(other)?;
    if offset > total {
        return Err(other("offset exceeds the body length"));
    }
    f.seek(SeekFrom::Start(offset as u64))?;
    let mut raw = Vec::new();
    f.take(length as u64).read_to_end(&mut raw)?;
    // Leave an incomplete trailing UTF-8 rune for the next page. Explicit byte
    // offsets are still accepted; complete downloads always retain original bytes.
    if offset + (raw.len() as i64) < total && raw.len() >= 4 {
        let mut start = raw.len() - 1;
        while start > 0 && raw[start] & 0xc0 == 0x80 {
            start -= 1;
        }
        if let Err(e) = std::str::from_utf8(&raw[start..])
            && e.error_len().is_none()
            && e.valid_up_to() == 0
        {
            raw.truncate(start);
        }
    }
    let next = offset + raw.len() as i64;
    let binary = raw.contains(&0) || (offset == 0 && std::str::from_utf8(&raw).is_err());
    let content = if binary {
        format!("[binary body, {total} bytes; download to view]")
    } else {
        // Drop invalid sequences (Go: bytes.ToValidUTF8(raw, "")).
        raw.utf8_chunks().map(|c| c.valid()).collect()
    };
    Ok(EvidencePreview {
        content,
        offset,
        total,
        next_offset: next,
        truncated: next < total,
        binary,
    })
}

impl EvidenceStore {
    pub fn new(db: Arc<DB>, traffic: Option<Arc<ApexTraffic>>, dir: impl Into<PathBuf>) -> Self {
        Self {
            db,
            traffic,
            dir: dir.into(),
        }
    }

    async fn prepare(&self, refs: Vec<TrafficRef>) -> Result<Vec<PreparedTrafficEvidence>> {
        let refs = normalize_traffic_refs(&refs)?;
        if refs.is_empty() {
            return Ok(Vec::new());
        }
        let traffic = self
            .traffic
            .clone()
            .ok_or_else(|| other("traffic recording store unavailable"))?;
        let dir = self.dir.clone();
        tokio::task::spawn_blocking(move || prepare_blocking(&dir, &traffic, refs))
            .await
            .map_err(other)?
    }

    /// Whether a bound snapshot's source exchange is still in the live capture
    /// this store binds from. A missing capture store or a failed lookup is an
    /// error, never a silent false or true.
    pub async fn traffic_exists(&self, traffic_id: &str) -> Result<bool> {
        let traffic = self
            .traffic
            .clone()
            .ok_or_else(|| other("traffic recording store unavailable"))?;
        let id = traffic_id.to_string();
        tokio::task::spawn_blocking(move || traffic.exchange_exists(&id))
            .await
            .map_err(other)?
            .map_err(other)
    }

    /// Records a finding together with its evidence in one transaction.
    pub async fn record(
        &self,
        input: RecordFindingInput,
        refs: Vec<TrafficRef>,
    ) -> Result<RecordedFinding> {
        let this = self.clone();
        with_evidence_tx(&self.db, |mut tx| async move {
            lock_task_evidence_tx(&mut tx, input.task_id).await?;
            let prepared = this.prepare(refs).await?;
            let out = record_finding_tx(&mut tx, input, &prepared).await?;
            Ok((out, tx))
        })
        .await
    }

    /// Binds traffic to an existing finding; all refs succeed or fail together.
    pub async fn bind(&self, finding_id: i64, refs: Vec<TrafficRef>) -> Result<FindingTraffic> {
        let this = self.clone();
        with_evidence_tx(&self.db, |mut tx| async move {
            lock_finding_evidence_tx(&mut tx, finding_id, None).await?;
            let prepared = this.prepare(refs).await?;
            add_finding_traffic_tx(&mut tx, finding_id, &prepared).await?;
            let out = finding_traffic_tx(&mut tx, finding_id).await?;
            Ok((out, tx))
        })
        .await
    }

    /// Resolves one binding under the evidence lock and releases it before
    /// returning. Streaming a body to a client must happen after this: reading a
    /// blob is O(size) and must not block every evidence write. Blobs are
    /// content-addressed and GC reaps only after the grace period, so reading
    /// afterwards is safe.
    pub async fn binding(&self, finding_id: i64, binding_id: i64) -> Result<FindingTrafficBinding> {
        with_evidence_tx(&self.db, |mut tx| async move {
            let list = finding_traffic_tx(&mut tx, finding_id).await?;
            let found = list.bindings.into_iter().find(|b| b.id == binding_id);
            Ok((found.ok_or(DbError::EvidenceNotFound), tx))
        })
        .await?
    }

    /// Runs `f` on a binding while the evidence lock is held (Go: `WithBinding`).
    pub async fn with_binding<T, F, Fut>(&self, finding_id: i64, binding_id: i64, f: F) -> Result<T>
    where
        F: FnOnce(FindingTrafficBinding) -> Fut,
        Fut: Future<Output = Result<T>>,
    {
        with_evidence_tx(&self.db, |mut tx| async move {
            let list = finding_traffic_tx(&mut tx, finding_id).await?;
            let Some(b) = list.bindings.into_iter().find(|b| b.id == binding_id) else {
                return Err(DbError::EvidenceNotFound);
            };
            Ok((f(b).await, tx))
        })
        .await?
    }

    /// Opens and verifies one side's body. May be called without the evidence
    /// lock; see [`Self::binding`].
    pub fn open_body(&self, snapshot: &TrafficEvidenceSnapshot, side: &str) -> Result<(File, i64)> {
        open_evidence_body(&self.dir, snapshot, side).map_err(other)
    }

    /// Freezes bindings/report versions of `findings` and, with `copy_bodies`,
    /// makes private body copies in `dest` before an HTTP response is started.
    /// The caller owns and removes `dest`.
    pub async fn stage_findings_export(
        &self,
        findings: Vec<DBFinding>,
        dest: PathBuf,
        copy_bodies: bool,
    ) -> Result<Vec<DBFinding>> {
        let dir = self.dir.clone();
        with_evidence_tx(&self.db, |mut tx| async move {
            let mut findings = findings;
            let mut snapshots = Vec::new();
            for f in &mut findings {
                let list = finding_traffic_tx(&mut tx, f.id).await?;
                f.traffic_count = list.bindings.len() as i64;
                f.evidence_version = list.version;
                f.report_evidence_version = list.report_version;
                snapshots.extend(list.bindings.iter().map(|b| b.snapshot.clone()));
                f.traffic_bindings = list.bindings;
                f.report = sqlx::query_scalar("SELECT report FROM findings WHERE id=$1")
                    .bind(f.id)
                    .fetch_one(&mut *tx)
                    .await?;
            }
            if copy_bodies {
                let (dir, dest) = (dir.clone(), dest.clone());
                tokio::task::spawn_blocking(move || copy_snapshot_bodies(&dir, &snapshots, &dest))
                    .await
                    .map_err(other)??;
            }
            Ok((findings, tx))
        })
        .await
    }

    /// Real copies of bodies for report downloads and portable task archives.
    pub async fn copy_snapshots(
        &self,
        snapshots: Vec<TrafficEvidenceSnapshot>,
        dest: PathBuf,
    ) -> Result<()> {
        let dir = self.dir.clone();
        with_evidence_tx(&self.db, |tx| async move {
            tokio::task::spawn_blocking(move || copy_snapshot_bodies(&dir, &snapshots, &dest))
                .await
                .map_err(other)??;
            Ok(((), tx))
        })
        .await
    }

    /// Verifies archived snapshot metadata, installs their bodies from `source`
    /// and pins them until `restore` (the metadata restore) finishes. `restore`
    /// must not take another evidence advisory lock.
    pub async fn with_installed_snapshots<F, Fut>(
        &self,
        snapshots: Vec<TrafficEvidenceSnapshot>,
        source: PathBuf,
        restore: F,
    ) -> Result<()>
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = Result<()>>,
    {
        let dir = self.dir.clone();
        with_evidence_tx(&self.db, |tx| async move {
            tokio::task::spawn_blocking(move || -> Result<()> {
                for v in &snapshots {
                    if v.id != traffic_snapshot_id(v) {
                        return Err(other("archived evidence snapshot metadata hash mismatch"));
                    }
                    for (hash, length) in [(&v.req_hash, v.req_len), (&v.resp_hash, v.resp_len)] {
                        let path = evidence_hash_path(&source, hash).map_err(other)?;
                        let mut f = File::open(path)?;
                        write_body(&dir, &mut f, length, hash)?;
                    }
                }
                Ok(())
            })
            .await
            .map_err(other)??;
            restore().await?;
            Ok(((), tx))
        })
        .await
    }

    pub async fn install_snapshots(
        &self,
        snapshots: Vec<TrafficEvidenceSnapshot>,
        source: PathBuf,
    ) -> Result<()> {
        self.with_installed_snapshots(snapshots, source, || async { Ok(()) })
            .await
    }

    /// Marks snapshots no binding references, drops the ones unreferenced past
    /// the grace period, and removes blobs/staging files no snapshot needs.
    pub async fn collect(&self, now: DateTime<Utc>) -> Result<()> {
        let dir = self.dir.clone();
        with_evidence_tx(&self.db, |mut tx: Transaction<'static, Postgres>| async move {
            sqlx::query(
                "UPDATE traffic_evidence_snapshots s SET unreferenced_at=$1
WHERE unreferenced_at IS NULL AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)",
            )
            .bind(now)
            .execute(&mut *tx)
            .await?;
            sqlx::query(
                "DELETE FROM traffic_evidence_snapshots s WHERE unreferenced_at<$1
AND NOT EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)",
            )
            .bind(now - chrono::Duration::hours(24))
            .execute(&mut *tx)
            .await?;
            let hashes: Vec<String> = sqlx::query_scalar(
                "SELECT req_hash FROM traffic_evidence_snapshots UNION SELECT resp_hash FROM traffic_evidence_snapshots",
            )
            .fetch_all(&mut *tx)
            .await?;
            let refs: HashSet<String> = hashes.into_iter().collect();
            let roots = [dir.join("blobs"), dir.join(".staging")];
            let now_sys: SystemTime = now.into();
            tokio::task::spawn_blocking(move || sweep_blobs(&roots, &refs, now_sys))
                .await
                .map_err(other)??;
            Ok(((), tx))
        })
        .await
    }

    /// Hourly cleanup until `cancel` fires (Go: `RunGC`).
    pub async fn run_gc(self, cancel: CancellationToken) {
        let mut tick = tokio::time::interval_at(
            tokio::time::Instant::now() + Duration::from_secs(3600),
            Duration::from_secs(3600),
        );
        loop {
            tokio::select! {
                _ = cancel.cancelled() => return,
                _ = tick.tick() => {
                    if let Err(e) = self.collect(Utc::now()).await {
                        error!(err = %e, "[evidence] evidence cleanup failed");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod pg_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    fn sha(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }

    #[test]
    fn write_body_stores_verifies_and_dedups() {
        let tmp = TempDir::new().unwrap();
        let body = b"hello evidence";
        let h = write_body(tmp.path(), &mut &body[..], body.len() as i64, "").unwrap();
        assert_eq!(h, sha(body));
        let p = evidence_hash_path(tmp.path(), &h).unwrap();
        assert_eq!(fs::read(&p).unwrap(), body);
        // Same content again: accepted, still one blob, no staging leftovers.
        let h2 = write_body(tmp.path(), &mut &body[..], body.len() as i64, &h).unwrap();
        assert_eq!(h, h2);
        assert_eq!(
            fs::read_dir(tmp.path().join(".staging")).unwrap().count(),
            0
        );
    }

    #[test]
    fn write_body_rejects_length_and_hash_mismatch() {
        let tmp = TempDir::new().unwrap();
        let err = write_body(tmp.path(), &mut &b"abc"[..], 5, "").unwrap_err();
        assert!(
            err.to_string()
                .contains("incomplete body: expected 5 bytes, read 3 bytes")
        );
        let err = write_body(tmp.path(), &mut &b"abc"[..], 3, &sha(b"other")).unwrap_err();
        assert!(
            err.to_string()
                .contains("original traffic body hash mismatch")
        );
        // Failures leave neither blobs nor staging files.
        assert_eq!(
            fs::read_dir(tmp.path().join(".staging")).unwrap().count(),
            0
        );
        assert!(!tmp.path().join("blobs").exists());
    }

    #[test]
    fn write_body_refuses_to_reuse_a_corrupt_blob() {
        let tmp = TempDir::new().unwrap();
        let h = write_body(tmp.path(), &mut &b"abc"[..], 3, "").unwrap();
        fs::write(evidence_hash_path(tmp.path(), &h).unwrap(), b"tampered").unwrap();
        let err = write_body(tmp.path(), &mut &b"abc"[..], 3, "").unwrap_err();
        assert!(err.to_string().contains("verification failed"));
    }

    #[test]
    fn copy_snapshot_bodies_copies_and_detects_corruption() {
        let src = TempDir::new().unwrap();
        let dst = TempDir::new().unwrap();
        let rh = write_body(src.path(), &mut &b"req"[..], 3, "").unwrap();
        let ph = write_body(src.path(), &mut &b"resp!"[..], 5, "").unwrap();
        let snap = TrafficEvidenceSnapshot {
            req_hash: rh.clone(),
            resp_hash: ph.clone(),
            req_len: 3,
            resp_len: 5,
            ..Default::default()
        };
        copy_snapshot_bodies(src.path(), std::slice::from_ref(&snap), dst.path()).unwrap();
        assert_eq!(
            fs::read(evidence_hash_path(dst.path(), &ph).unwrap()).unwrap(),
            b"resp!"
        );
        // Idempotent when the identical copy exists.
        copy_snapshot_bodies(src.path(), std::slice::from_ref(&snap), dst.path()).unwrap();
        // A tampered source blob is never copied.
        fs::write(evidence_hash_path(src.path(), &rh).unwrap(), b"xxx").unwrap();
        assert!(copy_snapshot_bodies(src.path(), &[snap], TempDir::new().unwrap().path()).is_err());
    }

    #[test]
    fn open_body_validates_side() {
        let tmp = TempDir::new().unwrap();
        let h = write_body(tmp.path(), &mut &b"abc"[..], 3, "").unwrap();
        let snap = TrafficEvidenceSnapshot {
            req_hash: h.clone(),
            resp_hash: h,
            req_len: 3,
            resp_len: 3,
            ..Default::default()
        };
        assert!(open_evidence_body(tmp.path(), &snap, "request").is_ok());
        assert!(open_evidence_body(tmp.path(), &snap, "both").is_err());
        let bad = TrafficEvidenceSnapshot {
            req_hash: "../../etc/passwd".to_string(),
            ..snap
        };
        assert!(open_evidence_body(tmp.path(), &bad, "request").is_err());
    }

    #[test]
    fn sweep_blobs_respects_refs_and_grace() {
        let tmp = TempDir::new().unwrap();
        let keep = write_body(tmp.path(), &mut &b"keep"[..], 4, "").unwrap();
        let drop_ = write_body(tmp.path(), &mut &b"drop"[..], 4, "").unwrap();
        let refs: HashSet<String> = [keep.clone()].into();
        let roots = [tmp.path().join("blobs"), tmp.path().join(".staging")];
        // Fresh files are inside the grace period.
        sweep_blobs(&roots, &refs, SystemTime::now()).unwrap();
        assert!(evidence_hash_path(tmp.path(), &drop_).unwrap().exists());
        // Two days later only the unreferenced blob goes.
        let later = SystemTime::now() + Duration::from_secs(48 * 3600);
        sweep_blobs(&roots, &refs, later).unwrap();
        assert!(evidence_hash_path(tmp.path(), &keep).unwrap().exists());
        assert!(!evidence_hash_path(tmp.path(), &drop_).unwrap().exists());
        // Missing roots are fine.
        sweep_blobs(&[tmp.path().join("nope")], &refs, later).unwrap();
    }

    #[test]
    fn prepare_without_refs_needs_no_traffic_store() {
        let tmp = TempDir::new().unwrap();
        let tr = ApexTraffic::open(tmp.path().join("t"), "").unwrap();
        assert!(
            prepare_blocking(tmp.path(), &tr, Vec::new())
                .unwrap()
                .is_empty()
        );
        let bad = vec![TrafficRef {
            traffic_id: "  ".to_string(),
            ..Default::default()
        }];
        assert!(prepare_blocking(tmp.path(), &tr, bad).is_err());
        let missing = vec![TrafficRef {
            traffic_id: "nope".to_string(),
            ..Default::default()
        }];
        let err = prepare_blocking(tmp.path(), &tr, missing).unwrap_err();
        assert!(err.to_string().contains("traffic nope"), "{err}");
    }

    fn snap_for(dir: &Path, body: &[u8]) -> TrafficEvidenceSnapshot {
        let h = write_body(dir, &mut &body[..], body.len() as i64, "").unwrap();
        TrafficEvidenceSnapshot {
            req_hash: h.clone(),
            resp_hash: h,
            req_len: body.len() as i64,
            resp_len: body.len() as i64,
            ..Default::default()
        }
    }

    #[test]
    fn preview_pages_and_keeps_runes_whole() {
        let tmp = TempDir::new().unwrap();
        let s = snap_for(tmp.path(), "aé€😀z".as_bytes()); // 1+2+3+4+1 = 11 bytes
        // 8 bytes would split the emoji; the page stops before it.
        let p = read_evidence_preview(tmp.path(), &s, "response", 0, 8).unwrap();
        assert_eq!(p.content, "aé€");
        assert_eq!(p.next_offset, 6);
        assert!(p.truncated);
        let p2 = read_evidence_preview(tmp.path(), &s, "response", p.next_offset, 100).unwrap();
        assert_eq!(p2.content, "😀z");
        assert!(!p2.truncated && !p2.binary);
        assert_eq!(p2.total, 11);
    }

    #[test]
    fn preview_detects_binary_and_validates_arguments() {
        let tmp = TempDir::new().unwrap();
        let bin = snap_for(tmp.path(), &[0x89, b'P', b'N', b'G', 0, 1, 2]);
        let p = read_evidence_preview(tmp.path(), &bin, "request", 0, 0).unwrap();
        assert!(p.binary);
        assert_eq!(p.content, "[binary body, 7 bytes; download to view]");
        assert!(read_evidence_preview(tmp.path(), &bin, "request", -1, 0).is_err());
        assert!(read_evidence_preview(tmp.path(), &bin, "request", 0, -1).is_err());
        assert!(read_evidence_preview(tmp.path(), &bin, "request", 8, 0).is_err());
        assert!(read_evidence_preview(tmp.path(), &bin, "sideways", 0, 0).is_err());
        // Offset == total is an empty last page.
        let end = read_evidence_preview(tmp.path(), &bin, "request", 7, 0).unwrap();
        assert_eq!((end.content.as_str(), end.truncated), ("", false));
    }
}
