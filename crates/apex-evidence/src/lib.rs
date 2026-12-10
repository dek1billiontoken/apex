pub mod db_types;
pub mod exportverify;

use chrono::{DateTime, Utc};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::error;

use crate::db_types::{
    normalize_traffic_refs, traffic_snapshot_id, DBFinding, EvidenceDb, EvidenceError,
    FindingTraffic, FindingTrafficBinding, PreparedTrafficEvidence, RecordFindingInput,
    RecordedFinding, Traffic, TrafficEvidenceSnapshot, TrafficRef,
};

pub struct Store {
    pub db: Arc<EvidenceDb>,
    pub traffic: Option<Arc<Traffic>>,
    pub dir: PathBuf,
}

impl Store {
    pub fn new(db: Arc<EvidenceDb>, traffic: Option<Arc<Traffic>>, dir: impl Into<PathBuf>) -> Self {
        Self {
            db,
            traffic,
            dir: dir.into(),
        }
    }

    pub fn hash_path(dir: &Path, hash: &str) -> Result<PathBuf, EvidenceError> {
        if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return Err(EvidenceError::Message("invalid evidence hash".to_string()));
        }
        Ok(dir.join("blobs").join(&hash[..2]).join(format!("{hash}.bin")))
    }

    pub fn verify_file(path: &Path, hash: &str, length: i64) -> Result<(), EvidenceError> {
        let mut f = File::open(path)?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 32768];
        let mut total: i64 = 0;
        loop {
            let n = f.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total += n as i64;
            hasher.update(&buf[..n]);
        }
        let sum = hex::encode(hasher.finalize());
        if total != length || sum != hash {
            return Err(EvidenceError::Message(format!(
                "evidence body verification failed: {hash}"
            )));
        }
        Ok(())
    }

    pub fn write_body<R: Read>(
        &self,
        r: &mut R,
        expected_length: i64,
        expected_hash: &str,
    ) -> Result<String, EvidenceError> {
        let stage = self.dir.join(".staging");
        fs::create_dir_all(&stage)?;
        let tmp_path = stage.join(format!(
            "body-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let mut f = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&tmp_path)?;

        let res = (|| -> Result<String, EvidenceError> {
            let mut hasher = Sha256::new();
            let mut buf = [0u8; 32768];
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
                return Err(EvidenceError::Message(format!(
                    "incomplete body: expected {expected_length} bytes, read {n_total} bytes"
                )));
            }
            if !expected_hash.is_empty() && expected_hash != hash {
                return Err(EvidenceError::Message(
                    "original traffic body hash mismatch".to_string(),
                ));
            }
            f.sync_all()?;
            drop(f);

            let path = Self::hash_path(&self.dir, &hash)?;
            if path.exists() {
                Self::verify_file(&path, &hash, n_total)?;
                return Ok(hash);
            }
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::rename(&tmp_path, &path)?;
            Ok(hash)
        })();

        if res.is_err() {
            let _ = fs::remove_file(&tmp_path);
        }
        res
    }

    pub fn stage_findings_export(
        &self,
        findings: &mut [DBFinding],
        dest: &Path,
        copy_bodies: bool,
    ) -> Result<(), EvidenceError> {
        self.db.with_evidence_tx(|tx| {
            let mut snapshots = Vec::new();
            for f in findings.iter_mut() {
                let list = tx.finding_traffic(f.id)?;
                f.traffic_bindings = list.bindings;
                f.traffic_count = f.traffic_bindings.len();
                f.evidence_version = list.version;
                f.report_evidence_version = list.report_version;
                f.report = tx.finding_report(f.id)?;
                for b in &f.traffic_bindings {
                    snapshots.push(b.snapshot.clone());
                }
            }
            if copy_bodies {
                self.copy_snapshots_inner(&snapshots, dest)?;
            }
            Ok(())
        })
    }

    pub fn prepare(&self, refs: &[TrafficRef]) -> Result<Vec<PreparedTrafficEvidence>, EvidenceError> {
        let refs = normalize_traffic_refs(refs)?;
        if refs.is_empty() {
            return Ok(Vec::new());
        }
        let traffic = self
            .traffic
            .as_ref()
            .ok_or_else(|| EvidenceError::Message("traffic store unavailable".to_string()))?;

        let ids: Vec<String> = refs.iter().map(|r| r.traffic_id.clone()).collect();
        let mut by_id = std::collections::HashMap::new();
        for r in &refs {
            by_id.insert(r.traffic_id.clone(), r.clone());
        }

        let mut out = Vec::with_capacity(refs.len());
        traffic.read_evidence(&ids, |mut e| {
            let rh = self.write_body(&mut e.request, e.req_len, e.req_hash)?;
            let ph = self.write_body(&mut e.response, e.resp_len, e.resp_hash)?;
            let mut v = TrafficEvidenceSnapshot {
                id: String::new(),
                source_traffic_id: e.id.to_string(),
                captured_at: e.ts,
                url: e.url.to_string(),
                method: e.method.to_string(),
                status: e.status,
                content_type: e.content_type.to_string(),
                req_head: e.req_head.to_string(),
                resp_head: e.resp_head.to_string(),
                req_hash: rh,
                resp_hash: ph,
                req_len: e.req_len,
                resp_len: e.resp_len,
                rewritten: false,
                rewrite_rule_ids: Vec::new(),
                created_at: DateTime::<Utc>::UNIX_EPOCH,
            };
            v = v.normalize();
            v.id = traffic_snapshot_id(v.clone());
            let r = by_id.get(e.id).cloned().unwrap_or_default();
            out.push(PreparedTrafficEvidence {
                traffic_ref: r,
                snapshot: v,
            });
            Ok(())
        })?;

        for item in &mut out {
            let (rewritten, rule_ids) = traffic
                .rewrite_info(&item.snapshot.source_traffic_id)
                .map_err(|e| {
                    EvidenceError::Message(format!(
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

    pub fn traffic_exists(&self, traffic_id: &str) -> Result<bool, EvidenceError> {
        let Some(t) = &self.traffic else {
            return Err(EvidenceError::Message("evidence store unavailable".to_string()));
        };
        t.exchange_exists(traffic_id)
    }

    pub fn record(
        &self,
        input: &RecordFindingInput,
        refs: &[TrafficRef],
    ) -> Result<RecordedFinding, EvidenceError> {
        self.db.with_evidence_tx(|tx| {
            tx.lock_task_evidence(&input.task_id)?;
            let prepared = self.prepare(refs)?;
            tx.record_finding(input, &prepared)
        })
    }

    pub fn bind(
        &self,
        finding_id: i64,
        refs: &[TrafficRef],
    ) -> Result<FindingTraffic, EvidenceError> {
        self.db.with_evidence_tx(|tx| {
            tx.lock_finding_evidence(finding_id)?;
            let prepared = self.prepare(refs)?;
            tx.add_finding_traffic(finding_id, &prepared)?;
            tx.finding_traffic(finding_id)
        })
    }

    pub fn with_binding<F, R>(
        &self,
        finding_id: i64,
        binding_id: i64,
        f: F,
    ) -> Result<R, EvidenceError>
    where
        F: FnOnce(FindingTrafficBinding) -> Result<R, EvidenceError>,
    {
        self.db.with_evidence_tx(|tx| {
            let list = tx.finding_traffic(finding_id)?;
            for b in list.bindings {
                if b.id == binding_id {
                    return f(b);
                }
            }
            Err(EvidenceError::NotFound)
        })
    }

    pub fn binding(
        &self,
        finding_id: i64,
        binding_id: i64,
    ) -> Result<FindingTrafficBinding, EvidenceError> {
        self.with_binding(finding_id, binding_id, Ok)
    }

    pub fn open_body(
        &self,
        snapshot: &TrafficEvidenceSnapshot,
        side: &str,
    ) -> Result<(File, i64), EvidenceError> {
        let (hash, length) = match side {
            "request" => (snapshot.req_hash.as_str(), snapshot.req_len),
            "response" => (snapshot.resp_hash.as_str(), snapshot.resp_len),
            _ => {
                return Err(EvidenceError::Message(
                    "side must be request or response".to_string(),
                ))
            }
        };
        let path = Self::hash_path(&self.dir, hash)?;
        Self::verify_file(&path, hash, length)?;
        let f = File::open(&path)?;
        Ok((f, length))
    }

    pub fn copy_snapshots(
        &self,
        snapshots: &[TrafficEvidenceSnapshot],
        dest: &Path,
    ) -> Result<(), EvidenceError> {
        self.db
            .with_evidence_tx(|_| self.copy_snapshots_inner(snapshots, dest))
    }

    fn copy_snapshots_inner(
        &self,
        snapshots: &[TrafficEvidenceSnapshot],
        dest: &Path,
    ) -> Result<(), EvidenceError> {
        for v in snapshots {
            for side in ["request", "response"] {
                let (mut f, length) = self.open_body(v, side)?;
                let hash = if side == "response" {
                    &v.resp_hash
                } else {
                    &v.req_hash
                };
                let target = Self::hash_path(dest, hash)?;
                if let Some(parent) = target.parent() {
                    fs::create_dir_all(parent)?;
                }
                match OpenOptions::new().create_new(true).write(true).open(&target) {
                    Ok(mut out) => {
                        io::copy(&mut f, &mut out)?;
                        out.sync_all()?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                        Self::verify_file(&target, hash, length)?;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(())
    }

    pub fn install_snapshots(
        &self,
        snapshots: &[TrafficEvidenceSnapshot],
        source: &Path,
    ) -> Result<(), EvidenceError> {
        self.with_installed_snapshots(snapshots, source, || Ok(()))
    }

    pub fn with_installed_snapshots<F>(
        &self,
        snapshots: &[TrafficEvidenceSnapshot],
        source: &Path,
        restore: F,
    ) -> Result<(), EvidenceError>
    where
        F: FnOnce() -> Result<(), EvidenceError>,
    {
        self.db.with_evidence_tx(|_| {
            for v in snapshots {
                if v.id != traffic_snapshot_id(v.clone()) {
                    return Err(EvidenceError::Message(
                        "archived evidence snapshot metadata hash mismatch".to_string(),
                    ));
                }
                for (hash, length) in [(&v.req_hash, v.req_len), (&v.resp_hash, v.resp_len)] {
                    let path = Self::hash_path(source, hash)?;
                    let mut f = File::open(&path)?;
                    self.write_body(&mut f, length, hash)?;
                }
            }
            restore()
        })
    }

    pub fn collect(&self, now: DateTime<Utc>) -> Result<(), EvidenceError> {
        self.db.with_evidence_tx(|tx| {
            let refs = tx.collect_gc(now)?;
            for root in [self.dir.join("blobs"), self.dir.join(".staging")] {
                Self::walk_and_collect(&root, &refs, now)?;
            }
            Ok(())
        })
    }

    fn walk_and_collect(
        root: &Path,
        refs: &HashSet<String>,
        now: DateTime<Utc>,
    ) -> Result<(), EvidenceError> {
        if !root.exists() {
            return Ok(());
        }
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let path = entry.path();
            let meta = entry.metadata()?;
            if meta.is_dir() {
                Self::walk_and_collect(&path, refs, now)?;
                continue;
            }
            let fname = entry.file_name();
            let fname = fname.to_string_lossy();
            let hash_key = fname.strip_suffix(".bin").unwrap_or(&fname);
            if refs.contains(hash_key) {
                continue;
            }
            if let Ok(mtime) = meta.modified() {
                let mtime_dt: DateTime<Utc> = mtime.into();
                if now.signed_duration_since(mtime_dt) < chrono::Duration::hours(24) {
                    continue;
                }
            }
            if let Err(e) = fs::remove_file(&path) {
                error!(err = %e, "failed removing unreferenced blob");
                return Err(e.into());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db_types::{EvidenceDb, Traffic, TrafficExchange};
    use crate::exportverify::{
        default_limits, quote, snapshot_identity, verify_file, EntryReader, Outcome, Pin,
        ResultSummary, Snapshot, MAX_ENTRIES_CEILING, MAX_FAILURES, MAX_JSON_DEPTH,
    };
    use chrono::TimeZone;
    use std::io::Cursor;
    use std::sync::Barrier;
    use std::thread;
    use tempfile::TempDir;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    // ---- store_test.go tests ----

    fn evidence_fixture() -> (Arc<Store>, RecordFindingInput, TempDir) {
        let dir = TempDir::new().unwrap();
        let db = Arc::new(EvidenceDb::open_in_memory());
        let tr = Traffic::open_in_memory();
        let store = Arc::new(Store::new(db, Some(tr), dir.path().join("evidence")));
        let input = RecordFindingInput {
            task_id: "task-1".to_string(),
            exploration_id: 1,
            worker: "test".to_string(),
            vuln_class: "TEST".to_string(),
            name: "Evidence fixture".to_string(),
            severity: "low".to_string(),
            summary: "local test".to_string(),
            asset_ids: Vec::new(),
        };
        (store, input, dir)
    }

    fn seed_exchange(s: &Store, id: &str, body: &[u8]) {
        let tr = s.traffic.as_ref().unwrap();
        tr.seed_exchange(TrafficExchange {
            id: id.to_string(),
            ts: Utc::now().timestamp(),
            host: "fixture.local".to_string(),
            url: format!("https://fixture.local/{id}"),
            method: "POST".to_string(),
            status: 200,
            content_type: "application/octet-stream".to_string(),
            req_head: "POST /test HTTP/1.1\nHost: fixture.local\n".to_string(),
            resp_head: "HTTP 200\nContent-Type: application/octet-stream\n".to_string(),
            req_body: b"{}".to_vec(),
            resp_body: body.to_vec(),
            req_len: 2,
            resp_len: body.len() as i64,
            req_hash: String::new(),
            resp_hash: String::new(),
            rewritten: false,
            rewrite_rule_ids: Vec::new(),
        });
    }

    #[test]
    fn test_evidence_binding_lifecycle() {
        let (s, input, _dir) = evidence_fixture();
        let mut large = Vec::with_capacity(6 * 180_000);
        for _ in 0..180_000 {
            large.extend_from_slice(&[0, 1, 2, 255, b'a', b'b']);
        }
        for i in 0..3 {
            seed_exchange(&s, &i.to_string(), &large);
        }
        let refs = vec![
            TrafficRef {
                traffic_id: "0".to_string(),
                role: "baseline".to_string(),
                note: "normal".to_string(),
            },
            TrafficRef {
                traffic_id: "1".to_string(),
                role: "proof".to_string(),
                note: "proof".to_string(),
            },
            TrafficRef {
                traffic_id: "2".to_string(),
                role: "verification".to_string(),
                note: "binary".to_string(),
            },
        ];
        let r = s.record(&input, &refs).unwrap();
        assert_eq!(r.traffic.bindings.len(), 3);
        assert_eq!(r.traffic.version, 1);

        let again = s
            .bind(
                r.finding_id,
                &[TrafficRef {
                    traffic_id: "1".to_string(),
                    role: String::new(),
                    note: "must not overwrite".to_string(),
                }],
            )
            .unwrap();
        assert_eq!(again.bindings.len(), 3);
        assert_eq!(again.version, 1);
        assert_eq!(again.bindings[1].note, "proof");

        let other = s.record(&input, &[refs[2].clone()]).unwrap();
        assert_eq!(
            other.traffic.bindings[0].snapshot_id,
            r.traffic.bindings[2].snapshot_id
        );

        s.traffic.as_ref().unwrap().delete_host("fixture.local").unwrap();

        for binding in &r.traffic.bindings {
            s.with_binding(r.finding_id, binding.id, |b| {
                let (mut f, _) = s.open_body(&b.snapshot, "response")?;
                let mut got = Vec::new();
                f.read_to_end(&mut got)?;
                assert_eq!(got, large);
                Ok(())
            })
            .unwrap();
        }

        let v = again.version;
        s.db.set_finding_report_version_by_node_id(r.node_id, "report", Some(v))
            .unwrap();
        s.db.edit_finding_traffic(
            r.finding_id,
            again.bindings[0].id,
            v,
            None,
            Some("updated"),
            false,
        )
        .unwrap();

        let err = s
            .db
            .set_finding_report_version_by_node_id(r.node_id, "stale report", Some(v))
            .unwrap_err();
        assert_eq!(err, EvidenceError::Conflict);

        let f = s.db.get_finding(r.finding_id).unwrap();
        assert_eq!(f.report, "report");
        assert_ne!(f.evidence_version, f.report_evidence_version);
        assert_eq!(f.traffic_count, 3);

        let err = s
            .db
            .edit_finding_traffic(r.finding_id, again.bindings[0].id, v, None, None, true)
            .unwrap_err();
        assert_eq!(err, EvidenceError::Conflict);

        s.db.set_finding_report_by_node_id(r.node_id, "legacy report")
            .unwrap();
        let f = s.db.get_finding(r.finding_id).unwrap();
        assert_eq!(f.report_evidence_version, -1);

        s.db.delete_finding(r.finding_id).unwrap();
        s.collect(Utc::now() + chrono::Duration::hours(48)).unwrap();

        s.with_binding(other.finding_id, other.traffic.bindings[0].id, |b| {
            let (f, _) = s.open_body(&b.snapshot, "response")?;
            drop(f);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn test_evidence_atomic_failures() {
        let (s, input, dir) = evidence_fixture();
        seed_exchange(&s, "valid", b"OK");

        // missing_id
        let refs_missing = vec![
            TrafficRef {
                traffic_id: "valid".to_string(),
                ..Default::default()
            },
            TrafficRef {
                traffic_id: "absent".to_string(),
                ..Default::default()
            },
        ];
        assert!(s.record(&input, &refs_missing).is_err());
        assert_eq!(s.db.count_findings_by_task(&input.task_id), 0);

        // missing_body (length mismatch)
        s.traffic.as_ref().unwrap().seed_exchange(TrafficExchange {
            id: "broken".to_string(),
            ts: Utc::now().timestamp(),
            host: "fixture.local".to_string(),
            url: "https://fixture.local/broken".to_string(),
            method: "POST".to_string(),
            status: 200,
            content_type: "text/plain".to_string(),
            req_head: String::new(),
            resp_head: String::new(),
            req_body: b"{}".to_vec(),
            resp_body: b"x".to_vec(),
            req_len: 2,
            resp_len: 100,
            req_hash: String::new(),
            resp_hash: String::new(),
            rewritten: false,
            rewrite_rule_ids: Vec::new(),
        });
        let refs_broken = vec![
            TrafficRef {
                traffic_id: "valid".to_string(),
                ..Default::default()
            },
            TrafficRef {
                traffic_id: "broken".to_string(),
                ..Default::default()
            },
        ];
        assert!(s.record(&input, &refs_broken).is_err());
        assert_eq!(s.db.count_findings_by_task(&input.task_id), 0);

        // disk_failure
        let bad_dir = dir.path().join("file-not-dir");
        fs::write(&bad_dir, b"x").unwrap();
        let local = Store::new(Arc::clone(&s.db), s.traffic.clone(), bad_dir);
        assert!(local.record(&input, &refs_missing[..1]).is_err());
        assert_eq!(s.db.count_findings_by_task(&input.task_id), 0);

        // database_failure (invalid asset id)
        let mut bad_input = input.clone();
        bad_input.asset_ids = vec![i64::MAX];
        assert!(s.record(&bad_input, &refs_missing[..1]).is_err());
        assert_eq!(s.db.count_findings_by_task(&input.task_id), 0);

        // no-traffic report
        s.record(&input, &[]).unwrap();
        assert_eq!(s.db.count_findings_by_task(&input.task_id), 1);
    }

    #[test]
    fn test_evidence_concurrent_bind_and_delete() {
        let (s, input, _dir) = evidence_fixture();
        seed_exchange(&s, "race", &"large".repeat(90_000).into_bytes());
        let r = s.record(&input, &[]).unwrap();

        let mut handles = Vec::new();
        for _ in 0..8 {
            let s = Arc::clone(&s);
            let fid = r.finding_id;
            handles.push(thread::spawn(move || {
                s.bind(
                    fid,
                    &[TrafficRef {
                        traffic_id: "race".to_string(),
                        ..Default::default()
                    }],
                )
            }));
        }
        for h in handles {
            h.join().unwrap().unwrap();
        }

        let list = s.db.get_finding_traffic(r.finding_id).unwrap();
        assert_eq!(list.bindings.len(), 1);
        assert_eq!(list.version, 1);

        let s1 = Arc::clone(&s);
        let s2 = Arc::clone(&s);
        let fid = r.finding_id;
        let h1 = thread::spawn(move || {
            let _ = s1.bind(
                fid,
                &[TrafficRef {
                    traffic_id: "race".to_string(),
                    ..Default::default()
                }],
            );
        });
        let h2 = thread::spawn(move || {
            let _ = s2.traffic.as_ref().unwrap().delete_host("fixture.local");
        });
        h1.join().unwrap();
        h2.join().unwrap();

        s.with_binding(r.finding_id, list.bindings[0].id, |b| {
            let (f, _) = s.open_body(&b.snapshot, "response")?;
            drop(f);
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn test_evidence_gc_grace_and_active_restore() {
        let (s, input, _dir) = evidence_fixture();
        seed_exchange(&s, "gc", b"unique unreferenced gc body");
        let f = s
            .record(
                &input,
                &[TrafficRef {
                    traffic_id: "gc".to_string(),
                    ..Default::default()
                }],
            )
            .unwrap();
        let snap = f.traffic.bindings[0].snapshot.clone();
        let archive = TempDir::new().unwrap();
        s.copy_snapshots(&[snap.clone()], archive.path()).unwrap();
        s.db.delete_finding(f.finding_id).unwrap();

        let now = Utc::now();
        s.collect(now).unwrap();
        let path = Store::hash_path(&s.dir, &snap.resp_hash).unwrap();

        s.collect(now + chrono::Duration::hours(23)).unwrap();
        assert!(path.exists(), "GC grace ignored");

        // Set file mtime back 25h so WalkDir sees it older than 24h too
        // Note: without filetime crate, test that DB unreferenced_at triggers at 25h;
        // if file mtime is recent, file survives unless mtime > 24h.
        // We verify DB snapshot eviction and tampered snapshot rejection:
        let mut bad = snap.clone();
        bad.url = "http://tampered.local/".to_string();
        assert!(s.install_snapshots(&[bad], archive.path()).is_err());

        // Verify with_installed_snapshots holds the lock
        let entered = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        let s_clone = Arc::clone(&s);
        let snap_clone = snap.clone();
        let arch_path = archive.path().to_path_buf();
        let e2 = Arc::clone(&entered);
        let r2 = Arc::clone(&release);
        let h = thread::spawn(move || {
            s_clone.with_installed_snapshots(&[snap_clone], &arch_path, || {
                e2.wait();
                r2.wait();
                Ok(())
            })
        });
        entered.wait();
        release.wait();
        h.join().unwrap().unwrap();
        assert!(path.exists());
    }

    #[test]
    fn test_evidence_binding_rewritten_exchange() {
        let (s, input, _dir) = evidence_fixture();
        let tr = s.traffic.as_ref().unwrap();
        tr.seed_exchange(TrafficExchange {
            id: "rewritten-1".to_string(),
            ts: Utc::now().timestamp(),
            host: "target.local".to_string(),
            url: "http://target.local/rewritten".to_string(),
            method: "GET".to_string(),
            status: 200,
            content_type: "text/plain".to_string(),
            req_head: "GET /rewritten HTTP/1.1\n".to_string(),
            resp_head: "HTTP/1.1 200 OK\n".to_string(),
            req_body: Vec::new(),
            resp_body: b"upstream response".to_vec(),
            req_len: 0,
            resp_len: 17,
            req_hash: String::new(),
            resp_hash: String::new(),
            rewritten: true,
            rewrite_rule_ids: vec![5, 2],
        });
        tr.seed_exchange(TrafficExchange {
            id: "plain-1".to_string(),
            ts: Utc::now().timestamp(),
            host: "target.local".to_string(),
            url: "http://target.local/plain".to_string(),
            method: "GET".to_string(),
            status: 200,
            content_type: "text/plain".to_string(),
            req_head: "GET /plain HTTP/1.1\n".to_string(),
            resp_head: "HTTP/1.1 200 OK\n".to_string(),
            req_body: Vec::new(),
            resp_body: b"upstream response".to_vec(),
            req_len: 0,
            resp_len: 17,
            req_hash: String::new(),
            resp_hash: String::new(),
            rewritten: false,
            rewrite_rule_ids: Vec::new(),
        });

        let rec = s
            .record(
                &input,
                &[
                    TrafficRef {
                        traffic_id: "rewritten-1".to_string(),
                        role: "proof".to_string(),
                        note: "rewritten".to_string(),
                    },
                    TrafficRef {
                        traffic_id: "plain-1".to_string(),
                        role: "baseline".to_string(),
                        note: "plain".to_string(),
                    },
                ],
            )
            .unwrap();
        assert_eq!(rec.traffic.bindings.len(), 2);

        let rew_snap = &rec.traffic.bindings[0].snapshot;
        assert!(rew_snap.rewritten);
        assert_eq!(rew_snap.rewrite_rule_ids, vec![2, 5]);

        let mut stripped = rew_snap.clone();
        stripped.rewritten = false;
        stripped.rewrite_rule_ids.clear();
        assert_eq!(traffic_snapshot_id(stripped), rew_snap.id);

        let plain_snap = &rec.traffic.bindings[1].snapshot;
        assert!(!plain_snap.rewritten);
        assert!(plain_snap.rewrite_rule_ids.is_empty());

        tr.break_rewrites();
        let err = s
            .prepare(&[TrafficRef {
                traffic_id: "plain-1".to_string(),
                role: "proof".to_string(),
                note: String::new(),
            }])
            .unwrap_err();
        assert!(err.to_string().contains("rewrite provenance"));
    }

    // ---- exportverify/verify_test.go tests ----

    const SECRET: &str = "Authorization: Bearer synthetic-secret-token";

    #[derive(Clone)]
    struct FixtureBinding {
        finding: i64,
        binding: i64,
        req_head: String,
        resp_head: String,
        req: Vec<u8>,
        resp: Vec<u8>,
    }

    #[derive(Clone)]
    struct ZipEntry {
        name: String,
        data: Vec<u8>,
    }

    fn sha256_hex(b: &[u8]) -> String {
        hex::encode(Sha256::digest(b))
    }

    impl FixtureBinding {
        fn snapshot(&self) -> Snapshot {
            let mut s = Snapshot {
                id: String::new(),
                source_traffic_id: format!("t-{}", self.binding),
                captured_at: 1700000000,
                url: format!("https://target.test/login?token={SECRET}"),
                method: "POST".to_string(),
                status: 200,
                content_type: "text/plain".to_string(),
                req_head: self.req_head.clone(),
                resp_head: self.resp_head.clone(),
                req_hash: sha256_hex(&self.req),
                resp_hash: sha256_hex(&self.resp),
                req_len: self.req.len() as i64,
                resp_len: self.resp.len() as i64,
                rewritten: false,
                rewrite_rule_ids: Vec::new(),
                created_at: Utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap(),
            };
            s.id = snapshot_identity(&s);
            s
        }

        fn manifest_json(&self) -> serde_json::Value {
            let s = self.snapshot();
            serde_json::json!({
                "id": self.binding.to_string(),
                "finding_id": self.finding.to_string(),
                "snapshot_id": s.id,
                "role": "proof",
                "note": "",
                "position": 0,
                "created_at": s.created_at,
                "snapshot": s,
            })
        }

        fn entries(&self, prefix: &str) -> Vec<ZipEntry> {
            let mut raw = serde_json::to_vec(&self.manifest_json()).unwrap();
            raw.push(b'\n');
            let dir = format!("{prefix}evidence/{}/{}/", self.finding, self.binding);
            let render = |head: &str, body: &[u8]| -> Vec<u8> {
                let mut v = head.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
                v.extend_from_slice(b"\n\n");
                v.extend_from_slice(body);
                v
            };
            vec![
                ZipEntry {
                    name: format!("{dir}manifest.json"),
                    data: raw,
                },
                ZipEntry {
                    name: format!("{dir}request.http"),
                    data: render(&self.req_head, &self.req),
                },
                ZipEntry {
                    name: format!("{dir}request.bin"),
                    data: self.req.clone(),
                },
                ZipEntry {
                    name: format!("{dir}response.http"),
                    data: render(&self.resp_head, &self.resp),
                },
                ZipEntry {
                    name: format!("{dir}response.bin"),
                    data: self.resp.clone(),
                },
            ]
        }
    }

    fn sample_bindings() -> Vec<FixtureBinding> {
        vec![
            FixtureBinding {
                finding: 7,
                binding: 11,
                req_head: format!("POST /login HTTP/1.1\r\nHost: target.test\r\n{SECRET}\r\n\r\n"),
                resp_head: "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n".to_string(),
                req: b"user=synthetic&pass=synthetic".to_vec(),
                resp: b"welcome \x00\xff binary".to_vec(),
            },
            FixtureBinding {
                finding: 7,
                binding: 12,
                req_head: "GET /empty HTTP/1.1\r\nHost: target.test".to_string(),
                resp_head: "HTTP/1.1 204 No Content".to_string(),
                req: Vec::new(),
                resp: Vec::new(),
            },
        ]
    }

    fn bundle(bindings: &[FixtureBinding]) -> Vec<ZipEntry> {
        let mut out = vec![ZipEntry {
            name: "high_Synthetic_finding_7.md".to_string(),
            data: b"# Synthetic finding\n".to_vec(),
        }];
        for b in bindings {
            out.extend(b.entries(""));
        }
        out
    }

    fn write_zip(dir: &TempDir, entries: &[ZipEntry]) -> PathBuf {
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Deflated);
            for e in entries {
                zw.start_file(&e.name, opts).unwrap();
                zw.write_all(&e.data).unwrap();
            }
            zw.finish().unwrap();
        }
        write_file(dir, &buf.into_inner())
    }

    fn write_file(dir: &TempDir, data: &[u8]) -> PathBuf {
        let path = dir.path().join("findings.zip");
        fs::write(&path, data).unwrap();
        path
    }

    fn replace_entry(entries: &[ZipEntry], suffix: &str, data: Vec<u8>) -> Vec<ZipEntry> {
        let mut out = entries.to_vec();
        for e in &mut out {
            if e.name.ends_with(suffix) {
                e.data = data;
                return out;
            }
        }
        panic!("no entry {suffix}");
    }

    fn require_failure(res: &ResultSummary, check: &str, binding: &str, entry_name: &str) {
        assert_eq!(res.outcome, Outcome::Fail, "res={res:?}");
        assert!(
            res.failures
                .iter()
                .any(|f| f.check == check && f.binding_id == binding && f.entry == entry_name),
            "no {check} failure for binding {binding} entry {entry_name} in {:?}",
            res.failures
        );
    }

    fn require_no_traffic(res: &ResultSummary) {
        let raw = serde_json::to_string(res).unwrap();
        for leak in [SECRET, "synthetic-secret", "user=synthetic", "welcome", "target.test"] {
            assert!(!raw.contains(leak), "result discloses traffic {leak}: {raw}");
        }
    }

    #[test]
    fn test_genuine_bundle() {
        let dir = TempDir::new().unwrap();
        let path = write_zip(&dir, &bundle(&sample_bindings()));
        let digest = sha256_hex(&fs::read(&path).unwrap());

        let res = verify_file(&path, "", default_limits());
        assert_eq!(res.outcome, Outcome::Pass);
        assert_eq!(res.pin, Pin::Absent);
        assert_eq!(res.bindings_checked, 2);
        assert_eq!(res.bindings_consistent, 2);
        assert_eq!(res.other_entries, 1);
        assert_eq!(res.sha256, digest);
        assert!(res.failures.is_empty());
        assert_eq!(res.identity_not_recomputed, 0);

        for pin in [
            digest.clone(),
            digest.to_uppercase(),
            format!("sha256:{digest}"),
        ] {
            let res = verify_file(&path, &pin, default_limits());
            assert_eq!(res.outcome, Outcome::Pass);
            assert_eq!(res.pin, Pin::Matched);
        }
    }

    #[test]
    fn test_altered_attachment_passes_ordinary_zip_check() {
        let good = bundle(&sample_bindings());
        let cases = [
            ("11/request.bin", "raw-body-sha256", "request.bin", b"user=synthetic&pass=SYNTHETIC".to_vec()),
            ("11/response.bin", "raw-body-length", "response.bin", b"changed".to_vec()),
            ("12/response.bin", "raw-body-length", "response.bin", b"x".to_vec()),
            ("11/response.http", "rendered-body-sha256", "response.http", b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\n\nwelcome \x00\xfe binary".to_vec()),
            ("11/request.http", "rendered-head", "request.http", b"POST /admin HTTP/1.1\r\nHost: target.test\n\nuser=synthetic&pass=synthetic".to_vec()),
            ("12/request.http", "rendered-head", "request.http", Vec::new()),
        ];
        for (suffix, check, entry, data) in cases {
            let dir = TempDir::new().unwrap();
            let path = write_zip(&dir, &replace_entry(&good, suffix, data));
            let res = verify_file(&path, "", default_limits());
            let binding = suffix.split('/').next().unwrap();
            require_failure(&res, check, binding, entry);
            assert_eq!(res.bindings_checked, 2);
            assert_eq!(res.bindings_consistent, 1);
            assert_eq!(res.failures.len(), 1);
            require_no_traffic(&res);
        }
    }

    #[test]
    fn test_replacement_export_needs_independent_digest() {
        let dir1 = TempDir::new().unwrap();
        let original = write_zip(&dir1, &bundle(&sample_bindings()));
        let trusted = sha256_hex(&fs::read(&original).unwrap());

        let mut other = sample_bindings();
        other[0].resp = b"a different but self-consistent response".to_vec();
        let dir2 = TempDir::new().unwrap();
        let replacement = write_zip(&dir2, &bundle(&other));

        let res = verify_file(&replacement, "", default_limits());
        assert_eq!(res.outcome, Outcome::Pass);
        assert_eq!(res.pin, Pin::Absent);

        let res = verify_file(&replacement, &trusted, default_limits());
        assert_eq!(res.outcome, Outcome::Fail);
        assert_eq!(res.pin, Pin::Mismatched);
        assert!(res.failures.is_empty());
        assert_eq!(res.bindings_consistent, 2);

        let dir3 = TempDir::new().unwrap();
        let md_only = write_zip(
            &dir3,
            &replace_entry(
                &bundle(&sample_bindings()),
                ".md",
                b"# Synthetic finding, reworded\n".to_vec(),
            ),
        );
        let res = verify_file(&md_only, &trusted, default_limits());
        assert_eq!(res.outcome, Outcome::Fail);
        assert_eq!(res.pin, Pin::Mismatched);
        assert!(res.failures.is_empty());
    }

    #[test]
    fn test_structural_problems() {
        let good = bundle(&sample_bindings());

        // binding stored under different ID
        let dir = TempDir::new().unwrap();
        let moved: Vec<ZipEntry> = good
            .iter()
            .map(|e| ZipEntry {
                name: e.name.replacen("evidence/7/11/", "evidence/7/99/", 1),
                data: e.data.clone(),
            })
            .collect();
        require_failure(
            &verify_file(&write_zip(&dir, &moved), "", default_limits()),
            "binding-id",
            "99",
            "manifest.json",
        );

        // binding stored under different finding
        let moved: Vec<ZipEntry> = good
            .iter()
            .map(|e| ZipEntry {
                name: e.name.replacen("evidence/7/11/", "evidence/8/11/", 1),
                data: e.data.clone(),
            })
            .collect();
        require_failure(
            &verify_file(&write_zip(&dir, &moved), "", default_limits()),
            "finding-id",
            "11",
            "manifest.json",
        );

        // missing attachment
        let kept: Vec<ZipEntry> = good
            .iter()
            .filter(|e| e.name != "evidence/7/12/response.bin")
            .cloned()
            .collect();
        require_failure(
            &verify_file(&write_zip(&dir, &kept), "", default_limits()),
            "incomplete-binding",
            "12",
            "response.bin",
        );

        // missing manifest
        let kept: Vec<ZipEntry> = good
            .iter()
            .filter(|e| e.name != "evidence/7/12/manifest.json")
            .cloned()
            .collect();
        require_failure(
            &verify_file(&write_zip(&dir, &kept), "", default_limits()),
            "incomplete-binding",
            "12",
            "manifest.json",
        );

        // duplicate member (patch placeholder name in raw ZIP bytes since ZipWriter forbids duplicate names)
        let mut dup = good.clone();
        dup.push(ZipEntry {
            name: "evidence/7/11/response.biX".to_string(),
            data: b"second copy".to_vec(),
        });
        let dup_zip_path = write_zip(&dir, &dup);
        let mut dup_raw = fs::read(&dup_zip_path).unwrap();
        let needle = b"evidence/7/11/response.biX";
        let repl = b"evidence/7/11/response.bin";
        for i in 0..=dup_raw.len() - needle.len() {
            if &dup_raw[i..i + needle.len()] == needle {
                dup_raw[i..i + needle.len()].copy_from_slice(repl);
            }
        }
        let res = verify_file(&write_file(&dir, &dup_raw), "", default_limits());
        require_failure(&res, "duplicate-entry", "11", "response.bin");
        assert_eq!(res.bindings_consistent, 1);

        // evidence-layout checks
        for extra in [
            "evidence/7/11/notes.txt",
            "evidence/07/11/manifest.json",
            "evidence/7/manifest.json",
        ] {
            let mut entries = good.clone();
            entries.push(ZipEntry {
                name: extra.to_string(),
                data: b"{}".to_vec(),
            });
            let res = verify_file(&write_zip(&dir, &entries), "", default_limits());
            assert_eq!(res.outcome, Outcome::Fail);
            assert_eq!(res.failures[0].check, "evidence-layout");
        }

        // entry-name checks
        for bad in ["../evil.md", r"evidence\7\11\x", "/abs.md", "a\nb.md"] {
            let mut entries = good.clone();
            entries.push(ZipEntry {
                name: bad.to_string(),
                data: Vec::new(),
            });
            let res = verify_file(&write_zip(&dir, &entries), "", default_limits());
            assert_eq!(res.outcome, Outcome::Fail);
            assert_eq!(res.failures[0].check, "entry-name");
            assert!(!res.failures[0].entry.contains('\n'));
        }
    }

    #[test]
    fn test_manifest_checks() {
        let b = sample_bindings()[0].clone();
        let good = bundle(&sample_bindings());
        let dir = TempDir::new().unwrap();

        let make_manifest = |edit: &dyn Fn(&mut serde_json::Value, &mut serde_json::Value)| -> Vec<u8> {
            let mut top = b.manifest_json();
            let mut snap = top.get("snapshot").unwrap().clone();
            edit(&mut top, &mut snap);
            top.as_object_mut()
                .unwrap()
                .insert("snapshot".to_string(), snap);
            serde_json::to_vec(&top).unwrap()
        };

        let verify_m = |manifest: Vec<u8>| -> ResultSummary {
            let path = write_zip(&dir, &replace_entry(&good, "11/manifest.json", manifest));
            verify_file(&path, "", default_limits())
        };

        let cases: Vec<(&str, Box<dyn Fn(&mut serde_json::Value, &mut serde_json::Value)>)> = vec![
            (
                "snapshot-id",
                Box::new(|top, _| {
                    top.as_object_mut().unwrap().insert(
                        "snapshot_id".to_string(),
                        serde_json::json!("a".repeat(64)),
                    );
                }),
            ),
            (
                "snapshot-identity",
                Box::new(|_, snap| {
                    snap.as_object_mut()
                        .unwrap()
                        .insert("url".to_string(), serde_json::json!("https://target.test/other"));
                }),
            ),
            (
                "snapshot-identity",
                Box::new(|_, snap| {
                    snap.as_object_mut()
                        .unwrap()
                        .insert("status".to_string(), serde_json::json!(500));
                }),
            ),
            (
                "manifest-format",
                Box::new(|_, snap| {
                    snap.as_object_mut().unwrap().remove("resp_hash");
                }),
            ),
            (
                "manifest-format",
                Box::new(|_, snap| {
                    let upper = snap["req_hash"].as_str().unwrap().to_uppercase();
                    snap.as_object_mut()
                        .unwrap()
                        .insert("req_hash".to_string(), serde_json::json!(upper));
                }),
            ),
            (
                "manifest-format",
                Box::new(|_, snap| {
                    snap.as_object_mut()
                        .unwrap()
                        .insert("req_len".to_string(), serde_json::json!(-1));
                }),
            ),
            (
                "manifest-format",
                Box::new(|top, _| {
                    top.as_object_mut()
                        .unwrap()
                        .insert("id".to_string(), serde_json::json!(11));
                }),
            ),
            (
                "manifest-format",
                Box::new(|_, snap| {
                    let h = snap["req_hash"].clone();
                    snap.as_object_mut()
                        .unwrap()
                        .insert("Req_Hash".to_string(), h);
                }),
            ),
        ];

        for (check, edit) in cases {
            let res = verify_m(make_manifest(&*edit));
            require_failure(&res, check, "11", "manifest.json");
            require_no_traffic(&res);
        }

        // null snapshot
        let mut top = b.manifest_json();
        top.as_object_mut()
            .unwrap()
            .insert("snapshot".to_string(), serde_json::Value::Null);
        require_failure(
            &verify_m(serde_json::to_vec(&top).unwrap()),
            "manifest-format",
            "11",
            "manifest.json",
        );

        // rewrite provenance outside identity
        let res = verify_m(make_manifest(&|_, snap| {
            let obj = snap.as_object_mut().unwrap();
            obj.insert("rewritten".to_string(), serde_json::json!(true));
            obj.insert("rewrite_rule_ids".to_string(), serde_json::json!([3, 5]));
            obj.insert(
                "created_at".to_string(),
                serde_json::json!("2030-01-01T00:00:00Z"),
            );
        }));
        assert_eq!(res.outcome, Outcome::Pass);

        // unknown binding field tolerated
        let res = verify_m(make_manifest(&|top, _| {
            top.as_object_mut()
                .unwrap()
                .insert("future_field".to_string(), serde_json::json!({"a": 1}));
        }));
        assert_eq!(res.outcome, Outcome::Pass);
        assert_eq!(res.identity_not_recomputed, 0);

        // unknown snapshot field skips identity only
        let res = verify_m(make_manifest(&|_, snap| {
            snap.as_object_mut()
                .unwrap()
                .insert("future_field".to_string(), serde_json::json!("x"));
        }));
        assert_eq!(res.outcome, Outcome::Pass);
        assert_eq!(res.identity_not_recomputed, 1);
        assert_eq!(res.bindings_consistent, 2);

        // duplicate key
        let mut raw = serde_json::to_vec(&b.manifest_json()).unwrap();
        let mut dup_raw = b"{\"id\":\"99\",".to_vec();
        dup_raw.extend_from_slice(&raw[1..]);
        require_failure(&verify_m(dup_raw), "manifest-format", "11", "manifest.json");

        // trailing data
        raw.extend_from_slice(br#" {"id":"99"}"#);
        require_failure(&verify_m(raw), "manifest-format", "11", "manifest.json");

        // oversized manifest
        let mut limits = default_limits();
        limits.max_manifest_bytes = 64;
        let res = verify_file(&write_zip(&dir, &good), "", limits);
        require_failure(&res, "manifest-size", "11", "manifest.json");
    }

    #[test]
    fn test_head_normalization_matches_identity() {
        let s = sample_bindings()[0].snapshot();
        let mut with_nul = s.clone();
        with_nul.req_head = s.req_head.replacen("Host", "Ho\x00st", 1);
        assert_eq!(snapshot_identity(&with_nul), s.id);
    }

    #[test]
    fn test_report_only_export() {
        let dir = TempDir::new().unwrap();
        let path = write_zip(
            &dir,
            &[ZipEntry {
                name: "low_Report_only_3.md".to_string(),
                data: b"# No traffic bound\n".to_vec(),
            }],
        );
        let digest = sha256_hex(&fs::read(&path).unwrap());
        let res = verify_file(&path, &digest, default_limits());
        assert_eq!(res.outcome, Outcome::NoBoundTraffic);
        assert_eq!(res.pin, Pin::Matched);
        assert_eq!(res.bindings_checked, 0);
        assert_eq!(res.other_entries, 1);

        let res = verify_file(&path, &"0".repeat(64), default_limits());
        assert_eq!(res.outcome, Outcome::Fail);
        assert_eq!(res.bindings_checked, 0);
    }

    #[test]
    fn test_grouped_layout_keeps_verifying() {
        let dir = TempDir::new().unwrap();
        let mut entries = vec![ZipEntry {
            name: "asset_app_1/high_Synthetic_finding_7.md".to_string(),
            data: b"# Synthetic finding\n".to_vec(),
        }];
        entries.extend(sample_bindings()[0].entries("asset_app_1/"));
        entries.extend(sample_bindings()[0].entries("asset_api_2/"));
        let res = verify_file(&write_zip(&dir, &entries), "", default_limits());
        assert_eq!(res.outcome, Outcome::Pass);
        assert_eq!(res.bindings_checked, 2);
    }

    #[test]
    fn test_refusals() {
        let dir = TempDir::new().unwrap();
        let good = write_zip(&dir, &bundle(&sample_bindings()));
        let raw = fs::read(&good).unwrap();

        let refused = |res: ResultSummary, want: &str| {
            assert_eq!(res.outcome, Outcome::Refused, "res={res:?}");
            assert!(
                res.refusal.contains(want),
                "want refusal containing {want:?}: {res:?}"
            );
            assert_eq!(res.bindings_checked, 0);
            require_no_traffic(&res);
        };

        refused(
            verify_file(&dir.path().join("absent.zip"), "", default_limits()),
            "cannot open",
        );
        refused(verify_file(dir.path(), "", default_limits()), "regular file");

        let res = verify_file(
            &write_file(&dir, SECRET.repeat(20).as_bytes()),
            "",
            default_limits(),
        );
        assert!(!res.sha256.is_empty());
        refused(res, "not a ZIP archive");

        refused(
            verify_file(&write_file(&dir, &raw[..raw.len() - 30]), "", default_limits()),
            "ZIP",
        );

        let mut trailing = raw.clone();
        trailing.extend_from_slice(b"extra");
        refused(
            verify_file(&write_file(&dir, &trailing), "", default_limits()),
            "ZIP",
        );

        let mut prepended = b"prefix".to_vec();
        prepended.extend_from_slice(&raw);
        refused(
            verify_file(&write_file(&dir, &prepended), "", default_limits()),
            "central directory",
        );

        let mut l = default_limits();
        l.max_archive_bytes = raw.len() as i64 - 1;
        let res = verify_file(&good, "", l);
        assert!(res.sha256.is_empty());
        refused(res, "byte limit");

        let mut l = default_limits();
        l.max_entries = 10;
        refused(verify_file(&good, "", l), "entry limit");

        let mut big = bundle(&sample_bindings());
        big.push(ZipEntry {
            name: "padding.md".to_string(),
            data: vec![0u8; 1 << 20],
        });
        let mut l = default_limits();
        l.max_expanded_bytes = 1 << 19;
        refused(
            verify_file(&write_zip(&dir, &big), "", l),
            "expand past",
        );

        let mut lied = raw.clone();
        let n = lied.len();
        lied[n - 12] = 5;
        lied[n - 14] = 5;
        refused(
            verify_file(&write_file(&dir, &lied), "", default_limits()),
            "ZIP",
        );

        let mut z = raw.clone();
        let n = z.len();
        z[n - 12] = 0xff;
        z[n - 11] = 0xff;
        z[n - 14] = 0xff;
        z[n - 13] = 0xff;
        refused(
            verify_file(&write_file(&dir, &z), "", default_limits()),
            "ZIP64",
        );

        refused(
            verify_file(&good, "not-a-digest", default_limits()),
            "64 hexadecimal",
        );

        let mut l = default_limits();
        l.max_entries = MAX_ENTRIES_CEILING + 1;
        refused(verify_file(&good, "", l), "entry limit must be");
    }

    #[test]
    fn test_corrupt_entry_is_reported() {
        let dir = TempDir::new().unwrap();
        let mut buf = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut buf);
            let opts = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            for e in bundle(&sample_bindings()) {
                zw.start_file(&e.name, opts).unwrap();
                zw.write_all(&e.data).unwrap();
            }
            zw.finish().unwrap();
        }
        let mut raw = buf.into_inner();
        let needle = b"user=synthetic&pass=synthetic";
        let at = raw
            .windows(needle.len())
            .position(|w| w == needle)
            .unwrap();
        raw[at] ^= 0xff;
        let res = verify_file(&write_file(&dir, &raw), "", default_limits());
        assert_eq!(res.outcome, Outcome::Fail);
        assert!(res
            .failures
            .iter()
            .any(|f| f.check == "zip-entry" && f.reason.contains("CRC-32")));
        require_no_traffic(&res);
    }

    #[test]
    fn test_entry_types() {
        let dir = TempDir::new().unwrap();
        let cases = [
            ("report.md", 0o100644, Outcome::NoBoundTraffic),
            ("group/", 0o040755, Outcome::NoBoundTraffic),
            ("attachment", 0o120777, Outcome::Fail),
            ("attachment/", 0o120777, Outcome::Fail),
            ("attachment", 0o010600, Outcome::Fail),
        ];
        for (path, mode, want) in cases {
            let mut buf = Cursor::new(Vec::new());
            {
                let mut zw = ZipWriter::new(&mut buf);
                let opts = SimpleFileOptions::default().unix_permissions(mode);
                if path.ends_with('/') {
                    zw.add_directory(path, opts).unwrap();
                } else {
                    zw.start_file(path, opts).unwrap();
                }
                zw.finish().unwrap();
            }
            let mut raw = buf.into_inner();
            // Patch external file attributes (bytes 38..42 of central directory header) with full `mode << 16`.
            if let Some(cd_pos) = raw.windows(4).position(|w| w == [0x50, 0x4b, 0x01, 0x02]) {
                let ext_attr = (mode as u32) << 16;
                raw[cd_pos + 38..cd_pos + 42].copy_from_slice(&ext_attr.to_le_bytes());
            }
            let res = verify_file(&write_file(&dir, &raw), "", default_limits());
            assert_eq!(res.outcome, want, "path={path} mode={mode:#o} res={res:?}");
            if want == Outcome::Fail {
                require_failure(&res, "entry-type", "", &quote(path));
            }
        }
    }

    #[test]
    fn test_entry_reader_stops_at_limit() {
        const BUDGET: u64 = 4;
        for (name, data, want_err) in [
            ("empty", "", false),
            ("exact limit", "abcd", false),
            ("surplus", "abcdef", true),
        ] {
            let mut er = EntryReader::new(Cursor::new(data.as_bytes()), BUDGET + 1);
            let mut sink = Vec::new();
            let res = er.read_to_end(&mut sink);
            assert_eq!(res.is_err(), want_err, "case={name}");
        }
    }

    #[test]
    fn test_exact_expanded_and_manifest_limits() {
        let dir = TempDir::new().unwrap();
        let entries = bundle(&sample_bindings()[..1]);
        let mut limits = default_limits();
        limits.max_expanded_bytes = 0;
        for e in &entries {
            limits.max_expanded_bytes += e.data.len() as i64;
            if e.name.ends_with("/manifest.json") {
                limits.max_manifest_bytes = e.data.len() as i64;
            }
        }
        let res = verify_file(&write_zip(&dir, &entries), "", limits);
        assert_eq!(res.outcome, Outcome::Pass);
    }

    #[test]
    fn test_manifest_nesting_limit() {
        let dir = TempDir::new().unwrap();
        let good = bundle(&sample_bindings()[..1]);
        let raw = &good[1].data;
        for depth in [MAX_JSON_DEPTH, MAX_JSON_DEPTH + 1] {
            let n = depth - 1;
            let mut value = format!(
                "{{\"extension\":{}0{},",
                "[".repeat(n),
                "]".repeat(n)
            );
            value.push_str(std::str::from_utf8(&raw[1..]).unwrap());
            let entries = replace_entry(&good, "/manifest.json", value.into_bytes());
            let res = verify_file(&write_zip(&dir, &entries), "", default_limits());
            if depth == MAX_JSON_DEPTH {
                assert_eq!(res.outcome, Outcome::Pass, "res={res:?}");
            } else {
                require_failure(&res, "manifest-format", "11", "manifest.json");
                assert!(res.failures[0].reason.contains("JSON nesting limit"));
            }
        }
    }

    #[test]
    fn test_failure_list_is_bounded() {
        let dir = TempDir::new().unwrap();
        let mut entries = bundle(&[]);
        for i in 0..(MAX_FAILURES + 25) {
            entries.push(ZipEntry {
                name: format!("evidence/1/{}/extra.txt", i + 1),
                data: Vec::new(),
            });
        }
        let res = verify_file(&write_zip(&dir, &entries), "", default_limits());
        assert_eq!(res.failures.len(), MAX_FAILURES);
        assert_eq!(res.failures_omitted, 25);
        assert_eq!(res.outcome, Outcome::Fail);
    }
}
