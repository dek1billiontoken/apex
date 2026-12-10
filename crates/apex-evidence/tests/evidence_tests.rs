use apex_evidence::db_types::{
    traffic_snapshot_id, EvidenceDb, RecordFindingInput, Traffic, TrafficEvidenceSnapshot,
    TrafficExchange, TrafficRef,
};
use apex_evidence::exportverify::{
    default_limits, is_sha256_hex, parse_pin, snapshot_identity, verify_file, Outcome, Pin,
    ResultSummary, Snapshot,
};
use apex_evidence::Store;
use chrono::{TimeZone, Utc};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Cursor, Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use tempfile::TempDir;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

const SECRET: &str = "Authorization: Bearer synthetic-secret-token";

fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    hex::encode(h.finalize())
}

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

impl FixtureBinding {
    fn snapshot(&self) -> Snapshot {
        let mut s = Snapshot {
            id: String::new(),
            source_traffic_id: format!("t-{}", self.binding),
            captured_at: 1_700_000_000,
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
        let dir = format!("{}evidence/{}/{}/", prefix, self.finding, self.binding);
        let render = |head: &str, body: &[u8]| -> Vec<u8> {
            let mut out = format!("{}\n\n", head.trim_end_matches(['\r', '\n'])).into_bytes();
            out.extend_from_slice(body);
            out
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
    let path = dir.path().join("findings.zip");
    fs::write(&path, buf.into_inner()).unwrap();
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
fn test_store_tampered_snapshot_rejected_on_install_and_body_verified() {
    let (s, input, _dir) = evidence_fixture();
    seed_exchange(&s, "gc", b"unique unreferenced gc body");
    let f = s
        .record(
            &input,
            &[TrafficRef {
                traffic_id: "gc".to_string(),
                role: "proof".to_string(),
                note: String::new(),
            }],
        )
        .unwrap();
    let snap = f.traffic.bindings[0].snapshot.clone();
    let archive = TempDir::new().unwrap();
    s.copy_snapshots(&[snap.clone()], archive.path()).unwrap();

    // Tampering with snapshot metadata under the same ID must be rejected.
    let mut bad = snap.clone();
    bad.url = "http://tampered.local/".to_string();
    assert!(
        s.install_snapshots(&[bad], archive.path()).is_err(),
        "accepted tampered snapshot"
    );

    // Tampering with the archived body file on disk must also be detected.
    let resp_path = Store::hash_path(&s.dir, &snap.resp_hash).unwrap();
    assert!(Store::verify_file(&resp_path, &snap.resp_hash, snap.resp_len).is_ok());

    let mut corrupted = fs::read(&resp_path).unwrap();
    corrupted[0] ^= 0xff;
    let bad_dir = TempDir::new().unwrap();
    let bad_file = bad_dir.path().join("corrupt.bin");
    fs::write(&bad_file, &corrupted).unwrap();
    assert!(Store::verify_file(&bad_file, &snap.resp_hash, snap.resp_len).is_err());

    // Delete finding -> collect after grace -> restore from archive.
    s.db.delete_finding(f.finding_id).unwrap();
    let now = Utc::now();
    s.collect(now).unwrap();
    s.collect(now + chrono::Duration::hours(25)).unwrap();
    assert!(!resp_path.exists(), "orphan was not collected");

    s.with_installed_snapshots(&[snap], archive.path(), || Ok(()))
        .unwrap();
    assert!(resp_path.exists(), "active restore did not restore body");
}

#[test]
fn test_store_rewritten_exchange_snapshot_id_excludes_rewrite_flags() {
    let (s, input, _dir) = evidence_fixture();
    let tr = s.traffic.as_ref().unwrap();
    tr.seed_exchange(TrafficExchange {
        id: "rew-1".to_string(),
        ts: Utc::now().timestamp(),
        host: "fixture.local".to_string(),
        url: "https://fixture.local/rewritten".to_string(),
        method: "GET".to_string(),
        status: 200,
        content_type: "text/plain".to_string(),
        req_head: "GET /rewritten HTTP/1.1\nHost: fixture.local\n".to_string(),
        resp_head: "HTTP 200\nContent-Type: text/plain\n".to_string(),
        req_body: Vec::new(),
        resp_body: b"upstream response".to_vec(),
        req_len: 0,
        resp_len: 17,
        req_hash: String::new(),
        resp_hash: String::new(),
        rewritten: true,
        rewrite_rule_ids: vec![2, 5],
    });

    let rec = s
        .record(
            &input,
            &[TrafficRef {
                traffic_id: "rew-1".to_string(),
                role: "proof".to_string(),
                note: "rewritten".to_string(),
            }],
        )
        .unwrap();
    let rew_snap = &rec.traffic.bindings[0].snapshot;
    assert!(rew_snap.rewritten);
    assert_eq!(rew_snap.rewrite_rule_ids, vec![2, 5]);

    let mut stripped: TrafficEvidenceSnapshot = rew_snap.clone();
    stripped.rewritten = false;
    stripped.rewrite_rule_ids.clear();
    assert_eq!(traffic_snapshot_id(stripped), rew_snap.id);
}

#[test]
fn test_store_shared_snapshot_survives_finding_deletion() {
    let (s, input, _dir) = evidence_fixture();
    seed_exchange(&s, "shared-1", b"shared-evidence-payload");
    let ref_shared = TrafficRef {
        traffic_id: "shared-1".to_string(),
        role: "proof".to_string(),
        note: "proof".to_string(),
    };
    let r1 = s.record(&input, std::slice::from_ref(&ref_shared)).unwrap();
    let r2 = s.record(&input, &[ref_shared]).unwrap();
    assert_eq!(
        r1.traffic.bindings[0].snapshot_id,
        r2.traffic.bindings[0].snapshot_id
    );

    s.db.delete_finding(r1.finding_id).unwrap();
    s.collect(Utc::now() + chrono::Duration::hours(48)).unwrap();

    s.with_binding(r2.finding_id, r2.traffic.bindings[0].id, |b| {
        let (mut f, _) = s.open_body(&b.snapshot, "response")?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        assert_eq!(buf, b"shared-evidence-payload");
        Ok(())
    })
    .unwrap();
}

#[test]
fn test_exportverify_genuine_bundle_and_pin_formats() {
    let dir = TempDir::new().unwrap();
    let path = write_zip(&dir, &bundle(&sample_bindings()));
    let digest = sha256_hex(&fs::read(&path).unwrap());
    assert!(is_sha256_hex(&digest));
    assert_eq!(parse_pin(&format!("sha256:{}", digest.to_uppercase())).unwrap(), digest);

    let res = verify_file(&path, "", default_limits());
    assert_eq!(res.outcome, Outcome::Pass);
    assert_eq!(res.pin, Pin::Absent);
    assert_eq!(res.bindings_checked, 2);
    assert_eq!(res.bindings_consistent, 2);
    assert_eq!(res.other_entries, 1);
    assert_eq!(res.sha256, digest);
    assert!(res.failures.is_empty());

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
fn test_exportverify_tampered_attachments_and_no_traffic_leak() {
    let good = bundle(&sample_bindings());
    let cases = [
        (
            "11/request.bin",
            "raw-body-sha256",
            "request.bin",
            b"user=synthetic&pass=SYNTHETIC".to_vec(),
        ),
        (
            "11/response.bin",
            "raw-body-length",
            "response.bin",
            b"changed".to_vec(),
        ),
        (
            "12/response.bin",
            "raw-body-length",
            "response.bin",
            b"x".to_vec(),
        ),
        (
            "11/response.http",
            "rendered-body-sha256",
            "response.http",
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\n\nwelcome \x00\xfe binary".to_vec(),
        ),
        (
            "11/request.http",
            "rendered-head",
            "request.http",
            b"POST /admin HTTP/1.1\r\nHost: target.test\n\nuser=synthetic&pass=synthetic".to_vec(),
        ),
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
fn test_exportverify_replacement_bundle_fails_pin_check() {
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
fn test_exportverify_structural_and_manifest_integrity() {
    let good = bundle(&sample_bindings());

    // Binding stored under a different ID.
    let mut moved = good.clone();
    for e in &mut moved {
        e.name = e.name.replacen("evidence/7/11/", "evidence/7/99/", 1);
    }
    let dir = TempDir::new().unwrap();
    require_failure(
        &verify_file(&write_zip(&dir, &moved), "", default_limits()),
        "binding-id",
        "99",
        "manifest.json",
    );

    // Missing attachment.
    let kept: Vec<_> = good
        .iter()
        .filter(|e| e.name != "evidence/7/12/response.bin")
        .cloned()
        .collect();
    let dir = TempDir::new().unwrap();
    require_failure(
        &verify_file(&write_zip(&dir, &kept), "", default_limits()),
        "incomplete-binding",
        "12",
        "response.bin",
    );

    // Path traversal entry name rejected.
    let mut evil = good.clone();
    evil.push(ZipEntry {
        name: "../evil.md".to_string(),
        data: Vec::new(),
    });
    let dir = TempDir::new().unwrap();
    let res = verify_file(&write_zip(&dir, &evil), "", default_limits());
    assert_eq!(res.outcome, Outcome::Fail);
    assert_eq!(res.failures[0].check, "entry-name");

    // Tampered snapshot URL under same ID fails snapshot-identity.
    let b = &sample_bindings()[0];
    let mut manifest = b.manifest_json();
    manifest["snapshot"]["url"] = serde_json::json!("https://target.test/other");
    let dir = TempDir::new().unwrap();
    let path = write_zip(
        &dir,
        &replace_entry(&good, "11/manifest.json", serde_json::to_vec(&manifest).unwrap()),
    );
    let res = verify_file(&path, "", default_limits());
    require_failure(&res, "snapshot-identity", "11", "manifest.json");
    require_no_traffic(&res);

    // Duplicate JSON key in manifest rejected.
    let raw = serde_json::to_vec(&b.manifest_json()).unwrap();
    let mut dup_json = br#"{"id":"99","#.to_vec();
    dup_json.extend_from_slice(&raw[1..]);
    let dir = TempDir::new().unwrap();
    let path = write_zip(&dir, &replace_entry(&good, "11/manifest.json", dup_json));
    require_failure(
        &verify_file(&path, "", default_limits()),
        "manifest-format",
        "11",
        "manifest.json",
    );

    // Head normalization drops NUL bytes before computing snapshot identity.
    let s = b.snapshot();
    let mut with_nul = s.clone();
    with_nul.req_head = s.req_head.replacen("Host", "Ho\x00st", 1);
    assert_eq!(snapshot_identity(&with_nul), s.id);
}

#[test]
fn test_exportverify_corrupt_stored_entry_crc_and_refusals() {
    // Flipped byte in a stored (uncompressed) entry triggers CRC-32 failure.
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
    let at = raw.windows(needle.len()).position(|w| w == needle).unwrap();
    raw[at] ^= 0xff;
    let dir = TempDir::new().unwrap();
    let corrupt_path = dir.path().join("corrupt.zip");
    fs::write(&corrupt_path, &raw).unwrap();
    let res = verify_file(&corrupt_path, "", default_limits());
    assert_eq!(res.outcome, Outcome::Fail);
    assert!(
        res.failures
            .iter()
            .any(|f| f.check == "zip-entry" && f.reason.contains("CRC-32")),
        "expected CRC-32 failure, got {:?}",
        res.failures
    );
    require_no_traffic(&res);

    // Refusals: missing file, not a zip, bad pin.
    let dir = TempDir::new().unwrap();
    let missing = verify_file(&dir.path().join("absent.zip"), "", default_limits());
    assert_eq!(missing.outcome, Outcome::Refused);

    let not_zip = dir.path().join("notzip.zip");
    fs::write(&not_zip, SECRET.repeat(20)).unwrap();
    let res_nz = verify_file(&not_zip, "", default_limits());
    assert_eq!(res_nz.outcome, Outcome::Refused);
    assert!(!res_nz.sha256.is_empty());
    require_no_traffic(&res_nz);

    let good_path = write_zip(&dir, &bundle(&sample_bindings()));
    let bad_pin = verify_file(&good_path, "not-a-digest", default_limits());
    assert_eq!(bad_pin.outcome, Outcome::Refused);
    assert!(bad_pin.refusal.contains("64 hexadecimal"));
}
