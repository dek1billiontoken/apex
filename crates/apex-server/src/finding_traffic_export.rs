use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, bail};
use apex_db::finding_traffic::TrafficEvidenceSnapshot;
use apex_db::findings::DBFinding;
use apex_report::{finding_filename, single_finding_markdown};
use apex_traffic::har::{
    HAR, HARContent, HARCreator, HAREntry, HARHeader, HARLog, HARPostData, HARRequest, HARResponse,
    HAR_VERSION,
};
use chrono::{DateTime, Utc};
use flate2::write::DeflateEncoder;
use flate2::{Compression, Crc};
use serde::Serialize;
use sha2::{Digest, Sha256};
use url::Url;

const ZIP_LOCAL_FILE_HEADER_SIG: u32 = 0x0403_4b50;
const ZIP_CENTRAL_DIR_HEADER_SIG: u32 = 0x0201_4b50;
const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP_METHOD_STORE: u16 = 0;
const ZIP_METHOD_DEFLATE: u16 = 8;

/// Computes the content-addressed blob path for an evidence SHA-256 hash,
/// matching `apex_evidence::Store::hash_path`.
pub fn evidence_hash_path(dir: &Path, hash: &str) -> anyhow::Result<PathBuf> {
    if hash.len() != 64 || !hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        bail!("invalid evidence hash");
    }
    Ok(dir.join("blobs").join(&hash[..2]).join(format!("{hash}.bin")))
}

/// Verifies that the file at `path` has exact byte length `length` and SHA-256 `hash`.
pub fn verify_evidence_file(path: &Path, hash: &str, length: i64) -> anyhow::Result<()> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32_768];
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
        bail!("evidence body verification failed: {hash}");
    }
    Ok(())
}

/// Opens and verifies either `"request"` or `"response"` body from an evidence directory.
pub fn open_evidence_body(
    evidence_dir: &Path,
    snapshot: &TrafficEvidenceSnapshot,
    side: &str,
) -> anyhow::Result<(File, i64)> {
    let (hash, length) = match side {
        "request" => (snapshot.req_hash.as_str(), snapshot.req_len),
        "response" => (snapshot.resp_hash.as_str(), snapshot.resp_len),
        _ => bail!("side must be request or response"),
    };
    let path = evidence_hash_path(evidence_dir, hash)?;
    verify_evidence_file(&path, hash, length)?;
    let f = File::open(&path)?;
    Ok((f, length))
}

struct ZipEntryMeta {
    name: Vec<u8>,
    crc32: u32,
    compressed_size: u32,
    uncompressed_size: u32,
    method: u16,
    local_header_offset: u32,
}

/// Minimal standard-compliant streaming ZIP writer using `flate2` (DEFLATE + CRC-32).
pub struct ZipArchiveWriter<W: Write> {
    out: W,
    offset: u64,
    entries: Vec<ZipEntryMeta>,
}

impl<W: Write> ZipArchiveWriter<W> {
    pub fn new(out: W) -> Self {
        Self {
            out,
            offset: 0,
            entries: Vec::new(),
        }
    }

    pub fn add_entry(&mut self, name: &str, data: &[u8]) -> io::Result<()> {
        let name_bytes = name.as_bytes();
        let mut crc = Crc::new();
        crc.update(data);
        let crc32 = crc.sum();
        let uncompressed_size = u32::try_from(data.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "entry exceeds 4 GiB"))?;

        let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(data)?;
        let deflated = encoder.finish()?;

        let (method, payload): (u16, &[u8]) = if deflated.len() < data.len() {
            (ZIP_METHOD_DEFLATE, &deflated)
        } else {
            (ZIP_METHOD_STORE, data)
        };
        let compressed_size = u32::try_from(payload.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "entry exceeds 4 GiB"))?;
        let local_header_offset = u32::try_from(self.offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "archive exceeds 4 GiB"))?;

        // Local file header (30 bytes + filename)
        let mut hdr = Vec::with_capacity(30 + name_bytes.len());
        hdr.extend_from_slice(&ZIP_LOCAL_FILE_HEADER_SIG.to_le_bytes());
        hdr.extend_from_slice(&20u16.to_le_bytes()); // version needed
        hdr.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8 filename flag
        hdr.extend_from_slice(&method.to_le_bytes());
        hdr.extend_from_slice(&0u16.to_le_bytes()); // mod time
        hdr.extend_from_slice(&0x5421u16.to_le_bytes()); // mod date
        hdr.extend_from_slice(&crc32.to_le_bytes());
        hdr.extend_from_slice(&compressed_size.to_le_bytes());
        hdr.extend_from_slice(&uncompressed_size.to_le_bytes());
        hdr.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
        hdr.extend_from_slice(&0u16.to_le_bytes()); // extra len
        hdr.extend_from_slice(name_bytes);

        self.out.write_all(&hdr)?;
        self.out.write_all(payload)?;
        self.offset += (hdr.len() + payload.len()) as u64;

        self.entries.push(ZipEntryMeta {
            name: name_bytes.to_vec(),
            crc32,
            compressed_size,
            uncompressed_size,
            method,
            local_header_offset,
        });
        Ok(())
    }

    pub fn finish(mut self) -> io::Result<W> {
        let cd_offset = u32::try_from(self.offset)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "archive exceeds 4 GiB"))?;
        let mut cd_size: u32 = 0;

        for e in &self.entries {
            let mut cd = Vec::with_capacity(46 + e.name.len());
            cd.extend_from_slice(&ZIP_CENTRAL_DIR_HEADER_SIG.to_le_bytes());
            cd.extend_from_slice(&20u16.to_le_bytes()); // version made by
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0x0800u16.to_le_bytes()); // UTF-8
            cd.extend_from_slice(&e.method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0x5421u16.to_le_bytes());
            cd.extend_from_slice(&e.crc32.to_le_bytes());
            cd.extend_from_slice(&e.compressed_size.to_le_bytes());
            cd.extend_from_slice(&e.uncompressed_size.to_le_bytes());
            cd.extend_from_slice(&(e.name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra len
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment len
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk start
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
            cd.extend_from_slice(&0u32.to_le_bytes()); // external attrs
            cd.extend_from_slice(&e.local_header_offset.to_le_bytes());
            cd.extend_from_slice(&e.name);
            self.out.write_all(&cd)?;
            cd_size = cd_size
                .checked_add(cd.len() as u32)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "CD too large"))?;
        }

        let count = u16::try_from(self.entries.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "too many ZIP entries"))?;
        let mut eocd = Vec::with_capacity(22);
        eocd.extend_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes());
        eocd.extend_from_slice(&count.to_le_bytes());
        eocd.extend_from_slice(&count.to_le_bytes());
        eocd.extend_from_slice(&cd_size.to_le_bytes());
        eocd.extend_from_slice(&cd_offset.to_le_bytes());
        eocd.extend_from_slice(&0u16.to_le_bytes()); // comment len
        self.out.write_all(&eocd)?;
        self.out.flush()?;
        Ok(self.out)
    }
}

/// Validates every local entry and CRC-32 in a finished ZIP file on disk.
pub fn validate_zip_file(path: &Path) -> anyhow::Result<Vec<String>> {
    let mut f = File::open(path)?;
    let file_len = f.metadata()?.len();
    let mut names = Vec::new();
    let mut pos: u64 = 0;

    while pos + 4 <= file_len {
        f.seek(SeekFrom::Start(pos))?;
        let mut sig_buf = [0u8; 4];
        f.read_exact(&mut sig_buf)?;
        let sig = u32::from_le_bytes(sig_buf);
        if sig == ZIP_CENTRAL_DIR_HEADER_SIG || sig == ZIP_EOCD_SIG {
            break;
        }
        if sig != ZIP_LOCAL_FILE_HEADER_SIG {
            bail!("unexpected ZIP signature {sig:#x} at offset {pos}");
        }
        let mut rest = [0u8; 26];
        f.read_exact(&mut rest)?;
        let method = u16::from_le_bytes([rest[4], rest[5]]);
        let expected_crc = u32::from_le_bytes([rest[10], rest[11], rest[12], rest[13]]);
        let comp_size = u32::from_le_bytes([rest[14], rest[15], rest[16], rest[17]]) as usize;
        let uncomp_size = u32::from_le_bytes([rest[18], rest[19], rest[20], rest[21]]) as usize;
        let name_len = u16::from_le_bytes([rest[22], rest[23]]) as usize;
        let extra_len = u16::from_le_bytes([rest[24], rest[25]]) as usize;

        let mut name_buf = vec![0u8; name_len];
        f.read_exact(&mut name_buf)?;
        let name = String::from_utf8(name_buf).context("non-UTF-8 ZIP entry name")?;
        if extra_len > 0 {
            f.seek(SeekFrom::Current(extra_len as i64))?;
        }

        let mut comp_buf = vec![0u8; comp_size];
        f.read_exact(&mut comp_buf)?;
        let decompressed = match method {
            ZIP_METHOD_STORE => comp_buf,
            ZIP_METHOD_DEFLATE => {
                let mut dec = flate2::read::DeflateDecoder::new(&comp_buf[..]);
                let mut out = Vec::with_capacity(uncomp_size);
                dec.read_to_end(&mut out)?;
                out
            }
            other => bail!("unsupported ZIP compression method {other} for {name}"),
        };

        if decompressed.len() != uncomp_size {
            bail!(
                "ZIP entry {name} uncompressed size mismatch: got {} want {}",
                decompressed.len(),
                uncomp_size
            );
        }
        let mut crc = Crc::new();
        crc.update(&decompressed);
        if crc.sum() != expected_crc {
            bail!(
                "ZIP entry {name} CRC-32 mismatch: got {:#x} want {:#x}",
                crc.sum(),
                expected_crc
            );
        }
        names.push(name);
        pos += 30 + name_len as u64 + extra_len as u64 + comp_size as u64;
    }
    Ok(names)
}

/// Writes findings Markdown and bound traffic evidence (`manifest.json`, `.http`, `.bin`)
/// into `out` as a ZIP archive.
pub fn write_findings_evidence_zip<W: Write>(
    out: W,
    findings: &[DBFinding],
    stage: &Path,
    now: DateTime<Utc>,
) -> anyhow::Result<()> {
    let mut zw = ZipArchiveWriter::new(out);
    write_findings_zip_entries(&mut zw, findings, stage, now)?;
    zw.finish()?;
    Ok(())
}

/// Populates a [`ZipArchiveWriter`] with finding Markdown reports and bound traffic evidence.
pub fn write_findings_zip_entries<W: Write>(
    zw: &mut ZipArchiveWriter<W>,
    findings: &[DBFinding],
    stage: &Path,
    now: DateTime<Utc>,
) -> anyhow::Result<()> {
    let mut used: HashMap<String, usize> = HashMap::new();
    for f in findings {
        let rf: apex_support::db::DBFinding = serde_json::from_value(serde_json::to_value(f)?)?;
        let base = finding_filename(&rf);
        let count = used.get(&base).copied().unwrap_or(0);
        let name = if count > 0 {
            let stem = base.strip_suffix(".md").unwrap_or(&base);
            format!("{stem}-{}.md", count + 1)
        } else {
            base.clone()
        };
        used.insert(base, count + 1);

        let md = single_finding_markdown(&rf, now);
        zw.add_entry(&name, md.as_bytes())?;

        for b in &f.traffic_bindings {
            let prefix = format!("evidence/{}/{}/", f.id, b.id);
            let manifest = serde_json::to_vec(b)?;
            zw.add_entry(&format!("{prefix}manifest.json"), &manifest)?;

            for side in ["request", "response"] {
                let (mut body_file, _) = open_evidence_body(stage, &b.snapshot, side)?;
                let mut raw_body = Vec::new();
                body_file.read_to_end(&mut raw_body)?;

                let head = if side == "response" {
                    &b.snapshot.resp_head
                } else {
                    &b.snapshot.req_head
                };
                let mut http_buf =
                    Vec::with_capacity(head.len() + 2 + raw_body.len());
                http_buf.extend_from_slice(head.trim_end_matches(&['\r', '\n'][..]).as_bytes());
                http_buf.extend_from_slice(b"\n\n");
                http_buf.extend_from_slice(&raw_body);

                zw.add_entry(&format!("{prefix}{side}.http"), &http_buf)?;
                zw.add_entry(&format!("{prefix}{side}.bin"), &raw_body)?;
            }
        }
    }
    Ok(())
}

/// Atomically creates a new ZIP file at `path` (0600 on Unix), writes all findings
/// and evidence entries, syncs to disk, and validates every entry's CRC-32.
pub fn build_findings_evidence_zip(
    path: &Path,
    findings: &[DBFinding],
    stage: &Path,
    now: DateTime<Utc>,
) -> anyhow::Result<()> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let f = opts.open(path)?;
    let write_res = write_findings_evidence_zip(&f, findings, stage, now);
    let sync_res = f.sync_all();
    drop(f);

    if let Err(e) = write_res {
        let _ = fs::remove_file(path);
        return Err(e);
    }
    if let Err(e) = sync_res {
        let _ = fs::remove_file(path);
        return Err(e.into());
    }

    validate_zip_file(path)?;
    Ok(())
}

/// Controls sensitive header and query-parameter redaction for HAR and JSONL exports.
#[derive(Debug, Clone)]
pub struct RedactionPolicy {
    pub redact_headers: HashSet<String>,
    pub redact_query_params: HashSet<String>,
    pub mask: String,
}

impl Default for RedactionPolicy {
    fn default() -> Self {
        Self {
            redact_headers: [
                "authorization",
                "proxy-authorization",
                "cookie",
                "set-cookie",
                "x-api-key",
                "x-auth-token",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            redact_query_params: [
                "token",
                "access_token",
                "api_key",
                "apikey",
                "secret",
                "password",
                "sig",
                "signature",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            mask: "[REDACTED]".to_string(),
        }
    }
}

/// Redacts sensitive HTTP header values from a raw header block.
pub fn redact_header_lines(head: &str, policy: &RedactionPolicy) -> String {
    let mut out = Vec::new();
    for line in head.lines() {
        if let Some((name, _val)) = line.split_once(':') {
            let norm = name.trim().to_ascii_lowercase();
            if policy.redact_headers.contains(&norm) {
                out.push(format!("{}: {}", name.trim(), policy.mask));
                continue;
            }
        }
        out.push(line.trim_end_matches('\r').to_string());
    }
    out.join("\n")
}

/// Redacts sensitive query parameters in a URL string.
pub fn redact_url(raw_url: &str, policy: &RedactionPolicy) -> String {
    let Ok(mut parsed) = Url::parse(raw_url) else {
        return raw_url.to_string();
    };
    let pairs: Vec<(String, String)> = parsed
        .query_pairs()
        .map(|(k, v)| {
            if policy.redact_query_params.contains(&k.to_ascii_lowercase()) {
                (k.into_owned(), policy.mask.clone())
            } else {
                (k.into_owned(), v.into_owned())
            }
        })
        .collect();
    if pairs.is_empty() {
        return parsed.to_string();
    }
    {
        let mut qp = parsed.query_pairs_mut();
        qp.clear();
        for (k, v) in pairs {
            qp.append_pair(&k, &v);
        }
    }
    parsed.to_string()
}

fn parse_har_headers(head: &str, policy: &RedactionPolicy) -> Vec<HARHeader> {
    let mut headers = Vec::new();
    for (idx, line) in head.lines().enumerate() {
        let trimmed = line.trim_end_matches('\r');
        if idx == 0 && (trimmed.starts_with("HTTP/") || trimmed.contains(" HTTP/")) {
            continue;
        }
        if let Some((name, val)) = trimmed.split_once(':') {
            let n = name.trim();
            if n.is_empty() {
                continue;
            }
            let v = if policy.redact_headers.contains(&n.to_ascii_lowercase()) {
                policy.mask.clone()
            } else {
                val.trim().to_string()
            };
            headers.push(HARHeader {
                name: n.to_string(),
                value: v,
            });
        }
    }
    headers
}

/// Exports bound traffic snapshots across `findings` as a redacted HAR 1.2 document.
pub fn export_findings_traffic_har(
    findings: &[DBFinding],
    policy: &RedactionPolicy,
    creator_version: &str,
) -> HAR {
    let mut entries = Vec::new();
    for f in findings {
        for b in &f.traffic_bindings {
            let snap = &b.snapshot;
            let started = DateTime::<Utc>::from_timestamp(snap.captured_at, 0)
                .unwrap_or(snap.created_at)
                .to_rfc3339();
            let req_headers = parse_har_headers(&snap.req_head, policy);
            let resp_headers = parse_har_headers(&snap.resp_head, policy);
            let url = redact_url(&snap.url, policy);

            entries.push(HAREntry {
                started_date_time: started,
                time: 0.0,
                request: HARRequest {
                    method: snap.method.clone(),
                    url,
                    http_version: "HTTP/1.1".to_string(),
                    headers: req_headers,
                    post_data: if snap.req_len > 0 {
                        Some(HARPostData {
                            mime_type: snap.content_type.clone(),
                            ..Default::default()
                        })
                    } else {
                        None
                    },
                    headers_size: snap.req_head.len() as i32,
                    body_size: snap.req_len as i32,
                    ..Default::default()
                },
                response: HARResponse {
                    status: snap.status,
                    status_text: String::new(),
                    http_version: "HTTP/1.1".to_string(),
                    headers: resp_headers,
                    content: HARContent {
                        size: snap.resp_len as i32,
                        mime_type: snap.content_type.clone(),
                        ..Default::default()
                    },
                    redirect_url: String::new(),
                    headers_size: snap.resp_head.len() as i32,
                    body_size: snap.resp_len as i32,
                    ..Default::default()
                },
                artex_exchange_id: snap.source_traffic_id.clone(),
                ..Default::default()
            });
        }
    }

    HAR {
        log: HARLog {
            version: HAR_VERSION.to_string(),
            creator: HARCreator {
                name: "apex-server".to_string(),
                version: creator_version.to_string(),
            },
            entries,
            ..Default::default()
        },
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FindingTrafficJsonlRecord {
    pub finding_id: i64,
    pub binding_id: i64,
    pub role: String,
    pub note: String,
    pub source_traffic_id: String,
    pub method: String,
    pub url: String,
    pub status: i32,
    pub content_type: String,
    pub req_head: String,
    pub resp_head: String,
    pub req_len: i64,
    pub resp_len: i64,
}

/// Exports bound traffic snapshots across `findings` as newline-delimited JSON (JSONL)
/// with sensitive headers and query parameters redacted.
pub fn export_findings_traffic_jsonl(
    findings: &[DBFinding],
    policy: &RedactionPolicy,
) -> anyhow::Result<String> {
    let mut lines = Vec::new();
    for f in findings {
        for b in &f.traffic_bindings {
            let snap = &b.snapshot;
            let rec = FindingTrafficJsonlRecord {
                finding_id: f.id,
                binding_id: b.id,
                role: b.role.clone(),
                note: b.note.clone(),
                source_traffic_id: snap.source_traffic_id.clone(),
                method: snap.method.clone(),
                url: redact_url(&snap.url, policy),
                status: snap.status,
                content_type: snap.content_type.clone(),
                req_head: redact_header_lines(&snap.req_head, policy),
                resp_head: redact_header_lines(&snap.resp_head, policy),
                req_len: snap.req_len,
                resp_len: snap.resp_len,
            };
            lines.push(serde_json::to_string(&rec)?);
        }
    }
    if lines.is_empty() {
        return Ok(String::new());
    }
    let mut out = lines.join("\n");
    out.push('\n');
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use apex_db::finding_traffic::FindingTrafficBinding;
    use tempfile::TempDir;

    fn write_blob(dir: &Path, data: &[u8]) -> (String, i64) {
        let sum = hex::encode(Sha256::digest(data));
        let path = evidence_hash_path(dir, &sum).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, data).unwrap();
        (sum, data.len() as i64)
    }

    fn sample_finding(id: i64, name: &str, stage: &Path) -> DBFinding {
        let req_bytes = b"{\"user\":\"alice\"}";
        let resp_bytes = b"HTTP_OK_DATA_EXTRACTED";
        let (req_hash, req_len) = write_blob(stage, req_bytes);
        let (resp_hash, resp_len) = write_blob(stage, resp_bytes);

        DBFinding {
            id,
            name: name.to_string(),
            vuln_class: "sqli".to_string(),
            severity: "high".to_string(),
            summary: "SQL injection in login".to_string(),
            status: "confirmed".to_string(),
            created_at: Utc::now(),
            traffic_bindings: vec![FindingTrafficBinding {
                id: 10 + id,
                finding_id: id,
                snapshot_id: "snap-1".to_string(),
                role: "proof".to_string(),
                note: "extracted row".to_string(),
                position: 0,
                created_at: Utc::now(),
                snapshot: TrafficEvidenceSnapshot {
                    id: "snap-1".to_string(),
                    source_traffic_id: "tr-1".to_string(),
                    captured_at: 1_700_000_000,
                    url: "https://example.com/login?token=secret123&page=1".to_string(),
                    method: "POST".to_string(),
                    status: 200,
                    content_type: "application/json".to_string(),
                    req_head: "POST /login HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer topsecret\r\nCookie: sid=abc".to_string(),
                    resp_head: "HTTP/1.1 200 OK\r\nSet-Cookie: sid=xyz\r\nContent-Type: text/plain".to_string(),
                    req_hash,
                    resp_hash,
                    req_len,
                    resp_len,
                    ..Default::default()
                },
            }],
            ..Default::default()
        }
    }

    #[test]
    fn test_zip_roundtrip_and_duplicate_finding_filenames() {
        let dir = TempDir::new().unwrap();
        let stage = dir.path().join("stage");
        let zip_path = dir.path().join("export.zip");

        let f1 = sample_finding(1, "Login SQLi", &stage);
        let f2 = sample_finding(2, "Login SQLi", &stage);

        build_findings_evidence_zip(&zip_path, &[f1, f2], &stage, Utc::now()).unwrap();
        let entries = validate_zip_file(&zip_path).unwrap();

        // Same title, different ids: finding_filename appends `_<id>`, so each gets its own report.
        let md: Vec<_> = entries.iter().filter(|e| e.ends_with(".md")).collect();
        assert_eq!(md.len(), 2, "{md:?}");
        assert!(md.iter().any(|e| e.ends_with("_1.md")));
        assert!(md.iter().any(|e| e.ends_with("_2.md")));
        assert!(entries.contains(&"evidence/1/11/manifest.json".to_string()));
        assert!(entries.contains(&"evidence/1/11/request.http".to_string()));
        assert!(entries.contains(&"evidence/1/11/request.bin".to_string()));
        assert!(entries.contains(&"evidence/1/11/response.http".to_string()));
        assert!(entries.contains(&"evidence/1/11/response.bin".to_string()));
        assert!(entries.contains(&"evidence/2/12/manifest.json".to_string()));
    }

    #[test]
    fn test_zip_validation_detects_corrupted_crc() {
        let dir = TempDir::new().unwrap();
        let zip_path = dir.path().join("bad.zip");
        {
            let f = File::create(&zip_path).unwrap();
            let mut zw = ZipArchiveWriter::new(f);
            zw.add_entry("hello.txt", b"hello world").unwrap();
            zw.finish().unwrap();
        }
        // Corrupt the last byte of payload/central dir or CRC inside local header (offset 14)
        let mut raw = fs::read(&zip_path).unwrap();
        raw[14] ^= 0xff;
        fs::write(&zip_path, raw).unwrap();

        let err = validate_zip_file(&zip_path).unwrap_err();
        assert!(err.to_string().contains("CRC-32 mismatch"));
    }

    #[test]
    fn test_redact_header_lines_and_url_query_params() {
        let policy = RedactionPolicy::default();
        let head = "GET / HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer abc\r\nX-Api-Key: 12345";
        let redacted = redact_header_lines(head, &policy);
        assert!(redacted.contains("Host: example.com"));
        assert!(redacted.contains("Authorization: [REDACTED]"));
        assert!(redacted.contains("X-Api-Key: [REDACTED]"));
        assert!(!redacted.contains("Bearer abc"));
        assert!(!redacted.contains("12345"));

        let url = redact_url(
            "https://api.example.com/v1/items?api_key=xyz&limit=10&token=t0k",
            &policy,
        );
        assert!(url.contains("limit=10"));
        assert!(!url.contains("xyz"));
        assert!(!url.contains("t0k"));
    }

    #[test]
    fn test_export_findings_traffic_har_formatting_and_redaction() {
        let dir = TempDir::new().unwrap();
        let stage = dir.path().join("stage");
        let f = sample_finding(1, "Login SQLi", &stage);
        let policy = RedactionPolicy::default();

        let har = export_findings_traffic_har(&[f], &policy, "1.0.0");
        assert_eq!(har.log.version, HAR_VERSION);
        assert_eq!(har.log.creator.name, "apex-server");
        assert_eq!(har.log.entries.len(), 1);

        let entry = &har.log.entries[0];
        assert_eq!(entry.request.method, "POST");
        assert!(!entry.request.url.contains("secret123"));
        assert!(entry.request.url.contains("page=1"));
        assert!(entry
            .request
            .headers
            .iter()
            .any(|h| h.name == "Authorization" && h.value == "[REDACTED]"));
        assert!(entry
            .response
            .headers
            .iter()
            .any(|h| h.name == "Set-Cookie" && h.value == "[REDACTED]"));
    }

    #[test]
    fn test_export_findings_traffic_jsonl_formatting_and_redaction() {
        let dir = TempDir::new().unwrap();
        let stage = dir.path().join("stage");
        let f = sample_finding(7, "Auth Bypass", &stage);
        let policy = RedactionPolicy::default();

        let jsonl = export_findings_traffic_jsonl(&[f], &policy).unwrap();
        let lines: Vec<&str> = jsonl.lines().collect();
        assert_eq!(lines.len(), 1);
        let parsed: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(parsed["finding_id"], 7);
        assert_eq!(parsed["role"], "proof");
        assert!(!parsed["url"].as_str().unwrap().contains("secret123"));
        assert!(!parsed["req_head"].as_str().unwrap().contains("topsecret"));
    }
}
