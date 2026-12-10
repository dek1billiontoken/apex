use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

pub const MAX_ENTRIES_CEILING: usize = 65534;
pub const MAX_ARCHIVE_BYTES_CEILING: i64 = (1i64 << 32) - 2;
pub const DIR_BYTES_PER_ENTRY: i64 = 512;
pub const MAX_JSON_DEPTH: usize = 10000;
pub const MAX_FAILURES: usize = 100;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub max_archive_bytes: i64,
    pub max_entries: usize,
    pub max_manifest_bytes: i64,
    pub max_expanded_bytes: i64,
}

pub fn default_limits() -> Limits {
    Limits {
        max_archive_bytes: 1 << 30,
        max_entries: 20000,
        max_manifest_bytes: 4 << 20,
        max_expanded_bytes: 4 << 30,
    }
}

impl Limits {
    pub fn validate(&self) -> Result<(), String> {
        if self.max_archive_bytes <= 0 || self.max_archive_bytes > MAX_ARCHIVE_BYTES_CEILING {
            return Err(format!(
                "archive size limit must be between 1 and {} bytes",
                MAX_ARCHIVE_BYTES_CEILING
            ));
        }
        if self.max_entries == 0 || self.max_entries > MAX_ENTRIES_CEILING {
            return Err(format!(
                "entry limit must be between 1 and {}",
                MAX_ENTRIES_CEILING
            ));
        }
        if self.max_manifest_bytes <= 0 {
            return Err("manifest size limit must be positive".to_string());
        }
        if self.max_expanded_bytes <= 0 {
            return Err("expanded size limit must be positive".to_string());
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Pin {
    Matched,
    Mismatched,
    Absent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Outcome {
    Pass,
    Fail,
    NoBoundTraffic,
    Refused,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Failure {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub finding_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub binding_id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub entry: String,
    pub check: String,
    pub reason: String,
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.finding_id.is_empty() || !self.binding_id.is_empty() {
            write!(f, "finding {} binding {} ", self.finding_id, self.binding_id)?;
        }
        if !self.entry.is_empty() {
            write!(f, "{}: ", self.entry)?;
        }
        write!(f, "{}", self.reason)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResultSummary {
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub refusal: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    pub archive_bytes: i64,
    pub pin: Pin,
    pub entries: usize,
    pub other_entries: usize,
    pub bindings_checked: usize,
    pub bindings_consistent: usize,
    pub identity_not_recomputed: usize,
    pub failures: Vec<Failure>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub failures_omitted: usize,
}

fn is_zero(v: &usize) -> bool {
    *v == 0
}

impl ResultSummary {
    fn fail(&mut self, f: Failure) {
        if self.failures.len() >= MAX_FAILURES {
            self.failures_omitted += 1;
            return;
        }
        self.failures.push(f);
    }
}

pub fn parse_pin(s: &str) -> Result<String, String> {
    let mut s = s.trim();
    if s.is_empty() {
        return Ok(String::new());
    }
    if s.len() > 7 && s[..7].eq_ignore_ascii_case("sha256:") {
        s = &s[7..];
    }
    let lower = s.to_ascii_lowercase();
    if !is_sha256_hex(&lower) {
        return Err("expected SHA-256 must be 64 hexadecimal digits".to_string());
    }
    Ok(lower)
}

pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn verify_file(path: &Path, expected: &str, limits: Limits) -> ResultSummary {
    let mut res = ResultSummary {
        outcome: Outcome::Refused,
        refusal: String::new(),
        sha256: String::new(),
        archive_bytes: 0,
        pin: Pin::Absent,
        entries: 0,
        other_entries: 0,
        bindings_checked: 0,
        bindings_consistent: 0,
        identity_not_recomputed: 0,
        failures: Vec::new(),
        failures_omitted: 0,
    };

    let refuse = |mut r: ResultSummary, msg: String| -> ResultSummary {
        r.outcome = Outcome::Refused;
        r.refusal = msg;
        r
    };

    if let Err(err) = limits.validate() {
        return refuse(res, err);
    }
    let pin = match parse_pin(expected) {
        Ok(p) => p,
        Err(err) => return refuse(res, err),
    };

    let mut f = match File::open(path) {
        Ok(f) => f,
        Err(err) => return refuse(res, format!("cannot open archive: {err}")),
    };
    let meta = match f.metadata() {
        Ok(m) => m,
        Err(err) => return refuse(res, format!("cannot stat archive: {err}")),
    };
    if !meta.is_file() {
        return refuse(res, "archive must be a regular file".to_string());
    }
    let file_size = meta.len() as i64;
    if file_size > limits.max_archive_bytes {
        return refuse(
            res,
            format!(
                "archive is {} bytes, over the {} byte limit",
                file_size, limits.max_archive_bytes
            ),
        );
    }

    let mut hasher = Sha256::new();
    let mut limited = (&mut f).take((limits.max_archive_bytes + 1) as u64);
    let mut buf = [0u8; 65536];
    let mut size: i64 = 0;
    loop {
        match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                hasher.update(&buf[..n]);
                size += n as i64;
            }
            Err(err) => return refuse(res, format!("cannot read archive: {err}")),
        }
    }
    if size > limits.max_archive_bytes {
        return refuse(
            res,
            format!(
                "archive grew past the {} byte limit while it was read",
                limits.max_archive_bytes
            ),
        );
    }
    res.archive_bytes = size;
    res.sha256 = hex::encode(hasher.finalize());
    if !pin.is_empty() {
        res.pin = if pin == res.sha256 {
            Pin::Matched
        } else {
            Pin::Mismatched
        };
    }

    let cd_names = match preflight(&mut f, size as u64, limits) {
        Ok(names) => names,
        Err(err) => return refuse(res, err),
    };
    if let Err(err) = f.seek(SeekFrom::Start(0)) {
        return refuse(res, format!("cannot seek archive: {err}"));
    }

    let mut zr = match zip::ZipArchive::new(f) {
        Ok(z) => z,
        Err(err) => return refuse(res, format!("not a readable ZIP archive: {err}")),
    };
    if zr.len() > limits.max_entries {
        return refuse(
            res,
            format!(
                "archive has {} entries, over the {} entry limit",
                zr.len(),
                limits.max_entries
            ),
        );
    }
    res.entries = zr.len();

    let mut remaining = limits.max_expanded_bytes as u64;
    for i in 0..zr.len() {
        match zr.by_index_raw(i) {
            Ok(entry) => {
                if entry.size() > remaining {
                    return refuse(
                        res,
                        format!("entries expand past the {} byte limit", limits.max_expanded_bytes),
                    );
                }
                remaining -= entry.size();
            }
            Err(err) => return refuse(res, format!("not a readable ZIP archive: {err}")),
        }
    }

    check_entries(&mut zr, &cd_names, limits, &mut res);

    if !res.failures.is_empty() || res.pin == Pin::Mismatched {
        res.outcome = Outcome::Fail;
    } else if res.bindings_checked == 0 {
        res.outcome = Outcome::NoBoundTraffic;
    } else {
        res.outcome = Outcome::Pass;
    }

    res
}

fn preflight<R: Read + Seek>(r: &mut R, size: u64, limits: Limits) -> Result<Vec<Vec<u8>>, String> {
    const EOCD_LEN: usize = 22;
    const SIG: u32 = 0x0605_4b50;
    const ZIP64_LOCATOR: u32 = 0x0706_4b50;
    const ZIP64_LOCATOR_LEN: usize = 20;

    if (size as usize) < EOCD_LEN {
        return Err("not a ZIP archive: too short".to_string());
    }
    let tail_len = (size as usize).min(EOCD_LEN + 65535);
    r.seek(SeekFrom::Start(size - tail_len as u64))
        .map_err(|e| format!("cannot read archive: {e}"))?;
    let mut tail = vec![0u8; tail_len];
    r.read_exact(&mut tail)
        .map_err(|e| format!("cannot read archive: {e}"))?;

    let mut at: isize = -1;
    for i in (0..=(tail.len() - EOCD_LEN)).rev() {
        let sig = u32::from_le_bytes([tail[i], tail[i + 1], tail[i + 2], tail[i + 3]]);
        if sig == SIG {
            at = i as isize;
            break;
        }
    }
    if at < 0 {
        return Err("not a ZIP archive: no end-of-central-directory record".to_string());
    }
    let at = at as usize;
    let rec = &tail[at..];
    let comment_len = u16::from_le_bytes([rec[20], rec[21]]) as usize;
    if comment_len + EOCD_LEN != rec.len() {
        return Err("unsupported ZIP: bytes after the end-of-central-directory record".to_string());
    }
    let disk_num = u16::from_le_bytes([rec[4], rec[5]]);
    let cd_disk = u16::from_le_bytes([rec[6], rec[7]]);
    let disk_records = u16::from_le_bytes([rec[8], rec[9]]);
    let records = u16::from_le_bytes([rec[10], rec[11]]);
    let dir_size = u32::from_le_bytes([rec[12], rec[13], rec[14], rec[15]]);
    let dir_offset = u32::from_le_bytes([rec[16], rec[17], rec[18], rec[19]]);

    let has_locator = at >= ZIP64_LOCATOR_LEN
        && u32::from_le_bytes([
            tail[at - ZIP64_LOCATOR_LEN],
            tail[at - ZIP64_LOCATOR_LEN + 1],
            tail[at - ZIP64_LOCATOR_LEN + 2],
            tail[at - ZIP64_LOCATOR_LEN + 3],
        ]) == ZIP64_LOCATOR;
    if has_locator || records == 0xffff || dir_size == 0xffff_ffff || dir_offset == 0xffff_ffff {
        return Err("unsupported ZIP: ZIP64 archives are outside the verifier's bounds".to_string());
    }
    if disk_num != 0 || cd_disk != 0 || disk_records != records {
        return Err("unsupported ZIP: multi-disk archive".to_string());
    }
    if (records as usize) > limits.max_entries {
        return Err(format!(
            "archive declares {} entries, over the {} entry limit",
            records, limits.max_entries
        ));
    }
    let eocd_offset = size as i64 - rec.len() as i64;
    if dir_offset as i64 + dir_size as i64 != eocd_offset {
        return Err(
            "unsupported ZIP: central directory does not end at the end-of-central-directory record"
                .to_string(),
        );
    }
    if (dir_size as i64) > (records as i64) * DIR_BYTES_PER_ENTRY {
        return Err(format!(
            "unsupported ZIP: central directory is larger than {} bytes per entry",
            DIR_BYTES_PER_ENTRY
        ));
    }
    // Verify the central directory actually contains `records` entries and ends cleanly.
    r.seek(SeekFrom::Start(dir_offset as u64))
        .map_err(|e| format!("cannot read archive: {e}"))?;
    let mut cd = vec![0u8; dir_size as usize];
    r.read_exact(&mut cd)
        .map_err(|e| format!("cannot read archive: {e}"))?;
    let mut pos = 0usize;
    let mut count = 0usize;
    let mut names = Vec::with_capacity(records as usize);
    while pos < cd.len() {
        if pos + 46 > cd.len()
            || u32::from_le_bytes([cd[pos], cd[pos + 1], cd[pos + 2], cd[pos + 3]]) != 0x0201_4b50
        {
            return Err("not a readable ZIP archive: invalid central directory".to_string());
        }
        let fname_len = u16::from_le_bytes([cd[pos + 28], cd[pos + 29]]) as usize;
        let extra_len = u16::from_le_bytes([cd[pos + 30], cd[pos + 31]]) as usize;
        let comment_len = u16::from_le_bytes([cd[pos + 32], cd[pos + 33]]) as usize;
        if pos + 46 + fname_len > cd.len() {
            return Err("not a readable ZIP archive: invalid central directory".to_string());
        }
        names.push(cd[pos + 46..pos + 46 + fname_len].to_vec());
        pos += 46 + fname_len + extra_len + comment_len;
        count += 1;
    }
    if pos != cd.len() || count != records as usize {
        return Err("not a readable ZIP archive: central directory count mismatch".to_string());
    }
    Ok(names)
}

const EVIDENCE_FILES: [&str; 5] = [
    "manifest.json",
    "request.http",
    "request.bin",
    "response.http",
    "response.bin",
];

struct Group {
    dir: String,
    finding: String,
    binding: String,
    files: HashMap<String, usize>,
    duplicate: bool,
}

fn check_entries<R: Read + Seek>(
    zr: &mut zip::ZipArchive<R>,
    cd_names: &[Vec<u8>],
    limits: Limits,
    res: &mut ResultSummary,
) {
    let mut seen: HashSet<String> = HashSet::with_capacity(zr.len());
    let mut groups: HashMap<String, usize> = HashMap::new();
    let mut order: Vec<Group> = Vec::new();

    for idx in 0..zr.len() {
        let (raw_name_bytes, is_dir, unix_mode, uncomp_size) = {
            let e = match zr.by_index_raw(idx) {
                Ok(e) => e,
                Err(err) => {
                    res.fail(Failure {
                        finding_id: String::new(),
                        binding_id: String::new(),
                        entry: String::new(),
                        check: "zip-entry".to_string(),
                        reason: read_reason(&err),
                    });
                    continue;
                }
            };
            (
                e.name_raw().to_vec(),
                e.is_dir(),
                e.unix_mode(),
                e.size(),
            )
        };

        let raw_name = match std::str::from_utf8(&raw_name_bytes) {
            Ok(s) => s.to_string(),
            Err(_) => {
                let lossy = String::from_utf8_lossy(&raw_name_bytes);
                res.fail(Failure {
                    finding_id: String::new(),
                    binding_id: String::new(),
                    entry: quote(&lossy),
                    check: "entry-name".to_string(),
                    reason: "entry name is not valid UTF-8".to_string(),
                });
                continue;
            }
        };

        if let Some(reason) = bad_name(&raw_name) {
            res.fail(Failure {
                finding_id: String::new(),
                binding_id: String::new(),
                entry: quote(&raw_name),
                check: "entry-name".to_string(),
                reason: reason.to_string(),
            });
            continue;
        }

        let name = raw_name.trim_end_matches('/');
        let segs: Vec<&str> = name.split('/').collect();
        if seen.contains(name) {
            let mut f = Failure {
                finding_id: String::new(),
                binding_id: String::new(),
                entry: quote(&raw_name),
                check: "duplicate-entry".to_string(),
                reason: "duplicate archive member; readers disagree on which copy counts"
                    .to_string(),
            };
            if segs.len() >= 4 {
                let dir_key = segs[..segs.len() - 1].join("/");
                if let Some(&g_idx) = groups.get(&dir_key) {
                    if is_evidence_path(&segs) {
                        let g = &mut order[g_idx];
                        f.finding_id = g.finding.clone();
                        f.binding_id = g.binding.clone();
                        f.entry = segs[segs.len() - 1].to_string();
                        g.duplicate = true;
                    }
                }
            }
            res.fail(f);
            continue;
        }
        seen.insert(name.to_string());

        let is_dir_name = raw_name.ends_with('/') || is_dir;
        if let Some(mode) = unix_mode {
            let ftype = mode & 0o170000;
            if ftype != 0 {
                let ok = if is_dir_name {
                    ftype == 0o040000
                } else {
                    ftype == 0o100000
                };
                if !ok {
                    res.fail(Failure {
                        finding_id: String::new(),
                        binding_id: String::new(),
                        entry: quote(&raw_name),
                        check: "entry-type".to_string(),
                        reason: "only regular files and directory records are allowed".to_string(),
                    });
                    continue;
                }
            }
        }

        let in_evidence = segs.iter().any(|&s| s == "evidence");
        if is_dir_name {
            res.other_entries += 1;
            if uncomp_size != 0 {
                res.fail(Failure {
                    finding_id: String::new(),
                    binding_id: String::new(),
                    entry: quote(&raw_name),
                    check: "entry-name".to_string(),
                    reason: "directory entry carries data".to_string(),
                });
            }
            continue;
        } else if !in_evidence {
            res.other_entries += 1;
            if let Err(err) = drain_index(zr, idx, None) {
                res.fail(Failure {
                    finding_id: String::new(),
                    binding_id: String::new(),
                    entry: quote(&raw_name),
                    check: "zip-entry".to_string(),
                    reason: read_reason_str(&err),
                });
            }
            continue;
        } else if !is_evidence_path(&segs) {
            res.fail(Failure {
                finding_id: String::new(),
                binding_id: String::new(),
                entry: quote(&raw_name),
                check: "evidence-layout".to_string(),
                reason: "unsupported evidence layout; expected evidence/<finding_id>/<binding_id>/ with manifest.json, request.http, request.bin, response.http, response.bin".to_string(),
            });
            continue;
        }

        let n = segs.len();
        let dir = segs[..n - 1].join("/");
        let g_idx = match groups.get(&dir) {
            Some(&i) => i,
            None => {
                let i = order.len();
                order.push(Group {
                    dir: dir.clone(),
                    finding: segs[n - 3].to_string(),
                    binding: segs[n - 2].to_string(),
                    files: HashMap::new(),
                    duplicate: false,
                });
                groups.insert(dir, i);
                i
            }
        };
        order[g_idx].files.insert(segs[n - 1].to_string(), idx);
    }

    if cd_names.len() > zr.len() {
        let mut cd_seen = HashSet::with_capacity(cd_names.len());
        for raw_bytes in cd_names {
            if let Ok(raw_name) = std::str::from_utf8(raw_bytes) {
                let name = raw_name.trim_end_matches('/');
                if !cd_seen.insert(name) {
                    let segs: Vec<&str> = name.split('/').collect();
                    let mut f = Failure {
                        finding_id: String::new(),
                        binding_id: String::new(),
                        entry: quote(raw_name),
                        check: "duplicate-entry".to_string(),
                        reason: "duplicate archive member; readers disagree on which copy counts"
                            .to_string(),
                    };
                    if segs.len() >= 4 {
                        let dir_key = segs[..segs.len() - 1].join("/");
                        if let Some(&g_idx) = groups.get(&dir_key) {
                            if is_evidence_path(&segs) {
                                let g = &mut order[g_idx];
                                f.finding_id = g.finding.clone();
                                f.binding_id = g.binding.clone();
                                f.entry = segs[segs.len() - 1].to_string();
                                g.duplicate = true;
                            }
                        }
                    }
                    res.fail(f);
                }
            }
        }
    }

    for g in &order {
        res.bindings_checked += 1;
        let before = res.failures.len() + res.failures_omitted;
        check_group(zr, g, limits, res);
        if res.failures.len() + res.failures_omitted == before && !g.duplicate {
            res.bindings_consistent += 1;
        }
    }
}

fn is_evidence_path(segs: &[&str]) -> bool {
    let n = segs.len();
    if n < 4 || segs[n - 4] != "evidence" || !is_id(segs[n - 3]) || !is_id(segs[n - 2]) {
        return false;
    }
    EVIDENCE_FILES.contains(&segs[n - 1])
}

fn is_id(s: &str) -> bool {
    match s.parse::<i64>() {
        Ok(n) if n > 0 => n.to_string() == s,
        _ => false,
    }
}

fn bad_name(name: &str) -> Option<&'static str> {
    if name.is_empty() || name.starts_with('/') || name.contains('\\') {
        return Some("entry name is empty, absolute or uses a backslash");
    }
    for b in name.bytes() {
        if b < 0x20 || b == 0x7f {
            return Some("entry name contains a control character");
        }
    }
    let trimmed = name.trim_end_matches('/');
    for s in trimmed.split('/') {
        if s.is_empty() || s == "." || s == ".." {
            return Some("entry name has an empty, '.' or '..' path segment");
        }
    }
    None
}

pub fn quote(name: &str) -> String {
    let truncated = if name.len() > 200 {
        let mut end = 200;
        while !name.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &name[..end])
    } else {
        name.to_string()
    };
    let mut out = String::with_capacity(truncated.len() + 2);
    out.push('"');
    for ch in truncated.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            c => {
                let code = c as u32;
                if code <= 0xffff {
                    out.push_str(&format!("\\u{:04x}", code));
                } else {
                    out.push_str(&format!("\\U{:08x}", code));
                }
            }
        }
    }
    out.push('"');
    out
}

fn read_reason(err: &zip::result::ZipError) -> String {
    match err {
        zip::result::ZipError::UnsupportedArchive(msg) if msg.contains("Compression method") => {
            "unsupported ZIP compression method".to_string()
        }
        _ => format!("entry cannot be read: {err}"),
    }
}

fn read_reason_str(err: &str) -> String {
    if err.contains("CRC") || err.contains("checksum") || err.contains("Invalid checksum") {
        return "ZIP CRC-32 does not match the entry data".to_string();
    }
    if err.contains("Compression method") || err.contains("unsupported") {
        return "unsupported ZIP compression method".to_string();
    }
    format!("entry cannot be read: {err}")
}

pub struct EntryReader<R: Read> {
    inner: R,
    remaining: u64,
}

impl<R: Read> EntryReader<R> {
    pub fn new(inner: R, limit: u64) -> Self {
        Self {
            inner,
            remaining: limit,
        }
    }
}

impl<R: Read> Read for EntryReader<R> {
    fn read(&mut self, p: &mut [u8]) -> io::Result<usize> {
        if self.remaining == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "entry exceeds its declared uncompressed size",
            ));
        }
        let max = p.len().min(self.remaining as usize);
        let n = self.inner.read(&mut p[..max])?;
        self.remaining -= n as u64;
        if self.remaining == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "entry exceeds its declared uncompressed size",
            ));
        }
        Ok(n)
    }
}

fn drain_index<R: Read + Seek>(
    zr: &mut zip::ZipArchive<R>,
    idx: usize,
    mut hasher: Option<&mut Sha256>,
) -> Result<i64, String> {
    let mut entry = zr.by_index(idx).map_err(|e| e.to_string())?;
    let limit = entry.size().saturating_add(1);
    let mut er = EntryReader::new(&mut entry, limit);
    let mut total: i64 = 0;
    let mut buf = [0u8; 32768];
    loop {
        match er.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n as i64;
                if let Some(h) = hasher.as_deref_mut() {
                    h.update(&buf[..n]);
                }
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    Ok(total)
}

fn check_group<R: Read + Seek>(
    zr: &mut zip::ZipArchive<R>,
    g: &Group,
    limits: Limits,
    res: &mut ResultSummary,
) {
    let mut pending_failures: Vec<Failure> = Vec::new();
    let mut fail = |file: &str, check: &str, reason: String| {
        pending_failures.push(Failure {
            finding_id: g.finding.clone(),
            binding_id: g.binding.clone(),
            entry: file.to_string(),
            check: check.to_string(),
            reason,
        });
    };

    let mut complete = true;
    for name in EVIDENCE_FILES {
        if !g.files.contains_key(name) {
            complete = false;
            fail(
                name,
                "incomplete-binding",
                format!("missing from the binding directory {}", quote(&g.dir)),
            );
        }
    }
    let Some(&mf_idx) = g.files.get("manifest.json") else {
        for pf in pending_failures { res.fail(pf); } return;
    };
    let mf_size = match zr.by_index_raw(mf_idx) {
        Ok(e) => e.size(),
        Err(err) => {
            fail("manifest.json", "zip-entry", read_reason(&err));
            for pf in pending_failures { res.fail(pf); } return;
        }
    };
    if mf_size > limits.max_manifest_bytes as u64 {
        fail(
            "manifest.json",
            "manifest-size",
            format!(
                "manifest is {} bytes, over the {} byte limit",
                mf_size, limits.max_manifest_bytes
            ),
        );
        for pf in pending_failures { res.fail(pf); } return;
    }

    let raw = {
        let mut entry = match zr.by_index(mf_idx) {
            Ok(e) => e,
            Err(err) => {
                fail("manifest.json", "zip-entry", read_reason(&err));
                for pf in pending_failures { res.fail(pf); } return;
            }
        };
        let mut er = EntryReader::new(&mut entry, mf_size.saturating_add(1));
        let mut buf = Vec::new();
        if let Err(err) = er.read_to_end(&mut buf) {
            fail("manifest.json", "zip-entry", read_reason_str(&err.to_string()));
            for pf in pending_failures { res.fail(pf); } return;
        }
        buf
    };

    let m = match parse_manifest(&raw) {
        Ok(m) => m,
        Err(err) => {
            fail("manifest.json", "manifest-format", err);
            for pf in pending_failures { res.fail(pf); } return;
        }
    };

    if m.id != g.binding {
        fail(
            "manifest.json",
            "binding-id",
            format!(
                "manifest id {} does not match the binding directory",
                quote(&m.id)
            ),
        );
    }
    if m.finding_id != g.finding {
        fail(
            "manifest.json",
            "finding-id",
            format!(
                "manifest finding_id {} does not match the finding directory",
                quote(&m.finding_id)
            ),
        );
    }
    if m.snapshot_id != m.snapshot.id {
        fail(
            "manifest.json",
            "snapshot-id",
            "snapshot_id does not match the nested snapshot id".to_string(),
        );
    }
    if !m.snapshot_recognized {
        res.identity_not_recomputed += 1;
    } else {
        let id = snapshot_identity(&m.snapshot);
        if id != m.snapshot.id {
            fail(
                "manifest.json",
                "snapshot-identity",
                format!(
                    "snapshot id is not the identity of the recorded metadata (recomputed {})",
                    id
                ),
            );
        }
    }
    if !complete {
        for pf in pending_failures { res.fail(pf); } return;
    }

    let sides = [
        (
            "request",
            m.snapshot.req_head.as_str(),
            m.snapshot.req_hash.as_str(),
            m.snapshot.req_len,
        ),
        (
            "response",
            m.snapshot.resp_head.as_str(),
            m.snapshot.resp_hash.as_str(),
            m.snapshot.resp_len,
        ),
    ];

    for (name, head, hash, length) in sides {
        let bin = format!("{name}.bin");
        let bin_idx = g.files[&bin];
        let mut hasher = Sha256::new();
        match drain_index(zr, bin_idx, Some(&mut hasher)) {
            Err(err) => fail(&bin, "zip-entry", read_reason_str(&err)),
            Ok(n) if n != length => fail(
                &bin,
                "raw-body-length",
                format!("raw body is {n} bytes, manifest records {length}"),
            ),
            Ok(_) => {
                let sum = hex::encode(hasher.finalize());
                if sum != hash {
                    fail(
                        &bin,
                        "raw-body-sha256",
                        format!("raw body SHA-256 {sum} does not match the manifest"),
                    );
                }
            }
        }

        let http_file = format!("{name}.http");
        let http_idx = g.files[&http_file];
        check_rendered(zr, http_idx, &http_file, head, hash, length, &mut fail);
    }
    for pf in pending_failures {
        res.fail(pf);
    }
}

fn check_rendered<R: Read + Seek, F>(
    zr: &mut zip::ZipArchive<R>,
    idx: usize,
    file: &str,
    head: &str,
    want_hash: &str,
    want_len: i64,
    fail: &mut F,
) where
    F: FnMut(&str, &str, String),
{
    let mut entry = match zr.by_index(idx) {
        Ok(e) => e,
        Err(err) => {
            fail(file, "zip-entry", read_reason(&err));
            return;
        }
    };
    let limit = entry.size().saturating_add(1);
    let mut er = EntryReader::new(&mut entry, limit);

    let mut want = head.trim_end_matches(['\r', '\n']).as_bytes().to_vec();
    want.extend_from_slice(b"\n\n");

    let mut got = vec![0u8; want.len()];
    let mut n = 0usize;
    let mut read_err: Option<io::Error> = None;
    while n < got.len() {
        match er.read(&mut got[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) => {
                read_err = Some(e);
                break;
            }
        }
    }
    if let Some(e) = read_err {
        if e.kind() != io::ErrorKind::UnexpectedEof {
            fail(file, "zip-entry", read_reason_str(&e.to_string()));
            return;
        }
    }
    let head_ok = n == want.len() && got == want;

    let mut hasher = Sha256::new();
    let mut body_len: i64 = 0;
    let mut buf = [0u8; 32768];
    loop {
        match er.read(&mut buf) {
            Ok(0) => break,
            Ok(k) => {
                body_len += k as i64;
                hasher.update(&buf[..k]);
            }
            Err(e) => {
                fail(file, "zip-entry", read_reason_str(&e.to_string()));
                return;
            }
        }
    }

    if !head_ok {
        fail(
            file,
            "rendered-head",
            format!(
                "rendered header block differs from the manifest (first {} of {} bytes read)",
                n,
                want.len()
            ),
        );
    } else if body_len != want_len {
        fail(
            file,
            "rendered-body-length",
            format!("rendered body is {body_len} bytes, manifest records {want_len}"),
        );
    } else {
        let sum = hex::encode(hasher.finalize());
        if sum != want_hash {
            fail(
                file,
                "rendered-body-sha256",
                format!("rendered body SHA-256 {sum} does not match the manifest"),
            );
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub source_traffic_id: String,
    #[serde(default)]
    pub captured_at: i64,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub status: i32,
    #[serde(default)]
    pub content_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub req_head: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resp_head: String,
    #[serde(default)]
    pub req_hash: String,
    #[serde(default)]
    pub resp_hash: String,
    #[serde(default)]
    pub req_len: i64,
    #[serde(default)]
    pub resp_len: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub rewritten: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrite_rule_ids: Vec<i64>,
    #[serde(default = "zero_time")]
    pub created_at: DateTime<Utc>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn zero_time() -> DateTime<Utc> {
    DateTime::<Utc>::UNIX_EPOCH
}

const SNAPSHOT_KEYS: [&str; 16] = [
    "id",
    "source_traffic_id",
    "captured_at",
    "url",
    "method",
    "status",
    "content_type",
    "req_head",
    "resp_head",
    "req_hash",
    "resp_hash",
    "req_len",
    "resp_len",
    "rewritten",
    "rewrite_rule_ids",
    "created_at",
];

const SNAPSHOT_REQUIRED: [&str; 5] = ["id", "req_hash", "resp_hash", "req_len", "resp_len"];

const MANIFEST_KEYS: [&str; 8] = [
    "id",
    "finding_id",
    "snapshot_id",
    "role",
    "note",
    "position",
    "created_at",
    "snapshot",
];

const MANIFEST_REQUIRED: [&str; 4] = ["id", "finding_id", "snapshot_id", "snapshot"];

pub struct Manifest {
    pub id: String,
    pub finding_id: String,
    pub snapshot_id: String,
    pub snapshot: Snapshot,
    pub snapshot_recognized: bool,
}


fn extract_object_fields(raw: &[u8]) -> Result<HashMap<String, &[u8]>, String> {
    let n = raw.len();
    let mut i = 0usize;
    let skip_ws = |pos: &mut usize| {
        while *pos < n && matches!(raw[*pos], b' ' | b'\t' | b'\r' | b'\n') {
            *pos += 1;
        }
    };
    skip_ws(&mut i);
    if i >= n || raw[i] != b'{' {
        return Err("not a JSON object".to_string());
    }
    i += 1;
    let mut map = HashMap::new();
    loop {
        skip_ws(&mut i);
        if i >= n {
            return Err("not a JSON object".to_string());
        }
        if raw[i] == b'}' {
            return Ok(map);
        }
        let key = parse_json_string(raw, &mut i)?;
        skip_ws(&mut i);
        if i >= n || raw[i] != b':' {
            return Err("not a JSON object".to_string());
        }
        i += 1;
        skip_ws(&mut i);
        let val_start = i;
        if i >= n {
            return Err("not a JSON object".to_string());
        }
        match raw[i] {
            b'{' | b'[' => {
                let mut depth = 0usize;
                let mut in_str = false;
                while i < n {
                    let b = raw[i];
                    if in_str {
                        if b == b'\\' {
                            i += 2;
                            continue;
                        }
                        if b == b'"' {
                            in_str = false;
                        }
                    } else {
                        match b {
                            b'"' => in_str = true,
                            b'{' | b'[' => depth += 1,
                            b'}' | b']' => {
                                depth -= 1;
                                if depth == 0 {
                                    i += 1;
                                    break;
                                }
                            }
                            _ => {}
                        }
                    }
                    i += 1;
                }
            }
            _ => {
                parse_json_scalar(raw, &mut i)?;
            }
        }
        let val_slice = &raw[val_start..i];
        map.insert(key, val_slice);
        skip_ws(&mut i);
        if i < n && raw[i] == b',' {
            i += 1;
        }
    }
}

fn classify_raw_keys(
    obj: &HashMap<String, &[u8]>,
    known: &[&str],
    required: &[&str],
    what: &str,
) -> Result<usize, String> {
    let mut unknown = 0usize;
    for key in obj.keys() {
        let mut exact = false;
        for &k in known {
            if key == k {
                exact = true;
            } else if key.eq_ignore_ascii_case(k) {
                return Err(format!(
                    "{} field {} is ambiguous; expected {}",
                    what,
                    quote(key),
                    k
                ));
            }
        }
        if !exact {
            unknown += 1;
        }
    }
    for &k in required {
        match obj.get(k) {
            None => return Err(format!("{what} is missing required field {k}")),
            Some(v) if v.trim_ascii() == b"null" => {
                return Err(format!("{what} is missing required field {k}"))
            }
            _ => {}
        }
    }
    Ok(unknown)
}

pub fn parse_manifest(raw: &[u8]) -> Result<Manifest, String> {
    reject_duplicate_keys(raw)?;

    let top = extract_object_fields(raw).map_err(|_| "manifest is not a JSON object".to_string())?;
    classify_raw_keys(&top, &MANIFEST_KEYS, &MANIFEST_REQUIRED, "manifest")?;

    let id: String = serde_json::from_slice(top["id"])
        .map_err(|_| "manifest field id must be a string".to_string())?;
    let finding_id: String = serde_json::from_slice(top["finding_id"])
        .map_err(|_| "manifest field finding_id must be a string".to_string())?;
    let snapshot_id: String = serde_json::from_slice(top["snapshot_id"])
        .map_err(|_| "manifest field snapshot_id must be a string".to_string())?;

    let snap_raw = top["snapshot"];
    let snap_obj = extract_object_fields(snap_raw)
        .map_err(|_| "manifest field snapshot must be an object".to_string())?;
    let unknown = classify_raw_keys(&snap_obj, &SNAPSHOT_KEYS, &SNAPSHOT_REQUIRED, "snapshot")?;
    let snapshot_recognized = unknown == 0;

    // Build a filtered snapshot JSON containing only known fields so deeply nested unknown fields don't overflow stack.
    let mut filtered = String::from("{");
    let mut first = true;
    for &k in &SNAPSHOT_KEYS {
        if let Some(v) = snap_obj.get(k) {
            if !first {
                filtered.push(',');
            }
            first = false;
            filtered.push_str(&serde_json::to_string(k).unwrap());
            filtered.push(':');
            filtered.push_str(std::str::from_utf8(v).map_err(|_| "snapshot has a field of the wrong type")?);
        }
    }
    filtered.push('}');
    let snapshot: Snapshot = serde_json::from_str(&filtered)
        .map_err(|_| "snapshot has a field of the wrong type".to_string())?;

    if !is_sha256_hex(&snapshot.id) || !is_sha256_hex(&snapshot_id) {
        return Err("snapshot id must be 64 lowercase hexadecimal digits".to_string());
    }
    if !is_sha256_hex(&snapshot.req_hash) || !is_sha256_hex(&snapshot.resp_hash) {
        return Err("snapshot body hashes must be 64 lowercase hexadecimal digits".to_string());
    }
    if snapshot.req_len < 0 || snapshot.resp_len < 0 {
        return Err("snapshot body lengths must not be negative".to_string());
    }

    Ok(Manifest {
        id,
        finding_id,
        snapshot_id,
        snapshot,
        snapshot_recognized,
    })
}

fn classify_keys(
    obj: &serde_json::Map<String, serde_json::Value>,
    known: &[&str],
    required: &[&str],
    what: &str,
) -> Result<usize, String> {
    let mut unknown = 0usize;
    for key in obj.keys() {
        let mut exact = false;
        for &k in known {
            if key == k {
                exact = true;
            } else if key.eq_ignore_ascii_case(k) {
                return Err(format!(
                    "{} field {} is ambiguous; expected {}",
                    what,
                    quote(key),
                    k
                ));
            }
        }
        if !exact {
            unknown += 1;
        }
    }
    for &k in required {
        match obj.get(k) {
            None => return Err(format!("{what} is missing required field {k}")),
            Some(v) if v.is_null() => return Err(format!("{what} is missing required field {k}")),
            _ => {}
        }
    }
    Ok(unknown)
}

/// Iterative JSON validator that rejects duplicate object keys at any depth,
/// enforces `MAX_JSON_DEPTH`, and rejects trailing data.
pub fn reject_duplicate_keys(raw: &[u8]) -> Result<(), String> {
    enum Frame {
        Object {
            seen: HashSet<String>,
            expect_key_or_end: bool,
            expect_colon: bool,
            expect_comma_or_end: bool,
        },
        Array {
            expect_val_or_end: bool,
            expect_comma_or_end: bool,
        },
    }

    let mut i = 0usize;
    let n = raw.len();
    let skip_ws = |pos: &mut usize| {
        while *pos < n && matches!(raw[*pos], b' ' | b'\t' | b'\r' | b'\n') {
            *pos += 1;
        }
    };

    let mut stack: Vec<Frame> = Vec::new();
    let mut finished_root = false;

    loop {
        skip_ws(&mut i);
        if stack.is_empty() {
            if finished_root {
                if i < n {
                    return Err("manifest has data after the JSON object".to_string());
                }
                return Ok(());
            }
            if i >= n {
                return Err("manifest is not valid JSON".to_string());
            }
            match raw[i] {
                b'{' => {
                    i += 1;
                    stack.push(Frame::Object {
                        seen: HashSet::new(),
                        expect_key_or_end: true,
                        expect_colon: false,
                        expect_comma_or_end: false,
                    });
                }
                b'[' => {
                    i += 1;
                    stack.push(Frame::Array {
                        expect_val_or_end: true,
                        expect_comma_or_end: false,
                    });
                }
                _ => {
                    parse_json_scalar(raw, &mut i)?;
                    finished_root = true;
                }
            }
            continue;
        }

        if i >= n {
            return Err("manifest is not valid JSON".to_string());
        }

        match stack.last_mut().unwrap() {
            Frame::Object {
                seen,
                expect_key_or_end,
                expect_colon,
                expect_comma_or_end,
            } => {
                if *expect_key_or_end {
                    if raw[i] == b'}' {
                        i += 1;
                        stack.pop();
                        if stack.is_empty() {
                            finished_root = true;
                        }
                        continue;
                    }
                    let key = parse_json_string(raw, &mut i)?;
                    if !seen.insert(key.clone()) {
                        return Err(format!("manifest repeats the key {}", quote(&key)));
                    }
                    *expect_key_or_end = false;
                    *expect_colon = true;
                    continue;
                }
                if *expect_colon {
                    if raw[i] != b':' {
                        return Err("manifest is not valid JSON".to_string());
                    }
                    i += 1;
                    skip_ws(&mut i);
                    if i >= n {
                        return Err("manifest is not valid JSON".to_string());
                    }
                    *expect_colon = false;
                    *expect_comma_or_end = true;
                    match raw[i] {
                        b'{' => {
                            if stack.len() >= MAX_JSON_DEPTH {
                                return Err(format!(
                                    "manifest exceeds the JSON nesting limit of {}",
                                    MAX_JSON_DEPTH
                                ));
                            }
                            i += 1;
                            stack.push(Frame::Object {
                                seen: HashSet::new(),
                                expect_key_or_end: true,
                                expect_colon: false,
                                expect_comma_or_end: false,
                            });
                        }
                        b'[' => {
                            if stack.len() >= MAX_JSON_DEPTH {
                                return Err(format!(
                                    "manifest exceeds the JSON nesting limit of {}",
                                    MAX_JSON_DEPTH
                                ));
                            }
                            i += 1;
                            stack.push(Frame::Array {
                                expect_val_or_end: true,
                                expect_comma_or_end: false,
                            });
                        }
                        _ => {
                            parse_json_scalar(raw, &mut i)?;
                        }
                    }
                    continue;
                }
                if *expect_comma_or_end {
                    match raw[i] {
                        b',' => {
                            i += 1;
                            skip_ws(&mut i);
                            if i >= n || raw[i] == b'}' {
                                return Err("manifest is not valid JSON".to_string());
                            }
                            *expect_comma_or_end = false;
                            *expect_key_or_end = true;
                        }
                        b'}' => {
                            i += 1;
                            stack.pop();
                            if stack.is_empty() {
                                finished_root = true;
                            }
                        }
                        _ => return Err("manifest is not valid JSON".to_string()),
                    }
                }
            }
            Frame::Array {
                expect_val_or_end,
                expect_comma_or_end,
            } => {
                if *expect_val_or_end {
                    if raw[i] == b']' {
                        i += 1;
                        stack.pop();
                        if stack.is_empty() {
                            finished_root = true;
                        }
                        continue;
                    }
                    *expect_val_or_end = false;
                    *expect_comma_or_end = true;
                    match raw[i] {
                        b'{' => {
                            if stack.len() >= MAX_JSON_DEPTH {
                                return Err(format!(
                                    "manifest exceeds the JSON nesting limit of {}",
                                    MAX_JSON_DEPTH
                                ));
                            }
                            i += 1;
                            stack.push(Frame::Object {
                                seen: HashSet::new(),
                                expect_key_or_end: true,
                                expect_colon: false,
                                expect_comma_or_end: false,
                            });
                        }
                        b'[' => {
                            if stack.len() >= MAX_JSON_DEPTH {
                                return Err(format!(
                                    "manifest exceeds the JSON nesting limit of {}",
                                    MAX_JSON_DEPTH
                                ));
                            }
                            i += 1;
                            stack.push(Frame::Array {
                                expect_val_or_end: true,
                                expect_comma_or_end: false,
                            });
                        }
                        _ => {
                            parse_json_scalar(raw, &mut i)?;
                        }
                    }
                    continue;
                }
                if *expect_comma_or_end {
                    match raw[i] {
                        b',' => {
                            i += 1;
                            skip_ws(&mut i);
                            if i >= n || raw[i] == b']' {
                                return Err("manifest is not valid JSON".to_string());
                            }
                            *expect_comma_or_end = false;
                            *expect_val_or_end = true;
                        }
                        b']' => {
                            i += 1;
                            stack.pop();
                            if stack.is_empty() {
                                finished_root = true;
                            }
                        }
                        _ => return Err("manifest is not valid JSON".to_string()),
                    }
                }
            }
        }
    }
}

fn parse_json_string(raw: &[u8], i: &mut usize) -> Result<String, String> {
    if *i >= raw.len() || raw[*i] != b'"' {
        return Err("manifest is not valid JSON".to_string());
    }
    let start = *i;
    *i += 1;
    while *i < raw.len() {
        let b = raw[*i];
        if b == b'\\' {
            *i += 2;
            continue;
        }
        if b == b'"' {
            *i += 1;
            let slice = &raw[start..*i];
            return serde_json::from_slice::<String>(slice)
                .map_err(|_| "manifest is not valid JSON".to_string());
        }
        *i += 1;
    }
    Err("manifest is not valid JSON".to_string())
}

fn parse_json_scalar(raw: &[u8], i: &mut usize) -> Result<(), String> {
    if *i >= raw.len() {
        return Err("manifest is not valid JSON".to_string());
    }
    match raw[*i] {
        b'"' => {
            let _ = parse_json_string(raw, i)?;
            Ok(())
        }
        b't' => {
            if raw[*i..].starts_with(b"true") {
                *i += 4;
                Ok(())
            } else {
                Err("manifest is not valid JSON".to_string())
            }
        }
        b'f' => {
            if raw[*i..].starts_with(b"false") {
                *i += 5;
                Ok(())
            } else {
                Err("manifest is not valid JSON".to_string())
            }
        }
        b'n' => {
            if raw[*i..].starts_with(b"null") {
                *i += 4;
                Ok(())
            } else {
                Err("manifest is not valid JSON".to_string())
            }
        }
        b'-' | b'0'..=b'9' => {
            let start = *i;
            while *i < raw.len()
                && matches!(
                    raw[*i],
                    b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
                )
            {
                *i += 1;
            }
            let slice = &raw[start..*i];
            let s = std::str::from_utf8(slice).map_err(|_| "manifest is not valid JSON")?;
            if s.parse::<f64>().is_err() {
                return Err("manifest is not valid JSON".to_string());
            }
            Ok(())
        }
        _ => Err("manifest is not valid JSON".to_string()),
    }
}

fn clean_utf8_no_nul(s: &str) -> String {
    let no_nul = s.replace('\0', "");
    String::from_utf8_lossy(no_nul.as_bytes()).into_owned()
}

pub fn snapshot_identity(s: &Snapshot) -> String {
    #[derive(Serialize)]
    struct Canonical<'a> {
        id: &'a str,
        source_traffic_id: String,
        captured_at: i64,
        url: String,
        method: String,
        status: i32,
        content_type: String,
        #[serde(skip_serializing_if = "String::is_empty")]
        req_head: String,
        #[serde(skip_serializing_if = "String::is_empty")]
        resp_head: String,
        req_hash: &'a str,
        resp_hash: &'a str,
        req_len: i64,
        resp_len: i64,
        created_at: &'a str,
    }
    let c = Canonical {
        id: "",
        source_traffic_id: clean_utf8_no_nul(&s.source_traffic_id),
        captured_at: s.captured_at,
        url: clean_utf8_no_nul(&s.url),
        method: clean_utf8_no_nul(&s.method),
        status: s.status,
        content_type: clean_utf8_no_nul(&s.content_type),
        req_head: clean_utf8_no_nul(&s.req_head),
        resp_head: clean_utf8_no_nul(&s.resp_head),
        req_hash: &s.req_hash,
        resp_hash: &s.resp_hash,
        req_len: s.req_len,
        resp_len: s.resp_len,
        created_at: "0001-01-01T00:00:00Z",
    };
    let raw = serde_json::to_vec(&c).unwrap_or_default();
    hex::encode(Sha256::digest(&raw))
}

pub fn snapshot_identity_from_json(snapshot_json: &[u8]) -> Result<(String, bool), String> {
    let val: serde_json::Value = serde_json::from_slice(snapshot_json)
        .map_err(|_| "snapshot must be a JSON object".to_string())?;
    let obj = val
        .as_object()
        .ok_or_else(|| "snapshot must be a JSON object".to_string())?;
    let unknown = classify_keys(obj, &SNAPSHOT_KEYS, &[], "snapshot")?;
    let s: Snapshot = serde_json::from_value(val)
        .map_err(|_| "snapshot has a field of the wrong type".to_string())?;
    Ok((snapshot_identity(&s), unknown == 0))
}
