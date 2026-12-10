use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::io::Read;
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    NotFound,
    Conflict,
    Message(String),
}

impl fmt::Display for EvidenceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => write!(f, "evidence not found"),
            Self::Conflict => write!(f, "evidence version conflict"),
            Self::Message(m) => write!(f, "{m}"),
        }
    }
}

impl std::error::Error for EvidenceError {}

impl From<String> for EvidenceError {
    fn from(s: String) -> Self {
        Self::Message(s)
    }
}

impl From<&str> for EvidenceError {
    fn from(s: &str) -> Self {
        Self::Message(s.to_string())
    }
}

impl From<std::io::Error> for EvidenceError {
    fn from(e: std::io::Error) -> Self {
        Self::Message(e.to_string())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficRef {
    pub traffic_id: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub note: String,
}

pub fn normalize_traffic_refs(refs: &[TrafficRef]) -> Result<Vec<TrafficRef>, EvidenceError> {
    let mut out = Vec::with_capacity(refs.len());
    let mut seen = HashSet::new();
    for r in refs {
        let id = r.traffic_id.trim();
        if id.is_empty() {
            return Err(EvidenceError::Message("traffic_id must not be empty".to_string()));
        }
        if !seen.insert(id.to_string()) {
            continue;
        }
        out.push(TrafficRef {
            traffic_id: id.to_string(),
            role: r.role.trim().to_string(),
            note: r.note.trim().to_string(),
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficEvidenceSnapshot {
    pub id: String,
    pub source_traffic_id: String,
    pub captured_at: i64,
    pub url: String,
    pub method: String,
    pub status: i32,
    pub content_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub req_head: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub resp_head: String,
    pub req_hash: String,
    pub resp_hash: String,
    pub req_len: i64,
    pub resp_len: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub rewritten: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrite_rule_ids: Vec<i64>,
    #[serde(default)]
    pub created_at: DateTime<Utc>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn sanitize_utf8_no_nul(s: &str) -> String {
    let no_nul = s.replace('\0', "");
    String::from_utf8_lossy(no_nul.as_bytes()).into_owned()
}

impl TrafficEvidenceSnapshot {
    pub fn normalize(mut self) -> Self {
        self.source_traffic_id = sanitize_utf8_no_nul(&self.source_traffic_id);
        self.url = sanitize_utf8_no_nul(&self.url);
        self.method = sanitize_utf8_no_nul(&self.method);
        self.content_type = sanitize_utf8_no_nul(&self.content_type);
        self.req_head = sanitize_utf8_no_nul(&self.req_head);
        self.resp_head = sanitize_utf8_no_nul(&self.resp_head);
        self
    }
}

pub fn traffic_snapshot_id(mut s: TrafficEvidenceSnapshot) -> String {
    s = s.normalize();
    s.id.clear();
    s.created_at = DateTime::<Utc>::UNIX_EPOCH;
    // Match Go's time.Time{} zero value in JSON if needed, or consistent canonical encoding:
    // For Go compatibility in exportverify, we use zero-time RFC3339 or canonical struct serialization.
    s.rewritten = false;
    s.rewrite_rule_ids.clear();
    #[derive(Serialize)]
    struct CanonicalSnapshot<'a> {
        id: &'a str,
        source_traffic_id: &'a str,
        captured_at: i64,
        url: &'a str,
        method: &'a str,
        status: i32,
        content_type: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        req_head: &'a str,
        #[serde(skip_serializing_if = "str::is_empty")]
        resp_head: &'a str,
        req_hash: &'a str,
        resp_hash: &'a str,
        req_len: i64,
        resp_len: i64,
        created_at: &'a str,
    }
    let c = CanonicalSnapshot {
        id: "",
        source_traffic_id: &s.source_traffic_id,
        captured_at: s.captured_at,
        url: &s.url,
        method: &s.method,
        status: s.status,
        content_type: &s.content_type,
        req_head: &s.req_head,
        resp_head: &s.resp_head,
        req_hash: &s.req_hash,
        resp_hash: &s.resp_hash,
        req_len: s.req_len,
        resp_len: s.resp_len,
        created_at: "0001-01-01T00:00:00Z",
    };
    let raw = serde_json::to_vec(&c).unwrap_or_default();
    let sum = Sha256::digest(&raw);
    hex::encode(sum)
}

#[derive(Debug, Clone)]
pub struct PreparedTrafficEvidence {
    pub traffic_ref: TrafficRef,
    pub snapshot: TrafficEvidenceSnapshot,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingTrafficBinding {
    pub id: i64,
    pub finding_id: i64,
    pub snapshot_id: String,
    pub role: String,
    pub note: String,
    pub position: i32,
    pub snapshot: TrafficEvidenceSnapshot,
}

#[derive(Debug, Clone, Default)]
pub struct FindingTraffic {
    pub bindings: Vec<FindingTrafficBinding>,
    pub version: i64,
    pub report_version: i64,
}

#[derive(Debug, Clone, Default)]
pub struct RecordFindingInput {
    pub task_id: String,
    pub exploration_id: i64,
    pub worker: String,
    pub vuln_class: String,
    pub name: String,
    pub severity: String,
    pub summary: String,
    pub asset_ids: Vec<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct RecordedFinding {
    pub finding_id: i64,
    pub node_id: i64,
    pub traffic: FindingTraffic,
}

#[derive(Debug, Clone, Default)]
pub struct DBFinding {
    pub id: i64,
    pub task_id: String,
    pub node_id: i64,
    pub report: String,
    pub traffic_bindings: Vec<FindingTrafficBinding>,
    pub traffic_count: usize,
    pub evidence_version: i64,
    pub report_evidence_version: i64,
}

#[derive(Debug, Clone)]
struct SnapshotRecord {
    snapshot: TrafficEvidenceSnapshot,
    unreferenced_at: Option<DateTime<Utc>>,
}

#[derive(Default)]
struct EvidenceDbInner {
    next_finding_id: i64,
    next_node_id: i64,
    next_binding_id: i64,
    valid_assets: HashSet<i64>,
    findings: BTreeMap<i64, DBFinding>,
    bindings: BTreeMap<i64, Vec<FindingTrafficBinding>>,
    snapshots: HashMap<String, SnapshotRecord>,
}

pub struct EvidenceDb {
    tx_lock: Mutex<()>,
    state: Mutex<EvidenceDbInner>,
}

impl EvidenceDb {
    pub fn open_in_memory() -> Self {
        Self {
            tx_lock: Mutex::new(()),
            state: Mutex::new(EvidenceDbInner {
                next_finding_id: 1,
                next_node_id: 1,
                next_binding_id: 1,
                ..Default::default()
            }),
        }
    }

    pub fn with_evidence_tx<F, R>(&self, f: F) -> Result<R, EvidenceError>
    where
        F: FnOnce(&EvidenceDbTx<'_>) -> Result<R, EvidenceError>,
    {
        let _tx_guard = self.tx_lock.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
        let tx = EvidenceDbTx { db: self };
        f(&tx)
    }

    pub fn set_finding_report_version_by_node_id(
        &self,
        node_id: i64,
        report: &str,
        expected_version: Option<i64>,
    ) -> Result<(), EvidenceError> {
        self.with_evidence_tx(|_| {
            let mut st = self.state.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
            let fid = st
                .findings
                .values()
                .find(|f| f.node_id == node_id)
                .map(|f| f.id)
                .ok_or(EvidenceError::NotFound)?;
            let f = st.findings.get_mut(&fid).ok_or(EvidenceError::NotFound)?;
            if let Some(v) = expected_version {
                if f.evidence_version != v {
                    return Err(EvidenceError::Conflict);
                }
                f.report_evidence_version = v;
            } else {
                f.report_evidence_version = -1;
            }
            f.report = report.to_string();
            Ok(())
        })
    }

    pub fn set_finding_report_by_node_id(&self, node_id: i64, report: &str) -> Result<(), EvidenceError> {
        self.set_finding_report_version_by_node_id(node_id, report, None)
    }

    pub fn edit_finding_traffic(
        &self,
        finding_id: i64,
        binding_id: i64,
        expected_version: i64,
        role: Option<&str>,
        note: Option<&str>,
        delete: bool,
    ) -> Result<(), EvidenceError> {
        self.with_evidence_tx(|_| {
            let mut st = self.state.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
            let EvidenceDbInner { findings, bindings, .. } = &mut *st;
            let f = findings.get_mut(&finding_id).ok_or(EvidenceError::NotFound)?;
            if f.evidence_version != expected_version {
                return Err(EvidenceError::Conflict);
            }
            let list = bindings.get_mut(&finding_id).ok_or(EvidenceError::NotFound)?;
            let pos = list
                .iter()
                .position(|b| b.id == binding_id)
                .ok_or(EvidenceError::NotFound)?;
            if delete {
                list.remove(pos);
            } else {
                if let Some(r) = role {
                    list[pos].role = r.to_string();
                }
                if let Some(n) = note {
                    list[pos].note = n.to_string();
                }
            }
            f.evidence_version += 1;
            f.traffic_count = list.len();
            f.traffic_bindings = list.clone();
            Ok(())
        })
    }

    pub fn get_finding(&self, finding_id: i64) -> Result<DBFinding, EvidenceError> {
        let st = self.state.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
        st.findings
            .get(&finding_id)
            .cloned()
            .ok_or(EvidenceError::NotFound)
    }

    pub fn get_finding_traffic(&self, finding_id: i64) -> Result<FindingTraffic, EvidenceError> {
        self.with_evidence_tx(|tx| tx.finding_traffic(finding_id))
    }

    pub fn delete_finding(&self, finding_id: i64) -> Result<(), EvidenceError> {
        self.with_evidence_tx(|_| {
            let mut st = self.state.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
            st.findings.remove(&finding_id).ok_or(EvidenceError::NotFound)?;
            st.bindings.remove(&finding_id);
            Ok(())
        })
    }

    pub fn count_findings_by_task(&self, task_id: &str) -> usize {
        self.state
            .lock()
            .map(|st| st.findings.values().filter(|f| f.task_id == task_id).count())
            .unwrap_or(0)
    }
}

pub struct EvidenceDbTx<'a> {
    db: &'a EvidenceDb,
}

impl<'a> EvidenceDbTx<'a> {
    pub fn lock_task_evidence(&self, _task_id: &str) -> Result<(), EvidenceError> {
        Ok(())
    }

    pub fn lock_finding_evidence(&self, finding_id: i64) -> Result<(), EvidenceError> {
        let st = self.db.state.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
        if !st.findings.contains_key(&finding_id) {
            return Err(EvidenceError::NotFound);
        }
        Ok(())
    }

    pub fn finding_report(&self, finding_id: i64) -> Result<String, EvidenceError> {
        let st = self.db.state.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
        st.findings
            .get(&finding_id)
            .map(|f| f.report.clone())
            .ok_or(EvidenceError::NotFound)
    }

    pub fn finding_traffic(&self, finding_id: i64) -> Result<FindingTraffic, EvidenceError> {
        let st = self.db.state.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
        let f = st.findings.get(&finding_id).ok_or(EvidenceError::NotFound)?;
        let bindings = st.bindings.get(&finding_id).cloned().unwrap_or_default();
        Ok(FindingTraffic {
            bindings,
            version: f.evidence_version,
            report_version: f.report_evidence_version,
        })
    }

    pub fn record_finding(
        &self,
        input: &RecordFindingInput,
        prepared: &[PreparedTrafficEvidence],
    ) -> Result<RecordedFinding, EvidenceError> {
        let mut st = self.db.state.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
        for aid in &input.asset_ids {
            if !st.valid_assets.contains(aid) {
                return Err(EvidenceError::Message(format!("invalid asset_id {aid}")));
            }
        }
        let finding_id = st.next_finding_id;
        st.next_finding_id += 1;
        let node_id = st.next_node_id;
        st.next_node_id += 1;

        st.findings.insert(
            finding_id,
            DBFinding {
                id: finding_id,
                task_id: input.task_id.clone(),
                node_id,
                report: String::new(),
                traffic_bindings: Vec::new(),
                traffic_count: 0,
                evidence_version: 0,
                report_evidence_version: 0,
            },
        );
        st.bindings.insert(finding_id, Vec::new());
        drop(st);

        if !prepared.is_empty() {
            self.add_finding_traffic(finding_id, prepared)?;
        }
        let traffic = self.finding_traffic(finding_id)?;
        Ok(RecordedFinding {
            finding_id,
            node_id,
            traffic,
        })
    }

    pub fn add_finding_traffic(
        &self,
        finding_id: i64,
        prepared: &[PreparedTrafficEvidence],
    ) -> Result<(), EvidenceError> {
        let mut st = self.db.state.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
        if !st.findings.contains_key(&finding_id) {
            return Err(EvidenceError::NotFound);
        }
        let existing_sources: HashSet<String> = st
            .bindings
            .get(&finding_id)
            .map(|list| {
                list.iter()
                    .map(|b| b.snapshot.source_traffic_id.clone())
                    .collect()
            })
            .unwrap_or_default();

        let mut added = 0usize;
        let mut new_bindings = Vec::new();
        for p in prepared {
            if existing_sources.contains(&p.snapshot.source_traffic_id) {
                continue;
            }
            st.snapshots
                .entry(p.snapshot.id.clone())
                .and_modify(|rec| rec.unreferenced_at = None)
                .or_insert_with(|| SnapshotRecord {
                    snapshot: p.snapshot.clone(),
                    unreferenced_at: None,
                });
            let bid = st.next_binding_id;
            st.next_binding_id += 1;
            let pos = (existing_sources.len() + added) as i32;
            added += 1;
            new_bindings.push(FindingTrafficBinding {
                id: bid,
                finding_id,
                snapshot_id: p.snapshot.id.clone(),
                role: p.traffic_ref.role.clone(),
                note: p.traffic_ref.note.clone(),
                position: pos,
                snapshot: p.snapshot.clone(),
            });
        }

        if let Some(list) = st.bindings.get_mut(&finding_id) {
            list.extend(new_bindings);
            let len = list.len();
            let cloned = list.clone();
            if let Some(f) = st.findings.get_mut(&finding_id) {
                if added > 0 || f.evidence_version == 0 {
                    f.evidence_version += 1;
                }
                f.traffic_count = len;
                f.traffic_bindings = cloned;
            }
        }
        Ok(())
    }

    pub fn collect_gc(&self, now: DateTime<Utc>) -> Result<HashSet<String>, EvidenceError> {
        let mut st = self.db.state.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
        let referenced_snapshots: HashSet<String> = st
            .bindings
            .values()
            .flat_map(|list| list.iter().map(|b| b.snapshot_id.clone()))
            .collect();

        for (id, rec) in st.snapshots.iter_mut() {
            if !referenced_snapshots.contains(id) && rec.unreferenced_at.is_none() {
                rec.unreferenced_at = Some(now);
            }
        }

        let cutoff = now - Duration::hours(24);
        st.snapshots.retain(|id, rec| {
            if referenced_snapshots.contains(id) {
                return true;
            }
            match rec.unreferenced_at {
                Some(ts) => ts >= cutoff,
                None => true,
            }
        });

        let mut active_hashes = HashSet::new();
        for rec in st.snapshots.values() {
            active_hashes.insert(rec.snapshot.req_hash.clone());
            active_hashes.insert(rec.snapshot.resp_hash.clone());
        }
        Ok(active_hashes)
    }
}

pub struct TrafficExchange {
    pub id: String,
    pub ts: i64,
    pub host: String,
    pub url: String,
    pub method: String,
    pub status: i32,
    pub content_type: String,
    pub req_head: String,
    pub resp_head: String,
    pub req_body: Vec<u8>,
    pub resp_body: Vec<u8>,
    pub req_len: i64,
    pub resp_len: i64,
    pub req_hash: String,
    pub resp_hash: String,
    pub rewritten: bool,
    pub rewrite_rule_ids: Vec<i64>,
}

pub struct TrafficEvidenceExchange<'a> {
    pub id: &'a str,
    pub ts: i64,
    pub url: &'a str,
    pub method: &'a str,
    pub status: i32,
    pub content_type: &'a str,
    pub req_head: &'a str,
    pub resp_head: &'a str,
    pub request: Box<dyn Read + 'a>,
    pub response: Box<dyn Read + 'a>,
    pub req_len: i64,
    pub resp_len: i64,
    pub req_hash: &'a str,
    pub resp_hash: &'a str,
}

#[derive(Default)]
struct TrafficInner {
    exchanges: HashMap<String, TrafficExchange>,
    broken_rewrites: bool,
}

pub struct Traffic {
    inner: Mutex<TrafficInner>,
}

impl Traffic {
    pub fn open_in_memory() -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(TrafficInner::default()),
        })
    }

    pub fn seed_exchange(&self, ex: TrafficExchange) {
        if let Ok(mut g) = self.inner.lock() {
            g.exchanges.insert(ex.id.clone(), ex);
        }
    }

    pub fn break_rewrites(&self) {
        if let Ok(mut g) = self.inner.lock() {
            g.broken_rewrites = true;
        }
    }

    pub fn delete_host(&self, host: &str) -> Result<usize, EvidenceError> {
        let mut g = self.inner.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
        let before = g.exchanges.len();
        g.exchanges.retain(|_, ex| ex.host != host);
        Ok(before - g.exchanges.len())
    }

    pub fn exchange_exists(&self, id: &str) -> Result<bool, EvidenceError> {
        let g = self.inner.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
        Ok(g.exchanges.contains_key(id))
    }

    pub fn read_evidence<F>(&self, ids: &[String], mut cb: F) -> Result<(), EvidenceError>
    where
        F: FnMut(TrafficEvidenceExchange<'_>) -> Result<(), EvidenceError>,
    {
        let g = self.inner.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
        for id in ids {
            let ex = g
                .exchanges
                .get(id)
                .ok_or_else(|| EvidenceError::Message(format!("traffic exchange {id} not found")))?;
            let ev = TrafficEvidenceExchange {
                id: &ex.id,
                ts: ex.ts,
                url: &ex.url,
                method: &ex.method,
                status: ex.status,
                content_type: &ex.content_type,
                req_head: &ex.req_head,
                resp_head: &ex.resp_head,
                request: Box::new(std::io::Cursor::new(&ex.req_body)),
                response: Box::new(std::io::Cursor::new(&ex.resp_body)),
                req_len: ex.req_len,
                resp_len: ex.resp_len,
                req_hash: &ex.req_hash,
                resp_hash: &ex.resp_hash,
            };
            cb(ev)?;
        }
        Ok(())
    }

    pub fn rewrite_info(&self, id: &str) -> Result<(bool, Vec<i64>), EvidenceError> {
        let g = self.inner.lock().map_err(|e| EvidenceError::Message(e.to_string()))?;
        if g.broken_rewrites {
            return Err(EvidenceError::Message("exchange_rewrites table missing".to_string()));
        }
        let ex = g
            .exchanges
            .get(id)
            .ok_or_else(|| EvidenceError::Message(format!("traffic exchange {id} not found")))?;
        Ok((ex.rewritten, ex.rewrite_rule_ids.clone()))
    }
}
