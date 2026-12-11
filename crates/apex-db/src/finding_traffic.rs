use std::collections::HashSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlx::{PgConnection, Postgres, Row, Transaction};
use url::Url;

use crate::constants::{KIND_FINDING, REL_YIELDS};
use crate::db::{DB, utf8_clean};
use crate::error::{DbError, Result};
use crate::notification::record_notification_event_tx;
use crate::notify_types::{EVENT_FINDING_CREATED, Snapshot};
use crate::secrets::{COL_EV_REQ_HEAD, COL_EV_RESP_HEAD, open_secret, seal_secret};
use crate::task_archives::ARCHIVE_FAILED;

pub const FINDING_EVIDENCE_LOCK_KEY: i64 = 7_337_741_004;

pub async fn with_evidence_tx<F, Fut, T>(db: &DB, f: F) -> Result<T>
where
    F: FnOnce(Transaction<'static, Postgres>) -> Fut,
    Fut: std::future::Future<Output = Result<(T, Transaction<'static, Postgres>)>>,
{
    let mut tx = db.pool.begin().await?;
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(FINDING_EVIDENCE_LOCK_KEY)
        .execute(&mut *tx)
        .await?;
    let (res, tx) = f(tx).await?;
    tx.commit().await?;
    Ok(res)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrafficRef {
    pub traffic_id: String,
    #[serde(default)]
    pub role: String,
    #[serde(default)]
    pub note: String,
}

pub fn valid_traffic_role(role: &str) -> bool {
    matches!(role, "baseline" | "proof" | "verification" | "supporting")
}

pub fn normalize_traffic_refs(refs: &[TrafficRef]) -> Result<Vec<TrafficRef>> {
    let mut out = Vec::with_capacity(refs.len());
    let mut seen = HashSet::new();
    for r in refs {
        let mut ref_item = r.clone();
        ref_item.traffic_id = ref_item.traffic_id.trim().to_string();
        if ref_item.traffic_id.is_empty() {
            return Err(DbError::InvalidArgument(
                "traffic_id must not be empty".to_string(),
            ));
        }
        if ref_item.role.is_empty() {
            ref_item.role = "supporting".to_string();
        }
        if !valid_traffic_role(&ref_item.role) {
            return Err(DbError::InvalidArgument(format!(
                "invalid traffic role {:?}",
                ref_item.role
            )));
        }
        if seen.insert(ref_item.traffic_id.clone()) {
            out.push(ref_item);
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rewritten: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rewrite_rule_ids: Vec<i64>,
    pub created_at: DateTime<Utc>,
}

impl TrafficEvidenceSnapshot {
    pub fn normalize(&self) -> Self {
        let mut s = self.clone();
        s.source_traffic_id = utf8_clean(&s.source_traffic_id);
        s.url = utf8_clean(&s.url);
        s.method = utf8_clean(&s.method);
        s.content_type = utf8_clean(&s.content_type);
        s.req_head = utf8_clean(&s.req_head);
        s.resp_head = utf8_clean(&s.resp_head);
        s
    }

    pub fn open_heads(&mut self) -> Result<()> {
        self.req_head = open_secret(&COL_EV_REQ_HEAD, &self.req_head)?;
        self.resp_head = open_secret(&COL_EV_RESP_HEAD, &self.resp_head)?;
        Ok(())
    }
}

/// Snapshot identity: SHA-256 of the snapshot's canonical JSON with `id`,
/// provenance (`rewritten`, `rewrite_rule_ids`) and `created_at` neutralised.
/// Byte-compatible with Go's `db.TrafficSnapshotID`: field order of the Go
/// struct, `created_at` as Go's zero `time.Time`, and `encoding/json`'s HTML
/// escaping (`<`, `>`, `&`, U+2028, U+2029), so ids written by ARTEX still
/// verify (archive restore compares them).
pub fn traffic_snapshot_id(snapshot: &TrafficEvidenceSnapshot) -> String {
    #[derive(Serialize)]
    struct Canonical<'a> {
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
    let s = snapshot.normalize();
    let canonical = Canonical {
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
    let raw = serde_json::to_string(&canonical).unwrap_or_default();
    // Structural JSON never contains these characters, so a global replace only
    // touches string contents.
    let raw = raw
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029");
    hex::encode(Sha256::digest(raw.as_bytes()))
}

/// Go's `json:",string"` on an int64: written as a JSON string (JS clients lose
/// precision above 2^53), read from either a string or a number.
mod i64_string {
    use serde::{Deserialize, Deserializer, Serializer, de};

    pub fn serialize<S: Serializer>(v: &i64, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(v)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<i64, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Either {
            Num(i64),
            Str(String),
        }
        match Either::deserialize(d)? {
            Either::Num(n) => Ok(n),
            Either::Str(s) => s.trim().parse().map_err(de::Error::custom),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingTrafficBinding {
    #[serde(with = "i64_string")]
    pub id: i64,
    #[serde(with = "i64_string")]
    pub finding_id: i64,
    pub snapshot_id: String,
    pub role: String,
    pub note: String,
    pub position: i32,
    pub created_at: DateTime<Utc>,
    pub snapshot: TrafficEvidenceSnapshot,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingTraffic {
    #[serde(with = "i64_string")]
    pub finding_id: i64,
    pub version: i64,
    pub report_version: i64,
    pub bindings: Vec<FindingTrafficBinding>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PreparedTrafficEvidence {
    pub r#ref: TrafficRef,
    pub snapshot: TrafficEvidenceSnapshot,
}

pub fn sorted_unique_i64(ids: &[i64]) -> Vec<i64> {
    if ids.is_empty() {
        return Vec::new();
    }
    let mut out = ids.to_vec();
    out.sort_unstable();
    out.dedup();
    out
}

pub fn format_bigint_array(ids: &[i64]) -> String {
    let uniq = sorted_unique_i64(ids);
    if uniq.is_empty() {
        return "{}".to_string();
    }
    let parts: Vec<String> = uniq.iter().map(|id| id.to_string()).collect();
    format!("{{{}}}", parts.join(","))
}

pub async fn lock_task_evidence_tx(conn: &mut PgConnection, task_id: i64) -> Result<()> {
    if task_id == 0 {
        return Ok(());
    }
    let deleted: Option<DateTime<Utc>> =
        sqlx::query_scalar("SELECT deleted_at FROM tasks WHERE id=$1 FOR UPDATE")
            .bind(task_id)
            .fetch_one(&mut *conn)
            .await?;
    if deleted.is_some() {
        return Err(DbError::TaskArchiveState);
    }
    let state: Option<String> =
        sqlx::query_scalar("SELECT state FROM task_archives WHERE task_id=$1")
            .bind(task_id)
            .fetch_optional(&mut *conn)
            .await?;
    if let Some(st) = state
        && st != ARCHIVE_FAILED
    {
        return Err(DbError::TaskArchiveState);
    }
    Ok(())
}

pub async fn lock_finding_evidence_tx(
    conn: &mut PgConnection,
    finding_id: i64,
    version: Option<i64>,
) -> Result<()> {
    let task_id_opt: Option<Option<i64>> =
        sqlx::query_scalar("SELECT task_id FROM findings WHERE id=$1")
            .bind(finding_id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some(task_id) = task_id_opt else {
        return Err(DbError::FindingNotFound);
    };
    lock_task_evidence_tx(conn, task_id.unwrap_or(0)).await?;
    let current: Option<i64> =
        sqlx::query_scalar("SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE")
            .bind(finding_id)
            .fetch_optional(&mut *conn)
            .await?;
    let Some(current) = current else {
        return Err(DbError::FindingNotFound);
    };
    if let Some(v) = version
        && v != current
    {
        return Err(DbError::EvidenceConflict);
    }
    Ok(())
}

pub async fn insert_evidence_snapshot_tx(
    conn: &mut PgConnection,
    snapshot: &TrafficEvidenceSnapshot,
) -> Result<()> {
    if snapshot.id != traffic_snapshot_id(snapshot) {
        return Err(DbError::InvalidArgument(
            "evidence snapshot metadata hash mismatch".to_string(),
        ));
    }
    let id = snapshot.id.clone();
    let mut s = snapshot.normalize();
    s.id = id;
    if s.created_at.timestamp() == 0 && s.created_at.timestamp_subsec_nanos() == 0 {
        s.created_at = Utc::now();
    }
    let req_head = seal_secret(&COL_EV_REQ_HEAD, &s.req_head)?;
    let resp_head = seal_secret(&COL_EV_RESP_HEAD, &s.resp_head)?;
    let rule_ids = format_bigint_array(&s.rewrite_rule_ids);

    sqlx::query(
        "INSERT INTO traffic_evidence_snapshots
(id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,req_hash,resp_hash,req_len,resp_len,created_at,rewritten,rewrite_rule_ids)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16::bigint[]) ON CONFLICT(id) DO NOTHING",
    )
    .bind(&s.id)
    .bind(&s.source_traffic_id)
    .bind(s.captured_at)
    .bind(&s.url)
    .bind(&s.method)
    .bind(s.status)
    .bind(&s.content_type)
    .bind(&req_head)
    .bind(&resp_head)
    .bind(&s.req_hash)
    .bind(&s.resp_hash)
    .bind(s.req_len)
    .bind(s.resp_len)
    .bind(s.created_at)
    .bind(s.rewritten)
    .bind(&rule_ids)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

pub async fn bump_evidence_version_tx(conn: &mut PgConnection, finding_id: i64) -> Result<()> {
    sqlx::query("UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1")
        .bind(finding_id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

pub async fn add_finding_traffic_tx(
    conn: &mut PgConnection,
    finding_id: i64,
    prepared: &[PreparedTrafficEvidence],
) -> Result<()> {
    let mut position: i32 = sqlx::query_scalar(
        "SELECT COALESCE(MAX(position)+1,0) FROM finding_traffic_bindings WHERE finding_id=$1",
    )
    .bind(finding_id)
    .fetch_one(&mut *conn)
    .await?;

    let mut changed = false;
    for item in prepared {
        insert_evidence_snapshot_tx(conn, &item.snapshot).await?;
        sqlx::query("UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=$1")
            .bind(&item.snapshot.id)
            .execute(&mut *conn)
            .await?;
        let res = sqlx::query(
            "INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position)
VALUES($1,$2,$3,$4,$5) ON CONFLICT(finding_id,snapshot_id) DO NOTHING",
        )
        .bind(finding_id)
        .bind(&item.snapshot.id)
        .bind(&item.r#ref.role)
        .bind(&item.r#ref.note)
        .bind(position)
        .execute(&mut *conn)
        .await?;
        if res.rows_affected() > 0 {
            changed = true;
            position += 1;
        }
    }
    if changed {
        bump_evidence_version_tx(conn, finding_id).await?;
    }
    Ok(())
}

pub async fn finding_traffic_tx(
    conn: &mut PgConnection,
    finding_id: i64,
) -> Result<FindingTraffic> {
    let row = sqlx::query(
        "SELECT evidence_version,report_evidence_version FROM findings WHERE id=$1",
    )
    .bind(finding_id)
    .fetch_optional(&mut *conn)
    .await?;
    let Some(row) = row else {
        return Err(DbError::FindingNotFound);
    };
    let mut out = FindingTraffic {
        finding_id,
        version: row.try_get(0)?,
        report_version: row.try_get(1)?,
        bindings: Vec::new(),
    };

    let rows = sqlx::query(
        "SELECT b.id,b.finding_id,b.snapshot_id,b.role,b.note,b.position,b.created_at,to_jsonb(s)
FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 ORDER BY b.position,b.id",
    )
    .bind(finding_id)
    .fetch_all(&mut *conn)
    .await?;

    for r in rows {
        let raw_snap: serde_json::Value = r.try_get(7)?;
        let mut snap: TrafficEvidenceSnapshot = serde_json::from_value(raw_snap)?;
        snap.open_heads()?;
        out.bindings.push(FindingTrafficBinding {
            id: r.try_get(0)?,
            finding_id: r.try_get(1)?,
            snapshot_id: r.try_get(2)?,
            role: r.try_get(3)?,
            note: r.try_get(4)?,
            position: r.try_get(5)?,
            created_at: r.try_get(6)?,
            snapshot: snap,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone, Default)]
pub struct RecordFindingInput {
    pub task_id: i64,
    pub exploration_id: i64,
    pub intent_id: i64,
    pub vuln_class: String,
    pub name: String,
    pub severity: String,
    pub summary: String,
    pub evidence: String,
    pub worker: String,
    pub counterevidence: String,
    pub confidence_rationale: String,
    pub asset_ids: Vec<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RecordedFinding {
    pub finding_id: i64,
    pub node_id: i64,
    pub traffic: Option<FindingTraffic>,
}

pub async fn record_finding_tx(
    conn: &mut PgConnection,
    mut input: RecordFindingInput,
    prepared: &[PreparedTrafficEvidence],
) -> Result<RecordedFinding> {
    lock_task_evidence_tx(conn, input.task_id).await?;
    if input.task_id > 0 {
        let exp_id: i64 =
            sqlx::query_scalar("SELECT exploration_id FROM tasks WHERE id=$1")
                .bind(input.task_id)
                .fetch_one(&mut *conn)
                .await?;
        if exp_id != input.exploration_id {
            return Err(DbError::InvalidArgument(
                "the finding's task does not match the exploration record".to_string(),
            ));
        }
    }
    if input.intent_id > 0 {
        let ok: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent')",
        )
        .bind(input.intent_id)
        .bind(input.exploration_id)
        .fetch_one(&mut *conn)
        .await?;
        if !ok {
            return Err(DbError::InvalidArgument(
                "intent_id must be an intent of this task (intents of associated tasks are read-only)"
                    .to_string(),
            ));
        }
    }
    input.severity = input.severity.trim().to_ascii_lowercase();
    let payload = serde_json::json!({
        "vulnclass": input.vuln_class,
        "name": input.name,
        "severity": input.severity,
        "summary": input.summary,
        "evidence": {
            "by": input.worker,
            "poc": input.evidence,
        }
    });
    let node_id: i64 = sqlx::query_scalar(
        "INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES($1,'finding',$2::jsonb,9,'confirmed',$3) RETURNING id",
    )
    .bind(input.exploration_id)
    .bind(payload.to_string())
    .bind(&input.worker)
    .fetch_one(&mut *conn)
    .await?;

    for asset in &input.asset_ids {
        sqlx::query(
            "INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING",
        )
        .bind(node_id)
        .bind(*asset)
        .execute(&mut *conn)
        .await?;
    }
    if input.intent_id > 0 {
        sqlx::query(
            "INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES($1,$2,$3,$4)",
        )
        .bind(input.exploration_id)
        .bind(input.intent_id)
        .bind(REL_YIELDS)
        .bind(node_id)
        .execute(&mut *conn)
        .await?;
    }

    let assets_json = serde_json::to_string(&input.asset_ids)?;
    let finding_id: i64 = sqlx::query_scalar(
        "INSERT INTO findings(task_id,node_id,vulnclass,name,severity,summary,evidence,worker,asset_ids,counterevidence,confidence_rationale)
VALUES(NULLIF($1,0),$2,$3,$4,$5,$6,$7,$8,$9::jsonb,$10,$11) RETURNING id",
    )
    .bind(input.task_id)
    .bind(node_id)
    .bind(&input.vuln_class)
    .bind(&input.name)
    .bind(&input.severity)
    .bind(&input.summary)
    .bind(&input.evidence)
    .bind(&input.worker)
    .bind(&assets_json)
    .bind(&input.counterevidence)
    .bind(&input.confidence_rationale)
    .fetch_one(&mut *conn)
    .await?;

    let _ = record_notification_event_tx(
        conn,
        EVENT_FINDING_CREATED,
        finding_id,
        &Snapshot {
            kind: EVENT_FINDING_CREATED.to_string(),
            finding_id,
            task_id: input.task_id,
            vulnclass: input.vuln_class.clone(),
            name: input.name.clone(),
            severity: input.severity.clone(),
            summary: input.summary.clone(),
            asset_ids: input.asset_ids.clone(),
            ..Default::default()
        },
    )
    .await;

    add_finding_traffic_tx(conn, finding_id, prepared).await?;
    let traffic = finding_traffic_tx(conn, finding_id).await?;
    Ok(RecordedFinding {
        finding_id,
        node_id,
        traffic: Some(traffic),
    })
}

#[derive(Debug, Clone, Default)]
pub struct FindingProofCheck {
    pub proven: bool,
    pub finding_id: i64,
    pub matched_traffic_ids: Vec<String>,
    pub reason: String,
}

impl DB {
    pub async fn get_finding_traffic(&self, finding_id: i64) -> Result<FindingTraffic> {
        with_evidence_tx(self, |mut tx| async move {
            let res = finding_traffic_tx(&mut tx, finding_id).await?;
            Ok((res, tx))
        })
        .await
    }

    pub async fn edit_finding_traffic(
        &self,
        finding_id: i64,
        binding_id: i64,
        version: i64,
        role: Option<&str>,
        note: Option<&str>,
        remove: bool,
        order: Option<&[i64]>,
    ) -> Result<()> {
        if let Some(r) = role
            && !valid_traffic_role(r)
        {
            return Err(DbError::InvalidArgument("invalid traffic role".to_string()));
        }
        let role_owned = role.map(ToOwned::to_owned);
        let note_owned = note.map(ToOwned::to_owned);
        let order_owned = order.map(|o| o.to_vec());

        with_evidence_tx(self, |mut tx| async move {
            lock_finding_evidence_tx(&mut tx, finding_id, Some(version)).await?;
            if let Some(ord) = order_owned {
                let current = finding_traffic_tx(&mut tx, finding_id).await?;
                if ord.len() != current.bindings.len() {
                    return Err(DbError::EvidenceConflict);
                }
                let mut ids: HashSet<i64> = current.bindings.iter().map(|b| b.id).collect();
                for (pos, id) in ord.into_iter().enumerate() {
                    if !ids.remove(&id) {
                        return Err(DbError::EvidenceConflict);
                    }
                    sqlx::query(
                        "UPDATE finding_traffic_bindings SET position=$1 WHERE finding_id=$2 AND id=$3",
                    )
                    .bind(pos as i32)
                    .bind(finding_id)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                }
            } else {
                let res = if remove {
                    sqlx::query(
                        "DELETE FROM finding_traffic_bindings WHERE finding_id=$1 AND id=$2",
                    )
                    .bind(finding_id)
                    .bind(binding_id)
                    .execute(&mut *tx)
                    .await?
                } else {
                    sqlx::query(
                        "UPDATE finding_traffic_bindings SET role=COALESCE($3,role),note=COALESCE($4,note) WHERE finding_id=$1 AND id=$2",
                    )
                    .bind(finding_id)
                    .bind(binding_id)
                    .bind(role_owned.as_deref())
                    .bind(note_owned.as_deref())
                    .execute(&mut *tx)
                    .await?
                };
                if res.rows_affected() == 0 {
                    return Err(DbError::EvidenceNotFound);
                }
            }
            bump_evidence_version_tx(&mut tx, finding_id).await?;
            Ok(((), tx))
        })
        .await
    }

    pub async fn finding_id_by_node_id(&self, node_id: i64) -> Result<i64> {
        let id: Option<i64> = sqlx::query_scalar("SELECT id FROM findings WHERE node_id=$1")
            .bind(node_id)
            .fetch_optional(&self.pool)
            .await?;
        id.ok_or(DbError::FindingNotFound)
    }

    pub async fn set_finding_report_version_by_node_id(
        &self,
        node_id: i64,
        report: &str,
        version: Option<i64>,
    ) -> Result<u64> {
        let report_owned = report.to_string();
        with_evidence_tx(self, |mut tx| async move {
            let id: Option<i64> =
                sqlx::query_scalar("SELECT id FROM findings WHERE node_id=$1")
                    .bind(node_id)
                    .fetch_optional(&mut *tx)
                    .await?;
            let Some(id) = id else {
                return Ok((0, tx));
            };
            lock_finding_evidence_tx(&mut tx, id, version).await?;
            let res = sqlx::query(
                "UPDATE findings SET report=$2,report_evidence_version=COALESCE($3::bigint,CASE WHEN evidence_version=0 THEN 0 ELSE -1 END) WHERE id=$1",
            )
            .bind(id)
            .bind(&report_owned)
            .bind(version)
            .execute(&mut *tx)
            .await?;
            Ok((res.rows_affected(), tx))
        })
        .await
    }

    pub async fn verify_finding_proof_for_node<F, Fut>(
        &self,
        node_id: i64,
        exchange_exists: F,
    ) -> Result<FindingProofCheck>
    where
        F: Fn(&str) -> Fut,
        Fut: std::future::Future<Output = Result<bool>>,
    {
        let row = sqlx::query(
            "SELECT id, COALESCE(asset_ids,'[]'::jsonb) FROM findings WHERE node_id=$1",
        )
        .bind(node_id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(FindingProofCheck {
                proven: false,
                finding_id: 0,
                matched_traffic_ids: Vec::new(),
                reason: "no finding record or bound traffic evidence exists for this node"
                    .to_string(),
            });
        };
        let finding_id: i64 = row.try_get(0)?;
        let asset_raw: serde_json::Value = row.try_get(1)?;
        let asset_ids: Vec<i64> = serde_json::from_value(asset_raw).unwrap_or_default();

        let snaps = sqlx::query(
            "SELECT COALESCE(s.source_traffic_id,''), COALESCE(s.url,'')
FROM finding_traffic_bindings b
JOIN traffic_evidence_snapshots s ON s.id = b.snapshot_id
WHERE b.finding_id = $1
ORDER BY b.position, b.id",
        )
        .bind(finding_id)
        .fetch_all(&self.pool)
        .await?;

        if snaps.is_empty() {
            return Ok(FindingProofCheck {
                proven: false,
                finding_id,
                matched_traffic_ids: Vec::new(),
                reason: "finding has no bound traffic_ref".to_string(),
            });
        }
        if asset_ids.is_empty() {
            return Ok(FindingProofCheck {
                proven: false,
                finding_id,
                matched_traffic_ids: Vec::new(),
                reason: "finding has no linked asset (asset_ids is empty), so its bound traffic cannot be matched to a target".to_string(),
            });
        }

        let mut asset_hosts = Vec::new();
        let mut asset_root_domains = Vec::new();
        let assets = self.assets().get_by_ids(&asset_ids).await?;
        for a in assets {
            let mut add_host = |h: &str| {
                let norm = h.trim().trim_end_matches('.').to_ascii_lowercase();
                if !norm.is_empty() {
                    asset_hosts.push(norm);
                }
            };
            if a.r#type == "root_domain" && !a.domain.trim().is_empty() {
                asset_root_domains.push(a.domain.trim().trim_end_matches('.').to_ascii_lowercase());
            }
            add_host(&a.domain);
            add_host(&a.ip);
            for bd in &a.bound_domains {
                add_host(bd);
            }
            if !a.url.is_empty()
                && let Ok(u) = Url::parse(&a.url)
                && let Some(h) = u.host_str()
            {
                add_host(h);
            }
        }
        if asset_hosts.is_empty() && asset_root_domains.is_empty() {
            return Ok(FindingProofCheck {
                proven: false,
                finding_id,
                matched_traffic_ids: Vec::new(),
                reason: "finding's linked assets have no host to match its bound traffic against"
                    .to_string(),
            });
        }

        let host_matches_finding = |snap_host: &str| -> bool {
            if asset_hosts.iter().any(|h| h == snap_host) {
                return true;
            }
            asset_root_domains
                .iter()
                .any(|rd| snap_host == rd || snap_host.ends_with(&format!(".{rd}")))
        };

        let mut matched = Vec::new();
        let mut missing_in_capture = false;
        let mut host_mismatch = false;

        for r in snaps {
            let tid: String = r.try_get(0)?;
            let raw_url: String = r.try_get(1)?;
            let tid = tid.trim().to_string();
            if tid.is_empty() {
                missing_in_capture = true;
                continue;
            }
            if !exchange_exists(&tid).await? {
                missing_in_capture = true;
                continue;
            }
            let Ok(u) = Url::parse(raw_url.trim()) else {
                host_mismatch = true;
                continue;
            };
            let snap_host = u
                .host_str()
                .unwrap_or("")
                .trim()
                .trim_end_matches('.')
                .to_ascii_lowercase();
            if snap_host.is_empty() || !host_matches_finding(&snap_host) {
                host_mismatch = true;
                continue;
            }
            matched.push(tid);
        }

        if !matched.is_empty() {
            return Ok(FindingProofCheck {
                proven: true,
                finding_id,
                matched_traffic_ids: matched,
                reason: String::new(),
            });
        }
        let reason = if host_mismatch && !missing_in_capture {
            "bound traffic host does not match any asset of the finding"
        } else if missing_in_capture {
            "bound traffic_ref does not exist in this task's capture"
        } else {
            "finding has no verified bound traffic_ref"
        };
        Ok(FindingProofCheck {
            proven: false,
            finding_id,
            matched_traffic_ids: Vec::new(),
            reason: reason.to_string(),
        })
    }
}

pub fn check_kind_finding(kind: &str) -> bool {
    kind == KIND_FINDING
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_traffic_role_and_normalize_refs() {
        assert!(valid_traffic_role("baseline"));
        assert!(valid_traffic_role("proof"));
        assert!(valid_traffic_role("verification"));
        assert!(valid_traffic_role("supporting"));
        assert!(!valid_traffic_role("other"));

        let refs = vec![
            TrafficRef {
                traffic_id: " t1 ".to_string(),
                role: "".to_string(),
                note: "first".to_string(),
            },
            TrafficRef {
                traffic_id: "t1".to_string(),
                role: "proof".to_string(),
                note: "dup".to_string(),
            },
            TrafficRef {
                traffic_id: "t2".to_string(),
                role: "proof".to_string(),
                note: "".to_string(),
            },
        ];
        let norm = normalize_traffic_refs(&refs).unwrap();
        assert_eq!(norm.len(), 2);
        assert_eq!(norm[0].traffic_id, "t1");
        assert_eq!(norm[0].role, "supporting");
        assert_eq!(norm[1].role, "proof");

        assert!(normalize_traffic_refs(&[TrafficRef {
            traffic_id: "   ".to_string(),
            role: "proof".to_string(),
            note: "".to_string(),
        }]).is_err());
    }

    #[test]
    fn test_traffic_snapshot_id_deterministic() {
        let mut a = TrafficEvidenceSnapshot {
            id: "old-id".to_string(),
            source_traffic_id: "tr-1".to_string(),
            url: "https://example.com/a".to_string(),
            method: "GET".to_string(),
            status: 200,
            rewritten: true,
            rewrite_rule_ids: vec![1, 2],
            created_at: Utc::now(),
            ..Default::default()
        };
        let mut b = a.clone();
        b.id = "different-id".to_string();
        b.rewritten = false;
        b.rewrite_rule_ids.clear();
        b.created_at = DateTime::<Utc>::from_timestamp(100, 0).unwrap();
        assert_eq!(traffic_snapshot_id(&a), traffic_snapshot_id(&b));
        a.status = 403;
        assert_ne!(traffic_snapshot_id(&a), traffic_snapshot_id(&b));
    }

    #[test]
    fn test_traffic_snapshot_id_matches_go_encoding() {
        // Go: json.Marshal escapes <, >, & and U+2028/9 and encodes the zero time as year 1.
        let s = TrafficEvidenceSnapshot {
            source_traffic_id: "t".to_string(),
            url: "http://a/?x=<b>&y=\u{2028}".to_string(),
            method: "GET".to_string(),
            req_hash: "h1".to_string(),
            resp_hash: "h2".to_string(),
            ..Default::default()
        };
        let want = concat!(
            r#"{"id":"","source_traffic_id":"t","captured_at":0,"url":"http://a/?x=\u003cb\u003e\u0026y=\u2028","#,
            r#""method":"GET","status":0,"content_type":"","req_hash":"h1","resp_hash":"h2","req_len":0,"resp_len":0,"#,
            r#""created_at":"0001-01-01T00:00:00Z"}"#
        );
        assert_eq!(traffic_snapshot_id(&s), hex::encode(Sha256::digest(want.as_bytes())));
    }

    #[test]
    fn test_sorted_unique_i64_and_format_bigint_array() {
        assert_eq!(sorted_unique_i64(&[5, 0, 3, 5, -1, 3]), vec![-1, 0, 3, 5]);
        assert_eq!(format_bigint_array(&[3, 5]), "{3,5}");
        assert_eq!(format_bigint_array(&[]), "{}");
    }
}
