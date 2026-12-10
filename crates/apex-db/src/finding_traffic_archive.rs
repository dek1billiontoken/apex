use std::collections::HashSet;

use serde_json::Value;
use sqlx::PgConnection;

use crate::error::{DbError, Result};
use crate::finding_traffic::{
    TrafficEvidenceSnapshot, insert_evidence_snapshot_tx, valid_traffic_role,
};
use crate::task_archives::{TaskArchiveSnapshot, json_i64, raw_row_count};

pub fn archive_evidence_snapshots(
    snapshot: &TaskArchiveSnapshot,
) -> Result<Vec<TrafficEvidenceSnapshot>> {
    let raw = snapshot.tables.get("traffic_evidence_snapshots");
    if raw_row_count(raw) == 0 {
        return Ok(Vec::new());
    }
    if snapshot.format_version < 3 {
        return Err(DbError::TaskArchiveFormatMismatch);
    }
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    let mut out: Vec<TrafficEvidenceSnapshot> = serde_json::from_value(val.clone())?;
    for item in &mut out {
        item.open_heads()?;
    }
    Ok(out)
}

pub async fn restore_finding_traffic_tx(
    conn: &mut PgConnection,
    snapshot: &TaskArchiveSnapshot,
) -> Result<()> {
    let snapshots = archive_evidence_snapshots(snapshot)?;
    let mut allowed = HashSet::new();
    for s in &snapshots {
        if !allowed.insert(s.id.clone()) {
            return Err(DbError::InvalidArgument(
                "duplicate archived evidence snapshot".to_string(),
            ));
        }
        insert_evidence_snapshot_tx(conn, s).await?;
    }

    let rows: Vec<serde_json::Map<String, Value>> = snapshot
        .tables
        .get("finding_traffic_bindings")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_object().cloned())
                .collect()
        })
        .unwrap_or_default();

    if !rows.is_empty() && snapshot.format_version < 3 {
        return Err(DbError::TaskArchiveFormatMismatch);
    }

    for row in &rows {
        let Some(fid) = row.get("finding_id").and_then(json_i64) else {
            return Err(DbError::InvalidArgument(
                "invalid archived evidence finding id".to_string(),
            ));
        };
        let sid = row
            .get("snapshot_id")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let role = row.get("role").and_then(|v| v.as_str()).unwrap_or("");
        if !allowed.contains(sid) || !valid_traffic_role(role) {
            return Err(DbError::InvalidArgument(
                "invalid archived evidence binding".to_string(),
            ));
        }
        let owned: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM findings WHERE id=$1 AND task_id=$2)",
        )
        .bind(fid)
        .bind(snapshot.task_id)
        .fetch_one(&mut *conn)
        .await?;
        if !owned {
            return Err(DbError::InvalidArgument(format!(
                "evidence references finding outside archived task: {fid}"
            )));
        }
    }

    if !rows.is_empty() {
        let raw = serde_json::to_string(&rows)?;
        sqlx::query(
            "INSERT INTO finding_traffic_bindings SELECT * FROM json_populate_recordset(NULL::finding_traffic_bindings,$1::json)",
        )
        .bind(&raw)
        .execute(&mut *conn)
        .await?;
        sqlx::query(
            "UPDATE traffic_evidence_snapshots s SET unreferenced_at=NULL WHERE EXISTS(SELECT 1 FROM finding_traffic_bindings b WHERE b.snapshot_id=s.id)",
        )
        .execute(&mut *conn)
        .await?;
    }
    Ok(())
}

pub fn normalize_archived_finding_versions(raw: Option<&Value>) -> Result<Value> {
    let Some(val) = raw else {
        return Ok(Value::Null);
    };
    let Some(arr) = val.as_array() else {
        return Ok(val.clone());
    };
    let mut rows = arr.clone();
    for row in &mut rows {
        if let Some(obj) = row.as_object_mut() {
            for key in ["evidence_version", "report_evidence_version"] {
                if obj.get(key).is_none_or(|v| v.is_null()) {
                    obj.insert(key.to_string(), Value::from(0));
                }
            }
        }
    }
    Ok(Value::Array(rows))
}
