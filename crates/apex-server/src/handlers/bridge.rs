//! Red↔Blue ecosystem bridge HTTP handlers (`reddog` JSON/SARIF ingest).

use axum::body::Bytes;
use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;

use apex_agent::reddog_ingest::{
    build_import_plan, parse_reddog_input, ReddogImportOptions,
};

use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

/// Maximum accepted `reddog` report upload body (8 MiB).
pub const MAX_REDDOG_IMPORT_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Default, Deserialize)]
pub struct ReddogImportQuery {
    #[serde(default)]
    pub include_suppressed: bool,
    #[serde(default)]
    pub include_baseline: bool,
    #[serde(default)]
    pub create_intents: Option<bool>,
    #[serde(default)]
    pub min_severity: Option<String>,
}

/// `POST /api/tasks/{id}/import/reddog`
///
/// Parses a `reddog-report.json` or SARIF 2.1.0 payload and returns the
/// deduplicated, prioritized grey-box verification plan for the task.
pub async fn import_reddog_report(
    State(_srv): State<Arc<Server>>,
    Path(task_id): Path<i64>,
    Query(q): Query<ReddogImportQuery>,
    body: Bytes,
) -> ApiResult<(StatusCode, Json<Value>)> {
    if task_id <= 0 {
        return Err(ApiError::bad_request("invalid task id"));
    }
    if body.is_empty() {
        return Err(ApiError::bad_request("empty reddog report body"));
    }
    if body.len() > MAX_REDDOG_IMPORT_BYTES {
        return Err(ApiError::bad_request(format!(
            "reddog report exceeds {} bytes limit",
            MAX_REDDOG_IMPORT_BYTES
        )));
    }
    let raw = std::str::from_utf8(&body)
        .map_err(|_| ApiError::bad_request("reddog report must be valid UTF-8"))?;

    let findings = parse_reddog_input(raw).map_err(ApiError::bad_request)?;
    let opts = ReddogImportOptions {
        include_suppressed: q.include_suppressed,
        include_baseline: q.include_baseline,
        create_intents: q.create_intents.unwrap_or(true),
        min_severity: q.min_severity.unwrap_or_else(|| "low".to_string()),
    };
    let plan = build_import_plan(&findings, &opts);

    Ok(ok_json(json!({
        "task_id": task_id,
        "plan": plan,
    })))
}
