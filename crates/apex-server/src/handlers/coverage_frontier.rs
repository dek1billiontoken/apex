use apex_db::coverage_frontier::{FrontierKey, TASK_MODE_COVERAGE};
use apex_db::{DbError, DB};
use axum::extract::{Path, Query, State};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::Arc;
use tracing::warn;

use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

pub const DEFAULT_FRONTIER_LIMIT: usize = 50;
pub const MAX_FRONTIER_LIMIT: usize = 200;

/// Reports whether a coverage-mode task still has uncovered frontier cells.
/// Like the planner's own gate, it refreshes the frontier from in-scope assets
/// before querying; goal-mode tasks report `false` without a query.
pub async fn coverage_frontier_open(db: &DB, task_id: i64, task_mode: &str) -> Result<bool, DbError> {
    if task_mode != TASK_MODE_COVERAGE {
        return Ok(false);
    }
    let as_store = db.assets();
    let _ = as_store.refresh_frontier_from_task_assets(task_id).await?;
    let rep = as_store.coverage_frontier_summary(task_id, 1).await?;
    Ok(rep.open_count > 0)
}

#[derive(Debug, Default, Deserialize)]
pub struct CoverageFrontierQuery {
    #[serde(default)]
    pub limit: Option<String>,
}

/// Parses the optional `limit` query parameter matching ARTEX (`1..=200`, default `50`).
pub fn parse_frontier_limit(raw: Option<&str>) -> usize {
    match raw.and_then(|s| s.trim().parse::<usize>().ok()) {
        Some(n) if n > 0 && n <= MAX_FRONTIER_LIMIT => n,
        _ => DEFAULT_FRONTIER_LIMIT,
    }
}

/// `GET /api/tasks/{id}/coverage/frontier`
/// Returns the Active-SLAM coverage frontier report for a task.
pub async fn task_coverage_frontier(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Query(q): Query<CoverageFrontierQuery>,
) -> ApiResult<Json<Value>> {
    let _task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;

    let assets = srv.db().assets();
    if let Err(err) = assets.refresh_frontier_from_task_assets(id).await {
        warn!(task_id = id, err = %err, "[coverage] frontier refresh failed");
    }

    let limit = parse_frontier_limit(q.limit.as_deref());
    let rep = assets
        .coverage_frontier_summary(id, limit)
        .await
        .map_err(|err| {
            warn!(task_id = id, err = %err, "[coverage] frontier query failed");
            ApiError::internal("coverage frontier query failed")
        })?;

    ok_json(rep)
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WaiveCoverageFrontierReq {
    #[serde(default)]
    pub cells: Vec<FrontierKey>,
    #[serde(default)]
    pub reason: String,
}

/// Validates a coverage frontier waiver payload before issuing a DB write.
pub fn validate_waive_request(req: &WaiveCoverageFrontierReq) -> ApiResult<()> {
    if req.reason.trim().is_empty() {
        return Err(ApiError::bad_request(
            DbError::WaiverReasonRequired.to_string(),
        ));
    }
    if req.cells.is_empty() {
        return Err(ApiError::bad_request(
            "at least one frontier cell is required",
        ));
    }
    for cell in &req.cells {
        if cell.surface.trim().is_empty() || cell.risk_area.trim().is_empty() {
            return Err(ApiError::bad_request(
                "each frontier cell requires non-empty surface and risk_area",
            ));
        }
    }
    Ok(())
}

/// `POST /api/tasks/{id}/coverage/waive`
/// Lets an authenticated operator waive open frontier cells (with a mandatory reason)
/// so coverage-mode tasks can complete without probing intentionally skipped surfaces.
pub async fn waive_task_coverage_frontier(
    State(srv): State<Arc<Server>>,
    Path(id): Path<i64>,
    Json(req): Json<WaiveCoverageFrontierReq>,
) -> ApiResult<Json<Value>> {
    let _task = srv
        .db()
        .get_task(id)
        .await?
        .ok_or_else(|| ApiError::not_found("task not found"))?;

    validate_waive_request(&req)?;

    let assets = srv.db().assets();
    let updated = assets
        .waive_frontier_cells(id, &req.cells, &req.reason, crate::auth::ARTEX_USERNAME)
        .await
        .map_err(|err| match err {
            DbError::WaiverReasonRequired | DbError::FrontierInvalidInput(_) => {
                ApiError::bad_request(err.to_string())
            }
            other => {
                warn!(task_id = id, err = %other, "[coverage] frontier waiver failed");
                ApiError::internal("coverage frontier waiver failed")
            }
        })?;

    let rep = assets
        .coverage_frontier_summary(id, DEFAULT_FRONTIER_LIMIT)
        .await
        .map_err(|err| {
            warn!(task_id = id, err = %err, "[coverage] frontier summary failed after waiver");
            ApiError::internal("coverage frontier query failed")
        })?;

    ok_json(json!({
        "waived": updated,
        "frontier": rep,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn parse_frontier_limit_respects_bounds_and_defaults() {
        assert_eq!(parse_frontier_limit(None), DEFAULT_FRONTIER_LIMIT);
        assert_eq!(parse_frontier_limit(Some("")), DEFAULT_FRONTIER_LIMIT);
        assert_eq!(parse_frontier_limit(Some("0")), DEFAULT_FRONTIER_LIMIT);
        assert_eq!(parse_frontier_limit(Some("-5")), DEFAULT_FRONTIER_LIMIT);
        assert_eq!(parse_frontier_limit(Some("201")), DEFAULT_FRONTIER_LIMIT);
        assert_eq!(parse_frontier_limit(Some("abc")), DEFAULT_FRONTIER_LIMIT);
        assert_eq!(parse_frontier_limit(Some("1")), 1);
        assert_eq!(parse_frontier_limit(Some("75")), 75);
        assert_eq!(parse_frontier_limit(Some("200")), 200);
    }

    #[test]
    fn validate_waive_request_rejects_missing_reason_or_cells() {
        let missing_reason = WaiveCoverageFrontierReq {
            cells: vec![FrontierKey {
                surface: "/api/login".into(),
                risk_area: "authn_bypass".into(),
                actor: String::new(),
            }],
            reason: "   ".into(),
        };
        let err = validate_waive_request(&missing_reason).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        let empty_cells = WaiveCoverageFrontierReq {
            cells: vec![],
            reason: "out of engagement scope".into(),
        };
        let err = validate_waive_request(&empty_cells).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        let blank_surface = WaiveCoverageFrontierReq {
            cells: vec![FrontierKey {
                surface: " ".into(),
                risk_area: "idor_bola".into(),
                actor: String::new(),
            }],
            reason: "not applicable".into(),
        };
        let err = validate_waive_request(&blank_surface).unwrap_err();
        assert_eq!(err.status, StatusCode::BAD_REQUEST);

        let valid = WaiveCoverageFrontierReq {
            cells: vec![FrontierKey {
                surface: "https://example.com/admin".into(),
                risk_area: "privilege_escalation".into(),
                actor: "user".into(),
            }],
            reason: "explicitly excluded by operator".into(),
        };
        assert!(validate_waive_request(&valid).is_ok());
    }
}
