use axum::body::Bytes;
use axum::extract::{Query, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use crate::error::{ok_json, ApiError, ApiResult};
use crate::Server;

#[derive(Deserialize, Default)]
pub struct WorkspaceQuery {
    #[serde(default)]
    pub path: Option<String>,
}

fn resolve_safe_path(root: &Path, rel: &str) -> ApiResult<PathBuf> {
    let trimmed = rel.trim_start_matches('/');
    let mut out = root.to_path_buf();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if s == "jwt.key" || s == "secret.key" || s == "ca-key.pem" {
                    return Err(ApiError::forbidden("access denied"));
                }
                out.push(seg);
            }
            Component::CurDir => {}
            _ => return Err(ApiError::bad_request("invalid workspace path")),
        }
    }
    if let Ok(canon_root) = root.canonicalize() {
        if out.exists() {
            let canon = out
                .canonicalize()
                .map_err(|_| ApiError::bad_request("invalid workspace path"))?;
            if !canon.starts_with(&canon_root) {
                return Err(ApiError::forbidden("path escapes workspace root"));
            }
        }
    }
    Ok(out)
}

pub async fn ws_list(
    State(srv): State<Arc<Server>>,
    Query(q): Query<WorkspaceQuery>,
) -> ApiResult<Json<Value>> {
    let target = resolve_safe_path(srv.mgr.data_dir(), q.path.as_deref().unwrap_or(""))?;
    let mut rd = tokio::fs::read_dir(&target)
        .await
        .map_err(|e| ApiError::not_found(e.to_string()))?;
    let mut entries = Vec::new();
    while let Ok(Some(ent)) = rd.next_entry().await {
        let name = ent.file_name().to_string_lossy().to_string();
        if name == "jwt.key" || name == "secret.key" || name == "ca-key.pem" {
            continue;
        }
        let meta = ent.metadata().await.ok();
        let is_dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        entries.push(json!({
            "name": name,
            "is_dir": is_dir,
            "size": size,
        }));
    }
    ok_json(entries)
}

pub async fn ws_read(
    State(srv): State<Arc<Server>>,
    Query(q): Query<WorkspaceQuery>,
) -> ApiResult<Json<Value>> {
    let rel = q
        .path
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("path is required"))?;
    let target = resolve_safe_path(srv.mgr.data_dir(), rel)?;
    let content = tokio::fs::read_to_string(&target)
        .await
        .map_err(|e| ApiError::not_found(e.to_string()))?;
    ok_json(json!({ "path": rel, "content": content }))
}

#[derive(Deserialize)]
pub struct WriteBody {
    pub path: String,
    pub content: String,
}

pub async fn ws_write(
    State(srv): State<Arc<Server>>,
    Json(body): Json<WriteBody>,
) -> ApiResult<Json<Value>> {
    let target = resolve_safe_path(srv.mgr.data_dir(), &body.path)?;
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    tokio::fs::write(&target, body.content.as_bytes())
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "ok": true, "path": body.path }))
}

#[derive(Deserialize)]
pub struct MkdirBody {
    pub path: String,
}

pub async fn ws_mkdir(
    State(srv): State<Arc<Server>>,
    Json(body): Json<MkdirBody>,
) -> ApiResult<Json<Value>> {
    let target = resolve_safe_path(srv.mgr.data_dir(), &body.path)?;
    tokio::fs::create_dir_all(&target)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "ok": true, "path": body.path }))
}

pub async fn ws_delete(
    State(srv): State<Arc<Server>>,
    Query(q): Query<WorkspaceQuery>,
) -> ApiResult<StatusCode> {
    let rel = q
        .path
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("path is required"))?;
    let target = resolve_safe_path(srv.mgr.data_dir(), rel)?;
    if target.is_dir() {
        tokio::fs::remove_dir_all(&target)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    } else {
        tokio::fs::remove_file(&target)
            .await
            .map_err(|e| ApiError::not_found(e.to_string()))?;
    }
    Ok(StatusCode::NO_CONTENT)
}

pub async fn ws_download(
    State(srv): State<Arc<Server>>,
    Query(q): Query<WorkspaceQuery>,
) -> ApiResult<Response> {
    let rel = q
        .path
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("path is required"))?;
    let target = resolve_safe_path(srv.mgr.data_dir(), rel)?;
    let bytes = tokio::fs::read(&target)
        .await
        .map_err(|e| ApiError::not_found(e.to_string()))?;
    let fname = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("download.bin");
    Ok(Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{fname}\""),
        )
        .body(axum::body::Body::from(bytes))
        .unwrap())
}

pub async fn ws_upload(
    State(srv): State<Arc<Server>>,
    Query(q): Query<WorkspaceQuery>,
    body: Bytes,
) -> ApiResult<Json<Value>> {
    let rel = q
        .path
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("path is required"))?;
    let target = resolve_safe_path(srv.mgr.data_dir(), rel)?;
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    tokio::fs::write(&target, &body)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    ok_json(json!({ "ok": true, "path": rel, "bytes": body.len() }))
}
