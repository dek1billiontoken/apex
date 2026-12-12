use axum::body::Bytes;
use axum::extract::{FromRequest, Multipart, Query, Request, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use axum::Json;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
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

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceEntry {
    pub name: String,
    pub path: String,
    pub dir: bool,
    pub size: u64,
    pub mtime: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WorkspaceListing {
    pub path: String,
    pub entries: Vec<WorkspaceEntry>,
}

fn is_forbidden_secret_name(name: &str) -> bool {
    matches!(name, "jwt.key" | "secret.key" | "ca-key.pem")
}

/// Normalizes a workspace-relative path (forward slashes, no leading/trailing `/`),
/// rejecting traversal (`..`), backslashes, NUL bytes, Windows prefixes, and secret files.
pub fn normalize_workspace_rel_path(rel: &str) -> ApiResult<String> {
    if rel.contains('\0') || rel.contains('\\') {
        return Err(ApiError::bad_request("invalid workspace path"));
    }
    let trimmed = rel.trim().trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() {
        return Ok(String::new());
    }
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_string_lossy();
                if is_forbidden_secret_name(&s) {
                    return Err(ApiError::forbidden("access denied"));
                }
                parts.push(s.into_owned());
            }
            Component::CurDir => {}
            _ => return Err(ApiError::bad_request("invalid workspace path")),
        }
    }
    Ok(parts.join("/"))
}

/// Validates and confines a single uploaded filename to a safe basename.
pub fn sanitize_upload_filename(raw: &str) -> ApiResult<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return Err(ApiError::bad_request("invalid upload filename"));
    }
    // Extract the final path component across both `/` and `\` separators.
    let base = trimmed
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .trim();
    if base.is_empty() || base == "." || base == ".." || base.contains("..") {
        return Err(ApiError::bad_request("invalid upload filename"));
    }
    if is_forbidden_secret_name(base) {
        return Err(ApiError::forbidden("access denied"));
    }
    Ok(base.to_string())
}

/// Resolves `rel` strictly inside `root`, rejecting traversal, secret filenames,
/// and symlink escapes (both for existing targets and for existing ancestor
/// symlinks when creating/uploading new files).
pub fn resolve_safe_path(root: &Path, rel: &str) -> ApiResult<PathBuf> {
    let clean_rel = normalize_workspace_rel_path(rel)?;
    let mut out = root.to_path_buf();
    if !clean_rel.is_empty() {
        for seg in clean_rel.split('/') {
            out.push(seg);
        }
    }

    if let Ok(canon_root) = root.canonicalize() {
        if clean_rel.is_empty() {
            return Ok(canon_root);
        }
        // Check every existing ancestor and target for symlink escapes.
        let mut cur = canon_root.clone();
        for seg in clean_rel.split('/') {
            cur.push(seg);
            if let Ok(meta) = std::fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    let target = std::fs::canonicalize(&cur)
                        .map_err(|_| ApiError::forbidden("path escapes workspace root"))?;
                    if !target.starts_with(&canon_root) {
                        return Err(ApiError::forbidden("path escapes workspace root"));
                    }
                }
            }
        }
        if out.exists() {
            let canon = out
                .canonicalize()
                .map_err(|_| ApiError::bad_request("invalid workspace path"))?;
            if !canon.starts_with(&canon_root) {
                return Err(ApiError::forbidden("path escapes workspace root"));
            }
            return Ok(canon);
        }
    }
    Ok(out)
}

pub async fn list_workspace_dir(root: &Path, rel: &str) -> ApiResult<WorkspaceListing> {
    let clean_dir = normalize_workspace_rel_path(rel)?;
    let target = resolve_safe_path(root, &clean_dir)?;
    let canon_root = root.canonicalize().ok();
    let mut rd = tokio::fs::read_dir(&target)
        .await
        .map_err(|e| ApiError::not_found(e.to_string()))?;
    let mut entries = Vec::new();
    while let Ok(Some(ent)) = rd.next_entry().await {
        let name = ent.file_name().to_string_lossy().to_string();
        if is_forbidden_secret_name(&name) {
            continue;
        }
        if let Some(ref cr) = canon_root {
            if let Ok(meta) = std::fs::symlink_metadata(ent.path()) {
                if meta.file_type().is_symlink() {
                    let ok = std::fs::canonicalize(ent.path())
                        .map(|c| c.starts_with(cr))
                        .unwrap_or(false);
                    if !ok {
                        continue;
                    }
                }
            }
        }
        let meta = ent.metadata().await.ok();
        let dir = meta.as_ref().map(|m| m.is_dir()).unwrap_or(false);
        let size = if dir {
            0
        } else {
            meta.as_ref().map(|m| m.len()).unwrap_or(0)
        };
        let mtime = meta
            .as_ref()
            .and_then(|m| m.modified().ok())
            .map(|t| DateTime::<Utc>::from(t).to_rfc3339())
            .unwrap_or_default();
        let entry_path = if clean_dir.is_empty() {
            name.clone()
        } else {
            format!("{clean_dir}/{name}")
        };
        entries.push(WorkspaceEntry {
            name,
            path: entry_path,
            dir,
            size,
            mtime,
        });
    }
    entries.sort_by(|a, b| {
        b.dir
            .cmp(&a.dir)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(WorkspaceListing {
        path: clean_dir,
        entries,
    })
}

pub async fn ws_list(
    State(srv): State<Arc<Server>>,
    Query(q): Query<WorkspaceQuery>,
) -> ApiResult<Json<Value>> {
    let listing = list_workspace_dir(srv.mgr.data_dir(), q.path.as_deref().unwrap_or("")).await?;
    ok_json(listing)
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

fn is_multipart_content_type(req: &Request) -> bool {
    req.headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().starts_with("multipart/form-data"))
        .unwrap_or(false)
}

pub async fn handle_workspace_upload(
    root: &Path,
    path_param: Option<&str>,
    req: Request,
) -> ApiResult<Value> {
    if is_multipart_content_type(&req) {
        let clean_dir = normalize_workspace_rel_path(path_param.unwrap_or(""))?;
        let target_dir = resolve_safe_path(root, &clean_dir)?;
        tokio::fs::create_dir_all(&target_dir)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        if !target_dir.is_dir() {
            return Err(ApiError::bad_request("upload target path is not a directory"));
        }

        let mut multipart = Multipart::from_request(req, &())
            .await
            .map_err(|e| ApiError::bad_request(format!("invalid multipart body: {e}")))?;
        let mut uploaded_files: Vec<String> = Vec::new();
        let mut total_bytes: usize = 0;

        while let Some(field) = multipart
            .next_field()
            .await
            .map_err(|e| ApiError::bad_request(format!("failed to read multipart field: {e}")))?
        {
            let Some(raw_filename) = field.file_name().map(str::to_string) else {
                continue;
            };
            let fname = sanitize_upload_filename(&raw_filename)?;
            let file_rel = if clean_dir.is_empty() {
                fname
            } else {
                format!("{clean_dir}/{fname}")
            };
            let dest = resolve_safe_path(root, &file_rel)?;
            if dest.is_dir() {
                return Err(ApiError::bad_request("destination path is a directory"));
            }
            let data = field
                .bytes()
                .await
                .map_err(|e| ApiError::bad_request(format!("failed to read uploaded file: {e}")))?;
            tokio::fs::write(&dest, &data)
                .await
                .map_err(|e| ApiError::internal(e.to_string()))?;
            total_bytes += data.len();
            uploaded_files.push(file_rel);
        }

        if uploaded_files.is_empty() {
            return Err(ApiError::bad_request("no files provided in multipart upload"));
        }

        return Ok(json!({
            "ok": true,
            "path": clean_dir,
            "uploaded": uploaded_files.len(),
            "files": uploaded_files,
            "bytes": total_bytes,
        }));
    }

    // Raw-bytes fallback for non-multipart uploads to `?path=<file>`.
    let rel = path_param
        .filter(|s| !s.is_empty())
        .ok_or_else(|| ApiError::bad_request("path is required"))?;
    let clean_rel = normalize_workspace_rel_path(rel)?;
    if clean_rel.is_empty() {
        return Err(ApiError::bad_request("path is required"));
    }
    let target = resolve_safe_path(root, &clean_rel)?;
    if target.is_dir() {
        return Err(ApiError::bad_request("path is a directory"));
    }
    let body = Bytes::from_request(req, &())
        .await
        .map_err(|e| ApiError::bad_request(format!("failed to read upload body: {e}")))?;
    if let Some(parent) = target.parent() {
        tokio::fs::create_dir_all(parent)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
    }
    tokio::fs::write(&target, &body)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(json!({
        "ok": true,
        "path": clean_rel,
        "bytes": body.len(),
        "uploaded": 1,
    }))
}

pub async fn ws_upload(
    State(srv): State<Arc<Server>>,
    Query(q): Query<WorkspaceQuery>,
    req: Request,
) -> ApiResult<Json<Value>> {
    let out = handle_workspace_upload(srv.mgr.data_dir(), q.path.as_deref(), req).await?;
    ok_json(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;

    #[test]
    fn workspace_path_confinement_blocks_traversal_secrets_and_symlinks() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("ws");
        let sub = root.join("reports");
        std::fs::create_dir_all(&sub).unwrap();
        let file = sub.join("note.txt");
        std::fs::write(&file, "hello").unwrap();

        let outside = tmp.path().join("outside.txt");
        std::fs::write(&outside, "secret").unwrap();

        // Valid paths resolve inside root.
        let ok = resolve_safe_path(&root, "reports/note.txt").unwrap();
        assert_eq!(ok, std::fs::canonicalize(&file).unwrap());
        let ok_root = resolve_safe_path(&root, "").unwrap();
        assert_eq!(ok_root, std::fs::canonicalize(&root).unwrap());

        // Traversal & backslash & NUL rejected.
        assert_eq!(
            resolve_safe_path(&root, "../outside.txt").unwrap_err().status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            resolve_safe_path(&root, "reports\\note.txt").unwrap_err().status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            resolve_safe_path(&root, "a\0b").unwrap_err().status,
            StatusCode::BAD_REQUEST
        );

        // Secret keys rejected.
        for secret in ["jwt.key", "nested/secret.key", "ca-key.pem"] {
            assert_eq!(
                resolve_safe_path(&root, secret).unwrap_err().status,
                StatusCode::FORBIDDEN
            );
        }

        // Symlink escape rejected for both existing file and ancestor directory writes.
        #[cfg(unix)]
        {
            let link_file = root.join("escape.txt");
            std::os::unix::fs::symlink(&outside, &link_file).unwrap();
            assert_eq!(
                resolve_safe_path(&root, "escape.txt").unwrap_err().status,
                StatusCode::FORBIDDEN
            );

            let link_dir = root.join("escape_dir");
            std::os::unix::fs::symlink(tmp.path(), &link_dir).unwrap();
            assert_eq!(
                resolve_safe_path(&root, "escape_dir/new_file.txt")
                    .unwrap_err()
                    .status,
                StatusCode::FORBIDDEN
            );
        }
    }

    #[tokio::test]
    async fn workspace_list_returns_structured_entries_with_confinement() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("ws");
        std::fs::create_dir_all(root.join("alpha/sub")).unwrap();
        std::fs::write(root.join("alpha/data.txt"), b"12345").unwrap();
        std::fs::write(root.join("jwt.key"), b"hidden").unwrap();

        let root_listing = list_workspace_dir(&root, "").await.unwrap();
        assert_eq!(root_listing.path, "");
        assert_eq!(root_listing.entries.len(), 1);
        assert_eq!(root_listing.entries[0].name, "alpha");
        assert_eq!(root_listing.entries[0].path, "alpha");
        assert!(root_listing.entries[0].dir);
        assert!(!root_listing.entries[0].mtime.is_empty());

        let sub_listing = list_workspace_dir(&root, "/alpha/").await.unwrap();
        assert_eq!(sub_listing.path, "alpha");
        assert_eq!(sub_listing.entries.len(), 2);
        // Directories sorted before files.
        assert_eq!(sub_listing.entries[0].name, "sub");
        assert_eq!(sub_listing.entries[0].path, "alpha/sub");
        assert!(sub_listing.entries[0].dir);
        assert_eq!(sub_listing.entries[0].size, 0);

        assert_eq!(sub_listing.entries[1].name, "data.txt");
        assert_eq!(sub_listing.entries[1].path, "alpha/data.txt");
        assert!(!sub_listing.entries[1].dir);
        assert_eq!(sub_listing.entries[1].size, 5);
        assert!(DateTime::parse_from_rfc3339(&sub_listing.entries[1].mtime).is_ok());
    }

    #[tokio::test]
    async fn workspace_upload_supports_multipart_and_raw_bytes_fallback() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("ws");
        std::fs::create_dir_all(&root).unwrap();

        // 1. Multipart upload of two files into a nested directory.
        let boundary = "----ApexTestBoundary7MA4YWxkTrZu0gW";
        let multipart_body = format!(
            "--{boundary}\r\n\
             Content-Disposition: form-data; name=\"file\"; filename=\"first.txt\"\r\n\
             Content-Type: text/plain\r\n\r\n\
             hello one\r\n\
             --{boundary}\r\n\
             Content-Disposition: form-data; name=\"file\"; filename=\"nested/path/second.bin\"\r\n\
             Content-Type: application/octet-stream\r\n\r\n\
             bytes-two\r\n\
             --{boundary}--\r\n"
        );
        let req = Request::builder()
            .method("POST")
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(multipart_body))
            .unwrap();

        let resp = handle_workspace_upload(&root, Some("uploads/batch1"), req)
            .await
            .unwrap();
        assert_eq!(resp["ok"], true);
        assert_eq!(resp["uploaded"], 2);
        assert_eq!(resp["path"], "uploads/batch1");
        assert_eq!(
            resp["files"],
            json!(["uploads/batch1/first.txt", "uploads/batch1/second.bin"])
        );
        assert_eq!(
            std::fs::read_to_string(root.join("uploads/batch1/first.txt")).unwrap(),
            "hello one"
        );
        assert_eq!(
            std::fs::read_to_string(root.join("uploads/batch1/second.bin")).unwrap(),
            "bytes-two"
        );

        // 2. Multipart upload rejecting secret filename.
        let bad_body = format!(
            "--{boundary}\r\n\
             Content-Disposition: form-data; name=\"file\"; filename=\"jwt.key\"\r\n\
             Content-Type: text/plain\r\n\r\n\
             pwn\r\n\
             --{boundary}--\r\n"
        );
        let bad_req = Request::builder()
            .method("POST")
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={boundary}"),
            )
            .body(Body::from(bad_body))
            .unwrap();
        assert_eq!(
            handle_workspace_upload(&root, Some(""), bad_req)
                .await
                .unwrap_err()
                .status,
            StatusCode::FORBIDDEN
        );

        // 3. Raw-bytes fallback when Content-Type is not multipart.
        let raw_req = Request::builder()
            .method("POST")
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .body(Body::from("raw payload"))
            .unwrap();
        let raw_resp = handle_workspace_upload(&root, Some("raw/out.txt"), raw_req)
            .await
            .unwrap();
        assert_eq!(raw_resp["ok"], true);
        assert_eq!(raw_resp["path"], "raw/out.txt");
        assert_eq!(raw_resp["bytes"], 11);
        assert_eq!(raw_resp["uploaded"], 1);
        assert_eq!(
            std::fs::read_to_string(root.join("raw/out.txt")).unwrap(),
            "raw payload"
        );
    }
}
