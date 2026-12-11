//! Chat attachment upload (`POST /api/chat/upload`), ported from
//! `server/chatupload.go`.
//!
//! Files land in `uploads/` under the chat's working directory so the agent
//! opens them with its Read/Bash tools. Every filesystem step runs through a
//! [`Root`] anchored at the data directory, which refuses symlinks and `..`.

use std::io::{self, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use axum::Json;
use axum::extract::{FromRequest, Multipart, Query, Request, State};
use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;

use crate::Server;
use crate::error::{ApiError, ApiResult, ok_json};
use crate::rootfs::Root;

/// Caps the combined file data in one attachment upload.
pub const MAX_CHAT_UPLOAD: u64 = 512 << 20;
/// Allows multipart headers and boundaries in addition to the file data.
pub const CHAT_UPLOAD_MULTIPART_OVERHEAD: u64 = 1 << 20;
pub const CHAT_UPLOAD_LIMIT_MESSAGE: &str = "files exceed the 512 MiB upload limit";
/// Bounds the name-1, name-2, ... search. An error other than "not found"
/// (a component the filesystem rejects) stops the search instead of spinning.
pub const MAX_UPLOAD_NAME_TRIES: u32 = 10000;

/// Guards the `id` query value against traversal: task ids are numeric, session
/// ids are alnum/_/-; anything with `/` or `..` is rejected.
pub fn safe_chat_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// One uploaded file as the frontend and the agent see it. `path` is relative to
/// the chat's working dir (e.g. `uploads/report.txt`), which is the agent's CWD;
/// `name`/`size` drive the UI card.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChatAttachment {
    pub name: String,
    pub path: String,
    pub size: i64,
    /// Absolute on-disk path. Pre-task staging uses it to write the prompt into
    /// the description.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub abs: String,
}

#[derive(Deserialize, Default)]
pub struct ChatUploadQuery {
    #[serde(default)]
    pub scope: Option<String>,
    #[serde(default)]
    pub id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UploadScope {
    Task,
    Session,
    Staging,
}

impl UploadScope {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "task" => Some(Self::Task),
            "session" => Some(Self::Session),
            "staging" => Some(Self::Staging),
            _ => None,
        }
    }

    fn dir(self) -> &'static str {
        match self {
            Self::Task => "tasks",
            Self::Session => "sessions",
            Self::Staging => "drafts",
        }
    }
}

/// Creates a run directory the way the agent does (best effort: a failure shows
/// up as the upload's own error, like an unwritable CWD).
fn make_run_dir(dir: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    let _ = std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o775)
        .create(dir);
}

/// `<base>/tasks/<taskID>/main`, the main agent's run directory.
pub fn ensure_run_dir(base: &Path, task_id: i64) -> PathBuf {
    let dir = base.join("tasks").join(task_id.to_string()).join("main");
    make_run_dir(&dir);
    dir
}

/// `<base>/sessions/<sessionID>`, the chat run directory.
pub fn ensure_session_dir(base: &Path, session_id: &str) -> PathBuf {
    let dir = base.join("sessions").join(session_id);
    make_run_dir(&dir);
    dir
}

/// The directory that `uploads/` goes in, for the scopes that need no task.
pub fn upload_base(data_dir: &Path, scope: UploadScope, id: &str) -> PathBuf {
    match scope {
        UploadScope::Session => ensure_session_dir(data_dir, id),
        _ => data_dir.join(scope.dir()).join(id),
    }
}

fn limit_err() -> ApiError {
    ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, CHAT_UPLOAD_LIMIT_MESSAGE)
}

pub async fn chat_upload(
    State(srv): State<Arc<Server>>,
    Query(q): Query<ChatUploadQuery>,
    req: Request,
) -> ApiResult<Json<Value>> {
    let Some(scope) = UploadScope::parse(q.scope.as_deref().unwrap_or("")) else {
        return Err(ApiError::bad_request(
            "scope must be task / session / staging",
        ));
    };
    let id = q.id.unwrap_or_default();
    if !safe_chat_id(&id) {
        return Err(ApiError::bad_request("invalid id"));
    }
    let data_dir = srv.mgr.data_dir().to_path_buf();
    let base = if scope == UploadScope::Task {
        let task_id = id
            .parse::<i64>()
            .map_err(|_| ApiError::not_found("task not found"))?;
        if srv.db().get_task(task_id).await?.is_none() {
            return Err(ApiError::not_found("task not found"));
        }
        ensure_run_dir(&data_dir, task_id)
    } else {
        upload_base(&data_dir, scope, &id)
    };
    receive_uploads(&data_dir, &base, req, MAX_CHAT_UPLOAD).await
}

/// Stores the multipart files of `req` under `<base>/uploads/`. `max_total` is
/// the combined file limit (the route's body limit is `max_total` plus
/// [`CHAT_UPLOAD_MULTIPART_OVERHEAD`]).
pub async fn receive_uploads(
    data_dir: &Path,
    base: &Path,
    req: Request,
    max_total: u64,
) -> ApiResult<Json<Value>> {
    let root = Root::open(data_dir)
        .map_err(|e| ApiError::internal(format!("failed to open workspace root: {e}")))?;
    let rel_base = match base.strip_prefix(data_dir) {
        Ok(r)
            if r.components().next().is_some()
                && r.components().all(|c| matches!(c, Component::Normal(_))) =>
        {
            r.to_path_buf()
        }
        _ => return Err(ApiError::internal("invalid upload base directory")),
    };
    let rel_dir = rel_base.join("uploads");
    ensure_root_real_dir(&root, &rel_dir, 0o755)
        .map_err(|e| ApiError::internal(format!("failed to create directory: {e}")))?;

    let mut multipart = Multipart::from_request(req, &()).await.map_err(|e| {
        ApiError::bad_request(format!("failed to parse the upload: {}", e.body_text()))
    })?;

    // Parts are spooled to anonymous temp files (removed on drop, on every path)
    // and only stored once the combined size is known to be within the limit.
    let mut spooled: Vec<(String, u64, std::fs::File)> = Vec::new();
    let mut total: u64 = 0;
    loop {
        let field = match multipart.next_field().await {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(e) => return Err(parse_err(&e)),
        };
        if field.name() != Some("file") {
            continue;
        }
        let Some(file_name) = field.file_name().map(str::to_string) else {
            continue; // a plain value, not a file
        };
        let mut field = field;
        let tmp = tempfile::tempfile()
            .map_err(|e| ApiError::internal(format!("failed to parse the upload: {e}")))?;
        let mut out = tokio::fs::File::from_std(tmp);
        let mut size: u64 = 0;
        loop {
            match field.chunk().await {
                Ok(Some(chunk)) => {
                    size += chunk.len() as u64;
                    total += chunk.len() as u64;
                    if total > max_total {
                        return Err(limit_err());
                    }
                    out.write_all(&chunk).await.map_err(|e| {
                        ApiError::internal(format!("failed to parse the upload: {e}"))
                    })?;
                }
                Ok(None) => break,
                Err(e) => return Err(parse_err(&e)),
            }
        }
        out.flush()
            .await
            .map_err(|e| ApiError::internal(format!("failed to parse the upload: {e}")))?;
        spooled.push((file_name, size, out.into_std().await));
    }
    if spooled.is_empty() {
        return Err(ApiError::bad_request(
            "missing upload file (form field file)",
        ));
    }
    let total_size: u64 = spooled.iter().map(|(_, s, _)| *s).sum();
    if total_size > max_total {
        return Err(limit_err());
    }

    let base = base.to_path_buf();
    let attachments =
        tokio::task::spawn_blocking(move || -> Result<Vec<ChatAttachment>, String> {
            let mut out = Vec::with_capacity(spooled.len());
            for (raw_name, size, mut file) in spooled {
                let name = go_base(&raw_name); // strip any path component
                if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\']) {
                    continue;
                }
                file.seek(SeekFrom::Start(0))
                    .map_err(|e| format!("Save failed: {e}"))?;
                let final_name = save_root_chat_upload(&root, &rel_dir, &name, &mut file)
                    .map_err(|e| format!("Save failed: {e}"))?;
                let abs = base.join("uploads").join(&final_name);
                out.push(ChatAttachment {
                    name: final_name.clone(),
                    path: format!("uploads/{final_name}"),
                    size: size as i64,
                    abs: abs.to_string_lossy().into_owned(),
                });
            }
            Ok(out)
        })
        .await
        .map_err(|e| ApiError::internal(format!("Save failed: {e}")))?
        .map_err(ApiError::internal)?;
    ok_json(json!({ "attachments": attachments }))
}

fn parse_err(e: &axum::extract::multipart::MultipartError) -> ApiError {
    if e.status() == StatusCode::PAYLOAD_TOO_LARGE {
        limit_err()
    } else {
        ApiError::bad_request(format!("failed to parse the upload: {}", e.body_text()))
    }
}

/// Go's `filepath.Base` on a Unix path.
fn go_base(p: &str) -> String {
    if p.is_empty() {
        return ".".to_string();
    }
    let t = p.trim_end_matches('/');
    if t.is_empty() {
        return "/".to_string();
    }
    t.rsplit('/').next().unwrap_or(t).to_string()
}

/// Appends an attachment manifest to the user's message so the agent knows which
/// files were uploaded and where to read them. `base_dir` is the agent's working
/// dir; absolute paths are emitted so the agent can open them unambiguously.
pub fn compose_agent_message(msg: &str, atts: &[ChatAttachment], base_dir: &Path) -> String {
    if atts.is_empty() {
        return msg.to_string();
    }
    let mut b = String::from(msg);
    b.push_str("\n\n[User-uploaded attachments] (absolute paths; use Read/Bash to view them):");
    for a in atts {
        b.push_str(&format!(
            "\n- {} ({})",
            join_clean(base_dir, &a.path).display(),
            human_bytes(a.size)
        ));
    }
    b
}

/// Go's `filepath.Join(base, rel)`: joined and lexically cleaned.
fn join_clean(base: &Path, rel: &str) -> PathBuf {
    let joined = base.join(rel);
    let mut out = PathBuf::new();
    for c in joined.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Builds the persisted `user` activity. With attachments, `detail` holds JSON
/// `{text, attachments}` so the transcript renders text and attachment cards;
/// `summary` stays the plain text (the list payload omits the detail).
pub fn user_activity_with_attachments(
    worker: &str,
    text: &str,
    atts: &[ChatAttachment],
) -> apex_db::exploration::Activity {
    let mut a = apex_db::exploration::Activity {
        worker: worker.to_string(),
        kind: "user".to_string(),
        summary: text.to_string(),
        ..Default::default()
    };
    if !atts.is_empty() {
        a.detail = json!({ "text": text, "attachments": atts }).to_string();
    }
    a
}

pub fn human_bytes(n: i64) -> String {
    if n >= 1 << 20 {
        format!("{:.1} MB", n as f64 / (1u64 << 20) as f64)
    } else if n >= 1 << 10 {
        format!("{:.1} KB", n as f64 / (1u64 << 10) as f64)
    } else {
        format!("{n} B")
    }
}

/// Creates each missing component of `rel_dir` inside `root` and verifies that
/// every component (including the final directory) is a real directory, never a
/// symlink.
pub fn ensure_root_real_dir(root: &Root, rel_dir: &Path, perm: u32) -> io::Result<()> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "invalid relative directory {:?}",
                rel_dir.display().to_string()
            ),
        )
    };
    let mut parts: Vec<&std::ffi::OsStr> = Vec::new();
    for c in rel_dir.components() {
        match c {
            Component::Normal(s) => parts.push(s),
            Component::CurDir => {}
            _ => return Err(invalid()),
        }
    }
    if parts.is_empty() {
        return Err(invalid());
    }
    let mut cur = PathBuf::new();
    for part in parts {
        cur.push(part);
        match root.mkdir(&cur, perm) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        let st = root.lstat(&cur)?;
        if !st.is_dir() || st.is_symlink() {
            return Err(io::Error::other(format!(
                "path {:?} is not a real directory",
                cur.display().to_string()
            )));
        }
    }
    Ok(())
}

/// Chooses a free filename inside `root/rel_dir` and writes the stream with
/// `O_CREAT|O_EXCL|O_NOFOLLOW`, so a symlink or an existing file is never
/// written through even if the worker owns the workspace.
pub fn save_root_chat_upload(
    root: &Root,
    rel_dir: &Path,
    name: &str,
    src: &mut impl io::Read,
) -> io::Result<String> {
    let (rel_path, final_name) = unique_root_upload_path(root, rel_dir, name)?;
    let mut out = root.create_new(&rel_path, 0o644)?;
    let res = io::copy(src, &mut out).and_then(|_| out.sync_all().or(Ok(())));
    drop(out);
    if let Err(e) = res {
        let _ = root.remove(&rel_path);
        return Err(e);
    }
    Ok(final_name)
}

pub fn unique_root_upload_path(
    root: &Root,
    rel_dir: &Path,
    name: &str,
) -> io::Result<(PathBuf, String)> {
    if root_upload_path_free(root, &rel_dir.join(name))? {
        return Ok((rel_dir.join(name), name.to_string()));
    }
    let (stem, ext) = split_ext(name);
    for i in 1..=MAX_UPLOAD_NAME_TRIES {
        let cand = format!("{stem}-{i}{ext}");
        let rel = rel_dir.join(&cand);
        if root_upload_path_free(root, &rel)? {
            return Ok((rel, cand));
        }
    }
    Err(io::Error::other(format!(
        "no free name for upload {name:?}"
    )))
}

/// Go's `filepath.Ext` split: the extension starts at the last dot of the final
/// element (and includes it).
fn split_ext(name: &str) -> (&str, &str) {
    match name.rfind('.') {
        Some(i) => (&name[..i], &name[i..]),
        None => (name, ""),
    }
}

pub fn root_upload_path_free(root: &Root, rel: &Path) -> io::Result<bool> {
    match root.lstat(rel) {
        Ok(_) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(true),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::body::Body;
    use axum::extract::DefaultBodyLimit;
    use axum::routing::post;
    use tower::ServiceExt;

    const BOUNDARY: &str = "XBOUNDARYX";

    fn multipart_body(parts: &[(&str, &str, Vec<u8>)]) -> Vec<u8> {
        let mut b = Vec::new();
        for (field, filename, content) in parts {
            b.extend_from_slice(
                format!(
                    "--{BOUNDARY}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\nContent-Type: application/octet-stream\r\n\r\n"
                )
                .as_bytes(),
            );
            b.extend_from_slice(content);
            b.extend_from_slice(b"\r\n");
        }
        b.extend_from_slice(format!("--{BOUNDARY}--\r\n").as_bytes());
        b
    }

    #[derive(Clone)]
    struct Env {
        data_dir: PathBuf,
        max: u64,
    }

    async fn test_handler(
        State(env): State<Env>,
        Query(q): Query<ChatUploadQuery>,
        req: Request,
    ) -> ApiResult<Json<Value>> {
        let Some(scope) = UploadScope::parse(q.scope.as_deref().unwrap_or("")) else {
            return Err(ApiError::bad_request(
                "scope must be task / session / staging",
            ));
        };
        let id = q.id.unwrap_or_default();
        if !safe_chat_id(&id) {
            return Err(ApiError::bad_request("invalid id"));
        }
        let base = upload_base(&env.data_dir, scope, &id);
        receive_uploads(&env.data_dir, &base, req, env.max).await
    }

    async fn post_upload(env: &Env, uri: &str, body: Vec<u8>) -> (StatusCode, Value) {
        let app = Router::new()
            .route(
                "/api/chat/upload",
                post(test_handler).layer(DefaultBodyLimit::max(
                    (env.max + CHAT_UPLOAD_MULTIPART_OVERHEAD) as usize,
                )),
            )
            .with_state(env.clone());
        let req = axum::http::Request::builder()
            .method("POST")
            .uri(uri)
            .header(
                "content-type",
                format!("multipart/form-data; boundary={BOUNDARY}"),
            )
            .body(Body::from(body))
            .unwrap();
        let resp = app.oneshot(req).await.unwrap();
        let status = resp.status();
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .unwrap();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }

    #[test]
    fn limits_are_the_documented_values() {
        assert_eq!(
            MAX_CHAT_UPLOAD,
            512 << 20,
            "attachment limit must be 512 MiB"
        );
        assert_eq!(CHAT_UPLOAD_MULTIPART_OVERHEAD, 1 << 20);
        assert_eq!(
            CHAT_UPLOAD_LIMIT_MESSAGE,
            "files exceed the 512 MiB upload limit"
        );
    }

    #[test]
    fn safe_chat_id_rejects_traversal() {
        for ok in ["12", "abc_DEF-9", "conv-3"] {
            assert!(safe_chat_id(ok), "{ok}");
        }
        for bad in ["", "..", "a/b", "a b", "a.b", "../x", "a\\b", "é"] {
            assert!(!safe_chat_id(bad), "{bad}");
        }
    }

    #[test]
    fn human_bytes_formats() {
        assert_eq!(human_bytes(12), "12 B");
        assert_eq!(human_bytes(1536), "1.5 KB");
        assert_eq!(human_bytes(3 << 20), "3.0 MB");
    }

    #[test]
    fn compose_agent_message_lists_absolute_paths() {
        let atts = vec![ChatAttachment {
            name: "a.txt".into(),
            path: "uploads/a.txt".into(),
            size: 2048,
            abs: String::new(),
        }];
        assert_eq!(compose_agent_message("hi", &[], Path::new("/d")), "hi");
        let got = compose_agent_message("hi", &atts, Path::new("/d/sessions/conv-1"));
        assert_eq!(
            got,
            "hi\n\n[User-uploaded attachments] (absolute paths; use Read/Bash to view them):\n- /d/sessions/conv-1/uploads/a.txt (2.0 KB)"
        );
    }

    #[test]
    fn user_activity_carries_attachments_as_json() {
        let a = user_activity_with_attachments("w", "hello", &[]);
        assert_eq!(
            (a.kind.as_str(), a.summary.as_str(), a.detail.as_str()),
            ("user", "hello", "")
        );
        let atts = vec![ChatAttachment {
            name: "a".into(),
            path: "uploads/a".into(),
            size: 1,
            abs: String::new(),
        }];
        let a = user_activity_with_attachments("w", "hello", &atts);
        let v: Value = serde_json::from_str(&a.detail).unwrap();
        assert_eq!(v["text"], "hello");
        assert_eq!(v["attachments"][0]["path"], "uploads/a");
        assert!(v["attachments"][0].get("abs").is_none());
    }

    #[test]
    fn unique_upload_path_suffixes_collisions() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("note.txt"), "a").unwrap();
        std::fs::write(dir.path().join("note-1.txt"), "b").unwrap();
        let root = Root::open(dir.path()).unwrap();
        let (rel, name) = unique_root_upload_path(&root, Path::new("."), "note.txt").unwrap();
        assert_eq!(name, "note-2.txt");
        assert_eq!(rel, Path::new(".").join("note-2.txt"));
    }

    #[test]
    fn unique_upload_path_skips_dangling_symlink() {
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(dir.path().join("nonexistent"), dir.path().join("note.txt"))
            .unwrap();
        let root = Root::open(dir.path()).unwrap();
        let (_, name) = unique_root_upload_path(&root, Path::new("."), "note.txt").unwrap();
        assert_eq!(name, "note-1.txt");
    }

    #[test]
    fn unique_upload_path_stops_on_unstorable_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = Root::open(dir.path()).unwrap();
        let long = format!("{}.txt", "a".repeat(300));
        assert!(
            unique_root_upload_path(&root, Path::new("."), &long).is_err(),
            "an overlong file name must not be searched forever"
        );
    }

    #[tokio::test]
    async fn upload_rejects_symlinked_uploads_dir() {
        let work = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let run_dir = work.path().join("sessions").join("symtest");
        std::fs::create_dir_all(&run_dir).unwrap();
        std::os::unix::fs::symlink(outside.path(), run_dir.join("uploads")).unwrap();
        let env = Env {
            data_dir: work.path().to_path_buf(),
            max: MAX_CHAT_UPLOAD,
        };

        let body = multipart_body(&[("file", "pwn.txt", b"SHOULD_NOT_ESCAPE".to_vec())]);
        let (status, _) =
            post_upload(&env, "/api/chat/upload?scope=session&id=symtest", body).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(std::fs::read_dir(outside.path()).unwrap().count(), 0);

        let body = multipart_body(&[("file", "report.txt", b"SAFE_UPLOAD_BODY".to_vec())]);
        let (status, v) =
            post_upload(&env, "/api/chat/upload?scope=session&id=normaltest", body).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let att = &v["attachments"];
        assert_eq!(att.as_array().unwrap().len(), 1);
        assert_eq!(att[0]["name"], "report.txt");
        assert_eq!(att[0]["path"], "uploads/report.txt");
        let expected = work.path().join("sessions/normaltest/uploads/report.txt");
        assert_eq!(att[0]["abs"], expected.to_string_lossy().as_ref());
        assert_eq!(
            std::fs::read_to_string(expected).unwrap(),
            "SAFE_UPLOAD_BODY"
        );
    }

    #[tokio::test]
    async fn upload_validates_scope_id_and_form() {
        let work = tempfile::tempdir().unwrap();
        let env = Env {
            data_dir: work.path().to_path_buf(),
            max: 1 << 20,
        };
        let body = || multipart_body(&[("file", "a.txt", b"x".to_vec())]);
        let (s, v) = post_upload(&env, "/api/chat/upload?scope=other&id=1", body()).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some("scope must be task / session / staging")
            )
        );
        let (s, v) = post_upload(&env, "/api/chat/upload?scope=staging&id=..", body()).await;
        assert_eq!(
            (s, v["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid id"))
        );
        let (s, v) = post_upload(
            &env,
            "/api/chat/upload?scope=staging&id=x",
            multipart_body(&[("other", "a.txt", b"x".to_vec())]),
        )
        .await;
        assert_eq!(
            (s, v["error"].as_str()),
            (
                StatusCode::BAD_REQUEST,
                Some("missing upload file (form field file)")
            )
        );
        // A path component in the file name is stripped; "." / ".." are skipped.
        let (s, v) = post_upload(
            &env,
            "/api/chat/upload?scope=staging&id=x",
            multipart_body(&[
                ("file", "../../evil.txt", b"x".to_vec()),
                ("file", "..", b"y".to_vec()),
            ]),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        assert_eq!(v["attachments"].as_array().unwrap().len(), 1);
        assert_eq!(v["attachments"][0]["name"], "evil.txt");
        assert!(work.path().join("drafts/x/uploads/evil.txt").is_file());
        // The same name again gets a suffix instead of overwriting.
        let (_, v) = post_upload(
            &env,
            "/api/chat/upload?scope=staging&id=x",
            body_named("evil.txt"),
        )
        .await;
        assert_eq!(v["attachments"][0]["name"], "evil-1.txt");
    }

    fn body_named(name: &str) -> Vec<u8> {
        multipart_body(&[("file", name, b"z".to_vec())])
    }

    /// The boundary cases of the 512 MiB test, scaled to a 1 MiB limit.
    #[tokio::test]
    async fn upload_limit_boundary() {
        const MAX: u64 = 1 << 20;
        let cases: Vec<(&str, Vec<u64>, StatusCode)> = vec![
            ("exactly the limit", vec![MAX], StatusCode::OK),
            (
                "single file over limit",
                vec![MAX + 1],
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (
                "combined files exactly at limit",
                vec![MAX / 2, MAX / 2],
                StatusCode::OK,
            ),
            (
                "combined files over limit",
                vec![MAX / 2, MAX / 2 + 1],
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
            (
                "request body over limit",
                vec![MAX + CHAT_UPLOAD_MULTIPART_OVERHEAD + 1],
                StatusCode::PAYLOAD_TOO_LARGE,
            ),
        ];
        for (name, sizes, want) in cases {
            let work = tempfile::tempdir().unwrap();
            let env = Env {
                data_dir: work.path().to_path_buf(),
                max: MAX,
            };
            let parts: Vec<(&str, &str, Vec<u8>)> = sizes
                .iter()
                .map(|s| ("file", "boundary.bin", vec![0u8; *s as usize]))
                .collect();
            let (status, v) = post_upload(
                &env,
                "/api/chat/upload?scope=staging&id=boundary-test",
                multipart_body(&parts),
            )
            .await;
            assert_eq!(status, want, "{name}: {v}");
            let uploads = work.path().join("drafts/boundary-test/uploads");
            if want == StatusCode::OK {
                let atts = v["attachments"].as_array().unwrap();
                assert_eq!(atts.len(), sizes.len(), "{name}");
                for (a, size) in atts.iter().zip(&sizes) {
                    assert_eq!(a["size"].as_u64(), Some(*size), "{name}");
                    let abs = a["abs"].as_str().unwrap();
                    assert_eq!(std::fs::metadata(abs).unwrap().len(), *size, "{name}");
                }
            } else {
                assert_eq!(v["error"], CHAT_UPLOAD_LIMIT_MESSAGE, "{name}");
                assert_eq!(
                    std::fs::read_dir(&uploads).unwrap().count(),
                    0,
                    "{name}: oversized upload saved files"
                );
            }
        }
    }
}
