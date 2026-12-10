use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::Response;
use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use std::io::Write;
use std::path::PathBuf;

use crate::middleware::console_headers;

/// Fallback handler for non-`/api/` routes.
/// Serves static files from `ARTEX_WEBUI_DIR` (if configured) with gzip + ETag +
/// immutable caching for `/_next/static/*`, or falls back to SPA `index.html`,
/// or returns 404 when no static UI directory is present (e.g. `next dev` mode).
pub async fn webui_fallback(req: Request) -> Response {
    let raw_path = req.uri().path().to_string();
    let accepts_gzip = req
        .headers()
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("gzip"))
        .unwrap_or(false);
    let if_none_match = req
        .headers()
        .get(header::IF_NONE_MATCH)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string());

    let webui_dir = std::env::var("ARTEX_WEBUI_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    let mut resp = match webui_dir {
        Some(dir) if dir.is_dir() => {
            serve_from_dir(&dir, &raw_path, accepts_gzip, if_none_match.as_deref()).await
        }
        _ => Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("404 page not found"))
            .unwrap(),
    };
    console_headers(resp.headers_mut());
    resp
}

async fn serve_from_dir(
    dir: &std::path::Path,
    raw_path: &str,
    accepts_gzip: bool,
    if_none_match: Option<&str>,
) -> Response {
    let trimmed = raw_path.trim_start_matches('/');
    let rel = if trimmed.is_empty() {
        "index.html"
    } else {
        trimmed
    };

    // Reject path traversal
    if rel.split('/').any(|seg| seg == ".." || seg == ".") {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("not found"))
            .unwrap();
    }

    let candidate = dir.join(rel);
    let target = if candidate.is_file() {
        candidate
    } else {
        let html_candidate = dir.join(format!("{rel}.html"));
        if html_candidate.is_file() {
            html_candidate
        } else {
            let idx = dir.join("index.html");
            if idx.is_file() {
                idx
            } else {
                return Response::builder()
                    .status(StatusCode::NOT_FOUND)
                    .body(Body::from("not found"))
                    .unwrap();
            }
        }
    };

    let Ok(bytes) = tokio::fs::read(&target).await else {
        return Response::builder()
            .status(StatusCode::NOT_FOUND)
            .body(Body::from("not found"))
            .unwrap();
    };

    let ctype = content_type_for(&target);
    let immutable = rel.starts_with("_next/static/");
    let cache_control = if immutable {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };

    let (body_bytes, is_gzip) = if accepts_gzip && bytes.len() >= 1024 && is_compressible(ctype) {
        let mut enc = GzEncoder::new(Vec::new(), Compression::best());
        if enc.write_all(&bytes).is_ok() {
            if let Ok(gz) = enc.finish() {
                if gz.len() < bytes.len() {
                    (gz, true)
                } else {
                    (bytes, false)
                }
            } else {
                (bytes, false)
            }
        } else {
            (bytes, false)
        }
    } else {
        (bytes, false)
    };

    let mut hasher = Sha256::new();
    hasher.update(&body_bytes);
    let digest = hex::encode(&hasher.finalize()[..16]);
    let etag = if is_gzip {
        format!("\"{digest}-gzip\"")
    } else {
        format!("\"{digest}\"")
    };

    if let Some(inm) = if_none_match {
        if inm == etag {
            return Response::builder()
                .status(StatusCode::NOT_MODIFIED)
                .header(header::ETAG, etag)
                .header(header::CACHE_CONTROL, cache_control)
                .body(Body::empty())
                .unwrap();
        }
    }

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, ctype)
        .header(header::VARY, "Accept-Encoding")
        .header(header::CACHE_CONTROL, cache_control)
        .header(header::ETAG, etag);
    if is_gzip {
        builder = builder.header(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    }
    builder.body(Body::from(body_bytes)).unwrap()
}

fn content_type_for(path: &std::path::Path) -> &'static str {
    match path.extension().and_then(|s| s.to_str()).unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "application/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        "ico" => "image/x-icon",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

fn is_compressible(ctype: &str) -> bool {
    ctype.starts_with("text/")
        || ctype.starts_with("application/javascript")
        || ctype.starts_with("application/json")
        || ctype.starts_with("image/svg+xml")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[tokio::test]
    async fn webui_serves_files_etag_gzip_and_blocks_traversal() {
        let dir = tempdir().expect("tempdir");
        std::fs::write(dir.path().join("index.html"), b"<html>hi</html>").unwrap();
        std::fs::write(dir.path().join("about.html"), b"<html>about</html>").unwrap();
        std::fs::create_dir_all(dir.path().join("_next/static")).unwrap();
        let big_js = "console.log('hello');\n".repeat(120);
        std::fs::write(dir.path().join("_next/static/app.js"), big_js.as_bytes()).unwrap();

        // Root falls back to index.html
        let resp = serve_from_dir(dir.path(), "/", false, None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-cache");

        // Path traversal rejected
        let resp = serve_from_dir(dir.path(), "/../etc/passwd", false, None).await;
        assert_eq!(resp.status(), StatusCode::NOT_FOUND);

        // Extensionless .html fallback
        let resp = serve_from_dir(dir.path(), "/about", false, None).await;
        assert_eq!(resp.status(), StatusCode::OK);

        // Immutable cache + gzip + ETag + 304
        let resp = serve_from_dir(dir.path(), "/_next/static/app.js", true, None).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers().get(header::CACHE_CONTROL).unwrap(),
            "public, max-age=31536000, immutable"
        );
        assert_eq!(resp.headers().get(header::CONTENT_ENCODING).unwrap(), "gzip");
        let etag = resp.headers().get(header::ETAG).unwrap().to_str().unwrap().to_string();
        assert!(etag.ends_with("-gzip\""));

        let resp_304 = serve_from_dir(dir.path(), "/_next/static/app.js", true, Some(&etag)).await;
        assert_eq!(resp_304.status(), StatusCode::NOT_MODIFIED);
    }
}
