use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use axum::middleware::Next;
use std::net::IpAddr;
use std::sync::Arc;
use url::Url;

use crate::error::ApiError;
use crate::Server;

pub fn extract_token(headers: &HeaderMap) -> Option<&str> {
    let val = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    val.strip_prefix("Bearer ")
}

fn is_loopback_host(host: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    if h == "localhost" {
        return true;
    }
    h.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

fn host_with_port(host: &str, scheme: &str) -> String {
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        "443"
    } else {
        "80"
    };
    if let Ok(u) = Url::parse(&format!("{scheme}://{host}")) {
        let port = u.port().map(|p| p.to_string()).unwrap_or_else(|| default_port.to_string());
        let name = u.host_str().unwrap_or("").to_ascii_lowercase();
        format!("{name}:{port}")
    } else {
        format!("{}:{default_port}", host.to_ascii_lowercase())
    }
}

fn origin_matches_request(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Ok(parsed) = Url::parse(origin) else {
        return false;
    };
    let Some(origin_host) = parsed.host_str() else {
        return false;
    };
    let origin_host_port = match parsed.port() {
        Some(p) => format!("{origin_host}:{p}"),
        None => origin_host.to_string(),
    };
    let req_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let scheme = if headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        == Some("https")
    {
        "https"
    } else {
        "http"
    };
    parsed.scheme().eq_ignore_ascii_case(scheme)
        && host_with_port(&origin_host_port, scheme) == host_with_port(req_host, scheme)
}

fn loopback_origin(headers: &HeaderMap) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Ok(parsed) = Url::parse(origin) else {
        return false;
    };
    let Some(origin_host) = parsed.host_str() else {
        return false;
    };
    let req_host = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let target_host = Url::parse(&format!("http://{req_host}"))
        .ok()
        .and_then(|u| u.host_str().map(|s| s.to_string()))
        .unwrap_or_default();
    is_loopback_host(origin_host) && is_loopback_host(&target_host)
}

pub async fn cors_mw(req: Request<Body>, next: Next) -> Response<Body> {
    let headers = req.headers().clone();
    let is_options = req.method() == Method::OPTIONS;
    let allowed_origin = if origin_matches_request(&headers) || loopback_origin(&headers) {
        headers.get(header::ORIGIN).cloned()
    } else {
        None
    };

    if is_options {
        let mut resp = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .body(Body::empty())
            .unwrap();
        if let Some(orig) = allowed_origin {
            let h = resp.headers_mut();
            h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, orig);
            h.insert(header::VARY, HeaderValue::from_static("Origin"));
            h.insert(
                header::ACCESS_CONTROL_ALLOW_METHODS,
                HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
            );
            h.insert(
                header::ACCESS_CONTROL_ALLOW_HEADERS,
                HeaderValue::from_static("Authorization, Content-Type"),
            );
        }
        return resp;
    }

    let mut resp = next.run(req).await;
    if let Some(orig) = allowed_origin {
        let h = resp.headers_mut();
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, orig);
        h.insert(header::VARY, HeaderValue::from_static("Origin"));
        h.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
        );
        h.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Authorization, Content-Type"),
        );
    }
    resp
}

pub async fn security_headers_mw(
    State(srv): State<Arc<Server>>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    // isHTTPS: X-Forwarded-Proto is only believed when the peer is a trusted proxy.
    let is_https = req
        .headers()
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        == Some("https")
        && req
            .extensions()
            .get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
            .is_some_and(|ci| crate::auth::is_trusted_ip(ci.0.ip(), &srv.trusted_proxies));

    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("same-origin"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("SAMEORIGIN"));
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("frame-ancestors 'self'; img-src 'self' data: blob:"),
    );
    if is_https {
        h.insert(
            header::STRICT_TRANSPORT_SECURITY,
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    resp
}

pub fn console_headers(h: &mut HeaderMap) {
    h.insert(
        header::HeaderName::from_static("permissions-policy"),
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    );
    h.insert(
        header::HeaderName::from_static("cross-origin-opener-policy"),
        HeaderValue::from_static("same-origin"),
    );
    h.insert(
        header::HeaderName::from_static("cross-origin-resource-policy"),
        HeaderValue::from_static("same-origin"),
    );
}

pub async fn no_store_mw(req: Request<Body>, next: Next) -> Response<Body> {
    let is_posture = req.uri().path() == "/api/target-gate/posture";
    let mut resp = next.run(req).await;
    if is_posture {
        resp.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-store"),
        );
    }
    resp
}

pub async fn require_auth_mw(
    State(srv): State<Arc<Server>>,
    mut req: Request<Body>,
    next: Next,
) -> Result<Response<Body>, ApiError> {
    let p = req.uri().path();
    if p.starts_with("/api/auth/") || p == "/api/health" || p == "/api/ready" {
        return Ok(next.run(req).await);
    }
    let tok = extract_token(req.headers())
        .ok_or_else(|| ApiError::unauthorized("Unauthorized"))?
        .to_string();
    let claims = srv
        .auth
        .session_ok(Some(srv.db()), &tok)
        .await
        .ok_or_else(|| ApiError::unauthorized("Unauthorized"))?;
    req.extensions_mut().insert(claims);
    Ok(next.run(req).await)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::routing::get;
    use axum::Router;
    use tower::ServiceExt;

    #[test]
    fn extract_token_and_origin_helpers() {
        let mut h = HeaderMap::new();
        assert_eq!(extract_token(&h), None);
        h.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(extract_token(&h), None);
        h.insert(header::AUTHORIZATION, "Bearer tok-123".parse().unwrap());
        assert_eq!(extract_token(&h), Some("tok-123"));

        let mut h_same = HeaderMap::new();
        h_same.insert(header::HOST, "example.com".parse().unwrap());
        h_same.insert(header::ORIGIN, "http://example.com".parse().unwrap());
        assert!(origin_matches_request(&h_same));

        let mut h_loop = HeaderMap::new();
        h_loop.insert(header::HOST, "127.0.0.1:8787".parse().unwrap());
        h_loop.insert(header::ORIGIN, "http://localhost:3000".parse().unwrap());
        assert!(loopback_origin(&h_loop));

        let mut h_foreign = HeaderMap::new();
        h_foreign.insert(header::HOST, "127.0.0.1:8787".parse().unwrap());
        h_foreign.insert(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(!origin_matches_request(&h_foreign));
        assert!(!loopback_origin(&h_foreign));
    }

    #[tokio::test]
    async fn cors_and_no_store_middleware_behavior() {
        let app = Router::new()
            .route("/api/target-gate/posture", get(|| async { "ok" }))
            .route("/api/other", get(|| async { "ok" }))
            .layer(axum::middleware::from_fn(no_store_mw))
            .layer(axum::middleware::from_fn(cors_mw));

        let req_posture = Request::builder()
            .uri("/api/target-gate/posture")
            .header(header::HOST, "127.0.0.1:8787")
            .header(header::ORIGIN, "http://localhost:3000")
            .body(Body::empty())
            .unwrap();
        let resp = app.clone().oneshot(req_posture).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.headers().get(header::CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            resp.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).unwrap(),
            "http://localhost:3000"
        );

        let req_foreign_opt = Request::builder()
            .method(Method::OPTIONS)
            .uri("/api/other")
            .header(header::HOST, "example.com")
            .header(header::ORIGIN, "https://evil.example")
            .body(Body::empty())
            .unwrap();
        let resp_opt = app.oneshot(req_foreign_opt).await.unwrap();
        assert_eq!(resp_opt.status(), StatusCode::NO_CONTENT);
        assert!(resp_opt.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN).is_none());
    }
}
