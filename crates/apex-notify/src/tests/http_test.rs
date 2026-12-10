use crate::channel::{is_permanent, CallContext};
use crate::http::do_json;
use crate::tests::helpers::TestHttpServer;

#[test]
fn test_do_json_classifies_http_status() {
    let cases = [
        ("200 success is not an error", 200u16, false),
        ("429 rate limit is retryable", 429, false),
        ("408 request timeout is retryable", 408, false),
        ("500 server error is retryable", 500, false),
        ("502 gateway error is retryable", 502, false),
        ("503 service unavailable is retryable", 503, false),
        ("400 bad parameters is permanent", 400, true),
        ("401 auth failure is permanent", 401, true),
        ("403 forbidden is permanent", 403, true),
        ("404 not found is permanent", 404, true),
    ];
    for (name, status, permanent) in cases {
        let srv = TestHttpServer::reply(status, r#"{"detail":"upstream says no"}"#);
        let res = do_json(
            &CallContext::default(),
            "GET",
            &srv.url,
            None,
            None,
        );
        if status < 300 {
            assert!(res.is_ok(), "{}: 2xx should not error: {:?}", name, res);
            continue;
        }
        let err = res.expect_err(&format!("{}: non-2xx should error", name));
        assert_eq!(
            is_permanent(Some(&err)),
            permanent,
            "{}: HTTP {} permanent classification wrong: {:?}",
            name,
            status,
            err
        );
        assert!(
            err.to_string().contains(&status.to_string()),
            "{}: error message should carry HTTP status code {}, got {}",
            name,
            status,
            err
        );
    }
}

#[test]
fn test_do_json_includes_response_snippet() {
    let srv = TestHttpServer::reply(400, r#"{"error":"invalid webhook token"}"#);
    let err = do_json(
        &CallContext::default(),
        "GET",
        &srv.url,
        None,
        None,
    )
    .expect_err("should error");
    assert!(
        err.to_string().contains("invalid webhook token"),
        "error message should bring back the peer's description, got {}",
        err
    );
}

#[test]
fn test_do_json_snippet_is_single_line_and_bounded() {
    let long = "x".repeat(5000);
    let srv = TestHttpServer::reply(500, &format!("line1\nline2\r\n\tline3 {}", long));
    let err = do_json(
        &CallContext::default(),
        "GET",
        &srv.url,
        None,
        None,
    )
    .expect_err("should error");
    let msg = err.to_string();
    assert!(
        !msg.contains('\r') && !msg.contains('\n') && !msg.contains('\t'),
        "error message should be compressed to a single line, got {:?}",
        msg
    );
    assert!(
        msg.len() <= 400,
        "error message too long ({} bytes): {:?}",
        msg.len(),
        msg
    );
}

#[test]
fn test_do_json_rejects_oversized_response() {
    let huge = "A".repeat(1 << 20);
    let srv = TestHttpServer::reply(400, &huge);
    let err = do_json(
        &CallContext::default(),
        "GET",
        &srv.url,
        None,
        None,
    )
    .expect_err("should error");
    let msg = err.to_string();
    assert!(
        msg.len() <= 400,
        "oversized responses should be read length-capped and truncated, error message length {}",
        msg.len()
    );
}
