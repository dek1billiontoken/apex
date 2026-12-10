use crate::dingtalk::dingtalk_signed_url;
use crate::feishu::feishu_sign;
use crate::http::{parse_url, validate_http_url};

const SIGN_TEST_TS_MILLIS: i64 = 1700000000000;
const SIGN_TEST_SECRET: &str = "SECtest123";
const DINGTALK_EXPECTED: &str = "w3RMHXzixTMdzr8OHJUmVLS4IoPJVdu+Ut1LE48MePE=";
const FEISHU_EXPECTED: &str = "Hd4xFWQU6R6ad4nzy4ETIznzlqebqH7xcTFVmONTudo=";

fn get_query_param(raw_url: &str, key: &str) -> Option<String> {
    let u = parse_url(raw_url).ok()?;
    for pair in u.raw_query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key {
                return Some(url_decode(v));
            }
        }
    }
    None
}

fn url_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""),
                16,
            ) {
                out.push(b);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[test]
fn test_dingtalk_sign_matches_reference() {
    let got = dingtalk_signed_url(
        "https://oapi.dingtalk.com/robot/send?access_token=tok",
        SIGN_TEST_SECRET,
        SIGN_TEST_TS_MILLIS,
    )
    .expect("signing failed");
    assert_eq!(
        get_query_param(&got, "sign").as_deref(),
        Some(DINGTALK_EXPECTED)
    );
    assert_eq!(
        get_query_param(&got, "timestamp").as_deref(),
        Some("1700000000000")
    );
    assert_eq!(
        get_query_param(&got, "access_token").as_deref(),
        Some("tok")
    );
}

#[test]
fn test_feishu_sign_matches_reference() {
    let got = feishu_sign("1700000000000", SIGN_TEST_SECRET);
    assert_eq!(got, FEISHU_EXPECTED);
}

#[test]
fn test_sign_algorithms_differ() {
    let ts = "1700000000000";
    let ding_url =
        dingtalk_signed_url("https://example.com/hook", SIGN_TEST_SECRET, SIGN_TEST_TS_MILLIS)
            .unwrap();
    let ding_sign = get_query_param(&ding_url, "sign").unwrap();
    assert_ne!(ding_sign, feishu_sign(ts, SIGN_TEST_SECRET));
}

#[test]
fn test_dingtalk_no_secret_leaves_url_untouched() {
    let hook = "https://oapi.dingtalk.com/robot/send?access_token=tok";
    let got = dingtalk_signed_url(hook, "", SIGN_TEST_TS_MILLIS).unwrap();
    assert_eq!(got, hook);
}

#[test]
fn test_validate_http_url() {
    for s in ["https://example.com/hook", "http://10.0.0.1:8080/x?y=1"] {
        assert!(validate_http_url(s).is_ok(), "{:?} should be accepted", s);
    }
    for s in [
        "",
        "file:///etc/passwd",
        "ftp://example.com",
        "https://",
        "gopher://x",
    ] {
        assert!(validate_http_url(s).is_err(), "{:?} should be rejected", s);
    }
}
