use crate::outbound::{safe_text, CODE_OMITTED, REDACTED};

#[test]
fn test_safe_text_drops_code_and_masks_secrets() {
    let inp = [
        "Found SQL injection on /login.",
        "```http",
        "POST /login HTTP/1.1",
        "Cookie: sid=abc123def456",
        "```",
        "Logged in as admin with password=Hunter2Hunter2 and the stored one s3cr3t-Value.",
        "Authorization: Bearer abcdefghijklmnop",
        "token: eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.c2lnbmF0dXJlX3ZhbHVl",
        "aws AKIAABCDEFGHIJKLMNOP",
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEowIBAAKCAQEA",
        "-----END RSA PRIVATE KEY-----",
        "Next: try the admin panel.",
    ]
    .join("\n");

    let out = safe_text(
        &inp,
        &["s3cr3t-Value".to_string(), "pin".to_string()],
        0,
    );
    for leak in [
        "abc123def456",
        "POST /login",
        "Hunter2Hunter2",
        "s3cr3t-Value",
        "abcdefghijklmnop",
        "eyJhbGci",
        "AKIAABCDEFGHIJKLMNOP",
        "MIIEowIBAAKCAQEA",
    ] {
        assert!(!out.contains(leak), "leaked {:?} in:\n{}", leak, out);
    }
    for keep in [
        "Found SQL injection on /login.",
        CODE_OMITTED,
        &format!("Logged in as admin with password={}", REDACTED),
        &format!("Authorization: {}", REDACTED),
        "Next: try the admin panel.",
    ] {
        assert!(out.contains(keep), "missing {:?} in:\n{}", keep, out);
    }
    assert!(safe_text("ping the host", &["pin".to_string()], 0).contains("ping"));
}

#[test]
fn test_safe_text_unclosed_fence_and_cut() {
    let out1 = safe_text("Summary first.\n```\nraw response body", &[], 0);
    assert!(
        !out1.contains("raw response"),
        "an unclosed code block leaked: {:?}",
        out1
    );

    let out2 = safe_text(&"a".repeat(50), &[], 10);
    assert_eq!(out2.chars().count(), 10);
    assert!(out2.ends_with('…'));
}

#[test]
fn test_safe_text_review_cases() {
    let cases = [
        (
            "quoted value with spaces",
            r#""password": "correct horse battery""#,
            vec!["correct", "horse", "battery"],
        ),
        (
            "session cookies",
            "PHPSESSID=8f2a9c1d77e04b and connect.sid=s%3Aabc123def",
            vec!["8f2a9c1d77e04b", "abc123def"],
        ),
        (
            "tilde fence",
            "Found it:\n~~~\nuser=admin&pw=Winter2026!\n~~~\ndone",
            vec!["Winter2026!", "user=admin"],
        ),
        (
            "indented code",
            "Reproduce with:\n\n    curl -u admin:Winter2026! https://target.example/api\n\nThen check.",
            vec!["Winter2026!", "curl -u"],
        ),
        (
            "curl -u in prose",
            "I ran curl -u admin:Winter2026! https://target.example/api",
            vec!["Winter2026!"],
        ),
        (
            "curl -u quoted with spaces",
            r#"I ran curl -u "admin:my pass 2026!" https://target.example/api"#,
            vec!["my", "pass", "2026!"],
        ),
        (
            "api keys in prose",
            "keys sk-proj-AbCdEf1234567890XyZ and ghp_1234567890abcdefghijABCDEFGHIJ012345 work",
            vec!["AbCdEf1234567890XyZ", "ghp_1234567890"],
        ),
        (
            "credentials in a URL",
            "connect to https://admin:Winter2026!@db.target.example:5432/prod now",
            vec!["Winter2026!", "admin:"],
        ),
    ];

    for (name, inp, leaks) in cases {
        let out = safe_text(inp, &[], 0);
        for leak in leaks {
            assert!(
                !out.contains(leak),
                "{}: {:?} leaked in {:?}",
                name,
                leak,
                out
            );
        }
    }

    for keep in [
        "The inside of the session looked fine.",
        "Run the assessment again tomorrow.",
        "We used 1200 tokens today.",
        "Visit https://target.example/login next.",
    ] {
        assert_eq!(safe_text(keep, &[], 0), keep);
    }
}
