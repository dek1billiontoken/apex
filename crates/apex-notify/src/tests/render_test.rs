use crate::render::{
    asset_line, one_line, truncate_bytes, truncate_html, truncate_runes, ELLIPSIS,
};
use crate::{at_least, status_label};

#[test]
fn test_truncate_bytes_keeps_valid_utf8() {
    let inputs = [
        "éééééé".to_string(),
        "mixed éé content content".to_string(),
        "aébécédé".to_string(),
        "🔴🟠🟡🔵".to_string(),
        "éé".repeat(100),
    ];
    for inp in &inputs {
        for max in 1..=(inp.len() + 2) {
            let got = truncate_bytes(inp, max as isize);
            assert!(
                got.len() <= max,
                "input {:?} max={}: result of {} bytes exceeds limit",
                inp,
                max,
                got.len()
            );
            if inp.len() <= max {
                assert_eq!(
                    &got, inp,
                    "input {:?} max={}: content modified despite being within limit",
                    inp, max
                );
            }
        }
    }
}

#[test]
fn test_truncate_bytes_zero_means_unlimited() {
    let long = "x".repeat(10000);
    assert_eq!(truncate_bytes(&long, 0), long);
    assert_eq!(truncate_bytes(&long, -5), long);
}

#[test]
fn test_truncate_bytes_ellipsis_budget() {
    let got = truncate_bytes("abcdefgh", 1);
    assert!(
        got.len() <= 1,
        "with max=1 result {:?} has length {}, over limit",
        got,
        got.len()
    );
    let got5 = truncate_bytes("abcdefgh", 5);
    assert!(
        got5.ends_with(ELLIPSIS),
        "expected ellipsis, got {:?}",
        got5
    );
}

#[test]
fn test_truncate_runes_counts_characters_not_bytes() {
    let s = "éééééééééé";
    let got = truncate_runes(s, 5);
    assert_eq!(got.chars().count(), 5);
    assert!(truncate_bytes(s, 5).chars().count() < 5);
}

#[test]
fn test_one_line_collapses_whitespace() {
    let got = one_line("first line\n\nsecond line\twith tab   spaces", 0);
    assert!(!got.contains('\n') && !got.contains('\t'));
    assert!(!got.contains("  "));

    let got4 = one_line("éééééééééé", 4);
    assert_eq!(got4.chars().count(), 4);
}

#[test]
fn test_truncate_html_never_cuts_tag_in_half() {
    let s = r#"<b>Title</b>bodybodybody<a href="https://example.com/very/long/path">View details</a>"#;
    let total = s.chars().count();
    for max in 1..=(total + 2) {
        let got = truncate_html(s, max as isize);
        assert!(
            got.chars().count() <= max,
            "max={}: result of {} chars exceeds limit",
            max,
            got.chars().count()
        );
        if let Some(lt) = got.rfind('<') {
            assert!(
                got[lt..].contains('>'),
                "max={}: tail tag was cut in half -> {:?}",
                max,
                got
            );
        }
    }
}

#[test]
fn test_asset_line_omits_excess() {
    assert_eq!(asset_line(&[], 3), "");
    assert_eq!(
        asset_line(&["a".to_string(), "b".to_string()], 3),
        "a, b"
    );
    assert_eq!(
        asset_line(
            &[
                "a".to_string(),
                "b".to_string(),
                "c".to_string(),
                "d".to_string(),
                "e".to_string()
            ],
            2
        ),
        "a, b and 3 more"
    );
    assert_eq!(
        asset_line(
            &[
                "a".to_string(),
                "b".to_string(),
                "c".to_string(),
                "d".to_string(),
                "e".to_string(),
                "f".to_string(),
                "g".to_string(),
                "h".to_string()
            ],
            3
        ),
        "a, b, c and 5 more"
    );
}

#[test]
fn test_severity_and_status_labels() {
    assert!(!at_least("", "low"));
    assert!(at_least("critical", ""));
    assert_eq!(status_label("fixed"), "Fixed");
    assert_eq!(status_label("weird_status"), "weird_status");
}

#[test]
fn test_truncate_html_never_cuts_entity() {
    let s = "aaaa&amp;bbbb&lt;cccc&quot;dddd";
    let total = s.chars().count();
    for max in 1..=(total + 2) {
        let got = truncate_html(s, max as isize);
        if let Some(amp) = got.rfind('&') {
            assert!(
                got[amp..].contains(';'),
                "max={}: entity fragment left at tail {:?}",
                max,
                &got[amp..]
            );
        }
        assert!(!got.contains("&amp\0"));
    }
}
