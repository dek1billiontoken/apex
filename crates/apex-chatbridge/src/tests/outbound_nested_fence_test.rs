use crate::outbound::{safe_text, CODE_OMITTED};

#[test]
fn test_safe_text_nested_fences() {
    let cases = [
        (
            "4-backtick fence around an http block",
            "Summary line.\n````\n```http\nPOST /login HTTP/1.1\nX-Custom-Proof: inner-evidence-marker\n```\n````\nAfter.",
            vec!["inner-evidence-marker", "POST /login", "http"],
            vec!["Summary line.", "After.", CODE_OMITTED],
        ),
        (
            "4-backtick fence around a json block",
            "Summary line.\n````\n```json\n{\"user\": \"admin\", \"note\": \"inner evidence body\"}\n```\n````\nAfter.",
            vec!["inner evidence body", "json"],
            vec!["Summary line.", "After.", CODE_OMITTED],
        ),
        (
            "markdown fence quoting inline triple backticks",
            "See this:\n````markdown\nSome **markdown** quoting ```code inside``` here.\n````\nDone.",
            vec!["code inside", "markdown"],
            vec!["See this:", "Done.", CODE_OMITTED],
        ),
        (
            "5-backtick fence around a 4-backtick fence",
            "A\n`````\n````\nstill code\n````\n`````\nB",
            vec!["still code"],
            vec!["A", "B"],
        ),
        (
            "tilde fence inside a backtick fence",
            "A\n```\n~~~\ninner tilde text\n~~~\n```\nB",
            vec!["inner tilde text"],
            vec!["A", "B"],
        ),
        (
            "backtick fence inside a tilde fence",
            "A\n~~~~\n```\ninner backtick text\n```\n~~~~\nB",
            vec!["inner backtick text"],
            vec!["A", "B"],
        ),
        (
            "a shorter run does not close",
            "A\n````\nfirst\n```\nsecond part\n````\nB",
            vec!["first", "second part"],
            vec!["A", "B"],
        ),
        (
            "unclosed long fence runs to the end",
            "Keep this.\n`````\nevidence body never closed\n```\nmore",
            vec!["evidence body", "more"],
            vec!["Keep this.", CODE_OMITTED],
        ),
        (
            "a closing run followed by text does not close",
            "A\n```\nx\n``` not a closer\nhidden evidence\n```\nB",
            vec!["not a closer", "hidden evidence"],
            vec!["A", "B"],
        ),
        (
            "a closing run indented four spaces does not close",
            "A\n```\nx\n    ```\nhidden evidence\n```\nB",
            vec!["hidden evidence"],
            vec!["A", "B"],
        ),
        (
            "fences indented up to three spaces",
            "A\n   ````\n```\nhidden evidence\n```\n  ````\nB",
            vec!["hidden evidence"],
            vec!["A", "B"],
        ),
        (
            "nested fences inside a blockquote",
            "A\n> ````\n> ```http\n> hidden evidence\n> ```\n> ````\nB",
            vec!["hidden evidence"],
            vec!["A", "B"],
        ),
        (
            "a longer run closes a container fence",
            "A\n> ```\n> hidden evidence\n> ````\nB",
            vec!["hidden evidence"],
            vec!["A", "B"],
        ),
        (
            "nested fences inside an unordered list item",
            "- ````\n  ```http\n  SECRET_1\n  ```\n  LEAKED_EVIDENCE_HERE\n  ````\nAfter.",
            vec!["SECRET_1", "LEAKED_EVIDENCE_HERE", "http"],
            vec!["After."],
        ),
        (
            "nested fences inside an ordered list item",
            "1. ````\n   ```http\n   SECRET_1\n   ```\n   LEAKED_EVIDENCE_HERE\n   ````\nAfter.",
            vec!["SECRET_1", "LEAKED_EVIDENCE_HERE", "http"],
            vec!["After."],
        ),
        (
            "nested fences collapsed to one line",
            "Title ```` ```http hidden evidence ``` ```` after",
            vec!["hidden evidence"],
            vec!["Title", "after"],
        ),
        (
            "a fence line interrupts a paragraph that has a stray run",
            "text ```\nfoo\n```\nhidden evidence",
            vec!["foo", "hidden evidence"],
            vec!["text"],
        ),
    ];

    for (name, inp, leaks, keeps) in cases {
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
        for keep in keeps {
            assert!(
                out.contains(keep),
                "{}: {:?} missing in {:?}",
                name,
                keep,
                out
            );
        }
    }
}

#[test]
fn test_safe_text_inline_triple_backticks() {
    let cases = [
        (
            "Use ```id``` here.",
            format!("Use {} here.", CODE_OMITTED),
        ),
        (
            "```a``` then prose",
            format!("{} then prose", CODE_OMITTED),
        ),
        (
            "two ``x`` backticks stay",
            "two ``x`` backticks stay".to_string(),
        ),
        (
            "Found it:\n```\nbody\n```\ndone",
            format!("Found it:\n{}\ndone", CODE_OMITTED),
        ),
        (
            "Found it:\n~~~ sh\nbody\n~~~\ndone",
            format!("Found it:\n{}\ndone", CODE_OMITTED),
        ),
    ];
    for (inp, want) in cases {
        assert_eq!(safe_text(inp, &[], 0), want, "inp={:?}", inp);
    }
}
