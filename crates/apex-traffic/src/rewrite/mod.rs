pub mod compile;
pub mod engine;
pub mod matchers_export;
pub mod rule;
pub mod trace;

pub use compile::{compile, ErrorLog, LastError, Options, Set};
pub use engine::{
    header_del, header_get, header_set, header_values, HeaderMap, Input, Request, Response, Result,
};
pub use matchers_export::{
    body_dependent_headers, fingerprint, has_connection_header, is_body_allowed_for_status,
    is_valid_path_query, is_valid_token, sha256_hex, validate_header_target, validate_header_value,
    CompiledMatchers,
};
pub use rule::{
    validate, Action, HeaderMatcher, Matchers, Phase, Rule, ACTION_DELETE_HEADER,
    ACTION_REPLACE_BODY, ACTION_REPLACE_HEADER, ACTION_REPLACE_URL, ACTION_SET_BODY,
    ACTION_SET_HEADER, ACTION_SET_METHOD, ACTION_SET_PATH_QUERY, ACTION_SET_STATUS,
    MAX_BODY_SIZE, MAX_EXPANSION, MAX_PATTERN_SIZE, MAX_VALUE_SIZE,
};
pub use trace::{
    TraceLine, ERR_CLASS_EXPANSION, ERR_CLASS_INVALID_URL, ERR_CLASS_PANIC, ERR_CLASS_TRANSPORT,
    OUTCOME_APPLIED, OUTCOME_ERROR, OUTCOME_SKIPPED, REASON_BINARY, REASON_BODY_TOO_LARGE,
    REASON_CONNECTION_HEADER, REASON_CONTENT_ENCODING, REASON_NO_BODY_ALLOWED, REASON_STREAM,
    SOURCE_KIND_HOOK, SOURCE_KIND_RULE,
};

#[cfg(test)]
mod tests {
    use super::*;

    fn basic_req() -> Request {
        let mut h = HeaderMap::new();
        header_set(&mut h, "X-Test", "hello".into());
        Request {
            method: "GET".into(),
            url: "https://api.example.com/v1/users?page=1".into(),
            host: "api.example.com".into(),
            path_query: "/v1/users?page=1".into(),
            header: h,
            body: b"req-body".to_vec(),
        }
    }

    #[test]
    fn test_rule_validation_and_actions() {
        let bad = Rule {
            id: 1,
            name: "".into(),
            enabled: true,
            phase: Phase::Request,
            priority: 1,
            matchers: Matchers::default(),
            actions: vec![],
            note: "".into(),
        };
        assert!(validate(&bad).is_err());

        let forbidden_hdr = Rule {
            id: 2,
            name: "host-hdr".into(),
            enabled: true,
            phase: Phase::Request,
            priority: 1,
            matchers: Matchers::default(),
            actions: vec![Action {
                typ: ACTION_SET_HEADER.into(),
                name: "Host".into(),
                value: "evil.com".into(),
                ..Default::default()
            }],
            note: "".into(),
        };
        assert!(validate(&forbidden_hdr).is_err());

        let ok = Rule {
            id: 3,
            name: "set-hdr".into(),
            enabled: true,
            phase: Phase::Request,
            priority: 1,
            matchers: Matchers {
                host: "*.example.com".into(),
                methods: vec!["GET".into()],
                ..Default::default()
            },
            actions: vec![Action {
                typ: ACTION_SET_HEADER.into(),
                name: "X-Injected".into(),
                value: "1".into(),
                ..Default::default()
            }],
            note: "".into(),
        };
        assert!(validate(&ok).is_ok());
    }

    #[test]
    fn test_engine_apply_and_taint() {
        let log = ErrorLog::new();
        let rules = vec![
            Rule {
                id: 10,
                name: "auth".into(),
                enabled: true,
                phase: Phase::Request,
                priority: 1,
                matchers: Matchers {
                    host: "api.example.com".into(),
                    ..Default::default()
                },
                actions: vec![
                    Action {
                        typ: ACTION_SET_HEADER.into(),
                        name: "Authorization".into(),
                        value: "Bearer secret".into(),
                        sensitive: true,
                        ..Default::default()
                    },
                    Action {
                        typ: ACTION_REPLACE_URL.into(),
                        regex: r"page=\d+".into(),
                        value: "page=2".into(),
                        ..Default::default()
                    },
                ],
                note: "".into(),
            },
        ];
        let set = compile(
            &rules,
            Options {
                trace_key: b"test-key".to_vec(),
                errors: Some(log),
            },
        );
        let res = set.apply(
            Phase::Request,
            Input {
                request: basic_req(),
                ..Default::default()
            },
        );
        assert!(res.changed);
        assert_eq!(res.request.request_uri(), "/v1/users?page=2");
        assert_eq!(header_get(&res.request.header, "Authorization"), "Bearer secret");
        assert!(res.tainted.get("header:Authorization").copied().unwrap_or(false));
        assert_eq!(res.lines.len(), 2);
        let auth_line = res.lines.iter().find(|l| l.field == "header:Authorization").unwrap();
        assert!(auth_line.after.is_none());
        assert!(!auth_line.after_hash.is_empty());
    }

    #[test]
    fn test_response_phase_status_and_body() {
        let rules = vec![Rule {
            id: 20,
            name: "resp-mod".into(),
            enabled: true,
            phase: Phase::Response,
            priority: 1,
            matchers: Matchers {
                status: vec!["4xx".into()],
                ..Default::default()
            },
            actions: vec![
                Action {
                    typ: ACTION_SET_STATUS.into(),
                    value: "200".into(),
                    ..Default::default()
                },
                Action {
                    typ: ACTION_REPLACE_BODY.into(),
                    regex: "error".into(),
                    value: "ok".into(),
                    ..Default::default()
                },
            ],
            note: "".into(),
        }];
        let set = compile(&rules, Options::default());
        let mut resp_h = HeaderMap::new();
        header_set(&mut resp_h, "Content-Length", "5".into());
        let res = set.apply(
            Phase::Response,
            Input {
                request: basic_req(),
                response: Response {
                    status: 404,
                    header: resp_h,
                    body: b"error".to_vec(),
                },
                ..Default::default()
            },
        );
        assert!(res.changed);
        assert_eq!(res.response.status, 200);
        assert_eq!(res.response.body, b"ok");
        assert!(header_get(&res.response.header, "Content-Length").is_empty());
    }
}
