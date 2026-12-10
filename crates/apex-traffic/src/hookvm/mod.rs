pub mod ast;
pub mod eval;
pub mod parser;

pub use ast::Program;
pub use eval::{
    Request, Response, RunOptions, VmError, DEFAULT_MAX_MEMORY, DEFAULT_MAX_REGEX_BYTES,
    DEFAULT_MAX_STEPS, MAX_CALL_DEPTH,
};
pub use parser::{compile, ALLOWED_IMPORTS, MAX_SOURCE_BYTES};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compile_and_run_request_hook() {
        let src = r#"
package hook

import (
    "strings"
    "crypto/hmac"
)

func OnRequest(req *Request) error {
    req.SetHeader("X-Signed", hmac.SHA256Hex("secret", req.Body))
    if strings.Contains(req.Path, "old") {
        req.Path = strings.ReplaceAll(req.Path, "old", "new")
    }
    return nil
}
"#;
        let prog = compile("request", src).expect("compile");
        let mut req = Request {
            scheme: "https".into(),
            host: "api.example.com".into(),
            port: "443".into(),
            method: "POST".into(),
            path: "/v1/old".into(),
            body: b"hello".to_vec(),
            ..Default::default()
        };
        prog.run_request(&mut req, RunOptions::default()).expect("run");
        assert_eq!(req.path, "/v1/new");
        assert!(req.headers.contains_key("X-Signed"));
    }

    #[test]
    fn test_forbidden_host_mutation_and_readonly_request() {
        let src = r#"
package hook

func OnRequest(req *Request) error {
    req.Host = "evil.com"
    return nil
}
"#;
        let prog = compile("request", src).expect("compile");
        let mut req = Request {
            host: "api.example.com".into(),
            ..Default::default()
        };
        let err = prog.run_request(&mut req, RunOptions::default()).unwrap_err();
        assert!(matches!(err, VmError::ForbiddenMutation(_)));

        let resp_src = r#"
package hook

func OnResponse(req *Request, resp *Response) error {
    req.SetHeader("X-Mut", "1")
    return nil
}
"#;
        let rprog = compile("response", resp_src).expect("compile");
        let mut resp = Response {
            status: 200,
            ..Default::default()
        };
        let err = rprog
            .run_response(&req, &mut resp, RunOptions::default())
            .unwrap_err();
        assert!(matches!(err, VmError::ForbiddenMutation(_)));
    }

    #[test]
    fn test_step_limit_and_validation() {
        let loop_src = r#"
package hook

func OnRequest(req *Request) error {
    for {
    }
    return nil
}
"#;
        let prog = compile("request", loop_src).expect("compile");
        let mut req = Request::default();
        let err = prog
            .run_request(
                &mut req,
                RunOptions {
                    max_steps: 50,
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert_eq!(err, VmError::StepLimit);

        let bad_import = r#"
package hook
import "os"
func OnRequest(req *Request) error { return nil }
"#;
        assert!(compile("request", bad_import).is_err());

        let bad_go = r#"
package hook
func OnRequest(req *Request) error {
    go helper()
    return nil
}
func helper() {}
"#;
        assert!(compile("request", bad_go).is_err());
    }

    #[test]
    fn test_json_and_base64_stdlib() {
        let src = r#"
package hook

import (
    "encoding/json"
    "encoding/base64"
)

func OnResponse(req *Request, resp *Response) error {
    v, err := json.Decode(resp.Body)
    if err != nil {
        return err
    }
    m := v.(map[string]any)
    m["token"] = base64.StdEncodingEncodeToString([]byte("abc"))
    raw, err := json.Marshal(m)
    if err != nil {
        return err
    }
    resp.Body = raw
    return nil
}
"#;
        let prog = compile("response", src).expect("compile");
        let req = Request::default();
        let mut resp = Response {
            status: 200,
            body: br#"{"ok":true}"#.to_vec(),
            ..Default::default()
        };
        prog.run_response(&req, &mut resp, RunOptions::default())
            .expect("run");
        let v: serde_json::Value = serde_json::from_slice(&resp.body).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["token"], "YWJj");
    }

    #[test]
    fn test_validation_rejects_forbidden_constructs() {
        let cases = [
            ("wrong package", "package main\nfunc OnRequest(req *Request) error { return nil }"),
            ("package var", "package hook\nvar x = 1\nfunc OnRequest(req *Request) error { return nil }"),
            ("package type", "package hook\ntype T struct{}\nfunc OnRequest(req *Request) error { return nil }"),
            ("init func", "package hook\nfunc init() {}\nfunc OnRequest(req *Request) error { return nil }"),
            ("dot import", "package hook\nimport . \"strings\"\nfunc OnRequest(req *Request) error { return nil }"),
            ("blank import", "package hook\nimport _ \"strings\"\nfunc OnRequest(req *Request) error { return nil }"),
            ("defer", "package hook\nfunc OnRequest(req *Request) error { defer f(); return nil }\nfunc f() {}"),
            ("switch", "package hook\nfunc OnRequest(req *Request) error { switch req.Method { case \"GET\": }; return nil }"),
            ("goto", "package hook\nfunc OnRequest(req *Request) error { goto end; return nil }"),
            ("addr-of", "package hook\nfunc OnRequest(req *Request) error { x := 1; _ = &x; return nil }"),
            ("func lit", "package hook\nfunc OnRequest(req *Request) error { _ = func() {}; return nil }"),
            ("forbidden builtin println", "package hook\nfunc OnRequest(req *Request) error { println(\"hi\"); return nil }"),
            ("forbidden builtin recover", "package hook\nfunc OnRequest(req *Request) error { recover(); return nil }"),
            ("wrong phase", "package hook\nfunc OnRequest(req *Request) error { return nil }"),
        ];
        for (name, src) in cases {
            let phase = if name == "wrong phase" { "response" } else { "request" };
            assert!(compile(phase, src).is_err(), "expected validation failure for {name}");
        }
        assert!(ALLOWED_IMPORTS.contains("strings"));
        assert!(!ALLOWED_IMPORTS.contains("os"));
    }

    #[test]
    fn test_stdlib_url_hex_sha256_regexp_strconv_bytes() {
        let src = r#"
package hook

import (
    "strings"
    "bytes"
    "encoding/hex"
    "encoding/base64"
    "net/url"
    "regexp"
    "crypto/sha256"
    "strconv"
    "errors"
)

func OnRequest(req *Request) error {
    parts := strings.Split("ab", "")
    req.SetHeader("X-Split-Len", strconv.Itoa(len(parts)))

    unesc, err := url.QueryUnescape("hello+world%26more%3D1")
    if err != nil {
        return err
    }
    req.SetHeader("X-Unesc", unesc)

    _, badErr := url.QueryUnescape("bad%ZZ")
    if badErr == nil {
        return errors.New("expected bad escape error")
    }

    q, err := url.ParseQuery("a=1&b=two")
    if err != nil {
        return err
    }
    req.SetHeader("X-Encoded", url.EncodeQuery(q))

    req.SetHeader("X-Hex", hex.EncodeToString([]byte("hi")))
    req.SetHeader("X-Sha", sha256.Sum256Hex([]byte("abc")))
    req.SetHeader("X-B64U", base64.URLEncodingEncodeToString([]byte("a?b")))

    ok, err := regexp.MatchString("v[0-9]+", req.Path)
    if err != nil || !ok {
        return errors.New("regex mismatch")
    }
    req.Path = regexp.ReplaceAllString("v[0-9]+", req.Path, "v2")
    req.Body = bytes.ReplaceAll(req.Body, []byte("foo"), []byte("bar"))
    return nil
}
"#;
        let prog = compile("request", src).expect("compile");
        let mut req = Request {
            path: "/api/v1/items".into(),
            body: b"foo-foo".to_vec(),
            ..Default::default()
        };
        prog.run_request(&mut req, RunOptions::default()).expect("run");
        assert_eq!(req.headers.get("X-Split-Len").unwrap()[0], "2");
        assert_eq!(req.headers.get("X-Unesc").unwrap()[0], "hello world&more=1");
        assert_eq!(req.headers.get("X-Encoded").unwrap()[0], "a=1&b=two");
        assert_eq!(req.headers.get("X-Hex").unwrap()[0], "6869");
        assert_eq!(
            req.headers.get("X-Sha").unwrap()[0],
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(req.path, "/api/v2/items");
        assert_eq!(req.body, b"bar-bar");
    }
}
