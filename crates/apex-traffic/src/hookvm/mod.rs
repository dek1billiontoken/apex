pub mod ast;
pub mod eval;
pub mod parser;

pub use ast::Program;
pub use eval::{
    Request, Response, RunOptions, VmError, DEFAULT_MAX_MEMORY, DEFAULT_MAX_REGEX_BYTES,
    DEFAULT_MAX_STEPS, MAX_CALL_DEPTH,
};
pub use parser::{compile, MAX_SOURCE_BYTES};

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
}
