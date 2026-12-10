use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};

use serde_json::Value;

use crate::channel::ConfigMap;
use crate::event::{Item, Message};
use crate::render::itoa;

pub fn single_msg() -> Message {
    Message {
        items: vec![Item {
            finding_id: 42,
            name: r#"login page "SQL injection" risk"#.to_string(),
            vulnclass: "SQL injection".to_string(),
            severity: "high".to_string(),
            summary: "param id\nunfiltered leads to injection".to_string(),
            assets: vec!["a.example.com".to_string(), "b.example.com".to_string()],
            detail_url: "https://artex.local/function/findings/detail?id=42".to_string(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

pub fn batch_msg(n: usize) -> Message {
    let mut m = Message {
        batch: true,
        window_minutes: 30,
        home_url: "https://artex.local/function/findings".to_string(),
        ..Default::default()
    };
    for i in 0..n {
        m.items.push(Item {
            finding_id: (i + 1) as i64,
            name: format!("vuln{}", itoa((i + 1) as isize)),
            vulnclass: "XSS".to_string(),
            severity: "medium".to_string(),
            summary: "reflected cross-site scripting".to_string(),
            assets: vec!["target.example.com".to_string()],
            ..Default::default()
        });
    }
    m
}

#[derive(Debug, Clone)]
pub struct HttpReq {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub raw_body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct HttpResp {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResp {
    pub fn json(status: u16, body: &str) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: body.as_bytes().to_vec(),
        }
    }

    pub fn redirect(status: u16, location: &str) -> Self {
        Self {
            status,
            headers: vec![("Location".to_string(), location.to_string())],
            body: Vec::new(),
        }
    }
}

pub struct TestHttpServer {
    pub url: String,
    addr: String,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestHttpServer {
    pub fn start<F>(handler: F) -> Self
    where
        F: Fn(HttpReq) -> HttpResp + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let local_addr = listener.local_addr().expect("local_addr");
        let addr = local_addr.to_string();
        let url = format!("http://{}", addr);
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_clone = Arc::clone(&shutdown);
        let handler = Arc::new(handler);

        let handle = thread::spawn(move || {
            for stream in listener.incoming() {
                if shutdown_clone.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = stream else {
                    break;
                };
                let h = Arc::clone(&handler);
                if let Some(req) = read_http_request(&mut stream) {
                    let resp = h(req);
                    write_http_response(&mut stream, &resp);
                }
            }
        });

        Self {
            url,
            addr,
            shutdown,
            handle: Some(handle),
        }
    }

    pub fn reply(status: u16, body: &str) -> Self {
        let body = body.to_string();
        Self::start(move |_| HttpResp::json(status, &body))
    }

    pub fn capture_post<F>(resp_body: &str, assert_fn: F) -> Self
    where
        F: Fn(Option<Value>, &HttpReq) + Send + Sync + 'static,
    {
        let resp_body = resp_body.to_string();
        Self::start(move |req| {
            let parsed = if !req.raw_body.is_empty() {
                Some(serde_json::from_slice::<Value>(&req.raw_body).unwrap_or_else(|e| {
                    panic!(
                        "request body is not valid JSON: {}\nraw: {}",
                        e,
                        String::from_utf8_lossy(&req.raw_body)
                    )
                }))
            } else {
                None
            };
            assert_fn(parsed, &req);
            HttpResp::json(200, &resp_body)
        })
    }
}

impl Drop for TestHttpServer {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> Option<HttpReq> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).ok()? == 0 {
        return None;
    }
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut raw_body = vec![0u8; content_len];
    if content_len > 0 {
        reader.read_exact(&mut raw_body).ok()?;
    }

    Some(HttpReq {
        method,
        path,
        headers,
        raw_body,
    })
}

fn write_http_response(stream: &mut TcpStream, resp: &HttpResp) {
    let reason = match resp.status {
        200 => "OK",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        408 => "Request Timeout",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let mut out = format!("HTTP/1.1 {} {}\r\n", resp.status, reason);
    for (k, v) in &resp.headers {
        out.push_str(&format!("{}: {}\r\n", k, v));
    }
    out.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        resp.body.len()
    ));
    let _ = stream.write_all(out.as_bytes());
    let _ = stream.write_all(&resp.body);
    let _ = stream.flush();
}

pub struct FakeSmtpState {
    pub rcpt_reply: String,
    pub mail_reply: String,
    pub advertise_auth: bool,
    pub data: String,
    pub commands: Vec<String>,
}

pub struct FakeSmtp {
    pub host: String,
    pub port: u16,
    pub state: Arc<Mutex<FakeSmtpState>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl FakeSmtp {
    pub fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind smtp 127.0.0.1:0");
        let addr = listener.local_addr().expect("local_addr");
        let port = addr.port();
        let state = Arc::new(Mutex::new(FakeSmtpState {
            rcpt_reply: "250 OK".to_string(),
            mail_reply: "250 OK".to_string(),
            advertise_auth: false,
            data: String::new(),
            commands: Vec::new(),
        }));
        let shutdown = Arc::new(AtomicBool::new(false));
        let st = Arc::clone(&state);
        let sd = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            for conn in listener.incoming() {
                if sd.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(mut stream) = conn else {
                    break;
                };
                let Ok(clone) = stream.try_clone() else {
                    continue;
                };
                let mut reader = BufReader::new(clone);
                let _ = stream.write_all(b"220 fake.local ESMTP ready\r\n");
                let _ = stream.flush();
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                    let trimmed = line.trim_end_matches(&['\r', '\n'][..]).to_string();
                    st.lock().unwrap().commands.push(trimmed.clone());

                    if trimmed.starts_with("EHLO") || trimmed.starts_with("HELO") {
                        let adv = st.lock().unwrap().advertise_auth;
                        let _ = stream.write_all(b"250-fake.local\r\n");
                        if adv {
                            let _ = stream.write_all(b"250-AUTH PLAIN\r\n");
                        }
                        let _ = stream.write_all(b"250 8BITMIME\r\n");
                    } else if trimmed.starts_with("AUTH") {
                        let _ = stream.write_all(b"235 2.7.0 Authentication successful\r\n");
                    } else if trimmed.starts_with("MAIL FROM") {
                        let reply = st.lock().unwrap().mail_reply.clone();
                        let _ = stream.write_all(format!("{}\r\n", reply).as_bytes());
                    } else if trimmed.starts_with("RCPT TO") {
                        let reply = st.lock().unwrap().rcpt_reply.clone();
                        let _ = stream.write_all(format!("{}\r\n", reply).as_bytes());
                    } else if trimmed.starts_with("DATA") {
                        let _ = stream.write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n");
                        let _ = stream.flush();
                        let mut sb = String::new();
                        loop {
                            let mut dl = String::new();
                            match reader.read_line(&mut dl) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                            if dl.trim_end_matches(&['\r', '\n'][..]) == "." {
                                break;
                            }
                            sb.push_str(&dl);
                        }
                        st.lock().unwrap().data = sb;
                        let _ = stream.write_all(b"250 2.0.0 Ok: queued as FAKE1\r\n");
                    } else if trimmed.starts_with("QUIT") {
                        let _ = stream.write_all(b"221 2.0.0 Bye\r\n");
                        let _ = stream.flush();
                        break;
                    } else {
                        let _ = stream.write_all(b"250 OK\r\n");
                    }
                    let _ = stream.flush();
                }
            }
        });

        Self {
            host: "127.0.0.1".to_string(),
            port,
            state,
            shutdown,
            handle: Some(handle),
        }
    }

    pub fn body(&self) -> String {
        self.state.lock().unwrap().data.clone()
    }

    pub fn saw_command(&self, prefix: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .commands
            .iter()
            .any(|c| c.starts_with(prefix))
    }

    pub fn commands(&self) -> Vec<String> {
        self.state.lock().unwrap().commands.clone()
    }
}

impl Drop for FakeSmtp {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(format!("{}:{}", self.host, self.port));
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

pub fn email_cfg(f: &FakeSmtp, extra: Option<ConfigMap>) -> ConfigMap {
    let mut cfg = ConfigMap::new();
    cfg.insert("host".to_string(), Value::String(f.host.clone()));
    cfg.insert("port".to_string(), serde_json::json!(f.port));
    cfg.insert(
        "from".to_string(),
        Value::String("artex@example.com".to_string()),
    );
    cfg.insert(
        "to".to_string(),
        serde_json::json!(["a@example.com", "b@example.com"]),
    );
    if let Some(ex) = extra {
        for (k, v) in ex {
            cfg.insert(k, v);
        }
    }
    cfg
}

pub fn assert_no_secret(text: &str, secret: &str) {
    assert!(
        !text.contains(secret),
        "error text leaked the credential {:?}:\n    {}",
        secret,
        text
    );
}
