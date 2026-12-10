use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use apex_notify::{is_masked, AllowLocalTargetsGuard, CallContext, ConfigMap};
use chrono::{DateTime, Utc};
use serde_json::Value;

use crate::bridge::{Button, Transport};
use crate::config::{mask_config, prepare_config_update};
use crate::telegram::{
    truncate_utf16, utf16_len, ChatBridgeError, TelegramTransport, KIND_TELEGRAM,
    TELEGRAM_TEXT_LIMIT, TELEGRAM_TOAST_LIMIT,
};

const TEST_TOKEN: &str = "123456789:AAtest_token-abcdefghijklmnop";

type AnswerFn = Box<dyn Fn() -> (u16, String) + Send + Sync>;

struct FakeTelegramState {
    calls: Vec<String>,
    bodies: HashMap<String, Value>,
    answers: HashMap<String, AnswerFn>,
}

struct FakeTelegram {
    _guard: AllowLocalTargetsGuard,
    addr: String,
    state: Arc<Mutex<FakeTelegramState>>,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl FakeTelegram {
    fn start() -> (Self, ConfigMap) {
        let guard = AllowLocalTargetsGuard::new(true);
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0");
        let addr = listener.local_addr().unwrap().to_string();
        let url = format!("http://{}", addr);

        let state = Arc::new(Mutex::new(FakeTelegramState {
            calls: Vec::new(),
            bodies: HashMap::new(),
            answers: HashMap::new(),
        }));
        let shutdown = Arc::new(AtomicBool::new(false));
        let st_c = Arc::clone(&state);
        let sd_c = Arc::clone(&shutdown);

        let handle = thread::spawn(move || {
            for conn in listener.incoming() {
                if sd_c.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = conn else {
                    break;
                };
                let st = Arc::clone(&st_c);
                thread::spawn(move || {
                    handle_conn(stream, st);
                });
            }
        });

        let mut cfg = ConfigMap::new();
        cfg.insert("bot_token".to_string(), Value::String(TEST_TOKEN.to_string()));
        cfg.insert("base_url".to_string(), Value::String(url));
        (
            Self {
                _guard: guard,
                addr,
                state,
                shutdown,
                handle: Some(handle),
            },
            cfg,
        )
    }

    fn on(&self, method: &str, body: &str, status: u16) {
        let body = body.to_string();
        self.state.lock().unwrap().answers.insert(
            method.to_string(),
            Box::new(move || (status, body.clone())),
        );
    }

    fn on_fn<F>(&self, method: &str, f: F)
    where
        F: Fn() -> (u16, String) + Send + Sync + 'static,
    {
        self.state
            .lock()
            .unwrap()
            .answers
            .insert(method.to_string(), Box::new(f));
    }

    fn body(&self, method: &str) -> Value {
        self.state
            .lock()
            .unwrap()
            .bodies
            .get(method)
            .cloned()
            .unwrap_or(Value::Null)
    }
}

impl Drop for FakeTelegram {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn handle_conn(mut stream: TcpStream, state: Arc<Mutex<FakeTelegramState>>) {
    let Ok(clone) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(clone);
    let mut req_line = String::new();
    if reader.read_line(&mut req_line).unwrap_or(0) == 0 {
        return;
    }
    let path = req_line.split_whitespace().nth(1).unwrap_or("");
    let mut content_len = 0usize;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse().unwrap_or(0);
            }
        }
    }
    let mut raw_body = vec![0u8; content_len];
    if content_len > 0 && reader.read_exact(&mut raw_body).is_err() {
        return;
    }

    let prefix = format!("/bot{}/", TEST_TOKEN);
    let (status, resp_body) = if let Some(method) = path.strip_prefix(&prefix) {
        let parsed: Value = serde_json::from_slice(&raw_body).unwrap_or(Value::Null);
        let ans_opt = {
            let mut st = state.lock().unwrap();
            st.calls.push(method.to_string());
            st.bodies.insert(method.to_string(), parsed);
            st.answers.get(method).map(|f| f())
        };
        ans_opt.unwrap_or_else(|| (200, r#"{"ok":true,"result":true}"#.to_string()))
    } else {
        (
            404,
            r#"{"ok":false,"error_code":404,"description":"Not Found"}"#.to_string(),
        )
    };

    let out = format!(
        "HTTP/1.1 {} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        resp_body.len(),
        resp_body
    );
    let _ = stream.write_all(out.as_bytes());
    let _ = stream.flush();
}

#[test]
fn test_telegram_validate() {
    let tr = TelegramTransport;
    let cases = [
        ("missing token", serde_json::json!({})),
        ("malformed token", serde_json::json!({"bot_token": "not-a-token"})),
        (
            "path injection",
            serde_json::json!({"bot_token": "123:abcdefghijklmnopqrstuvwxyz/../x"}),
        ),
        (
            "bad base url",
            serde_json::json!({"bot_token": TEST_TOKEN, "base_url": "ftp://example.com"}),
        ),
    ];
    for (name, v) in cases {
        let cfg: ConfigMap = serde_json::from_value(v).unwrap();
        assert!(tr.validate(&cfg).is_err(), "{}: want error", name);
    }

    let ok1: ConfigMap = serde_json::from_value(serde_json::json!({"bot_token": TEST_TOKEN})).unwrap();
    tr.validate(&ok1).expect("valid config refused");

    let ok2: ConfigMap = serde_json::from_value(serde_json::json!({
        "bot_token": TEST_TOKEN,
        "base_url": "https://bot-api.example.com"
    }))
    .unwrap();
    tr.validate(&ok2).expect("https base_url refused");
}

#[test]
fn test_telegram_validate_requires_https() {
    let tr = TelegramTransport;
    let cfg: ConfigMap = serde_json::from_value(serde_json::json!({
        "bot_token": TEST_TOKEN,
        "base_url": "http://bot-api.example.com"
    }))
    .unwrap();
    {
        let _g = AllowLocalTargetsGuard::new(false);
        let err = tr.validate(&cfg).expect_err("plain http should fail");
        assert!(err.contains("https"), "err = {}", err);
    }
    {
        let _g = AllowLocalTargetsGuard::new(true);
        tr.validate(&cfg).expect("plain http with local opt-in");
    }
}

#[test]
fn test_truncate_utf16() {
    let cases = [
        ("hello", 5, "hello"),
        ("hello!", 5, "hell…"),
        ("éééééé", 5, "éééé…"),
        ("ab😀cd", 5, "ab😀…"),
        ("ab😀cd", 4, "ab…"),
    ];
    for (inp, n, want) in cases {
        let got = truncate_utf16(inp, n);
        assert_eq!(got, want, "truncate_utf16({:?}, {})", inp, n);
        assert!(utf16_len(&got) <= n);
    }
}

#[test]
fn test_telegram_poll_parses_and_sends_offset() {
    let (f, cfg) = FakeTelegram::start();
    f.on(
        "getUpdates",
        r#"{"ok":true,"result":[
            {"update_id":41,"message":{"date":1763726400,"chat":{"id":-100123,"type":"group"},"from":{"id":7,"is_bot":false,"username":"op"},"text":"/help"}},
            {"update_id":42,"my_chat_member":{}}
        ]}"#,
        200,
    );
    let got = TelegramTransport
        .poll(&CallContext::default(), &cfg, 41)
        .expect("poll");
    assert_eq!(got.len(), 2);
    let u = &got[0];
    assert_eq!(u.id, 41);
    assert_eq!(u.chat_id, "-100123");
    assert_eq!(u.chat_type, "group");
    assert_eq!(u.user_id, "7");
    assert_eq!(u.user_name, "op");
    assert_eq!(u.text, "/help");
    assert!(!u.from_bot);
    assert_eq!(u.date, DateTime::<Utc>::from_timestamp(1763726400, 0));

    assert_eq!(got[1].id, 42);
    assert!(got[1].text.is_empty());

    let body = f.body("getUpdates");
    assert_eq!(body["offset"], serde_json::json!(41));
    assert_eq!(body["timeout"], serde_json::json!(25));
    assert_eq!(
        body["allowed_updates"],
        serde_json::json!(["message", "callback_query"])
    );
}

#[test]
fn test_telegram_send_is_plain_text_and_truncated() {
    let (f, cfg) = FakeTelegram::start();
    let long = "é".repeat(TELEGRAM_TEXT_LIMIT + 50);
    TelegramTransport
        .send(&CallContext::default(), &cfg, "100", &long)
        .expect("send");
    let body = f.body("sendMessage");
    assert!(body.get("parse_mode").is_none());
    let text = body["text"].as_str().unwrap();
    assert_eq!(utf16_len(text), TELEGRAM_TEXT_LIMIT);
    assert!(text.ends_with('…'));
    assert_eq!(body["chat_id"], Value::String("100".to_string()));

    TelegramTransport
        .send(
            &CallContext::default(),
            &cfg,
            "100",
            &"😀".repeat(TELEGRAM_TEXT_LIMIT),
        )
        .expect("send emoji");
    let text2 = f.body("sendMessage")["text"].as_str().unwrap().to_string();
    assert!(utf16_len(&text2) <= TELEGRAM_TEXT_LIMIT);
    assert!(text2.ends_with('…'));

    assert!(TelegramTransport
        .send(&CallContext::default(), &cfg, "@someone", "x")
        .is_err());
}

#[test]
fn test_telegram_identity() {
    let (f, cfg) = FakeTelegram::start();
    f.on(
        "getMe",
        r#"{"ok":true,"result":{"id":123456789,"is_bot":true,"username":"artex_bot","first_name":"ARTEX"}}"#,
        200,
    );
    let id = TelegramTransport
        .identity(&CallContext::default(), &cfg)
        .expect("identity");
    assert_eq!(id.username, "artex_bot");
    assert_eq!(id.id, "123456789");
    assert_eq!(id.name, "ARTEX");
}

#[test]
fn test_telegram_errors_never_carry_the_token() {
    let (f, cfg) = FakeTelegram::start();
    f.on(
        "getMe",
        r#"{"ok":false,"error_code":401,"description":"Unauthorized"}"#,
        401,
    );
    let err = TelegramTransport
        .identity(&CallContext::default(), &cfg)
        .expect_err("401");
    assert!(err.to_string().contains("token was rejected"));

    f.on(
        "getUpdates",
        r#"{"ok":false,"error_code":409,"description":"Conflict: terminated by other getUpdates request"}"#,
        409,
    );
    let err = TelegramTransport
        .poll(&CallContext::default(), &cfg, 0)
        .expect_err("409");
    assert!(err.to_string().contains("another poller"));

    f.on(
        "sendMessage",
        r#"{"ok":false,"error_code":429,"description":"Too Many Requests","parameters":{"retry_after":7}}"#,
        429,
    );
    let err = TelegramTransport
        .send(&CallContext::default(), &cfg, "1", "x")
        .expect_err("429");
    match err {
        ChatBridgeError::RetryAfter(ra) => assert_eq!(ra.after, Duration::from_secs(7)),
        other => panic!("expected RetryAfter, got {:?}", other),
    }

    let dead: ConfigMap = serde_json::from_value(serde_json::json!({
        "bot_token": TEST_TOKEN,
        "base_url": "http://127.0.0.1:1"
    }))
    .unwrap();
    let err = TelegramTransport
        .identity(&CallContext::default(), &dead)
        .expect_err("dial error");
    let msg = err.to_string();
    assert!(!msg.contains("AAtest_token") && !msg.contains("/bot"));
}

#[test]
fn test_telegram_poll_honours_cancel() {
    let (f, cfg) = FakeTelegram::start();
    let pair = Arc::new((Mutex::new(false), Condvar::new()));
    let pair_c = Arc::clone(&pair);
    f.on_fn("getUpdates", move || {
        let (lock, cvar) = &*pair_c;
        let mut released = lock.lock().unwrap();
        while !*released {
            released = cvar.wait(released).unwrap();
        }
        (200, r#"{"ok":true,"result":[]}"#.to_string())
    });

    let ctx = CallContext::background();
    let ctx_c = ctx.clone();
    thread::spawn(move || {
        thread::sleep(Duration::from_millis(50));
        ctx_c.cancel();
    });

    let start = Instant::now();
    let err = TelegramTransport
        .poll(&ctx, &cfg, 0)
        .expect_err("should cancel");
    assert_eq!(err, ChatBridgeError::Canceled);
    assert!(start.elapsed() < Duration::from_secs(5));

    let (lock, cvar) = &*pair;
    *lock.lock().unwrap() = true;
    cvar.notify_all();
}

#[test]
fn test_config_mask_and_prepare() {
    let mut stored = ConfigMap::new();
    stored.insert("bot_token".to_string(), Value::String(TEST_TOKEN.to_string()));
    let masked = mask_config(KIND_TELEGRAM, &stored);
    let tok_masked = masked["bot_token"].as_str().unwrap();
    assert!(is_masked(tok_masked) && !tok_masked.contains("AAtest"));

    let mut inc1 = ConfigMap::new();
    inc1.insert(
        "bot_token".to_string(),
        Value::String(tok_masked.to_string()),
    );
    let got = prepare_config_update(KIND_TELEGRAM, Some(&stored), &inc1).expect("keep");
    assert_eq!(got["bot_token"], Value::String(TEST_TOKEN.to_string()));

    let mut inc2 = ConfigMap::new();
    inc2.insert(
        "bot_token".to_string(),
        Value::String(tok_masked.to_string()),
    );
    inc2.insert(
        "base_url".to_string(),
        Value::String("https://tg.example.com".to_string()),
    );
    assert!(prepare_config_update(KIND_TELEGRAM, Some(&stored), &inc2).is_err());

    let mut inc3 = ConfigMap::new();
    inc3.insert("bot_token".to_string(), Value::String(TEST_TOKEN.to_string()));
    inc3.insert(
        "base_url".to_string(),
        Value::String("https://tg.example.com".to_string()),
    );
    let got = prepare_config_update(KIND_TELEGRAM, Some(&stored), &inc3).expect("dest change");
    assert_eq!(
        got["base_url"],
        Value::String("https://tg.example.com".to_string())
    );

    assert!(mask_config("nope", &stored).is_empty());
}

#[test]
fn test_telegram_validate_user_id() {
    let tr = TelegramTransport;
    for ok in ["7", "123456789"] {
        assert!(tr.validate_user_id(ok).is_ok(), "{:?}", ok);
    }
    for bad in ["", "0", "-100", "@op", "12a"] {
        assert!(tr.validate_user_id(bad).is_err(), "{:?}", bad);
    }
}

#[test]
fn test_telegram_buttons_edit_and_callbacks() {
    let (f, cfg) = FakeTelegram::start();
    let tr = TelegramTransport;
    let ctx = CallContext::default();

    f.on("sendMessage", r#"{"ok":true,"result":{"message_id":321}}"#, 200);
    let id = tr
        .send_buttons(
            &ctx,
            &cfg,
            "100",
            "Approve?",
            &[vec![
                Button {
                    text: "Allow".to_string(),
                    data: "ap:n:a".to_string(),
                },
                Button {
                    text: "Block".to_string(),
                    data: "ap:n:d".to_string(),
                },
            ]],
        )
        .expect("send_buttons");
    assert_eq!(id, "321");

    let kb = &f.body("sendMessage")["reply_markup"]["inline_keyboard"][0];
    assert_eq!(kb[0]["callback_data"], Value::String("ap:n:a".to_string()));
    assert_eq!(kb[1]["text"], Value::String("Block".to_string()));

    assert!(tr
        .send_buttons(
            &ctx,
            &cfg,
            "100",
            "x",
            &[vec![Button {
                text: "big".to_string(),
                data: "d".repeat(65),
            }]],
        )
        .is_err());

    tr.edit_text(&ctx, &cfg, "100", "321", "Decided")
        .expect("edit_text");
    let eb = f.body("editMessageText");
    assert_eq!(eb["message_id"], serde_json::json!(321));
    assert_eq!(eb["text"], Value::String("Decided".to_string()));
    assert!(eb.get("reply_markup").is_none());

    f.on(
        "editMessageText",
        r#"{"ok":false,"error_code":400,"description":"Bad Request: message is not modified"}"#,
        400,
    );
    tr.edit_text(&ctx, &cfg, "100", "321", "Decided")
        .expect("unchanged message is not an error");

    tr.answer_callback(&ctx, &cfg, "cb-9", &"x".repeat(300))
        .expect("answer_callback");
    let ab = f.body("answerCallbackQuery");
    assert_eq!(ab["callback_query_id"], Value::String("cb-9".to_string()));
    assert!(utf16_len(ab["text"].as_str().unwrap()) <= TELEGRAM_TOAST_LIMIT);

    f.on(
        "getUpdates",
        r#"{"ok":true,"result":[{"update_id":7,"callback_query":{"id":"cb-1","from":{"id":42,"username":"op"},"data":"ap:n:d","message":{"message_id":321,"chat":{"id":-100,"type":"supergroup"}}}}]}"#,
        200,
    );
    let ups = tr.poll(&ctx, &cfg, 0).expect("poll callback");
    assert_eq!(ups.len(), 1);
    let u = &ups[0];
    assert_eq!(u.callback_id, "cb-1");
    assert_eq!(u.callback_data, "ap:n:d");
    assert_eq!(u.message_id, "321");
    assert_eq!(u.chat_id, "-100");
    assert_eq!(u.chat_type, "supergroup");
    assert_eq!(u.user_id, "42");
    assert!(u.text.is_empty());
    assert_eq!(
        f.body("getUpdates")["allowed_updates"][1],
        Value::String("callback_query".to_string())
    );
}
