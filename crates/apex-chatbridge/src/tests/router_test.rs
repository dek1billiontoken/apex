use std::sync::{Arc, Mutex};

use apex_notify::CallContext;
use chrono::{DateTime, Duration, TimeZone, Utc};

use crate::bridge::{
    get_transport, normalize_allowed_chats, Update, CHAT_TYPE_PRIVATE, MAX_ALLOWED_CHATS,
};
use crate::router::{
    Access, CallbackReply, Command, Decision, Request, Router, MAX_REFUSED_CHATS, MAX_UPDATE_AGE,
};
use crate::telegram::KIND_TELEGRAM;

fn test_now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 11, 21, 12, 0, 0).unwrap()
}

fn test_router() -> Router {
    Router {
        bot_user_name: "artex_bot".to_string(),
        now: Some(Arc::new(test_now)),
        commands: vec![Command {
            name: "echo".to_string(),
            usage: "<text>".to_string(),
            summary: "repeat the text".to_string(),
            run: Arc::new(|_, req| format!("echo:{}:{}", req.args, req.user_name)),
        }],
        ..Default::default()
    }
}

fn msg(chat: &str, text: &str) -> Update {
    Update {
        id: 1,
        chat_id: chat.to_string(),
        chat_type: CHAT_TYPE_PRIVATE.to_string(),
        user_id: "7".to_string(),
        user_name: "op".to_string(),
        text: text.to_string(),
        date: Some(test_now() - Duration::seconds(1)),
        ..Default::default()
    }
}

#[test]
fn test_route_allowed_command() {
    let r = test_router();
    let acc = Access {
        chats: vec!["100".to_string()],
        ..Default::default()
    };
    let (d, reply) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("100", "/echo  hello world "),
    );
    assert_eq!(d, Decision::Handled);
    assert_eq!(reply, "echo:hello world:op");
}

#[test]
fn test_route_command_addressed_to_this_or_other_bot() {
    let r = test_router();
    let acc = Access {
        chats: vec!["100".to_string()],
        ..Default::default()
    };
    let (d, reply) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("100", "/ECHO@Artex_Bot x"),
    );
    assert_eq!(d, Decision::Handled);
    assert!(reply.starts_with("echo:x"));

    let (d, reply) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("100", "/echo@other_bot x"),
    );
    assert_eq!(d, Decision::Ignored);
    assert!(reply.is_empty());
}

#[test]
fn test_route_command_args_after_newline_or_tab() {
    let r = test_router();
    let acc = Access {
        chats: vec!["100".to_string()],
        ..Default::default()
    };
    let cases = [
        ("/echo\nhello", "echo:hello:op"),
        ("/echo\thello", "echo:hello:op"),
        ("/echo@artex_bot\nhello", "echo:hello:op"),
        ("/echo hello\nworld", "echo:hello\nworld:op"),
    ];
    for (text, want) in cases {
        let (d, reply) = r.route(
            &CallContext::default(),
            KIND_TELEGRAM,
            &acc,
            &msg("100", text),
        );
        assert_eq!(d, Decision::Handled);
        assert_eq!(reply, want);
    }
}

#[test]
fn test_route_unknown_chat_refused_once_then_muted() {
    let r = test_router();
    let acc = Access {
        chats: vec!["100".to_string()],
        ..Default::default()
    };
    let (d, reply) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("555", "/echo hi"),
    );
    assert_eq!(d, Decision::Refused);
    assert!(reply.contains("555"));
    assert!(!reply.contains("echo"));

    for _ in 0..3 {
        let (d, reply) = r.route(
            &CallContext::default(),
            KIND_TELEGRAM,
            &acc,
            &msg("555", "hello?"),
        );
        assert_eq!(d, Decision::Muted);
        assert!(reply.is_empty());
    }
}

#[test]
fn test_route_empty_allowlist_refuses_everyone() {
    let r = test_router();
    let (d, _) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &Access::default(),
        &msg("100", "/help"),
    );
    assert_eq!(d, Decision::Refused);
}

#[test]
fn test_route_refusal_memory_is_bounded() {
    let r = test_router();
    let acc = Access::default();
    for i in 0..MAX_REFUSED_CHATS {
        r.route(
            &CallContext::default(),
            KIND_TELEGRAM,
            &acc,
            &msg(&format!("c{}", i), "hi"),
        );
    }
    let (d, reply) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("brand-new", "hi"),
    );
    assert_eq!(d, Decision::Refused);
    assert!(reply.contains("brand-new"));
    assert!(r.refused.lock().unwrap().len() <= MAX_REFUSED_CHATS);

    let (d, _) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("brand-new", "again"),
    );
    assert_eq!(d, Decision::Muted);
}

#[test]
fn test_router_keep_refusals() {
    let prev = test_router();
    let acc = Access::default();
    prev.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("555", "hi"),
    );
    let next = test_router();
    next.keep_refusals(Some(&prev));

    let (d, reply) = next.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("555", "hi"),
    );
    assert_eq!(d, Decision::Muted);
    assert!(reply.is_empty());

    let (d, _) = next.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("556", "hi"),
    );
    assert_eq!(d, Decision::Refused);

    let (d, _) = prev.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("556", "hi"),
    );
    assert_eq!(d, Decision::Refused);
}

#[test]
fn test_route_drops_stale_and_bot_and_empty() {
    let r = test_router();
    let acc = Access {
        chats: vec!["100".to_string()],
        ..Default::default()
    };
    let mut old = msg("100", "/echo late");
    old.date = Some(
        test_now()
            - Duration::from_std(MAX_UPDATE_AGE).unwrap()
            - Duration::seconds(1),
    );
    let (d, reply) = r.route(&CallContext::default(), KIND_TELEGRAM, &acc, &old);
    assert_eq!(d, Decision::Stale);
    assert!(reply.is_empty());

    old.chat_id = "999".to_string();
    let (d, _) = r.route(&CallContext::default(), KIND_TELEGRAM, &acc, &old);
    assert_eq!(d, Decision::Stale);

    let mut b = msg("100", "/echo x");
    b.from_bot = true;
    let (d, _) = r.route(&CallContext::default(), KIND_TELEGRAM, &acc, &b);
    assert_eq!(d, Decision::Ignored);

    let (d, _) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("100", "   "),
    );
    assert_eq!(d, Decision::Ignored);
}

#[test]
fn test_route_help_and_unknown_and_plain_text() {
    let mut r = test_router();
    let acc = Access {
        chats: vec!["100".to_string()],
        ..Default::default()
    };
    let (_, help) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("100", "/start"),
    );
    assert!(help.contains("/echo <text> - repeat the text"));
    assert!(help.contains("/help"));

    let (_, reply) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("100", "/nope"),
    );
    assert!(reply.contains("Unknown command /nope"));

    let (_, reply) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("100", "status please"),
    );
    assert!(reply.contains("/help"));

    r.text = Some(Arc::new(|_, req| format!("text:{}", req.args)));
    let (_, reply) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("100", "status please"),
    );
    assert_eq!(reply, "text:status please");

    let (_, reply) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &msg("100", "/"),
    );
    assert_eq!(reply, "text:/");
}

#[test]
fn test_normalize_allowed_chats() {
    let tr = get_transport(KIND_TELEGRAM).unwrap();
    let got = normalize_allowed_chats(
        tr.as_ref(),
        &[
            " 123 ".to_string(),
            "".to_string(),
            "-1001234567890".to_string(),
            "123".to_string(),
        ],
    )
    .unwrap();
    assert_eq!(got.join(","), "123,-1001234567890");

    assert!(normalize_allowed_chats(tr.as_ref(), &["@channel".to_string()]).is_err());

    let many: Vec<String> = (1..=(MAX_ALLOWED_CHATS + 1))
        .map(|i| i.to_string())
        .collect();
    assert!(normalize_allowed_chats(tr.as_ref(), &many).is_err());
}

#[test]
fn test_route_group_serves_only_allowed_users() {
    let r = test_router();
    let acc = Access {
        chats: vec!["-100".to_string()],
        users: vec!["7".to_string()],
    };
    let group = |user: &str, text: &str| {
        let mut u = msg("-100", text);
        u.chat_type = "supergroup".to_string();
        u.user_id = user.to_string();
        u
    };

    let (d, reply) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &group("7", "/echo hi"),
    );
    assert_eq!(d, Decision::Handled);
    assert!(reply.starts_with("echo:hi"));

    let (d, reply) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &group("9", "/echo hi"),
    );
    assert_eq!(d, Decision::Refused);
    assert!(reply.contains("user ID 9"));

    let (d, reply) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &group("9", "/echo again"),
    );
    assert_eq!(d, Decision::Muted);
    assert!(reply.is_empty());

    let (d, _) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &group("7", "/echo x"),
    );
    assert_eq!(d, Decision::Handled);

    let (d, _) = test_router().route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &Access {
            chats: vec!["-100".to_string()],
            users: vec![],
        },
        &group("7", "/echo hi"),
    );
    assert_eq!(d, Decision::Refused);

    let (d, reply) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &group("", "/echo hi"),
    );
    assert_eq!(d, Decision::Ignored);
    assert!(reply.is_empty());

    let mut u = msg("-100", "/echo hi");
    u.chat_type = String::new();
    u.user_id = "9".to_string();
    let (d, _) = test_router().route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &Access {
            chats: vec!["-100".to_string()],
            users: vec![],
        },
        &u,
    );
    assert_eq!(d, Decision::Refused);

    let (d, _) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &Access {
            chats: vec!["100".to_string()],
            users: vec![],
        },
        &msg("100", "/echo hi"),
    );
    assert_eq!(d, Decision::Handled);
}

#[test]
fn test_route_callback_access() {
    let got = Arc::new(Mutex::new(Request::default()));
    let got_c = Arc::clone(&got);
    let mut r = test_router();
    r.callback = Some(Arc::new(move |_, req| {
        *got_c.lock().unwrap() = req;
        CallbackReply {
            toast: "done".to_string(),
            edit: "edited".to_string(),
        }
    }));

    let press = |chat: &str, chat_type: &str, user: &str| Update {
        id: 9,
        chat_id: chat.to_string(),
        chat_type: chat_type.to_string(),
        user_id: user.to_string(),
        callback_id: "cb1".to_string(),
        callback_data: "ap:x:a".to_string(),
        message_id: "55".to_string(),
        ..Default::default()
    };
    let acc = Access {
        chats: vec!["100".to_string(), "-100".to_string()],
        users: vec!["7".to_string()],
    };

    let (d, reply) = r.route_callback(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &press("100", CHAT_TYPE_PRIVATE, "7"),
    );
    assert_eq!(d, Decision::Handled);
    assert_eq!(reply.toast, "done");
    assert_eq!(reply.edit, "edited");
    {
        let g = got.lock().unwrap();
        assert_eq!(g.args, "ap:x:a");
        assert_eq!(g.message_id, "55");
        assert_eq!(g.chat_type, CHAT_TYPE_PRIVATE);
    }

    *got.lock().unwrap() = Request::default();
    let (d, reply) = r.route_callback(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &press("999", CHAT_TYPE_PRIVATE, "999"),
    );
    assert_eq!(d, Decision::Refused);
    assert!(!reply.toast.is_empty() && reply.edit.is_empty());
    assert!(got.lock().unwrap().args.is_empty());

    let (d, reply) = r.route_callback(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &press("-100", "supergroup", "9"),
    );
    assert_eq!(d, Decision::Refused);
    assert!(reply.toast.contains('9'));
    assert!(got.lock().unwrap().args.is_empty());

    let (d, _) = r.route_callback(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &press("-100", "supergroup", "7"),
    );
    assert_eq!(d, Decision::Handled);

    let mut b = press("100", CHAT_TYPE_PRIVATE, "7");
    b.from_bot = true;
    let (d, _) = r.route_callback(&CallContext::default(), KIND_TELEGRAM, &acc, &b);
    assert_eq!(d, Decision::Ignored);

    let (d, reply) = test_router().route_callback(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &press("100", CHAT_TYPE_PRIVATE, "7"),
    );
    assert_eq!(d, Decision::Ignored);
    assert!(!reply.toast.is_empty());

    let (d, _) = r.route(
        &CallContext::default(),
        KIND_TELEGRAM,
        &acc,
        &press("100", CHAT_TYPE_PRIVATE, "7"),
    );
    assert_eq!(d, Decision::Ignored);
}
