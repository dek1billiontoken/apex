use crate::bash_ast::{
    parse_bash_file, print_word, BinOp, Cmd, File, ProcOp, RedirOp, Redirect, Stmt, Word, WordPart,
};
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;

pub const ARGV_MAX_NESTED_PAYLOADS: usize = 3;
pub const ARGV_MAX_WRAPPER_CANDIDATES: usize = 8;
pub const ARGV_MAX_STEPS: usize = 10000;

#[derive(Debug, Clone, Default)]
pub struct CallWord {
    pub value: String,
    pub literal: bool,
    pub assign_like: bool,
    pub word: Option<Word>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgvMatch {
    NoMatch,
    Possible,
    Matched,
}

#[derive(Debug, Clone, Default)]
struct ArgvFeed {
    text: String,
    literal: bool,
}

struct ArgvWalk<'a> {
    rule: &'a [String],
    possible: bool,
    steps: usize,
    stdin: Option<ArgvFeed>,
}

impl<'a> ArgvWalk<'a> {
    fn step(&mut self) -> bool {
        self.steps += 1;
        if self.steps > ARGV_MAX_STEPS {
            self.possible = true;
            return false;
        }
        true
    }
}

pub fn parse_bash_command(input: &[u8]) -> Option<(File, String)> {
    #[derive(Deserialize)]
    struct In {
        #[serde(default)]
        command: String,
    }
    let in_val: In = serde_json::from_slice(input).ok()?;
    if in_val.command.trim().is_empty() {
        return None;
    }
    let file = parse_bash_file(&in_val.command).ok()?;
    Some((file, in_val.command))
}

pub fn argv_compound_match(tokens: &[String], tool_name: &str, input: &[u8]) -> ArgvMatch {
    if tool_name != "Bash" || tokens.is_empty() {
        return ArgvMatch::NoMatch;
    }
    let Some((f, _)) = parse_bash_command(input) else {
        return ArgvMatch::NoMatch;
    };
    argv_compound_match_file(tokens, &f)
}

pub fn argv_compound_match_file(tokens: &[String], f: &File) -> ArgvMatch {
    if tokens.is_empty() {
        return ArgvMatch::NoMatch;
    }
    let mut w = ArgvWalk {
        rule: tokens,
        possible: false,
        steps: 0,
        stdin: None,
    };
    if bash_file_matches_argv(&mut w, f, 0) {
        return ArgvMatch::Matched;
    }
    if w.possible {
        return ArgvMatch::Possible;
    }
    ArgvMatch::NoMatch
}

pub fn bash_decoded_input_from_ast(input: &[u8], f: &File) -> Option<String> {
    let mut map: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(input).ok()?;
    let mut cmds = Vec::new();
    collect_decoded_calls(&f.stmts, &mut cmds);
    if cmds.is_empty() {
        return None;
    }
    let joined = cmds.join("; ");
    let keys_to_remove: Vec<String> = map
        .keys()
        .filter(|k| k.eq_ignore_ascii_case("command"))
        .cloned()
        .collect();
    for k in keys_to_remove {
        map.remove(&k);
    }
    map.insert("command".to_string(), serde_json::Value::String(joined));
    serde_json::to_string(&map).ok()
}

fn collect_decoded_calls(stmts: &[Stmt], cmds: &mut Vec<String>) {
    for s in stmts {
        collect_decoded_stmt(s, cmds);
    }
}

fn collect_decoded_stmt(s: &Stmt, cmds: &mut Vec<String>) {
    if let Some(cmd) = &s.cmd {
        match cmd {
            Cmd::CallExpr(call) => {
                if !call.args.is_empty() {
                    let words: Vec<String> = call
                        .args
                        .iter()
                        .map(|w| {
                            let cw = call_word_of(w);
                            if cw.literal {
                                cw.value
                            } else {
                                print_word(w)
                            }
                        })
                        .collect();
                    cmds.push(words.join(" "));
                }
            }
            Cmd::BinaryCmd(bin) => {
                collect_decoded_stmt(&bin.x, cmds);
                collect_decoded_stmt(&bin.y, cmds);
            }
            Cmd::Compound(inner) => {
                collect_decoded_calls(inner, cmds);
            }
        }
    }
    for r in &s.redirs {
        if let Some(w) = &r.word {
            for p in &w.parts {
                if let WordPart::ProcSubst { stmts, .. } = p {
                    collect_decoded_calls(stmts, cmds);
                }
            }
        }
    }
}

fn bash_command_matches_argv(w: &mut ArgvWalk<'_>, command: &str, depth: usize) -> bool {
    let Ok(f) = parse_bash_file(command) else {
        return false;
    };
    bash_file_matches_argv(w, &f, depth)
}

fn bash_file_matches_argv(w: &mut ArgvWalk<'_>, f: &File, depth: usize) -> bool {
    let outer = w.stdin.clone();
    let res = walk_stmts(w, &f.stmts, depth, outer.as_ref());
    w.stdin = outer;
    res
}

fn walk_stmts(
    w: &mut ArgvWalk<'_>,
    stmts: &[Stmt],
    depth: usize,
    inherited: Option<&ArgvFeed>,
) -> bool {
    for s in stmts {
        if walk_stmt(w, s, depth, inherited) {
            return true;
        }
    }
    false
}

fn walk_stmt(
    w: &mut ArgvWalk<'_>,
    s: &Stmt,
    depth: usize,
    inherited: Option<&ArgvFeed>,
) -> bool {
    let (own_feed, has_own) = redirect_feed(&s.redirs);
    let effective_feed = if has_own {
        own_feed
    } else {
        inherited.cloned()
    };

    // Walk process substitutions in redirects
    for r in &s.redirs {
        if let Some(word) = &r.word {
            for p in &word.parts {
                if let WordPart::ProcSubst { stmts, .. } = p {
                    if walk_stmts(w, stmts, depth, effective_feed.as_ref()) {
                        return true;
                    }
                }
            }
        }
    }

    let Some(cmd) = &s.cmd else {
        return false;
    };
    match cmd {
        Cmd::BinaryCmd(bin) => {
            if walk_stmt(w, &bin.x, depth, effective_feed.as_ref()) {
                return true;
            }
            let y_feed = if matches!(bin.op, BinOp::Pipe | BinOp::PipeAll) {
                Some(producer_feed(&bin.x))
            } else {
                effective_feed
            };
            walk_stmt(w, &bin.y, depth, y_feed.as_ref())
        }
        Cmd::Compound(inner) => walk_stmts(w, inner, depth, effective_feed.as_ref()),
        Cmd::CallExpr(call) => {
            if call.args.is_empty() {
                return false;
            }
            // Also check any ProcSubst inside args
            for arg in &call.args {
                for p in &arg.parts {
                    if let WordPart::ProcSubst { stmts, .. } = p {
                        if walk_stmts(w, stmts, depth, effective_feed.as_ref()) {
                            return true;
                        }
                    }
                }
            }
            let words: Vec<CallWord> = call
                .args
                .iter()
                .map(|arg| {
                    let mut cw = call_word_of(arg);
                    cw.word = Some(arg.clone());
                    cw
                })
                .collect();
            w.stdin = effective_feed;
            call_matches_argv(w, &words, depth)
        }
    }
}

fn nested_matches(w: &mut ArgvWalk<'_>, text: &str, depth: usize) -> bool {
    if text.trim().is_empty() {
        return false;
    }
    if depth >= ARGV_MAX_NESTED_PAYLOADS {
        w.possible = true;
        return false;
    }
    bash_command_matches_argv(w, text, depth + 1)
}

fn nested_word_matches(w: &mut ArgvWalk<'_>, payload: &CallWord, depth: usize) -> bool {
    if !payload.literal {
        w.possible = true;
        return false;
    }
    nested_matches(w, &payload.value, depth)
}

fn feed_matches(w: &mut ArgvWalk<'_>, feed: Option<&ArgvFeed>, depth: usize) -> bool {
    let Some(f) = feed else {
        return false;
    };
    if !f.literal {
        w.possible = true;
        return false;
    }
    nested_matches(w, &f.text, depth)
}

fn call_matches_argv(w: &mut ArgvWalk<'_>, argv: &[CallWord], depth: usize) -> bool {
    if argv.is_empty() {
        return false;
    }
    if !w.step() {
        return false;
    }

    let mut owned_argv;
    let argv_slice = if !argv[0].literal {
        let Some(base) = argv[0].word.as_ref().and_then(program_base) else {
            w.possible = true;
            return false;
        };
        if (w.rule[0].contains('/') || w.rule[0].contains('\\'))
            && path_base(&w.rule[0]) == base
        {
            w.possible = true;
        }
        owned_argv = Vec::with_capacity(argv.len());
        owned_argv.push(CallWord {
            value: base,
            literal: true,
            ..Default::default()
        });
        owned_argv.extend_from_slice(&argv[1..]);
        owned_argv.as_slice()
    } else {
        argv
    };

    if argv_matches_rule_prefix(w, argv_slice) {
        return true;
    }
    if argv_slice[0].value.is_empty() {
        return false;
    }
    let prog = path_base(&argv_slice[0].value);
    let rest = &argv_slice[1..];

    match prog.as_str() {
        "eval" => {
            let (payload, opaque) = eval_payload(rest);
            if opaque {
                w.possible = true;
            }
            return nested_matches(w, &payload, depth);
        }
        p if is_shell_wrapper(p) => {
            return shell_matches_argv(w, rest, depth);
        }
        "su" | "runuser" | "script" => {
            return runner_matches_argv(w, &prog, rest, depth);
        }
        "source" | "." => {
            if rest.is_empty() {
                return false;
            }
            let stdin_clone = w.stdin.clone();
            let sf = script_feed(&rest[0], stdin_clone.as_ref());
            return feed_matches(w, sf.as_ref(), depth);
        }
        "env" => return env_matches_argv(w, rest, depth),
        "find" => return find_exec_matches(w, rest, depth),
        "flock" => return flock_matches_argv(w, rest, depth),
        "parallel" => return parallel_matches_argv(w, rest, depth),
        "trap" => return trap_matches_argv(w, rest, depth),
        "alias" => return alias_matches_argv(w, rest, depth),
        _ => {}
    }

    let (candidates, truncated) = strip_one_wrapper_candidates(&prog, rest);
    if truncated {
        w.possible = true;
    }
    for mut next in candidates {
        if prog == "xargs" {
            let opt_len = rest.len().saturating_sub(next.len());
            next = xargs_replaced(w, &rest[..opt_len], &next);
        }
        if !next.is_empty() && next.len() < argv_slice.len() && call_matches_argv(w, &next, depth) {
            return true;
        }
    }
    false
}

fn path_base(s: &str) -> String {
    Path::new(s)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(s)
        .to_string()
}

fn program_base(word: &Word) -> Option<String> {
    let mut base = String::new();
    let mut known = true;
    fn append_text(base: &mut String, known: &mut bool, s: &str) {
        if let Some(i) = s.rfind('/') {
            base.clear();
            *known = true;
            base.push_str(&s[i + 1..]);
        } else {
            base.push_str(s);
        }
    }
    for part in &word.parts {
        match part {
            WordPart::Lit(s) => {
                let tail = if let Some(i) = s.rfind('/') {
                    base.clear();
                    known = true;
                    &s[i + 1..]
                } else {
                    s.as_str()
                };
                if let Some(v) = unescape_bare_lit(tail) {
                    if s.contains('{') || s.contains('}') || s.contains(',') {
                        known = false;
                        continue;
                    }
                    base.push_str(&v);
                } else {
                    known = false;
                }
            }
            WordPart::SglQuoted { dollar, value } => {
                if *dollar {
                    append_text(&mut base, &mut known, &unescape_ansic(value));
                } else {
                    append_text(&mut base, &mut known, value);
                }
            }
            WordPart::DblQuoted { parts, .. } => {
                for q in parts {
                    if let WordPart::Lit(lit) = q {
                        append_text(&mut base, &mut known, &unescape_dbl_quoted_lit(lit));
                    } else {
                        known = false;
                    }
                }
            }
            _ => return None,
        }
    }
    if known && !base.is_empty() {
        Some(base)
    } else {
        None
    }
}

fn argv_matches_rule_prefix(w: &mut ArgvWalk<'_>, argv: &[CallWord]) -> bool {
    if w.rule.is_empty() {
        return false;
    }
    for (i, want) in w.rule.iter().enumerate() {
        if i >= argv.len() {
            return false;
        }
        if !argv[i].literal {
            w.possible = true;
            return false;
        }
        let mut got = argv[i].value.clone();
        if i == 0 {
            if got.is_empty() {
                return false;
            }
            if !want.contains('/') && !want.contains('\\') {
                got = path_base(&got);
            }
        }
        if &got != want {
            return false;
        }
    }
    true
}

pub fn call_word_of(w: &Word) -> CallWord {
    if w.parts.is_empty() {
        return CallWord::default();
    }
    let mut assign_like = matches!(
        w.parts.first(),
        Some(WordPart::Lit(s)) if has_assign_prefix(s)
    );
    let mut sb = String::new();
    let mut literal = true;
    for part in &w.parts {
        match part {
            WordPart::Lit(s) => {
                if let Some(u) = unescape_bare_lit(s) {
                    sb.push_str(&u);
                } else {
                    literal = false;
                }
            }
            WordPart::SglQuoted { dollar, value } => {
                if *dollar {
                    sb.push_str(&unescape_ansic(value));
                } else {
                    sb.push_str(value);
                }
            }
            WordPart::DblQuoted { dollar, parts } => {
                if *dollar {
                    literal = false;
                    continue;
                }
                for q in parts {
                    if let WordPart::Lit(lit) = q {
                        sb.push_str(&unescape_dbl_quoted_lit(lit));
                    } else {
                        literal = false;
                        break;
                    }
                }
            }
            _ => literal = false,
        }
    }
    if !literal {
        return CallWord {
            literal: false,
            assign_like,
            ..Default::default()
        };
    }
    if !assign_like && has_assign_prefix(&sb) {
        assign_like = true;
    }
    CallWord {
        value: sb,
        literal: true,
        assign_like,
        word: None,
    }
}

fn unescape_bare_lit(s: &str) -> Option<String> {
    let mut sb = String::with_capacity(s.len());
    let mut has_open = false;
    let mut has_close = false;
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if c == b'\\' {
            if i + 1 >= bytes.len() {
                return None;
            }
            i += 1;
            if bytes[i] != b'\n' {
                sb.push(bytes[i] as char);
            }
            i += 1;
            continue;
        }
        match c {
            b'*' | b'?' | b'[' | b']' | b'~' => return None,
            b'{' => has_open = true,
            b'}' => has_close = true,
            _ => {}
        }
        sb.push(c as char);
        i += 1;
    }
    if has_open && has_close && (s.contains(',') || s.contains("..")) {
        return None;
    }
    Some(sb)
}

fn unescape_dbl_quoted_lit(s: &str) -> String {
    let mut sb = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'\n' => {
                    i += 2;
                    continue;
                }
                b'"' | b'$' | b'`' | b'\\' => {
                    sb.push(bytes[i + 1] as char);
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        sb.push(bytes[i] as char);
        i += 1;
    }
    sb
}

fn unescape_ansic(s: &str) -> String {
    let mut sb = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'\\' || i + 1 >= bytes.len() {
            sb.push(bytes[i] as char);
            i += 1;
            continue;
        }
        i += 1;
        match bytes[i] {
            b'a' => sb.push('\x07'),
            b'b' => sb.push('\x08'),
            b'e' | b'E' => sb.push('\x1b'),
            b'f' => sb.push('\x0c'),
            b'n' => sb.push('\n'),
            b'r' => sb.push('\r'),
            b't' => sb.push('\t'),
            b'v' => sb.push('\x0b'),
            b'\\' | b'\'' | b'"' | b'?' => sb.push(bytes[i] as char),
            b'c' => {
                if i + 1 < bytes.len() {
                    i += 1;
                    sb.push((bytes[i] & 0x1f) as char);
                } else {
                    sb.push_str("\\c");
                }
            }
            b'0'..=b'7' => {
                let mut j = i;
                while j < bytes.len() && j < i + 3 && (b'0'..=b'7').contains(&bytes[j]) {
                    j += 1;
                }
                let oct = std::str::from_utf8(&bytes[i..j]).unwrap_or("0");
                let v = u16::from_str_radix(oct, 8).unwrap_or(0);
                sb.push((v as u8) as char);
                i = j - 1;
            }
            e @ (b'x' | b'u' | b'U') => {
                let digits = match e {
                    b'x' => 2,
                    b'u' => 4,
                    _ => 8,
                };
                let mut j = i + 1;
                while j < bytes.len() && j <= i + digits && bytes[j].is_ascii_hexdigit() {
                    j += 1;
                }
                if j == i + 1 {
                    sb.push('\\');
                    sb.push(e as char);
                } else {
                    let hex = std::str::from_utf8(&bytes[i + 1..j]).unwrap_or("0");
                    let v = u32::from_str_radix(hex, 16).unwrap_or(0);
                    if e == b'x' {
                        sb.push((v as u8) as char);
                    } else if let Some(ch) = char::from_u32(v) {
                        sb.push(ch);
                    }
                    i = j - 1;
                }
            }
            other => {
                sb.push('\\');
                sb.push(other as char);
            }
        }
        i += 1;
    }
    sb
}

fn has_assign_prefix(s: &str) -> bool {
    let Some(eq) = s.find('=') else {
        return false;
    };
    if eq == 0 {
        return false;
    }
    let name = &s[..eq];
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_shell_wrapper(prog: &str) -> bool {
    matches!(
        prog,
        "sh" | "bash"
            | "zsh"
            | "dash"
            | "ksh"
            | "fish"
            | "ash"
            | "mksh"
            | "rbash"
            | "posh"
            | "yash"
            | "csh"
            | "tcsh"
    )
}

const SHELL_SHORT_NO_ARG: &str = "abBCdefhHiklmnpPrstuvxETLN";

static SHELL_LONG_NO_ARG: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "debugger",
        "dump-po-strings",
        "dump-strings",
        "interactive",
        "login",
        "no-config",
        "noediting",
        "noprofile",
        "norc",
        "posix",
        "pretty-print",
        "private",
        "restricted",
        "verbose",
    ])
});
static SHELL_LONG_ARG: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| HashSet::from(["init-file", "rcfile"]));

fn shell_matches_argv(w: &mut ArgvWalk<'_>, args: &[CallWord], depth: usize) -> bool {
    let mut has_c = false;
    let mut has_s = false;
    let mut i = 0;

    while i < args.len() {
        if !args[i].literal {
            if has_c || i + 1 < args.len() || is_rc_file_assign(args[i].word.as_ref()) {
                w.possible = true;
                return false;
            }
            break;
        }
        let tok = &args[i].value;
        if tok == "--" || tok == "-" {
            i += 1;
            break;
        }
        if !tok.starts_with('-') && !tok.starts_with('+') {
            break;
        }
        if let Some(name) = tok.strip_prefix("--") {
            if let Some((flag_name, val)) = name.split_once('=') {
                if flag_name == "command" {
                    return nested_matches(w, val, depth);
                }
                if SHELL_LONG_ARG.contains(flag_name) {
                    if rc_file_matches(
                        w,
                        &CallWord {
                            value: val.to_string(),
                            literal: true,
                            ..Default::default()
                        },
                        depth,
                    ) {
                        return true;
                    }
                    i += 1;
                    continue;
                }
                if i + 1 < args.len() {
                    w.possible = true;
                }
                return false;
            }
            if name == "command" {
                if i + 1 >= args.len() {
                    w.possible = true;
                    return false;
                }
                return nested_word_matches(w, &args[i + 1], depth);
            }
            if SHELL_LONG_NO_ARG.contains(name) {
                i += 1;
                continue;
            }
            if SHELL_LONG_ARG.contains(name) {
                if i + 1 >= args.len() {
                    return false;
                }
                if rc_file_matches(w, &args[i + 1], depth) {
                    return true;
                }
                i += 2;
                continue;
            }
            if i + 1 < args.len() {
                w.possible = true;
            }
            return false;
        }

        let sign = tok.as_bytes()[0];
        let flags = &tok[1..];
        if flags.is_empty() {
            break;
        }
        let mut consumed_next = false;
        let fbytes = flags.as_bytes();
        let mut j = 0;
        while j < fbytes.len() {
            let ch = fbytes[j] as char;
            if ch == 'c' && sign == b'-' {
                has_c = true;
            } else if ch == 's' && sign == b'-' {
                has_s = true;
            } else if ch == 'o' || ch == 'O' {
                if j + 1 < fbytes.len() {
                    break;
                } else {
                    if i + 1 >= args.len() {
                        return false;
                    }
                    consumed_next = true;
                }
            } else if SHELL_SHORT_NO_ARG.contains(ch) {
                // ok
            } else {
                if i + 1 < args.len() {
                    w.possible = true;
                }
                return false;
            }
            j += 1;
        }
        i += if consumed_next { 2 } else { 1 };
    }

    if has_c {
        if i >= args.len() {
            w.possible = true;
            return false;
        }
        return nested_word_matches(w, &args[i], depth);
    }
    if has_s || i >= args.len() {
        let stdin_clone = w.stdin.clone();
        return feed_matches(w, stdin_clone.as_ref(), depth);
    }
    let stdin_clone = w.stdin.clone();
    let sf = script_feed(&args[i], stdin_clone.as_ref());
    feed_matches(w, sf.as_ref(), depth)
}

fn rc_file_matches(w: &mut ArgvWalk<'_>, file: &CallWord, depth: usize) -> bool {
    let stdin_clone = w.stdin.clone();
    if let Some(feed) = script_feed(file, stdin_clone.as_ref()) {
        return feed_matches(w, Some(&feed), depth);
    }
    if !file.literal || file.value != "/dev/null" {
        w.possible = true;
    }
    false
}

fn is_rc_file_assign(word: Option<&Word>) -> bool {
    let Some(w) = word else { return false };
    matches!(
        w.parts.first(),
        Some(WordPart::Lit(s)) if s.starts_with("--rcfile=") || s.starts_with("--init-file=")
    )
}

fn runner_matches_argv(
    w: &mut ArgvWalk<'_>,
    prog: &str,
    args: &[CallWord],
    depth: usize,
) -> bool {
    let spec = &WRAPPER_SPECS[prog];
    let mut has_command = false;
    let mut has_user = false;
    let mut i = 0;
    while i < args.len() {
        if !args[i].literal {
            w.possible = true;
            return false;
        }
        let tok = &args[i].value;
        let mut payload: Option<CallWord> = None;
        if tok == "--command" || tok == "--session-command" {
            if i + 1 < args.len() {
                i += 1;
                payload = Some(args[i].clone());
            }
        } else if let Some(val) = tok
            .strip_prefix("--command=")
            .or_else(|| tok.strip_prefix("--session-command="))
        {
            payload = Some(CallWord {
                value: val.to_string(),
                literal: true,
                ..Default::default()
            });
        } else if let Some(rest) = tok.strip_prefix("--") {
            let (name, has_val) = match rest.split_once('=') {
                Some((n, _)) => (n, true),
                None => (rest, false),
            };
            if name == "user" {
                has_user = true;
            }
            if !has_val && spec.long_arg.contains(name) {
                i += 1;
            }
        } else if tok.starts_with('-') {
            let bytes = tok.as_bytes();
            let mut j = 1;
            while j < bytes.len() {
                let ch = bytes[j] as char;
                if ch == 'c' {
                    if j + 1 < bytes.len() {
                        payload = Some(CallWord {
                            value: tok[j + 1..].to_string(),
                            literal: true,
                            ..Default::default()
                        });
                    } else if i + 1 < args.len() {
                        i += 1;
                        payload = Some(args[i].clone());
                    }
                    break;
                }
                if spec.short_arg.contains(ch) {
                    if ch == 'u' {
                        has_user = true;
                    }
                    if j + 1 == bytes.len() {
                        i += 1;
                    }
                    break;
                }
                j += 1;
            }
        }
        if let Some(pl) = payload {
            has_command = true;
            if nested_word_matches(w, &pl, depth) {
                return true;
            }
        }
        i += 1;
    }
    if prog == "runuser" && has_user {
        let (candidates, truncated) = strip_one_wrapper_candidates(prog, args);
        if truncated {
            w.possible = true;
        }
        for next in candidates {
            if call_matches_argv(w, &next, depth) {
                return true;
            }
        }
        return false;
    }
    if !has_command {
        let stdin_clone = w.stdin.clone();
        return feed_matches(w, stdin_clone.as_ref(), depth);
    }
    false
}

fn script_feed(operand: &CallWord, stdin: Option<&ArgvFeed>) -> Option<ArgvFeed> {
    if operand.literal {
        return match operand.value.as_str() {
            "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0" => stdin.cloned(),
            _ => None,
        };
    }
    operand.word.as_ref().and_then(proc_subst_feed)
}

fn redirect_feed(redirs: &[Redirect]) -> (Option<ArgvFeed>, bool) {
    let mut feed = None;
    let mut own = false;
    for r in redirs {
        if let Some(n) = &r.n {
            if n != "0" {
                continue;
            }
        }
        match r.op {
            RedirOp::WordHdoc => {
                if let Some(w) = &r.word {
                    let cw = call_word_of(w);
                    feed = Some(ArgvFeed {
                        text: format!("{}\n", cw.value),
                        literal: cw.literal,
                    });
                    own = true;
                }
            }
            RedirOp::Hdoc | RedirOp::DashHdoc => {
                feed = Some(heredoc_feed(r));
                own = true;
            }
            RedirOp::RdrIn | RedirOp::RdrInOut => {
                feed = r.word.as_ref().and_then(proc_subst_feed);
                own = true;
            }
            RedirOp::DplIn => {
                feed = Some(ArgvFeed::default());
                own = true;
            }
            RedirOp::Other => {}
        }
    }
    (feed, own)
}

fn heredoc_feed(r: &Redirect) -> ArgvFeed {
    let mut quoted = false;
    if let Some(w) = &r.word {
        for p in &w.parts {
            match p {
                WordPart::Lit(s) if !s.contains('\\') => {}
                _ => quoted = true,
            }
        }
    }
    let mut sb = String::new();
    if let Some(hdoc) = &r.hdoc {
        for p in &hdoc.parts {
            let WordPart::Lit(s) = p else {
                return ArgvFeed::default();
            };
            if quoted {
                sb.push_str(s);
                continue;
            }
            let bytes = s.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                let c = bytes[i];
                if c == b'\\' && i + 1 < bytes.len() && b"\\$`\n".contains(&bytes[i + 1]) {
                    i += 1;
                    if bytes[i] != b'\n' {
                        sb.push(bytes[i] as char);
                    }
                } else {
                    sb.push(c as char);
                }
                i += 1;
            }
        }
    }
    ArgvFeed {
        text: sb,
        literal: true,
    }
}

fn proc_subst_feed(word: &Word) -> Option<ArgvFeed> {
    if word.parts.len() != 1 {
        return None;
    }
    let WordPart::ProcSubst { op, stmts } = &word.parts[0] else {
        return None;
    };
    if *op != ProcOp::CmdIn {
        return None;
    }
    if stmts.len() != 1 {
        return Some(ArgvFeed::default());
    }
    Some(producer_feed(&stmts[0]))
}

fn producer_feed(s: &Stmt) -> ArgvFeed {
    let runtime = ArgvFeed::default();
    let Some(Cmd::CallExpr(call)) = &s.cmd else {
        return runtime;
    };
    if call.args.is_empty() {
        return runtime;
    }
    let mut words = Vec::with_capacity(call.args.len());
    for arg in &call.args {
        let cw = call_word_of(arg);
        if !cw.literal {
            return runtime;
        }
        words.push(cw.value);
    }
    let mut args = &words[1..];
    match path_base(&words[0]).as_str() {
        "echo" => {
            let mut newline = true;
            let mut escapes = false;
            while !args.is_empty()
                && args[0].len() > 1
                && args[0].starts_with('-')
                && args[0][1..].chars().all(|c| matches!(c, 'n' | 'e' | 'E'))
            {
                for c in args[0][1..].chars() {
                    match c {
                        'n' => newline = false,
                        'e' => escapes = true,
                        'E' => escapes = false,
                        _ => {}
                    }
                }
                args = &args[1..];
            }
            let mut text = args.join(" ");
            if escapes {
                text = unescape_ansic(&text);
            }
            if newline {
                text.push('\n');
            }
            ArgvFeed {
                text,
                literal: true,
            }
        }
        "printf" => {
            if args.is_empty() {
                return runtime;
            }
            let format = unescape_ansic(&args[0]);
            if !format.contains('%') {
                return ArgvFeed {
                    text: format,
                    literal: true,
                };
            }
            let Some(suffix) = format.strip_prefix("%s") else {
                return runtime;
            };
            if suffix.contains('%') {
                return runtime;
            }
            if args.len() == 1 {
                return ArgvFeed {
                    text: suffix.to_string(),
                    literal: true,
                };
            }
            let mut sb = String::new();
            for a in &args[1..] {
                sb.push_str(a);
                sb.push_str(suffix);
            }
            ArgvFeed {
                text: sb,
                literal: true,
            }
        }
        "cat" => {
            if args.is_empty() || (args.len() == 1 && args[0] == "-") {
                let (feed, own) = redirect_feed(&s.redirs);
                if own {
                    if let Some(f) = feed {
                        return f;
                    }
                }
            }
            runtime
        }
        _ => runtime,
    }
}

fn eval_payload(mut args: &[CallWord]) -> (String, bool) {
    if !args.is_empty() && args[0].literal && args[0].value == "--" {
        args = &args[1..];
    }
    let mut parts = Vec::with_capacity(args.len());
    let mut opaque = false;
    for a in args {
        if a.literal {
            parts.push(a.value.as_str());
        } else {
            parts.push("$__opaque");
            opaque = true;
        }
    }
    (parts.join(" "), opaque)
}

fn code_matches(w: &mut ArgvWalk<'_>, code: &CallWord, depth: usize) -> bool {
    if code.literal && parse_bash_file(&code.value).is_err() {
        w.possible = true;
        return false;
    }
    nested_word_matches(w, code, depth)
}

fn trap_matches_argv(w: &mut ArgvWalk<'_>, args: &[CallWord], depth: usize) -> bool {
    let mut i = 0;
    if !args.is_empty() && args[0].literal && args[0].value.len() > 1 && args[0].value.starts_with('-') {
        if args[0].value != "--" {
            if args[0].value[1..].chars().any(|c| !matches!(c, 'l' | 'p' | 'P')) {
                w.possible = true;
            }
            return false;
        }
        i = 1;
    }
    if args.len().saturating_sub(i) < 2 || (args[i].literal && args[i].value == "-") {
        return false;
    }
    code_matches(w, &args[i], depth)
}

fn alias_matches_argv(w: &mut ArgvWalk<'_>, args: &[CallWord], depth: usize) -> bool {
    for a in args {
        if !a.literal {
            w.possible = true;
            continue;
        }
        if let Some((_, value)) = a.value.split_once('=') {
            let cw = CallWord {
                value: format!("{} $__opaque", value),
                literal: true,
                ..Default::default()
            };
            if code_matches(w, &cw, depth) {
                return true;
            }
        }
    }
    false
}

fn xargs_replaced(w: &mut ArgvWalk<'_>, opts: &[CallWord], cmd: &[CallWord]) -> Vec<CallWord> {
    let spec = &WRAPPER_SPECS["xargs"];
    let mut repl = String::new();
    let mut known = true;
    let mut i = 0;
    while i < opts.len() {
        let tok = &opts[i].value;
        if tok == "--replace" || tok == "-i" {
            repl = "{}".to_string();
        } else if let Some(val) = tok.strip_prefix("--replace=") {
            repl = val.to_string();
        } else if let Some(name) = tok.strip_prefix("--") {
            if spec.long_arg.contains(name) {
                i += 1;
            }
        } else if tok.starts_with('-') {
            let bytes = tok.as_bytes();
            let mut j = 1;
            while j < bytes.len() {
                let ch = bytes[j] as char;
                if ch == 'I' && j + 1 == bytes.len() && i + 1 < opts.len() {
                    i += 1;
                    repl = opts[i].value.clone();
                    known = opts[i].literal;
                    break;
                }
                if ch == 'I' || ch == 'i' {
                    repl = tok[j + 1..].to_string();
                    if repl.is_empty() {
                        repl = "{}".to_string();
                    }
                    break;
                }
                if spec.short_arg.contains(ch) {
                    if j + 1 == bytes.len() {
                        i += 1;
                    }
                    break;
                }
                if spec.short_opt_att.contains(ch) || spec.short_opt_amb.contains(ch) {
                    break;
                }
                j += 1;
            }
        }
        i += 1;
    }
    if !known {
        w.possible = true;
        return cmd.to_vec();
    }
    if repl.is_empty() || cmd.is_empty() {
        return cmd.to_vec();
    }
    let prog = if cmd[0].literal {
        cmd[0].value.clone()
    } else {
        cmd[0].word.as_ref().and_then(program_base).unwrap_or_default()
    };
    if prog.contains(&repl) {
        w.possible = true;
    }
    let mut out = cmd.to_vec();
    for item in out.iter_mut().skip(1) {
        if item.literal && item.value.contains(&repl) {
            item.value = item.value.replace(&repl, "$__opaque");
            item.literal = false;
        }
    }
    out
}

fn env_matches_argv(w: &mut ArgvWalk<'_>, args: &[CallWord], depth: usize) -> bool {
    let spec = &WRAPPER_SPECS["env"];
    let check_split_string = |w: &mut ArgvWalk<'_>, val: &CallWord| -> bool {
        if nested_word_matches(w, val, depth) {
            return true;
        }
        if val.value.trim().starts_with('-') {
            return nested_matches(w, &format!("env {}", val.value), depth);
        }
        false
    };

    let mut candidates = 0usize;
    let mut seen_idx = HashSet::new();
    let mut visited = HashSet::new();

    #[allow(clippy::too_many_arguments)]
    fn walk(
        w: &mut ArgvWalk<'_>,
        args: &[CallWord],
        depth: usize,
        spec: &WrapperSpec,
        check_split_string: &dyn Fn(&mut ArgvWalk<'_>, &CallWord) -> bool,
        candidates: &mut usize,
        seen_idx: &mut HashSet<usize>,
        visited: &mut HashSet<usize>,
        mut i: usize,
    ) -> bool {
        if !visited.insert(i) {
            return false;
        }
        if *candidates >= ARGV_MAX_WRAPPER_CANDIDATES {
            w.possible = true;
            return false;
        }
        while i < args.len() {
            if !args[i].literal {
                break;
            }
            let tok = &args[i].value;
            if tok == "--" {
                i += 1;
                break;
            }
            if tok == "-" {
                i += 1;
                continue;
            }
            if !tok.starts_with('-') {
                break;
            }
            if let Some(name) = tok.strip_prefix("--") {
                if let Some((flag_name, val)) = name.split_once('=') {
                    if flag_name == "split-string"
                        && check_split_string(
                            w,
                            &CallWord {
                                value: val.to_string(),
                                literal: true,
                                ..Default::default()
                            },
                        )
                    {
                        return true;
                    }
                    i += 1;
                    continue;
                }
                if name == "help" || name == "version" {
                    return false;
                }
                if name == "split-string" {
                    if i + 1 >= args.len() {
                        return false;
                    }
                    if check_split_string(w, &args[i + 1]) {
                        return true;
                    }
                    i += 2;
                    continue;
                }
                if spec.long_no_arg.contains(name) || spec.long_opt_val.contains(name) {
                    i += 1;
                    continue;
                }
                if spec.long_arg.contains(name) {
                    if i + 1 >= args.len() {
                        return false;
                    }
                    i += 2;
                    continue;
                }
                if walk(
                    w,
                    args,
                    depth,
                    spec,
                    check_split_string,
                    candidates,
                    seen_idx,
                    visited,
                    i + 1,
                ) {
                    return true;
                }
                if i + 1 < args.len()
                    && walk(
                        w,
                        args,
                        depth,
                        spec,
                        check_split_string,
                        candidates,
                        seen_idx,
                        visited,
                        i + 2,
                    )
                {
                    return true;
                }
                return false;
            }

            let flags = tok[1..].as_bytes();
            let mut consumed_next = false;
            let mut unknown_opt = false;
            let mut j = 0;
            while j < flags.len() {
                let ch = flags[j] as char;
                if ch == 'S' {
                    if j + 1 < flags.len() {
                        if check_split_string(
                            w,
                            &CallWord {
                                value: tok[1 + j + 1..].to_string(),
                                literal: true,
                                ..Default::default()
                            },
                        ) {
                            return true;
                        }
                        break;
                    } else {
                        if i + 1 >= args.len() {
                            return false;
                        }
                        if check_split_string(w, &args[i + 1]) {
                            return true;
                        }
                        consumed_next = true;
                    }
                } else if spec.short_no_arg.contains(ch) {
                    // ok
                } else if spec.short_arg.contains(ch) {
                    if j + 1 < flags.len() {
                        break;
                    } else {
                        if i + 1 >= args.len() {
                            return false;
                        }
                        consumed_next = true;
                    }
                } else {
                    unknown_opt = true;
                    break;
                }
                j += 1;
            }
            if unknown_opt {
                if walk(
                    w,
                    args,
                    depth,
                    spec,
                    check_split_string,
                    candidates,
                    seen_idx,
                    visited,
                    i + 1,
                ) {
                    return true;
                }
                if i + 1 < args.len()
                    && walk(
                        w,
                        args,
                        depth,
                        spec,
                        check_split_string,
                        candidates,
                        seen_idx,
                        visited,
                        i + 2,
                    )
                {
                    return true;
                }
                return false;
            }
            i += if consumed_next { 2 } else { 1 };
        }
        while i < args.len() && args[i].assign_like {
            i += 1;
        }
        if i >= args.len() || !seen_idx.insert(i) {
            return false;
        }
        *candidates += 1;
        call_matches_argv(w, &args[i..], depth)
    }

    walk(
        w,
        args,
        depth,
        spec,
        &check_split_string,
        &mut candidates,
        &mut seen_idx,
        &mut visited,
        0,
    )
}

fn find_exec_matches(w: &mut ArgvWalk<'_>, args: &[CallWord], depth: usize) -> bool {
    let mut i = 0;
    while i < args.len() {
        if !args[i].literal {
            i += 1;
            continue;
        }
        if matches!(args[i].value.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir") {
            let start = i + 1;
            let mut end = start;
            let mut terminated = false;
            while end < args.len() {
                if args[end].literal && (args[end].value == ";" || args[end].value == "+") {
                    terminated = true;
                    break;
                }
                end += 1;
            }
            if terminated && end > start {
                if call_matches_argv(w, &args[start..end], depth) {
                    return true;
                }
                i = end;
            }
        }
        i += 1;
    }
    false
}

fn flock_matches_argv(w: &mut ArgvWalk<'_>, args: &[CallWord], depth: usize) -> bool {
    let spec = &WRAPPER_SPECS["flock"];
    let mut i = 0;
    while i < args.len() {
        if !args[i].literal {
            w.possible = true;
            break;
        }
        let tok = &args[i].value;
        if tok == "--" {
            i += 1;
            break;
        }
        if !tok.starts_with('-') || tok == "-" {
            break;
        }
        if let Some(name) = tok.strip_prefix("--") {
            if let Some((flag_name, val)) = name.split_once('=') {
                if flag_name == "command" {
                    if nested_matches(w, val, depth) {
                        return true;
                    }
                    i += 1;
                    continue;
                }
                if spec.long_arg.contains(flag_name) {
                    i += 1;
                    continue;
                }
                return false;
            }
            if name == "command" {
                if i + 1 >= args.len() {
                    return false;
                }
                if nested_word_matches(w, &args[i + 1], depth) {
                    return true;
                }
                i += 2;
                continue;
            }
            if spec.long_no_arg.contains(name) {
                i += 1;
                continue;
            }
            if spec.long_arg.contains(name) {
                if i + 1 >= args.len() {
                    return false;
                }
                i += 2;
                continue;
            }
            return false;
        }
        let flags = tok[1..].as_bytes();
        let mut consumed_next = false;
        let mut j = 0;
        while j < flags.len() {
            let ch = flags[j] as char;
            if ch == 'c' {
                if j + 1 < flags.len() {
                    if nested_matches(w, &tok[1 + j + 1..], depth) {
                        return true;
                    }
                    break;
                } else {
                    if i + 1 >= args.len() {
                        return false;
                    }
                    if nested_word_matches(w, &args[i + 1], depth) {
                        return true;
                    }
                    consumed_next = true;
                }
            } else if spec.short_no_arg.contains(ch) {
                // ok
            } else if spec.short_arg.contains(ch) {
                if j + 1 < flags.len() {
                    break;
                } else {
                    if i + 1 >= args.len() {
                        return false;
                    }
                    consumed_next = true;
                }
            } else {
                return false;
            }
            j += 1;
        }
        i += if consumed_next { 2 } else { 1 };
    }

    if i >= args.len() {
        return false;
    }
    i += 1;
    if i >= args.len() {
        return false;
    }
    if args[i].literal {
        let tok = &args[i].value;
        if tok == "-c" || tok == "--command" {
            if i + 1 < args.len() {
                return nested_word_matches(w, &args[i + 1], depth);
            }
            return false;
        }
        if let Some(after) = tok.strip_prefix("--command=") {
            return nested_matches(w, after, depth);
        }
        if tok.starts_with("-c") && tok.len() > 2 {
            return nested_matches(w, &tok[2..], depth);
        }
    }
    call_matches_argv(w, &args[i..], depth)
}

fn parallel_matches_argv(w: &mut ArgvWalk<'_>, args: &[CallWord], depth: usize) -> bool {
    let is_sep = |word: &CallWord| -> bool {
        word.literal && matches!(word.value.as_str(), ":::" | ":::+" | "::::" | "::::+")
    };
    let (candidates, truncated) = strip_one_wrapper_candidates("parallel", args);
    if truncated {
        w.possible = true;
    }
    for cand in candidates {
        let end = cand.iter().position(is_sep).unwrap_or(cand.len());
        let cmd = &cand[..end];
        if cmd.is_empty() {
            if end < cand.len() && cand[end].literal && cand[end].value == ":::" {
                for arg in &cand[end + 1..] {
                    if is_sep(arg) {
                        break;
                    }
                    if nested_word_matches(w, arg, depth) {
                        return true;
                    }
                }
            }
            continue;
        }
        if call_matches_argv(w, cmd, depth) {
            return true;
        }
        if cmd.len() == 1 && cmd[0].literal && nested_matches(w, &cmd[0].value, depth) {
            return true;
        }
    }
    false
}

#[derive(Default)]
struct WrapperSpec {
    short_no_arg: &'static str,
    short_arg: &'static str,
    short_opt_att: &'static str,
    short_opt_amb: &'static str,
    stop_short: &'static str,
    long_no_arg: HashSet<&'static str>,
    long_arg: HashSet<&'static str>,
    long_opt_val: HashSet<&'static str>,
    stop_long: HashSet<&'static str>,
    allow_bare_min: bool,
    allow_num_flag: bool,
    skip_assigns: bool,
    pos_before_cmd: usize,
}

fn ss(items: &[&'static str]) -> HashSet<&'static str> {
    items.iter().copied().collect()
}

static WRAPPER_SPECS: LazyLock<HashMap<&'static str, WrapperSpec>> = LazyLock::new(|| {
    let mut m = HashMap::new();
    m.insert("env", WrapperSpec {
        short_no_arg: "i0v",
        short_arg: "uCa",
        long_no_arg: ss(&["ignore-environment", "null", "debug"]),
        long_arg: ss(&["unset", "chdir", "argv0"]),
        long_opt_val: ss(&["block-signal", "default-signal", "ignore-signal"]),
        allow_bare_min: true,
        skip_assigns: true,
        ..Default::default()
    });
    m.insert("command", WrapperSpec {
        short_no_arg: "p",
        stop_short: "vV",
        ..Default::default()
    });
    m.insert("builtin", WrapperSpec::default());
    m.insert("exec", WrapperSpec {
        short_no_arg: "cl",
        short_arg: "a",
        ..Default::default()
    });
    m.insert("nohup", WrapperSpec::default());
    m.insert("setsid", WrapperSpec {
        short_no_arg: "cfw",
        long_no_arg: ss(&["ctty", "fork", "wait"]),
        ..Default::default()
    });
    m.insert("stdbuf", WrapperSpec {
        short_arg: "ioe",
        long_arg: ss(&["input", "output", "error"]),
        ..Default::default()
    });
    m.insert("nice", WrapperSpec {
        short_arg: "n",
        long_arg: ss(&["adjustment"]),
        allow_num_flag: true,
        ..Default::default()
    });
    m.insert("ionice", WrapperSpec {
        short_no_arg: "t",
        short_arg: "cn",
        stop_short: "pPu",
        long_no_arg: ss(&["ignore"]),
        long_arg: ss(&["class", "classdata"]),
        stop_long: ss(&["pid", "pgid", "uid"]),
        ..Default::default()
    });
    m.insert("timeout", WrapperSpec {
        short_no_arg: "fpv",
        short_arg: "ks",
        long_no_arg: ss(&["foreground", "preserve-status", "verbose"]),
        long_arg: ss(&["kill-after", "signal"]),
        pos_before_cmd: 1,
        ..Default::default()
    });
    m.insert("taskset", WrapperSpec {
        short_no_arg: "ca",
        stop_short: "p",
        long_no_arg: ss(&["cpu-list", "all-tasks"]),
        stop_long: ss(&["pid"]),
        pos_before_cmd: 1,
        ..Default::default()
    });
    m.insert("chrt", WrapperSpec {
        short_no_arg: "abdforiRv",
        short_arg: "TPD",
        stop_short: "pm",
        long_no_arg: ss(&["all-tasks", "batch", "deadline", "fifo", "idle", "other", "rr", "reset-on-fork", "verbose"]),
        long_arg: ss(&["sched-runtime", "sched-period", "sched-deadline"]),
        stop_long: ss(&["pid", "max"]),
        pos_before_cmd: 1,
        ..Default::default()
    });
    m.insert("sudo", WrapperSpec {
        short_no_arg: "AbBEHikKnPsSv",
        short_arg: "CDghprRtTuU",
        stop_short: "elV",
        long_no_arg: ss(&["askpass", "background", "bell", "set-home", "login", "reset-timestamp", "remove-timestamp", "non-interactive", "preserve-groups", "shell", "stdin", "validate"]),
        long_arg: ss(&["close-from", "chdir", "group", "host", "prompt", "role", "chroot", "type", "command-timeout", "user", "other-user"]),
        long_opt_val: ss(&["preserve-env"]),
        stop_long: ss(&["edit", "list"]),
        skip_assigns: true,
        ..Default::default()
    });
    m.insert("doas", WrapperSpec {
        short_no_arg: "Lns",
        short_arg: "au",
        stop_short: "C",
        ..Default::default()
    });
    m.insert("watch", WrapperSpec {
        short_no_arg: "bcCegprtwx",
        short_arg: "nq",
        short_opt_amb: "d",
        long_no_arg: ss(&["beep", "color", "no-color", "errexit", "chgexit", "precise", "no-rerun", "no-title", "no-wrap", "exec"]),
        long_arg: ss(&["interval", "equexit"]),
        long_opt_val: ss(&["differences"]),
        ..Default::default()
    });
    m.insert("flock", WrapperSpec {
        short_no_arg: "sxeunFo",
        short_arg: "wE",
        long_no_arg: ss(&["shared", "exclusive", "unlock", "nb", "nonblock", "no-fork", "close", "verbose"]),
        long_arg: ss(&["timeout", "wait", "conflict-exit-code"]),
        pos_before_cmd: 1,
        ..Default::default()
    });
    m.insert("strace", WrapperSpec {
        short_no_arg: "cCdfFikqrtTvwxyYzZ",
        short_arg: "abeEIoOpPsSuUX",
        long_no_arg: ss(&["summary-only", "summary", "debug", "follow-forks", "instruction-pointer", "stack-traces", "quiet", "relative-timestamps", "absolute-timestamps", "syscall-times", "no-abbrev", "summary-wall-clock", "hex", "decode-fds", "decode-pids", "successful-only", "failed-only"]),
        long_arg: ss(&["columns", "detach-on", "trace", "env", "interruptible", "output", "output-separately", "attach", "trace-path", "string-limit", "summary-sort-by", "user", "signal", "status", "inject", "fault", "raw", "read", "write", "abbrev", "verbose", "silence", "strings-in-hex", "const-print-style"]),
        ..Default::default()
    });
    m.insert("ltrace", WrapperSpec {
        short_no_arg: "bcCfiLrStT",
        short_arg: "aADeFlnopsuwx",
        long_no_arg: ss(&["no-signals", "demangle", "syscalls"]),
        long_arg: ss(&["align", "arraylen", "config", "debug", "library", "indent", "output", "attach", "strsize", "username", "where"]),
        ..Default::default()
    });
    m.insert("xargs", WrapperSpec {
        short_no_arg: "0oprtx",
        short_arg: "adEILnPsR",
        short_opt_att: "ei",
        short_opt_amb: "l",
        long_no_arg: ss(&["null", "open-tty", "interactive", "no-run-if-empty", "verbose", "exit", "show-limits"]),
        long_arg: ss(&["arg-file", "delimiter", "eof", "max-lines", "max-args", "max-procs", "max-chars", "process-slot-var"]),
        long_opt_val: ss(&["replace"]),
        ..Default::default()
    });
    m.insert("busybox", WrapperSpec {
        stop_long: ss(&["list", "list-full", "list-modules", "install"]),
        ..Default::default()
    });
    m.insert("chroot", WrapperSpec {
        long_no_arg: ss(&["skip-chdir"]),
        long_arg: ss(&["userspec", "groups"]),
        pos_before_cmd: 1,
        ..Default::default()
    });
    m.insert("parallel", WrapperSpec {
        short_no_arg: "0kmquvXi",
        short_arg: "jnNPILSadEC",
        long_no_arg: ss(&["null", "keep-order", "quote", "ungroup", "verbose", "bar", "eta", "progress", "no-notice", "will-cite", "plain", "pipe", "pipepart", "line-buffer", "group", "dry-run", "shuf", "link", "xargs"]),
        long_arg: ss(&["jobs", "max-args", "max-procs", "max-lines", "sshlogin", "sshloginfile", "basefile", "transferfile", "total-jobs", "block", "recstart", "recend", "compress-program", "use-compress-program", "nice", "sshdelay", "arg-file", "delimiter", "colsep", "tagstring", "timeout", "delay", "retries", "results", "joblog", "workdir", "wd", "env", "halt", "memfree", "load"]),
        long_opt_val: ss(&["tag"]),
        ..Default::default()
    });
    m.insert("unshare", WrapperSpec {
        short_no_arg: "muinpUCTfrc",
        short_arg: "RwSGl",
        long_no_arg: ss(&["fork", "map-root-user", "map-current-user", "map-auto", "keep-caps"]),
        long_arg: ss(&["map-user", "map-group", "map-users", "map-groups", "propagation", "setgroups", "root", "wd", "setuid", "setgid", "load-interp", "monotonic", "boottime"]),
        long_opt_val: ss(&["mount", "uts", "ipc", "net", "pid", "user", "cgroup", "time", "kill-child", "mount-proc", "mount-binfmt"]),
        ..Default::default()
    });
    m.insert("setpriv", WrapperSpec {
        stop_short: "d",
        long_no_arg: ss(&["nnp", "no-new-privs", "keep-groups", "clear-groups", "init-groups", "reset-env"]),
        long_arg: ss(&["ambient-caps", "inh-caps", "bounding-set", "groups", "ruid", "euid", "reuid", "rgid", "egid", "regid", "securebits", "pdeathsig", "selinux-label", "apparmor-profile", "landlock-access", "landlock-rule", "seccomp-filter"]),
        stop_long: ss(&["dump", "list-caps"]),
        ..Default::default()
    });
    m.insert("nsenter", WrapperSpec {
        short_no_arg: "aeFZc",
        short_arg: "tSGW",
        short_opt_att: "muinpUCTrw",
        long_no_arg: ss(&["all", "env", "no-fork", "follow-context", "join-cgroup", "preserve-credentials", "keep-caps", "user-parent"]),
        long_arg: ss(&["target", "setuid", "setgid", "wdns"]),
        long_opt_val: ss(&["mount", "uts", "ipc", "net", "pid", "user", "cgroup", "time", "root", "wd"]),
        ..Default::default()
    });
    m.insert("systemd-run", WrapperSpec {
        short_no_arg: "rtPqGdS",
        short_arg: "upEMHC",
        long_no_arg: ss(&["user", "system", "scope", "remain-after-exit", "pty", "pipe", "quiet", "wait", "collect", "same-dir", "shell", "no-block", "no-ask-password", "send-sighup", "verbose"]),
        long_arg: ss(&["unit", "property", "description", "slice", "setenv", "uid", "gid", "nice", "working-directory", "machine", "host", "capsule", "service-type", "path-property", "socket-property", "timer-property", "on-active", "on-boot", "on-startup", "on-unit-active", "on-unit-inactive", "on-calendar"]),
        ..Default::default()
    });
    m.insert("firejail", WrapperSpec::default());
    m.insert("catchsegv", WrapperSpec::default());
    m.insert("pkexec", WrapperSpec {
        long_no_arg: ss(&["disable-internal-agent", "keep-cwd"]),
        long_arg: ss(&["user"]),
        ..Default::default()
    });
    m.insert("su", WrapperSpec {
        short_no_arg: "flmpP",
        short_arg: "gGsw",
        long_no_arg: ss(&["login", "preserve-environment", "fast", "pty"]),
        long_arg: ss(&["group", "supp-group", "shell", "whitelist-environment"]),
        ..Default::default()
    });
    m.insert("runuser", WrapperSpec {
        short_no_arg: "flmpP",
        short_arg: "gGswu",
        long_no_arg: ss(&["login", "preserve-environment", "fast", "pty"]),
        long_arg: ss(&["group", "supp-group", "shell", "whitelist-environment", "user"]),
        ..Default::default()
    });
    m.insert("script", WrapperSpec {
        short_no_arg: "aefqkhV",
        short_arg: "BEIOTmo",
        long_arg: ss(&["log-in", "log-out", "log-io", "log-timing", "logging-format", "echo", "output-limit"]),
        ..Default::default()
    });
    m
});

fn strip_one_wrapper_candidates(prog: &str, args: &[CallWord]) -> (Vec<Vec<CallWord>>, bool) {
    let Some(spec) = WRAPPER_SPECS.get(prog) else {
        return (Vec::new(), false);
    };
    let mut out = Vec::new();
    let mut truncated = false;
    let mut seen_idx = HashSet::new();
    let mut visited = HashSet::new();

    #[allow(clippy::too_many_arguments)]
    fn walk(
        prog: &str,
        args: &[CallWord],
        spec: &WrapperSpec,
        out: &mut Vec<Vec<CallWord>>,
        truncated: &mut bool,
        seen_idx: &mut HashSet<usize>,
        visited: &mut HashSet<usize>,
        mut i: usize,
    ) {
        if !visited.insert(i) {
            return;
        }
        if out.len() >= ARGV_MAX_WRAPPER_CANDIDATES {
            *truncated = true;
            return;
        }
        while i < args.len() {
            if !args[i].literal {
                break;
            }
            let tok = &args[i].value;
            if tok == "--" {
                i += 1;
                break;
            }
            if tok == "-" {
                if spec.allow_bare_min {
                    i += 1;
                    continue;
                }
                break;
            }
            if !tok.starts_with('-') {
                break;
            }
            if let Some(name) = tok.strip_prefix("--") {
                if let Some((flag_name, _)) = name.split_once('=') {
                    if spec.stop_long.contains(flag_name) {
                        return;
                    }
                    i += 1;
                    continue;
                }
                if name == "help" || name == "version" || spec.stop_long.contains(name) {
                    return;
                }
                if spec.long_no_arg.contains(name) || spec.long_opt_val.contains(name) {
                    i += 1;
                    continue;
                }
                if spec.long_arg.contains(name) {
                    if i + 1 >= args.len() {
                        return;
                    }
                    i += 2;
                    continue;
                }
                walk(prog, args, spec, out, truncated, seen_idx, visited, i + 1);
                if i + 1 < args.len() {
                    walk(prog, args, spec, out, truncated, seen_idx, visited, i + 2);
                }
                return;
            }

            let flags = &tok[1..];
            if spec.allow_num_flag && is_all_digits(flags) {
                i += 1;
                continue;
            }
            let fbytes = flags.as_bytes();
            let mut consumed_next = false;
            let mut ambiguous_next = false;
            let mut unknown_next = false;
            let mut j = 0;
            while j < fbytes.len() {
                let ch = fbytes[j] as char;
                if spec.stop_short.contains(ch) {
                    return;
                } else if spec.short_no_arg.contains(ch) {
                    // ok
                } else if spec.short_opt_att.contains(ch) {
                    break;
                } else if spec.short_opt_amb.contains(ch) {
                    if j + 1 < fbytes.len() {
                        break;
                    } else {
                        ambiguous_next = true;
                    }
                } else if spec.short_arg.contains(ch) {
                    if j + 1 < fbytes.len() {
                        break;
                    } else {
                        if i + 1 >= args.len() {
                            return;
                        }
                        consumed_next = true;
                    }
                } else {
                    unknown_next = true;
                    break;
                }
                j += 1;
            }
            if unknown_next {
                walk(prog, args, spec, out, truncated, seen_idx, visited, i + 1);
                if i + 1 < args.len() {
                    walk(prog, args, spec, out, truncated, seen_idx, visited, i + 2);
                }
                return;
            }
            if ambiguous_next && !consumed_next {
                walk(prog, args, spec, out, truncated, seen_idx, visited, i + 1);
                if i + 1 < args.len() && opt_amb_may_consume(prog, &args[i + 1]) {
                    walk(prog, args, spec, out, truncated, seen_idx, visited, i + 2);
                }
                return;
            }
            i += if consumed_next { 2 } else { 1 };
        }

        if spec.skip_assigns {
            while i < args.len() && args[i].assign_like {
                i += 1;
            }
        }
        if spec.pos_before_cmd > 0 {
            if i + spec.pos_before_cmd > args.len() {
                return;
            }
            i += spec.pos_before_cmd;
        }
        if i >= args.len() || !seen_idx.insert(i) {
            return;
        }
        out.push(args[i..].to_vec());
    }

    walk(prog, args, spec, &mut out, &mut truncated, &mut seen_idx, &mut visited, 0);
    (out, truncated)
}

fn opt_amb_may_consume(prog: &str, next: &CallWord) -> bool {
    if !next.literal {
        return true;
    }
    match prog {
        "xargs" => is_all_digits(&next.value),
        "watch" => next.value == "permanent" || next.value == "cumulative",
        _ => !next.value.starts_with('-'),
    }
}

fn is_all_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}
