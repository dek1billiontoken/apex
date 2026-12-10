use crate::alwaysallow_denylist::is_denylisted_command;
use crate::bash_ast::{parse_bash_file, Cmd, Word, WordPart};
use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

static SHELL_WRAPPERS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "sh", "bash", "zsh", "dash", "ksh", "fish", "ash", "mksh", "rbash", "posh", "yash",
        "csh", "tcsh",
    ])
});

static COMMAND_WRAPPERS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "env",
        "sudo",
        "doas",
        "pkexec",
        "su",
        "runuser",
        "exec",
        "command",
        "builtin",
        "eval",
        "nohup",
        "setsid",
        "stdbuf",
        "timeout",
        "nice",
        "ionice",
        "taskset",
        "chrt",
        "flock",
        "watch",
        "strace",
        "ltrace",
        "xargs",
        "parallel",
        "busybox",
        "chroot",
        "unshare",
        "setpriv",
        "nsenter",
        "systemd-run",
        "firejail",
        "script",
        "catchsegv",
    ])
});

pub fn parse_argv_pattern(pattern: &str) -> Result<Vec<String>, String> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Err("argv pattern cannot be empty".to_string());
    }
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut chars = trimmed.chars().peekable();
    while let Some(c) = chars.next() {
        if c.is_whitespace() {
            if in_token {
                tokens.push(std::mem::take(&mut cur));
                in_token = false;
            }
            continue;
        }
        in_token = true;
        if c == '\\' {
            let next = chars
                .next()
                .ok_or_else(|| "trailing backslash in argv pattern".to_string())?;
            cur.push(next);
        } else if c == '\'' {
            for sc in chars.by_ref() {
                if sc == '\'' {
                    break;
                }
                cur.push(sc);
            }
        } else if c == '"' {
            while let Some(dc) = chars.next() {
                if dc == '"' {
                    break;
                }
                if dc == '\\' {
                    if let Some(esc) = chars.next() {
                        cur.push(esc);
                    }
                } else {
                    cur.push(dc);
                }
            }
        } else {
            cur.push(c);
        }
    }
    if in_token {
        tokens.push(cur);
    }
    if tokens.is_empty() {
        return Err("argv pattern cannot be empty".to_string());
    }
    Ok(tokens)
}

pub fn format_argv_pattern(tokens: &[String]) -> String {
    tokens
        .iter()
        .map(|t| {
            if t.is_empty()
                || t.chars()
                    .any(|c| c.is_whitespace() || matches!(c, '\\' | '\'' | '"'))
            {
                let mut out = String::from("'");
                for c in t.chars() {
                    if c == '\'' {
                        out.push_str("'\\''");
                    } else {
                        out.push(c);
                    }
                }
                out.push('\'');
                out
            } else {
                t.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub fn argv_prefix(cmd: &str) -> Result<Vec<String>, String> {
    let f = parse_bash_file(cmd)?;
    if f.stmts.len() != 1 {
        return Err("command must be a single simple command".to_string());
    }
    let stmt = &f.stmts[0];
    if !stmt.redirs.is_empty() {
        return Err("command with redirections cannot be an argv allow prefix".to_string());
    }
    let Some(Cmd::CallExpr(call)) = &stmt.cmd else {
        return Err("command must be a single simple command".to_string());
    };
    if call.has_assigns || call.args.is_empty() {
        return Err("command must not start with assignments or be empty".to_string());
    }
    let mut words = Vec::with_capacity(call.args.len());
    for w in &call.args {
        words.push(literal_word(w)?);
    }
    let mut prefix = vec![words[0].clone()];
    for w in &words[1..] {
        if w == "--" {
            break;
        }
        if w.starts_with('-') {
            prefix.push(w.clone());
        } else {
            break;
        }
    }
    Ok(prefix)
}

pub fn check_argv_allow(tokens: &[String]) -> Result<(), String> {
    if tokens.is_empty() {
        return Err("argv allow pattern cannot be empty".to_string());
    }
    let first = &tokens[0];
    if first.is_empty() {
        return Err("argv allow pattern first token cannot be empty".to_string());
    }
    let base = Path::new(first)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(first);
    if SHELL_WRAPPERS.contains(base) || COMMAND_WRAPPERS.contains(base) || is_denylisted_command(first)
    {
        return Err(format!("command {:?} is not allowed in argv allow rules", first));
    }
    Ok(())
}

fn literal_word(w: &Word) -> Result<String, String> {
    let mut out = String::new();
    for p in &w.parts {
        match p {
            WordPart::Lit(s) => {
                if s.contains('*') || s.contains('?') || s.contains('[') || s.contains(']') || s.contains('~') {
                    return Err("glob or tilde characters are not literal".to_string());
                }
                let mut chars = s.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        let next = chars.next().ok_or_else(|| "trailing backslash".to_string())?;
                        out.push(next);
                    } else {
                        out.push(c);
                    }
                }
            }
            WordPart::SglQuoted { dollar: false, value } => out.push_str(value),
            WordPart::DblQuoted { dollar: false, parts } => {
                for sub in parts {
                    match sub {
                        WordPart::Lit(s) => out.push_str(s),
                        _ => return Err("non-literal double-quoted word".to_string()),
                    }
                }
            }
            _ => return Err("non-literal word".to_string()),
        }
    }
    Ok(out)
}
