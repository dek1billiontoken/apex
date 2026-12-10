use std::collections::HashMap;
use std::fmt;

use serde_json::Value;

use crate::core::{hex_encode, sha256_bytes};

pub const POLL_LOOP_REPEAT_THRESHOLD: usize = 3;

#[derive(Debug, Clone)]
pub struct ApexPollLoopDetectedError;

impl fmt::Display for ApexPollLoopDetectedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "polling loop detected: repeated identical read-only polls with sleep; stop polling and use ask_operator to request a fresh instance"
        )
    }
}

impl std::error::Error for ApexPollLoopDetectedError {}

pub fn strip_untrusted_fences(output: &str) -> String {
    let mut out = String::with_capacity(output.len());
    for line in output.split_inclusive('\n') {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if (trimmed.starts_with("<<<UNTRUSTED_OUTPUT ") || trimmed.starts_with("<<<END_UNTRUSTED_OUTPUT "))
            && trimmed.ends_with(">>>>")
        {
            continue;
        }
        out.push_str(line);
    }
    out
}

pub fn has_bash_sleep(cmd: &str) -> bool {
    let bytes = cmd.as_bytes();
    let lower = cmd.to_ascii_lowercase();
    let mut i = 0;
    while let Some(pos) = lower[i..].find("sleep") {
        let idx = i + pos;
        let prev_ok = idx == 0
            || matches!(
                bytes[idx - 1],
                b' ' | b'\t' | b'\n' | b'\r' | b';' | b'&' | b'|'
            );
        let after = idx + 5;
        if prev_ok && after < bytes.len() && bytes[after].is_ascii_whitespace() {
            let rest = lower[after..].trim_start();
            if rest.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                return true;
            }
        }
        i = after;
    }
    false
}

pub fn is_bash_only_sleep(cmd: &str) -> bool {
    let tokens: Vec<&str> = cmd
        .split([';', '&', '|'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect();
    if tokens.is_empty() {
        return false;
    }
    tokens.iter().all(|part| {
        let mut ws = part.split_whitespace();
        match (ws.next(), ws.next(), ws.next()) {
            (Some(w), Some(num), None) => {
                w.eq_ignore_ascii_case("sleep") && !num.is_empty() && num.chars().all(|c| c.is_ascii_digit())
            }
            _ => false,
        }
    })
}

pub fn has_bash_mutate_hint(cmd: &str) -> bool {
    let tokens: Vec<&str> = cmd.split_whitespace().collect();
    for (i, tok) in tokens.iter().enumerate() {
        let upper = tok.to_ascii_uppercase();
        if (upper == "-X" || upper == "--REQUEST")
            && tokens
                .get(i + 1)
                .is_some_and(|n| {
                    let m = n.trim_matches(|c| c == '"' || c == '\'').to_ascii_uppercase();
                    matches!(m.as_str(), "POST" | "PUT" | "PATCH" | "DELETE")
                })
        {
            return true;
        }
        if let Some(rest) = upper.strip_prefix("--REQUEST=") {
            let m = rest.trim_matches(|c| c == '"' || c == '\'');
            if matches!(m, "POST" | "PUT" | "PATCH" | "DELETE") {
                return true;
            }
        }
        if let Some(rest) = upper.strip_prefix("-X") {
            let m = rest.trim_start_matches('=').trim_matches(|c| c == '"' || c == '\'');
            if matches!(m, "POST" | "PUT" | "PATCH" | "DELETE") {
                return true;
            }
        }
        let lower = tok.to_ascii_lowercase();
        for flag in ["-d", "--data", "--data-raw", "--data-binary", "-f", "--form"] {
            let exact = if flag == "-f" { tok == &"-F" } else { lower == flag };
            let eq = if flag == "-f" {
                tok.starts_with("-F=")
            } else {
                lower.starts_with(&format!("{}=", flag))
            };
            if exact || eq {
                return true;
            }
        }
    }
    false
}

#[derive(Debug, Default)]
pub struct ApexPollLoopDetector {
    pending: HashMap<String, String>,
    last_sig: String,
    last_resp_hash: String,
    saw_sleep: bool,
    repeats: usize,
}

impl ApexPollLoopDetector {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn on_tool_use(&mut self, tool_use_id: &str, tool_name: &str, input_json: &str) {
        if tool_name == "Sleep" {
            self.saw_sleep = true;
            return;
        }
        if tool_name == "Bash" {
            let cmd = serde_json::from_str::<Value>(input_json)
                .ok()
                .and_then(|v| v.get("command").and_then(|c| c.as_str()).map(str::to_string))
                .unwrap_or_default();
            let cmd = cmd.trim();
            if has_bash_sleep(cmd) {
                self.saw_sleep = true;
                if is_bash_only_sleep(cmd) {
                    return;
                }
            }
            if cmd.is_empty() || has_bash_mutate_hint(cmd) {
                self.reset();
                return;
            }
            let norm = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
            self.pending
                .insert(tool_use_id.to_string(), format!("Bash:{}", norm));
            return;
        }
        if tool_name == "WebFetch" {
            let v = serde_json::from_str::<Value>(input_json).unwrap_or(Value::Null);
            let url = v.get("url").and_then(|x| x.as_str()).unwrap_or("").trim();
            let method = v
                .get("method")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .trim()
                .to_ascii_uppercase();
            if !method.is_empty() && method != "GET" && method != "HEAD" {
                self.reset();
                return;
            }
            self.pending
                .insert(tool_use_id.to_string(), format!("WebFetch:{}", url));
            return;
        }
        self.reset();
    }

    pub fn on_tool_result(&mut self, tool_use_id: &str, output: &str, is_error: bool) -> bool {
        let Some(sig) = self.pending.remove(tool_use_id) else {
            return false;
        };
        if is_error {
            return false;
        }
        let stripped = strip_untrusted_fences(output);
        let norm_out = stripped.trim();
        let resp_hash = hex_encode(&sha256_bytes(norm_out.as_bytes()));
        if sig == self.last_sig && resp_hash == self.last_resp_hash {
            if self.saw_sleep {
                self.repeats += 1;
                self.saw_sleep = false;
                if self.repeats >= POLL_LOOP_REPEAT_THRESHOLD {
                    return true;
                }
            }
            return false;
        }
        self.last_sig = sig;
        self.last_resp_hash = resp_hash;
        self.repeats = 1;
        self.saw_sleep = false;
        false
    }

    pub fn reset(&mut self) {
        self.last_sig.clear();
        self.last_resp_hash.clear();
        self.repeats = 0;
        self.saw_sleep = false;
    }
}
