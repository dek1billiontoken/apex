//! Port of `ARTEX/agent/sandbox_shell.go`: tmux-backed interactive PTY tools
//! (`shell_open/send/read/close/list`) that run inside the task's isolated
//! worker container via [`exec_in_sandbox`]. Every call fails closed when
//! `ARTEX_SANDBOX=required` is not active or no task sandbox context exists.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine as _;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::core::{
    int_prop, obj_schema, str_prop, ApexCoreTool, ApexExecResponse, ApexSpecTool, ApexToolContext,
    ApexToolResult,
};
use crate::sandbox::{container_workdir, exec_in_sandbox, sandbox_required, ApexSandboxRunInfo};

/// Opts a deployment into tmux-backed interactive PTY tools inside
/// `ARTEX_SANDBOX=required` worker containers. Off by default.
pub const SANDBOX_INTERACTIVE_SHELL_ENV: &str = "ARTEX_SANDBOX_INTERACTIVE_SHELL";

/// Global kill switch honoured by norma's interactive shell tools.
pub const DISABLE_INTERACTIVE_SHELL_ENV: &str = "AGENT_CORE_DISABLE_INTERACTIVE_SHELL";

fn env_truthy(name: &str) -> bool {
    matches!(
        std::env::var(name)
            .unwrap_or_default()
            .trim()
            .to_lowercase()
            .as_str(),
        "1" | "true" | "on" | "yes"
    )
}

/// Reports whether `ARTEX_SANDBOX_INTERACTIVE_SHELL` is explicitly enabled
/// (1/true/on/yes, case-insensitive).
pub fn sandbox_interactive_shell_enabled() -> bool {
    env_truthy(SANDBOX_INTERACTIVE_SHELL_ENV)
}

/// Equivalent of norma's `InteractiveShellDisabled()`.
pub fn interactive_shell_disabled() -> bool {
    env_truthy(DISABLE_INTERACTIVE_SHELL_ENV)
}

pub const SANDBOX_SHELL_MAX_SESSIONS: usize = 8;
const DEF_ROWS: i64 = 24;
const DEF_COLS: i64 = 80;
const MIN_ROWS: i64 = 8;
const MAX_ROWS: i64 = 120;
const MIN_COLS: i64 = 40;
const MAX_COLS: i64 = 240;
const DEF_LINES: i64 = 200;
const MAX_LINES: i64 = 500;
const DEF_BYTES: i64 = 8192;
const MAX_BYTES: i64 = 65536;
const DEF_QUIET_MS: i64 = 1500;
const MAX_QUIET_MS: i64 = 10000;
const DEF_TIMEOUT_MS: i64 = 15000;
const MAX_TIMEOUT_MS: i64 = 30000;
const POLL_INTERVAL: Duration = Duration::from_millis(250);
const MAX_HEX_BYTES: usize = 1024;
const HEX_CHUNK_SIZE: usize = 256;

static SESSION_SEQ: AtomicU64 = AtomicU64::new(0);

fn session_id_ok(id: &str) -> bool {
    let b = id.as_bytes();
    b.len() >= 2 && b.len() <= 9 && b[0] == b's' && b[1..].iter().all(u8::is_ascii_digit)
}

fn task_id_ok(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 48
        && id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// Translates named interactive keys into tmux `send-keys` names. Unknown keys
/// are rejected.
fn key_map(k: &str) -> Option<&'static str> {
    Some(match k {
        "ctrl+c" => "C-c",
        "ctrl+d" => "C-d",
        "ctrl+z" => "C-z",
        "ctrl+l" => "C-l",
        "ctrl+a" => "C-a",
        "ctrl+e" => "C-e",
        "ctrl+u" => "C-u",
        "ctrl+k" => "C-k",
        "enter" | "return" => "Enter",
        "tab" => "Tab",
        "esc" | "escape" => "Escape",
        "up" => "Up",
        "down" => "Down",
        "left" => "Left",
        "right" => "Right",
        "backspace" => "BSpace",
        "delete" => "DC",
        "home" => "Home",
        "end" => "End",
        "pageup" => "PPage",
        "pagedown" => "NPage",
        "space" => "Space",
        _ => return None,
    })
}

pub fn sandbox_shell_socket(task_id: &str) -> String {
    if task_id_ok(task_id) {
        return format!("/tmp/artex-shell-{}.sock", task_id);
    }
    let sum = Sha256::digest(task_id.as_bytes());
    format!("/tmp/artex-shell-{}.sock", hex::encode(&sum[..8]))
}

/// tmux exact-match session selector (`=s1`), preventing prefix collisions.
pub fn exact_session_target(sid: &str) -> String {
    format!("={}", sid)
}

/// tmux exact-match session-pane selector (`=s1:`).
pub fn exact_pane_target(sid: &str) -> String {
    format!("={}:", sid)
}

fn clamp_int(v: i64, def: i64, lo: i64, hi: i64) -> i64 {
    if v <= 0 {
        def
    } else {
        v.clamp(lo, hi)
    }
}

pub fn valid_sandbox_session_id(id: &str) -> bool {
    session_id_ok(id)
}

pub fn parse_hex_bytes_arg(hex_args: &[String]) -> anyhow::Result<Vec<String>> {
    if hex_args.len() > MAX_HEX_BYTES {
        anyhow::bail!("hex payload exceeds max {} bytes", MAX_HEX_BYTES);
    }
    let mut out = Vec::with_capacity(hex_args.len());
    for raw in hex_args {
        let mut s = raw.trim();
        s = s.strip_prefix("0x").unwrap_or(s);
        s = s.strip_prefix("0X").unwrap_or(s);
        // Explicit digit check: from_str_radix would accept a leading '+'.
        if s.is_empty() || s.len() > 2 || !s.bytes().all(|c| c.is_ascii_hexdigit()) {
            anyhow::bail!("invalid hex byte: {:?}", raw);
        }
        let v = u8::from_str_radix(s, 16)
            .map_err(|_| anyhow::anyhow!("invalid hex byte: {:?}", raw))?;
        out.push(format!("{:02x}", v));
    }
    Ok(out)
}

/// Encodes raw bytes as two-digit lowercase hex tokens for
/// `tmux send-keys -H`, bypassing tmux's command-separator and key-name parsers.
pub fn bytes_to_tmux_hex(data: &[u8]) -> Vec<String> {
    data.iter().map(|b| format!("{:02x}", b)).collect()
}

/// Returns a `bash -c` launcher string that decodes a base64-encoded command
/// and execs it, so tmux never sees (and strips) trailing `;` tokens.
pub fn build_encoded_bash_launch(command: &str) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(command.as_bytes());
    format!(
        r#"cmd=$(printf %s {} | base64 -d) && exec bash -c "$cmd""#,
        b64
    )
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct SandboxTmuxSession {
    pub session_id: String,
    pub running: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub command: String,
}

/// Shared per-tool state: the task sandbox context the tools run against.
#[derive(Clone)]
struct ShellCtx {
    run_info: Option<ApexSandboxRunInfo>,
}

impl ShellCtx {
    fn context(&self) -> anyhow::Result<(ApexSandboxRunInfo, String)> {
        if interactive_shell_disabled() {
            anyhow::bail!(
                "interactive shell is globally disabled (AGENT_CORE_DISABLE_INTERACTIVE_SHELL)"
            );
        }
        if !sandbox_required() {
            anyhow::bail!("sandbox interactive shell requires ARTEX_SANDBOX=required");
        }
        match &self.run_info {
            Some(info) if !info.task_id.is_empty() => {
                Ok((info.clone(), sandbox_shell_socket(&info.task_id)))
            }
            _ => anyhow::bail!(
                "missing sandbox context: interactive shell requires a task sandbox context (no local fallback)"
            ),
        }
    }

    fn exec(
        &self,
        argv: Vec<String>,
        tc: Option<&ApexToolContext>,
        timeout_ms: i32,
    ) -> anyhow::Result<ApexExecResponse> {
        let (work_dir, env) = match tc {
            Some(c) => (c.working_dir.as_str(), c.env.clone()),
            None => ("", Vec::new()),
        };
        let timeout_ms = if timeout_ms <= 0 { 10000 } else { timeout_ms };
        exec_in_sandbox(self.run_info.as_ref(), argv, work_dir, timeout_ms, env)
    }

    fn has_session(
        &self,
        sock: &str,
        sid: &str,
        tc: Option<&ApexToolContext>,
    ) -> anyhow::Result<bool> {
        let resp = self.exec(
            sv(&[
                "tmux",
                "-S",
                sock,
                "has-session",
                "-t",
                &exact_session_target(sid),
            ]),
            tc,
            5000,
        )?;
        Ok(resp.exit_code == 0)
    }

    fn list_sessions(
        &self,
        sock: &str,
        tc: Option<&ApexToolContext>,
    ) -> anyhow::Result<Vec<SandboxTmuxSession>> {
        let resp = self.exec(
            sv(&[
                "tmux",
                "-S",
                sock,
                "list-sessions",
                "-F",
                "#{session_name}\t#{pane_dead}\t#{pane_current_command}",
            ]),
            tc,
            5000,
        )?;
        if resp.exit_code != 0 {
            let combined = format!("{}{}", resp.stderr, resp.stdout).to_lowercase();
            if combined.contains("no server running")
                || combined.contains("no such file")
                || combined.contains("failed to connect")
            {
                return Ok(Vec::new());
            }
            anyhow::bail!(
                "tmux list-sessions failed (exit {}): {}",
                resp.exit_code,
                resp.stderr.trim()
            );
        }
        let mut out = Vec::new();
        for line in resp.stdout.trim().split('\n') {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.splitn(3, '\t').collect();
            let sid = parts[0];
            if !valid_sandbox_session_id(sid) {
                continue;
            }
            let dead = parts.len() > 1 && parts[1] == "1";
            let command = parts.get(2).copied().unwrap_or("").to_string();
            out.push(SandboxTmuxSession {
                session_id: sid.to_string(),
                running: !dead,
                command,
            });
        }
        Ok(out)
    }

    fn capture_pane(
        &self,
        sock: &str,
        sid: &str,
        tc: Option<&ApexToolContext>,
        screen: bool,
        max_lines: i64,
        max_bytes: usize,
    ) -> Result<Capture, CaptureErr> {
        let fail = |e: anyhow::Error| CaptureErr {
            err: e,
            running: false,
            exit_code: None,
        };
        if !self.has_session(sock, sid, tc).map_err(fail)? {
            return Err(fail(anyhow::anyhow!("session not found: {}", sid)));
        }
        let st = self
            .exec(
                sv(&[
                    "tmux",
                    "-S",
                    sock,
                    "display-message",
                    "-p",
                    "-t",
                    &exact_pane_target(sid),
                    "#{pane_dead}\t#{pane_dead_status}",
                ]),
                tc,
                5000,
            )
            .map_err(fail)?;
        if st.exit_code != 0 || st.stdout.trim().is_empty() {
            return Err(fail(anyhow::anyhow!("session not found: {}", sid)));
        }
        let trimmed = st.stdout.trim();
        let parts: Vec<&str> = trimmed.splitn(2, '\t').collect();
        let dead = parts[0] == "1";
        let running = !dead;
        let mut exit_code = None;
        if dead && parts.len() > 1 && !parts[1].is_empty() {
            if let Ok(n) = parts[1].parse::<i32>() {
                exit_code = Some(n);
            }
        }

        let mut argv = sv(&[
            "tmux",
            "-S",
            sock,
            "capture-pane",
            "-p",
            "-J",
            "-t",
            &exact_pane_target(sid),
        ]);
        if !screen {
            argv.push("-S".to_string());
            argv.push(format!("-{}", max_lines));
        }
        let cap = self.exec(argv, tc, 5000).map_err(|e| CaptureErr {
            err: e,
            running,
            exit_code,
        })?;
        if cap.exit_code != 0 {
            return Err(CaptureErr {
                err: anyhow::anyhow!(
                    "capture-pane failed (exit {}): {}",
                    cap.exit_code,
                    cap.stderr.trim()
                ),
                running,
                exit_code,
            });
        }
        let mut out = cap.stdout;
        let mut truncated = false;
        if out.len() > max_bytes {
            let mut start = out.len() - max_bytes;
            while start < out.len() && !out.is_char_boundary(start) {
                start += 1;
            }
            out = out[start..].to_string();
            truncated = true;
        }
        Ok(Capture {
            output: out,
            running,
            exit_code,
            truncated,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn wait_settled(
        &self,
        sock: &str,
        sid: &str,
        tc: Option<&ApexToolContext>,
        pr: Option<&Regex>,
        quiet_ms: i64,
        timeout_ms: i64,
    ) -> anyhow::Result<Settled> {
        let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(0) as u64);
        let quiet = Duration::from_millis(quiet_ms.max(0) as u64);
        let mut last_out = String::new();
        let mut last_change = Instant::now();
        let mut first = true;
        loop {
            let c = self
                .capture_pane(sock, sid, tc, false, DEF_LINES, DEF_BYTES as usize)
                .map_err(|e| e.err)?;
            if first || c.output != last_out {
                last_out = c.output.clone();
                last_change = Instant::now();
                first = false;
            }
            let settle = |done_by: &'static str, running: bool, exit_code: Option<i32>| Settled {
                output: c.output.clone(),
                done_by,
                running,
                exit_code,
                truncated: c.truncated,
            };
            if !c.running {
                return Ok(settle("exit", false, c.exit_code));
            }
            if let Some(re) = pr {
                if re.is_match(c.output.trim_end_matches(['\r', '\n'])) {
                    return Ok(settle("prompt", true, None));
                }
            }
            if last_change.elapsed() >= quiet {
                return Ok(settle("quiet", true, None));
            }
            if Instant::now() > deadline {
                return Ok(settle("timeout", true, None));
            }
            std::thread::sleep(POLL_INTERVAL);
        }
    }

    fn send_argv(&self, argv: Vec<String>, tc: Option<&ApexToolContext>) -> anyhow::Result<()> {
        let resp = self.exec(argv, tc, 5000)?;
        if resp.exit_code != 0 {
            anyhow::bail!(
                "tmux send-keys failed (exit {}): {}",
                resp.exit_code,
                format!("{}{}", resp.stderr, resp.stdout).trim()
            );
        }
        Ok(())
    }

    fn send_hex_chunks(
        &self,
        sock: &str,
        sid: &str,
        tokens: &[String],
        tc: Option<&ApexToolContext>,
    ) -> anyhow::Result<()> {
        for chunk in tokens.chunks(HEX_CHUNK_SIZE) {
            let mut argv = sv(&[
                "tmux",
                "-S",
                sock,
                "send-keys",
                "-t",
                &exact_pane_target(sid),
                "-H",
            ]);
            argv.extend(chunk.iter().cloned());
            self.send_argv(argv, tc)?;
        }
        Ok(())
    }
}

struct Capture {
    output: String,
    running: bool,
    exit_code: Option<i32>,
    truncated: bool,
}

struct CaptureErr {
    err: anyhow::Error,
    #[allow(dead_code)]
    running: bool,
    #[allow(dead_code)]
    exit_code: Option<i32>,
}

struct Settled {
    output: String,
    done_by: &'static str,
    running: bool,
    exit_code: Option<i32>,
    truncated: bool,
}

fn sv(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn err_result(msg: impl Into<String>) -> anyhow::Result<ApexToolResult> {
    Ok(ApexToolResult::errorf(msg))
}

fn json_result(v: Value) -> anyhow::Result<ApexToolResult> {
    match serde_json::to_string(&v) {
        Ok(s) => Ok(ApexToolResult::text(s)),
        Err(e) => err_result(format!("marshal: {}", e)),
    }
}

fn compile_prompt_regex(raw: &str) -> Result<Option<Regex>, String> {
    if raw.is_empty() {
        return Ok(None);
    }
    Regex::new(raw)
        .map(Some)
        .map_err(|e| format!("invalid prompt_regex: {}", e))
}

fn shell_tool(
    name: &str,
    desc: &str,
    schema: Value,
    read_only: bool,
    run: impl Fn(Value, Option<&ApexToolContext>) -> anyhow::Result<ApexToolResult>
        + Send
        + Sync
        + 'static,
) -> Arc<dyn ApexCoreTool> {
    Arc::new(ApexSpecTool {
        name: name.to_string(),
        description: desc.to_string(),
        input_schema: schema,
        read_only,
        concurrency_safe: false,
        accepts_raw_input: false,
        run: Arc::new(run),
    })
}

/// Returns the five interactive-shell tools (shell_open, shell_send,
/// shell_read, shell_close, shell_list) backed by tmux running inside the
/// task's isolated worker container. Every call fails closed if sandbox mode
/// is not active or `run_info` carries no task sandbox context.
pub fn sandbox_shell_session_tools(
    run_info: Option<ApexSandboxRunInfo>,
) -> Vec<Arc<dyn ApexCoreTool>> {
    let c = ShellCtx { run_info };
    vec![
        new_open(c.clone()),
        new_send(c.clone()),
        new_read(c.clone()),
        new_close(c.clone()),
        new_list(c),
    ]
}

fn parse_args<T: serde::de::DeserializeOwned>(
    name: &str,
    input: Value,
) -> Result<T, ApexToolResult> {
    // Go's json.Unmarshal treats a missing/null body as the zero value.
    let input = if input.is_null() { json!({}) } else { input };
    serde_json::from_value(input)
        .map_err(|e| ApexToolResult::errorf(format!("invalid {} arguments: {}", name, e)))
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct OpenArgs {
    command: Option<String>,
    mode: Option<String>,
    prompt_regex: Option<String>,
    rows: Option<i64>,
    cols: Option<i64>,
    quiet_ms: Option<i64>,
    startup_grace_ms: Option<i64>,
}

fn new_open(c: ShellCtx) -> Arc<dyn ApexCoreTool> {
    let desc = "Open a persistent interactive PTY session inside the task's isolated worker container (for ssh, python3 REPL, interactive nc, or installed interactive CLIs). Returns session_id. Use Bash for one-shot commands. mode: interactive (wait for initial prompt/silence) | hands-free (default, return immediately and poll with shell_read). Always call shell_close when done.";
    let mut p = Map::new();
    p.insert("command".into(), str_prop("interactive program to run inside the worker container, e.g. 'python3 -i', 'ssh user@host', or 'nc host port'"));
    p.insert(
        "mode".into(),
        str_prop("interactive | hands-free (default)"),
    );
    p.insert(
        "prompt_regex".into(),
        str_prop("optional regex matching the prompt at the end of output to stop waiting early"),
    );
    p.insert(
        "rows".into(),
        int_prop("optional PTY rows (8-120, default 24)"),
    );
    p.insert(
        "cols".into(),
        int_prop("optional PTY columns (40-240, default 80)"),
    );
    p.insert(
        "quiet_ms".into(),
        int_prop("optional silence threshold in ms for interactive mode (default 1500, max 10000)"),
    );
    p.insert(
        "startup_grace_ms".into(),
        int_prop("optional wait cap in ms for interactive mode (default 15000, max 30000)"),
    );
    shell_tool(
        "shell_open",
        desc,
        obj_schema(p, &["command"]),
        false,
        move |input, tc| {
            let (info, sock) = match c.context() {
                Ok(v) => v,
                Err(e) => return err_result(format!("Error: {}", e)),
            };
            let a: OpenArgs = match parse_args("shell_open", input) {
                Ok(a) => a,
                Err(r) => return Ok(r),
            };
            let command = a.command.unwrap_or_default();
            if command.trim().is_empty() {
                return err_result("command is required");
            }
            let mode = a.mode.unwrap_or_default();
            let mode = mode.trim();
            let mode = if mode.is_empty() { "hands-free" } else { mode };
            match mode {
                "hands-free" | "interactive" => {}
                "dispatch" | "monitor" => {
                    return err_result(format!(
                        "mode {} is not supported in sandbox mode; use interactive or hands-free",
                        mode
                    ))
                }
                _ => return err_result("mode must be interactive or hands-free"),
            }
            let pr = match compile_prompt_regex(&a.prompt_regex.unwrap_or_default()) {
                Ok(r) => r,
                Err(e) => return err_result(e),
            };
            let existing = match c.list_sessions(&sock, tc) {
                Ok(v) => v,
                Err(e) => {
                    return err_result(format!("failed to inspect interactive sessions: {}", e))
                }
            };
            if existing.len() >= SANDBOX_SHELL_MAX_SESSIONS {
                return err_result(format!(
                "maximum concurrent interactive sessions reached ({}); close an existing session with shell_close first",
                SANDBOX_SHELL_MAX_SESSIONS
            ));
            }

            let sid = format!("s{}", SESSION_SEQ.fetch_add(1, Ordering::SeqCst) + 1);
            let rows = clamp_int(a.rows.unwrap_or(0), DEF_ROWS, MIN_ROWS, MAX_ROWS);
            let cols = clamp_int(a.cols.unwrap_or(0), DEF_COLS, MIN_COLS, MAX_COLS);
            let work_dir = tc.map(|t| t.working_dir.as_str()).unwrap_or("");
            let c_workdir = container_workdir(&info.task_dir, work_dir);

            // Enable global window remain-on-exit BEFORE spawning the session so
            // instantly-exiting commands stay readable via shell_read, and pass the
            // command base64-encoded so tmux never strips a trailing ';'.
            let resp = match c.exec(
                vec![
                    "tmux".into(),
                    "-S".into(),
                    sock.clone(),
                    "-f".into(),
                    "/dev/null".into(),
                    "set-option".into(),
                    "-gw".into(),
                    "remain-on-exit".into(),
                    "on".into(),
                    ";".into(),
                    "new-session".into(),
                    "-d".into(),
                    "-s".into(),
                    sid.clone(),
                    "-x".into(),
                    cols.to_string(),
                    "-y".into(),
                    rows.to_string(),
                    "-c".into(),
                    c_workdir,
                    "--".into(),
                    "bash".into(),
                    "-c".into(),
                    build_encoded_bash_launch(&command),
                ],
                tc,
                10000,
            ) {
                Ok(r) => r,
                Err(e) => return err_result(format!("failed to open sandbox session: {}", e)),
            };
            if resp.exit_code != 0 {
                return err_result(format!(
                    "failed to open sandbox session (exit {}): {}",
                    resp.exit_code,
                    format!("{}{}", resp.stderr, resp.stdout).trim()
                ));
            }

            if mode == "hands-free" {
                let mut res = Map::new();
                res.insert("session_id".into(), json!(sid));
                res.insert("state".into(), json!("running"));
                res.insert("running".into(), json!(true));
                if let Ok(cap) = c.capture_pane(&sock, &sid, tc, false, 10, 1024) {
                    if !cap.running {
                        res.insert("state".into(), json!("exited"));
                        res.insert("running".into(), json!(false));
                        if let Some(ec) = cap.exit_code {
                            res.insert("exit_code".into(), json!(ec));
                        }
                    }
                }
                return json_result(Value::Object(res));
            }
            let quiet_ms = clamp_int(a.quiet_ms.unwrap_or(0), DEF_QUIET_MS, 250, MAX_QUIET_MS);
            let wait_cap_ms = clamp_int(
                a.startup_grace_ms.unwrap_or(0),
                DEF_TIMEOUT_MS,
                500,
                MAX_TIMEOUT_MS,
            );
            let st = match c.wait_settled(&sock, &sid, tc, pr.as_ref(), quiet_ms, wait_cap_ms) {
                Ok(s) => s,
                Err(e) => {
                    return err_result(format!(
                        "session opened ({}) but initial read failed: {}",
                        sid, e
                    ))
                }
            };
            let mut res = Map::new();
            res.insert("session_id".into(), json!(sid));
            res.insert("state".into(), json!("running"));
            res.insert("done_by".into(), json!(st.done_by));
            res.insert("output".into(), json!(st.output));
            res.insert("running".into(), json!(st.running));
            res.insert("truncated".into(), json!(st.truncated));
            if !st.running {
                res.insert("state".into(), json!("exited"));
                if let Some(ec) = st.exit_code {
                    res.insert("exit_code".into(), json!(ec));
                }
            }
            json_result(Value::Object(res))
        },
    )
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct SendArgs {
    session_id: Option<String>,
    text: Option<String>,
    paste: Option<String>,
    prompt_regex: Option<String>,
    submit: Option<bool>,
    keys: Option<Vec<String>>,
    hex: Option<Vec<String>>,
    wait: Option<bool>,
    quiet_ms: Option<i64>,
    timeout_ms: Option<i64>,
}

fn new_send(c: ShellCtx) -> Arc<dyn ApexCoreTool> {
    let desc = "Send input or keys to a sandbox interactive session. Supports text (byte-exact), submit (Enter), named keys (ctrl+c/ctrl+d/enter/tab/esc/up/down/left/right), hex bytes, and bracketed paste. wait=true (default) waits for prompt/silence and returns the updated pane output.";
    let mut p = Map::new();
    p.insert(
        "session_id".into(),
        str_prop("session id returned by shell_open"),
    );
    p.insert(
        "text".into(),
        str_prop("literal text to type (no automatic Enter)"),
    );
    p.insert(
        "submit".into(),
        json!({"type": "boolean", "description": "append Enter after text"}),
    );
    p.insert("keys".into(), json!({"type": "array", "items": {"type": "string"}, "description": "named keys: ctrl+c, ctrl+d, enter, tab, esc, up, down, left, right"}));
    p.insert("hex".into(), json!({"type": "array", "items": {"type": "string"}, "description": "raw bytes in hex, e.g. ['0x1b','0x5b','0x41']"}));
    p.insert(
        "paste".into(),
        str_prop("multi-line bracketed paste payload"),
    );
    p.insert("wait".into(), json!({"type": "boolean", "description": "wait synchronously for prompt or silence (default true)"}));
    p.insert(
        "prompt_regex".into(),
        str_prop("optional prompt regex to stop waiting early"),
    );
    p.insert(
        "quiet_ms".into(),
        int_prop("silence threshold in ms (default 1500, max 10000)"),
    );
    p.insert(
        "timeout_ms".into(),
        int_prop("hard wait timeout in ms (default 15000, max 30000)"),
    );
    shell_tool(
        "shell_send",
        desc,
        obj_schema(p, &["session_id"]),
        false,
        move |input, tc| {
            let (_, sock) = match c.context() {
                Ok(v) => v,
                Err(e) => return err_result(format!("Error: {}", e)),
            };
            let a: SendArgs = match parse_args("shell_send", input) {
                Ok(a) => a,
                Err(r) => return Ok(r),
            };
            let sid = a.session_id.unwrap_or_default();
            if !valid_sandbox_session_id(&sid) {
                return err_result(format!("invalid session_id: {}", sid));
            }
            let text = a.text.unwrap_or_default();
            let paste = a.paste.unwrap_or_default();
            let submit = a.submit.unwrap_or(false);
            let keys = a.keys.unwrap_or_default();
            let hex_in = a.hex.unwrap_or_default();
            if text.is_empty()
                && !submit
                && keys.is_empty()
                && hex_in.is_empty()
                && paste.is_empty()
            {
                return err_result(
                    "nothing to send (give at least one of text/submit/keys/hex/paste)",
                );
            }
            let pr = match compile_prompt_regex(&a.prompt_regex.unwrap_or_default()) {
                Ok(r) => r,
                Err(e) => return err_result(e),
            };
            let mut tmux_keys = Vec::with_capacity(keys.len());
            for k in &keys {
                match key_map(&k.trim().to_lowercase()) {
                    Some(m) => tmux_keys.push(m.to_string()),
                    None => return err_result(format!("unknown key: {}", k)),
                }
            }
            let hex_bytes = match parse_hex_bytes_arg(&hex_in) {
                Ok(h) => h,
                Err(e) => return err_result(e.to_string()),
            };

            // Verify exact session exists and is running before sending input.
            let cap = match c.capture_pane(&sock, &sid, tc, false, 10, 1024) {
                Ok(cap) => cap,
                Err(e) => return err_result(e.err.to_string()),
            };
            if !cap.running {
                let code = cap
                    .exit_code
                    .map(|n| n.to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                return err_result(format!(
                "session has ended (exit {}); use shell_read to read the tail of the output, or shell_close",
                code
            ));
            }

            let pane = exact_pane_target(&sid);
            if !text.is_empty() {
                if let Err(e) =
                    c.send_hex_chunks(&sock, &sid, &bytes_to_tmux_hex(text.as_bytes()), tc)
                {
                    return err_result(e.to_string());
                }
            }
            if submit {
                if let Err(e) = c.send_argv(
                    sv(&["tmux", "-S", &sock, "send-keys", "-t", &pane, "Enter"]),
                    tc,
                ) {
                    return err_result(e.to_string());
                }
            }
            if !tmux_keys.is_empty() {
                let mut argv = sv(&["tmux", "-S", &sock, "send-keys", "-t", &pane]);
                argv.extend(tmux_keys);
                if let Err(e) = c.send_argv(argv, tc) {
                    return err_result(e.to_string());
                }
            }
            if !hex_bytes.is_empty() {
                if let Err(e) = c.send_hex_chunks(&sock, &sid, &hex_bytes, tc) {
                    return err_result(e.to_string());
                }
            }
            if !paste.is_empty() {
                let bracketed = format!("\x1b[200~{}\x1b[201~", paste);
                if let Err(e) =
                    c.send_hex_chunks(&sock, &sid, &bytes_to_tmux_hex(bracketed.as_bytes()), tc)
                {
                    return err_result(e.to_string());
                }
            }

            if !a.wait.unwrap_or(true) {
                return json_result(json!({"session_id": sid, "sent": true, "running": true}));
            }
            let quiet_ms = clamp_int(a.quiet_ms.unwrap_or(0), DEF_QUIET_MS, 250, MAX_QUIET_MS);
            let timeout_ms = clamp_int(
                a.timeout_ms.unwrap_or(0),
                DEF_TIMEOUT_MS,
                500,
                MAX_TIMEOUT_MS,
            );
            let st = match c.wait_settled(&sock, &sid, tc, pr.as_ref(), quiet_ms, timeout_ms) {
                Ok(s) => s,
                Err(e) => {
                    return err_result(format!("input sent but reading output failed: {}", e))
                }
            };
            let mut res = Map::new();
            res.insert("session_id".into(), json!(sid));
            res.insert("output".into(), json!(st.output));
            res.insert("done_by".into(), json!(st.done_by));
            res.insert("running".into(), json!(st.running));
            res.insert("truncated".into(), json!(st.truncated));
            if let Some(ec) = st.exit_code {
                res.insert("exit_code".into(), json!(ec));
            }
            json_result(Value::Object(res))
        },
    )
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct ReadArgs {
    session_id: Option<String>,
    view: Option<String>,
    max_lines: Option<i64>,
    max_bytes: Option<i64>,
}

fn new_read(c: ShellCtx) -> Arc<dyn ApexCoreTool> {
    let desc = "Read output from a sandbox interactive session without sending input. view=stream (default) captures recent scrollback lines; view=screen captures the visible terminal viewport.";
    let mut p = Map::new();
    p.insert("session_id".into(), str_prop("session id"));
    p.insert("view".into(), str_prop("stream (default) | screen"));
    p.insert(
        "max_lines".into(),
        int_prop("maximum scrollback lines in stream view (1-500, default 200)"),
    );
    p.insert(
        "max_bytes".into(),
        int_prop("maximum bytes to return (256-65536, default 8192)"),
    );
    shell_tool(
        "shell_read",
        desc,
        obj_schema(p, &["session_id"]),
        true,
        move |input, tc| {
            let (_, sock) = match c.context() {
                Ok(v) => v,
                Err(e) => return err_result(format!("Error: {}", e)),
            };
            let a: ReadArgs = match parse_args("shell_read", input) {
                Ok(a) => a,
                Err(r) => return Ok(r),
            };
            let sid = a.session_id.unwrap_or_default();
            if !valid_sandbox_session_id(&sid) {
                return err_result(format!("invalid session_id: {}", sid));
            }
            let view = a.view.unwrap_or_default();
            let view = view.trim();
            let view = if view.is_empty() { "stream" } else { view };
            if view != "stream" && view != "screen" {
                return err_result("view must be stream or screen");
            }
            let max_lines = clamp_int(a.max_lines.unwrap_or(0), DEF_LINES, 1, MAX_LINES);
            let max_bytes = clamp_int(a.max_bytes.unwrap_or(0), DEF_BYTES, 256, MAX_BYTES);
            let cap = match c.capture_pane(
                &sock,
                &sid,
                tc,
                view == "screen",
                max_lines,
                max_bytes as usize,
            ) {
                Ok(cap) => cap,
                Err(e) => return err_result(e.err.to_string()),
            };
            let mut res = Map::new();
            res.insert("session_id".into(), json!(sid));
            res.insert("view".into(), json!(view));
            res.insert("output".into(), json!(cap.output));
            res.insert("running".into(), json!(cap.running));
            res.insert("truncated".into(), json!(cap.truncated));
            if let Some(ec) = cap.exit_code {
                res.insert("exit_code".into(), json!(ec));
            }
            json_result(Value::Object(res))
        },
    )
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct CloseArgs {
    session_id: Option<String>,
}

fn new_close(c: ShellCtx) -> Arc<dyn ApexCoreTool> {
    let mut p = Map::new();
    p.insert("session_id".into(), str_prop("session id"));
    shell_tool(
        "shell_close",
        "Close a sandbox interactive session (kills the tmux session and its processes inside the worker container).",
        obj_schema(p, &["session_id"]),
        false,
        move |input, tc| {
            let (_, sock) = match c.context() {
                Ok(v) => v,
                Err(e) => return err_result(format!("Error: {}", e)),
            };
            let a: CloseArgs = match parse_args("shell_close", input) {
                Ok(a) => a,
                Err(r) => return Ok(r),
            };
            let sid = a.session_id.unwrap_or_default();
            if !valid_sandbox_session_id(&sid) {
                return err_result(format!("invalid session_id: {}", sid));
            }
            match c.has_session(&sock, &sid, tc) {
                Err(e) => return err_result(format!("failed to inspect session: {}", e)),
                Ok(false) => return err_result(format!("session not found: {}", sid)),
                Ok(true) => {}
            }
            let resp = match c.exec(
                sv(&["tmux", "-S", &sock, "kill-session", "-t", &exact_session_target(&sid)]),
                tc,
                5000,
            ) {
                Ok(r) => r,
                Err(e) => return err_result(format!("failed to close session: {}", e)),
            };
            if resp.exit_code != 0 {
                return err_result(format!("session not found: {}", sid));
            }
            json_result(json!({"session_id": sid, "closed": true}))
        },
    )
}

fn new_list(c: ShellCtx) -> Arc<dyn ApexCoreTool> {
    shell_tool(
        "shell_list",
        "List active sandbox interactive sessions for the current task.",
        obj_schema(Map::new(), &[]),
        true,
        move |_input, tc| {
            let (_, sock) = match c.context() {
                Ok(v) => v,
                Err(e) => return err_result(format!("Error: {}", e)),
            };
            match c.list_sessions(&sock, tc) {
                Ok(sessions) => json_result(json!({ "sessions": sessions })),
                Err(e) => err_result(format!("failed to list sessions: {}", e)),
            }
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{ApexExecRequest, ApexSandboxRunner, SANDBOX_MODE_REQUIRED};
    use crate::sandbox::{current_sandbox_executor, set_sandbox_executor, ApexSandboxExecutor};
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    /// Serialises tests that touch the process-global executor / env vars.
    static GLOBAL: Mutex<()> = Mutex::new(());

    type RunnerFn =
        dyn Fn(&str, &ApexExecRequest) -> anyhow::Result<ApexExecResponse> + Send + Sync;

    #[derive(Default)]
    struct FakeShellRunner {
        calls: Mutex<Vec<ApexExecRequest>>,
        f: Option<Box<RunnerFn>>,
    }

    impl FakeShellRunner {
        fn with(
            f: impl Fn(&str, &ApexExecRequest) -> anyhow::Result<ApexExecResponse>
                + Send
                + Sync
                + 'static,
        ) -> Arc<Self> {
            Arc::new(Self {
                calls: Mutex::new(Vec::new()),
                f: Some(Box::new(f)),
            })
        }
        fn recorded(&self) -> Vec<ApexExecRequest> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl ApexSandboxRunner for FakeShellRunner {
        fn exec(&self, task_id: &str, req: ApexExecRequest) -> anyhow::Result<ApexExecResponse> {
            self.calls.lock().unwrap().push(req.clone());
            match &self.f {
                Some(f) => f(task_id, &req),
                None => Ok(ApexExecResponse::default()),
            }
        }
    }

    /// Executes tmux directly on the host (replacing "/workspace" with a temp dir).
    struct RealTmuxRunner {
        work_dir: String,
    }

    impl ApexSandboxRunner for RealTmuxRunner {
        fn exec(&self, _task_id: &str, req: ApexExecRequest) -> anyhow::Result<ApexExecResponse> {
            let mut argv = req.argv.clone();
            for i in 0..argv.len().saturating_sub(1) {
                if argv[i] == "-c" && argv[i + 1].starts_with("/workspace") {
                    argv[i + 1] = self.work_dir.clone();
                }
            }
            let out = std::process::Command::new(&argv[0])
                .args(&argv[1..])
                .current_dir(&self.work_dir)
                // tmux replaces tabs in format output with '_' outside a UTF-8 locale.
                .env("LC_ALL", "C.UTF-8")
                .output()?;
            Ok(ApexExecResponse {
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
                exit_code: out.status.code().unwrap_or(-1),
                ..Default::default()
            })
        }
    }

    struct Guard {
        _lock: std::sync::MutexGuard<'static, ()>,
        prev: Option<Arc<ApexSandboxExecutor>>,
    }
    impl Guard {
        fn new() -> Self {
            let lock = GLOBAL.lock().unwrap_or_else(|e| e.into_inner());
            std::env::remove_var(DISABLE_INTERACTIVE_SHELL_ENV);
            Self {
                _lock: lock,
                prev: current_sandbox_executor(),
            }
        }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            std::env::remove_var(DISABLE_INTERACTIVE_SHELL_ENV);
            set_sandbox_executor(self.prev.take());
        }
    }

    fn install(runner: Arc<dyn ApexSandboxRunner>) {
        set_sandbox_executor(Some(Arc::new(ApexSandboxExecutor {
            mode: SANDBOX_MODE_REQUIRED.to_string(),
            runner: Some(runner),
            on_unavailable: None,
        })));
    }

    fn info(task_id: &str, task_dir: &str) -> ApexSandboxRunInfo {
        ApexSandboxRunInfo {
            task_id: task_id.into(),
            task_dir: task_dir.into(),
            ..Default::default()
        }
    }

    fn find(tools: &[Arc<dyn ApexCoreTool>], name: &str) -> Arc<dyn ApexCoreTool> {
        tools
            .iter()
            .find(|t| t.name() == name)
            .cloned()
            .unwrap_or_else(|| panic!("missing tool {name}"))
    }

    fn ok(s: &str) -> anyhow::Result<ApexExecResponse> {
        Ok(ApexExecResponse {
            stdout: s.into(),
            ..Default::default()
        })
    }

    #[test]
    fn opt_in_default_off() {
        let _g = Guard::new();
        for (val, want) in [
            ("", false),
            ("0", false),
            ("false", false),
            ("1", true),
            ("true", true),
            ("ON", true),
            ("yes", true),
        ] {
            std::env::set_var(SANDBOX_INTERACTIVE_SHELL_ENV, val);
            assert_eq!(sandbox_interactive_shell_enabled(), want, "val={val:?}");
        }
        std::env::remove_var(SANDBOX_INTERACTIVE_SHELL_ENV);
    }

    #[test]
    fn tools_fail_closed_without_sandbox_or_context() {
        let _g = Guard::new();
        let args = json!({"command": "python3"});

        // 1. Sandbox off -> refuses without local fallback.
        set_sandbox_executor(None);
        let open = find(&sandbox_shell_session_tools(None), "shell_open");
        let res = open.call(args.clone(), None).unwrap();
        assert!(
            res.is_error && res.text.contains("ARTEX_SANDBOX=required"),
            "{res:?}"
        );

        // 2. Required, missing task context -> fails closed with zero runner calls.
        let runner = Arc::new(FakeShellRunner::default());
        install(runner.clone());
        let res = open.call(args.clone(), None).unwrap();
        assert!(res.is_error && res.text.contains("sandbox"), "{res:?}");
        assert!(runner.recorded().is_empty());

        // 3. Globally disabled -> fails closed.
        std::env::set_var(DISABLE_INTERACTIVE_SHELL_ENV, "1");
        let open = find(
            &sandbox_shell_session_tools(Some(info("42", "/data/tasks/42"))),
            "shell_open",
        );
        let res = open.call(args, None).unwrap();
        assert!(
            res.is_error && res.text.contains("globally disabled"),
            "{res:?}"
        );
        assert!(runner.recorded().is_empty());
    }

    #[test]
    fn rejects_bad_session_ids_keys_and_modes() {
        let _g = Guard::new();
        let runner = Arc::new(FakeShellRunner::default());
        install(runner.clone());
        let tools = sandbox_shell_session_tools(Some(info("77", "/data/tasks/77")));
        let (send, read, close, open) = (
            find(&tools, "shell_send"),
            find(&tools, "shell_read"),
            find(&tools, "shell_close"),
            find(&tools, "shell_open"),
        );

        for bad in [
            "",
            "-t",
            "s1:0.0",
            "s1;id",
            "../s1",
            "foo",
            "s",
            "s123456789",
            "s-1",
            "s+1",
        ] {
            for tl in [&read, &close] {
                let res = tl.call(json!({"session_id": bad}), None).unwrap();
                assert!(
                    res.is_error,
                    "{} accepted invalid session_id {bad:?}",
                    tl.name()
                );
            }
            let res = send
                .call(json!({"session_id": bad, "text": "id"}), None)
                .unwrap();
            assert!(
                res.is_error,
                "shell_send accepted invalid session_id {bad:?}"
            );
        }

        let res = send
            .call(json!({"session_id": "s1", "keys": ["not-a-key"]}), None)
            .unwrap();
        assert!(res.is_error && res.text.contains("unknown key"), "{res:?}");

        for h in ["0xZZ", "+f", "-1", "123", "", "0x"] {
            let res = send
                .call(json!({"session_id": "s1", "hex": [h]}), None)
                .unwrap();
            assert!(
                res.is_error && res.text.contains("invalid hex"),
                "{h:?} {res:?}"
            );
        }

        for mode in ["dispatch", "monitor", "bogus"] {
            let res = open
                .call(json!({"command": "python3", "mode": mode}), None)
                .unwrap();
            assert!(
                res.is_error,
                "shell_open accepted unsupported mode {mode:?}"
            );
        }
        let res = open
            .call(json!({"command": "python3", "prompt_regex": "("}), None)
            .unwrap();
        assert!(res.is_error && res.text.contains("invalid prompt_regex"));

        assert!(
            runner.recorded().is_empty(),
            "invalid inputs must not invoke runner"
        );
    }

    #[test]
    fn helpers() {
        assert_eq!(
            parse_hex_bytes_arg(&["0x1B".into(), "A".into(), " 0X0f ".into()]).unwrap(),
            vec!["1b", "0a", "0f"]
        );
        assert!(parse_hex_bytes_arg(&vec!["00".to_string(); MAX_HEX_BYTES + 1]).is_err());
        assert_eq!(
            sandbox_shell_socket("task-7"),
            "/tmp/artex-shell-task-7.sock"
        );
        let s = sandbox_shell_socket("a/b ../c");
        assert!(
            s.starts_with("/tmp/artex-shell-")
                && s.ends_with(".sock")
                && !s["/tmp/artex-shell-".len()..].contains('/')
        );
        assert_eq!(exact_session_target("s1"), "=s1");
        assert_eq!(exact_pane_target("s1"), "=s1:");
        assert_eq!(clamp_int(0, 5, 1, 9), 5);
        assert_eq!(clamp_int(-3, 5, 1, 9), 5);
        assert_eq!(clamp_int(2000, 5, 1, 9), 9);
        assert_eq!(clamp_int(1, 5, 3, 9), 3);
        let l = build_encoded_bash_launch("echo hi;");
        assert!(l.contains("ZWNobyBoaTs=") && l.contains("base64 -d"));
        assert!(!l.contains("echo hi"));
    }

    #[test]
    fn enforces_max_sessions_cap() {
        let _g = Guard::new();
        let runner = FakeShellRunner::with(|_, req| {
            if req.argv.iter().any(|a| a == "list-sessions") {
                let lines: Vec<String> = (1..=SANDBOX_SHELL_MAX_SESSIONS)
                    .map(|i| format!("s{i}\t0\tbash"))
                    .collect();
                return ok(&lines.join("\n"));
            }
            ok("")
        });
        install(runner);
        let tools = sandbox_shell_session_tools(Some(info("99", "/data/tasks/99")));
        let res = find(&tools, "shell_open")
            .call(json!({"command": "python3"}), None)
            .unwrap();
        assert!(
            res.is_error && res.text.contains("maximum concurrent interactive sessions"),
            "{res:?}"
        );
    }

    #[test]
    fn full_lifecycle_uses_exact_targets_and_hex_send() {
        let _g = Guard::new();
        let sessions: Arc<Mutex<BTreeSet<String>>> = Arc::new(Mutex::new(BTreeSet::new()));
        let pane = Arc::new(Mutex::new(String::from("Python 3.11\n>>> ")));
        let (s2, p2) = (sessions.clone(), pane.clone());
        let runner = FakeShellRunner::with(move |task_id, req| {
            assert_eq!(task_id, "task-7");
            let a = &req.argv;
            assert!(
                a.len() >= 4
                    && a[0] == "tmux"
                    && a[1] == "-S"
                    && a[2] == "/tmp/artex-shell-task-7.sock",
                "{a:?}"
            );
            let mut ss = s2.lock().unwrap();
            if a.iter().any(|x| x == "list-sessions") {
                if ss.is_empty() {
                    return Ok(ApexExecResponse {
                        exit_code: 1,
                        stderr: "no server running".into(),
                        ..Default::default()
                    });
                }
                let lines: Vec<String> = ss.iter().map(|s| format!("{s}\t0\tpython3")).collect();
                return ok(&lines.join("\n"));
            }
            if a.iter().any(|x| x == "new-session") {
                let idx = a.iter().position(|x| x == "-s").unwrap();
                ss.insert(a[idx + 1].clone());
                return ok("");
            }
            match a[3].as_str() {
                "has-session" => {
                    assert!(
                        a[5].starts_with('='),
                        "has-session must use exact target: {}",
                        a[5]
                    );
                    if ss.contains(a[5].trim_start_matches('=')) {
                        ok("")
                    } else {
                        Ok(ApexExecResponse {
                            exit_code: 1,
                            ..Default::default()
                        })
                    }
                }
                "display-message" => {
                    assert!(a[6].starts_with('=') && a[6].ends_with(':'), "{}", a[6]);
                    ok("0\t")
                }
                "send-keys" => {
                    assert!(a[5].starts_with('=') && a[5].ends_with(':'), "{}", a[5]);
                    p2.lock().unwrap().push_str("SELECT 1;\n>>> ");
                    ok("")
                }
                "capture-pane" => ok(&p2.lock().unwrap().clone()),
                "kill-session" => {
                    assert!(a[5].starts_with('='), "{}", a[5]);
                    ss.remove(a[5].trim_start_matches('='));
                    ok("")
                }
                _ => panic!("unexpected tmux argv: {a:?}"),
            }
        });
        install(runner.clone());
        let tools = sandbox_shell_session_tools(Some(info("task-7", "/data/tasks/task-7")));
        let tc = ApexToolContext {
            working_dir: "/data/tasks/task-7/i5".into(),
            ..Default::default()
        };

        let open = find(&tools, "shell_open")
            .call(
                json!({"command": "python3", "mode": "interactive", "prompt_regex": r">>>\s*$"}),
                Some(&tc),
            )
            .unwrap();
        assert!(!open.is_error, "{open:?}");
        let v: Value = serde_json::from_str(&open.text).unwrap();
        let sid = v["session_id"].as_str().unwrap().to_string();
        assert!(
            valid_sandbox_session_id(&sid) && v["done_by"] == "prompt",
            "{v}"
        );

        // The new-session argv must carry the container workdir and the encoded launcher.
        let new_call = runner
            .recorded()
            .into_iter()
            .find(|r| r.argv.iter().any(|a| a == "new-session"))
            .unwrap();
        let ci = new_call.argv.iter().position(|a| a == "-c").unwrap();
        assert_eq!(new_call.argv[ci + 1], "/workspace/i5");
        assert!(!new_call.argv.iter().any(|a| a == "python3"));

        let send = find(&tools, "shell_send")
            .call(json!({"session_id": sid, "text": "SELECT 1;", "submit": true, "prompt_regex": r">>>\s*$"}), Some(&tc))
            .unwrap();
        assert!(!send.is_error, "{send:?}");

        // Trailing ';' (0x3b) must be sent through `send-keys -H`.
        let found = runner.recorded().iter().any(|c| {
            c.argv.len() >= 8
                && c.argv[3] == "send-keys"
                && c.argv[6] == "-H"
                && c.argv[7..].iter().any(|x| x == "3b")
        });
        assert!(
            found,
            "expected text to be encoded with tmux send-keys -H including 3b"
        );

        let close = find(&tools, "shell_close")
            .call(json!({"session_id": sid}), Some(&tc))
            .unwrap();
        assert!(
            !close.is_error && close.text.contains(r#""closed":true"#),
            "{close:?}"
        );
        assert!(sessions.lock().unwrap().is_empty());
    }

    #[test]
    fn real_tmux_integration() {
        let have = |b: &str| {
            std::process::Command::new("which")
                .arg(b)
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
        };
        if !have("tmux") || !have("base64") {
            eprintln!("tmux/base64 not installed; skipping");
            return;
        }
        let _g = Guard::new();
        let dir = tempfile::tempdir().unwrap();
        let work_dir = dir.path().to_string_lossy().into_owned();
        let task_id = format!(
            "realtmux-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let sock = sandbox_shell_socket(&task_id);
        struct Cleanup(String);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::process::Command::new("tmux")
                    .args(["-S", &self.0, "kill-server"])
                    .output();
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _c = Cleanup(sock.clone());

        install(Arc::new(RealTmuxRunner {
            work_dir: work_dir.clone(),
        }));
        let tools = sandbox_shell_session_tools(Some(info(&task_id, &work_dir)));
        let tc = ApexToolContext {
            working_dir: work_dir.clone(),
            ..Default::default()
        };
        let (open, send, read, close) = (
            find(&tools, "shell_open"),
            find(&tools, "shell_send"),
            find(&tools, "shell_read"),
            find(&tools, "shell_close"),
        );

        // 1. Immediate exit stays inspectable with exit_code=7 and a trailing '\;' intact.
        let res = open
            .call(json!({"command": r"printf 'esc=%s\n' 'ok\;'; exit 7", "mode": "interactive", "quiet_ms": 300, "startup_grace_ms": 3000}), Some(&tc))
            .unwrap();
        assert!(!res.is_error, "{res:?}");
        let imm: Value = serde_json::from_str(&res.text).unwrap();
        assert_eq!(imm["running"], false, "{imm}");
        assert_eq!(imm["state"], "exited");
        assert_eq!(imm["exit_code"], 7);
        assert!(
            imm["output"].as_str().unwrap().contains(r"esc=ok\;"),
            "{imm}"
        );

        // 2. Trailing ';' in shell_send.text is preserved verbatim.
        let cat = open
            .call(json!({"command": "cat", "mode": "hands-free"}), Some(&tc))
            .unwrap();
        assert!(!cat.is_error, "{cat:?}");
        let cat_sid = serde_json::from_str::<Value>(&cat.text).unwrap()["session_id"]
            .as_str()
            .unwrap()
            .to_string();
        let sres = send
            .call(json!({"session_id": cat_sid, "text": "SELECT 1;", "submit": true, "quiet_ms": 400, "timeout_ms": 4000}), Some(&tc))
            .unwrap();
        assert!(!sres.is_error, "{sres:?}");
        assert!(
            sres.text.contains("SELECT 1;"),
            "trailing semicolon stripped: {}",
            sres.text
        );

        // 3. Exact target isolation: s900 must never touch s9001.
        let st = std::process::Command::new("tmux")
            .args([
                "-S",
                &sock,
                "new-session",
                "-d",
                "-s",
                "s9001",
                "-x",
                "80",
                "-y",
                "24",
                "--",
                "cat",
            ])
            .status()
            .unwrap();
        assert!(st.success(), "spawn s9001");
        let _ = std::process::Command::new("tmux")
            .args(["-S", &sock, "kill-session", "-t", "=s900"])
            .output();
        let r = send.call(json!({"session_id": "s900", "text": "SHOULD_NOT_HIT_S9001", "submit": true, "wait": false}), Some(&tc)).unwrap();
        assert!(r.is_error, "stale s900 wrote to s9001: {r:?}");
        let r = close
            .call(json!({"session_id": "s900"}), Some(&tc))
            .unwrap();
        assert!(r.is_error, "stale s900 closed s9001: {r:?}");
        let r = read
            .call(json!({"session_id": "s9001"}), Some(&tc))
            .unwrap();
        assert!(
            !r.is_error && !r.text.contains("SHOULD_NOT_HIT_S9001"),
            "{r:?}"
        );
    }
}
