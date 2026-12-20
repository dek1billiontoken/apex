//! Headless CI/CD `apex run` subcommand with explicit `--scope` + `--authorized`
//! guardrails and normalized JSONL event streaming (`--json-events`).

use std::process::ExitCode;
use std::time::{Duration, Instant};

use reqwest::Client;
use serde_json::{json, Value};

use crate::events::{CliEvent, HeadlessRenderer};
use crate::tui::TuiDashboard;

pub const EXIT_OK: u8 = 0;
pub const EXIT_ERROR: u8 = 1;
pub const EXIT_THRESHOLD_BREACHED: u8 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunArgs {
    pub server: String,
    pub token: Option<String>,
    pub scope: Vec<String>,
    pub authorized: bool,
    pub goal: String,
    pub json_events: bool,
    pub quiet: bool,
    pub exit_on_severity: String,
    pub timeout_secs: u64,
    pub turbo: bool,
    pub tui: bool,
}

pub fn extract_task_status(v: &Value) -> String {
    v.get("status")
        .and_then(Value::as_str)
        .or_else(|| v.get("task").and_then(|t| t.get("status")).and_then(Value::as_str))
        .unwrap_or("running")
        .to_string()
}

pub fn extract_findings_vec(v: &Value) -> Vec<Value> {
    if let Some(arr) = v.as_array() {
        return arr.clone();
    }
    if let Some(arr) = v.get("findings").and_then(Value::as_array) {
        return arr.clone();
    }
    Vec::new()
}

fn severity_rank(s: &str) -> u8 {
    match s.trim().to_ascii_lowercase().as_str() {
        "critical" => 4,
        "high" => 3,
        "medium" | "moderate" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub fn parse_run_args(args: &[String]) -> Result<Option<RunArgs>, String> {
    let mut server = std::env::var("APEX_SERVER_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:8787".to_string());
    let mut token = std::env::var("APEX_API_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut scope: Vec<String> = Vec::new();
    let mut authorized = false;
    let mut goal = String::new();
    let mut json_events = false;
    let mut quiet = false;
    let mut exit_on_severity = "high".to_string();
    let mut timeout_secs: u64 = 1800;
    let mut turbo = false;
    let mut tui = false;

    let mut i = 1; // args[0] == "run"
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "-h" | "--help" => {
                print_help();
                return Ok(None);
            }
            "--server" => {
                i += 1;
                server = args.get(i).ok_or("--server requires a value")?.clone();
            }
            "--token" => {
                i += 1;
                token = Some(args.get(i).ok_or("--token requires a value")?.clone());
            }
            "-s" | "--scope" => {
                i += 1;
                let raw = args.get(i).ok_or("--scope requires a value")?;
                for part in raw.split(',') {
                    let trimmed = part.trim();
                    if !trimmed.is_empty() {
                        scope.push(trimmed.to_string());
                    }
                }
            }
            "--authorized" => authorized = true,
            "--goal" => {
                i += 1;
                goal = args.get(i).ok_or("--goal requires a value")?.clone();
            }
            "--json-events" => json_events = true,
            "--quiet" => quiet = true,
            "--exit-on-severity" => {
                i += 1;
                exit_on_severity = args
                    .get(i)
                    .ok_or("--exit-on-severity requires a value")?
                    .to_ascii_lowercase();
            }
            "--timeout" => {
                i += 1;
                let raw = args.get(i).ok_or("--timeout requires a value")?;
                timeout_secs = raw
                    .parse::<u64>()
                    .map_err(|_| format!("invalid --timeout: {raw}"))?;
            }
            "--turbo" => turbo = true,
            "--tui" => tui = true,
            other if other.starts_with('-') => {
                return Err(format!("unknown flag: {other}"));
            }
            pos => {
                if goal.is_empty() {
                    goal = pos.to_string();
                } else {
                    goal.push(' ');
                    goal.push_str(pos);
                }
            }
        }
        i += 1;
    }

    if scope.is_empty() {
        return Err("at least one --scope target is required".to_string());
    }
    if !authorized {
        return Err("explicit --authorized confirmation is required before active testing".to_string());
    }
    if goal.trim().is_empty() {
        goal = format!("Assess authorized scope: {}", scope.join(", "));
    }

    Ok(Some(RunArgs {
        server,
        token,
        scope,
        authorized,
        goal,
        json_events,
        quiet,
        exit_on_severity,
        timeout_secs,
        turbo,
        tui,
    }))
}

fn print_help() {
    println!(
        "Usage: apex run [OPTIONS] [OBJECTIVE]\n\
         \nOptions:\n\
         \x20 --server <URL>              APEX server URL (env: APEX_SERVER_URL)\n\
         \x20 --token <TOKEN>             API bearer token (env: APEX_API_TOKEN)\n\
         \x20 -s, --scope <TARGET>        Authorized target host/CIDR/URL (repeatable)\n\
         \x20 --authorized                Explicitly confirm authorization to test scope\n\
         \x20 --goal <TEXT>               Assessment objective\n\
         \x20 --json-events               Emit one JSON object per line to stdout\n\
         \x20 --quiet                     Suppress non-terminal output\n\
         \x20 --exit-on-severity <LEVEL>  critical|high|medium|low|none (default: high)\n\
         \x20 --timeout <SECS>            Max wait seconds (default: 1800)\n\
         \x20 --turbo                     Enable audited Turbo mode\n\
         \x20 --tui                       Render live ANSI terminal dashboard\n"
    );
}

struct RunEmitter {
    renderer: HeadlessRenderer,
    tui: Option<TuiDashboard>,
}

impl RunEmitter {
    fn emit(&mut self, ev: &CliEvent) {
        if let Some(ref mut dash) = self.tui {
            dash.apply(ev);
            print!("\x1b[2J\x1b[H{}", dash.render_frame());
            return;
        }
        if let Some(line) = self.renderer.format_line(ev) {
            println!("{line}");
        }
    }
}

pub async fn run_cli(args: &[String]) -> ExitCode {
    let parsed = match parse_run_args(args) {
        Ok(Some(a)) => a,
        Ok(None) => return ExitCode::from(EXIT_OK),
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let mut emitter = RunEmitter {
        renderer: HeadlessRenderer {
            json_events: parsed.json_events,
            quiet: parsed.quiet,
        },
        tui: if parsed.tui && !parsed.json_events && !parsed.quiet {
            Some(TuiDashboard::default())
        } else {
            None
        },
    };
    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| Client::new());
    let base = parsed.server.trim_end_matches('/');

    let mut req = client.post(format!("{base}/api/tasks")).json(&json!({
        "description": parsed.goal,
        "goal": parsed.goal,
        "turbo": parsed.turbo,
    }));
    if let Some(tok) = &parsed.token {
        req = req.bearer_auth(tok);
    }

    let created: Value = match req.send().await {
        Ok(resp) if resp.status().is_success() => match resp.json().await {
            Ok(v) => v,
            Err(e) => {
                emitter.emit(&CliEvent::Error {
                        message: format!("invalid create-task JSON: {e}"),
                        retryable: false,
                        ts: String::new(),
                    },
                );
                return ExitCode::from(EXIT_ERROR);
            }
        },
        Ok(resp) => {
            emitter.emit(&CliEvent::Error {
                    message: format!("create-task HTTP {}", resp.status()),
                    retryable: false,
                    ts: String::new(),
                },
            );
            return ExitCode::from(EXIT_ERROR);
        }
        Err(e) => {
            emitter.emit(&CliEvent::Error {
                    message: format!("failed to reach APEX server: {e}"),
                    retryable: true,
                    ts: String::new(),
                },
            );
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let task_id = created
        .get("id")
        .and_then(Value::as_i64)
        .unwrap_or_default();

    for target in &parsed.scope {
        let mut sreq = client
            .post(format!("{base}/api/tasks/{task_id}/scope"))
            .json(&json!({
                "kind": "host",
                "value": target,
                "note": "apex run --authorized",
            }));
        if let Some(tok) = &parsed.token {
            sreq = sreq.bearer_auth(tok);
        }
        let _ = sreq.send().await;
    }

    let detected_mode = match client.get(format!("{base}/api/ready")).send().await {
        Ok(resp) if resp.status().is_success() => resp
            .json::<Value>()
            .await
            .ok()
            .and_then(|v| v.get("mode").and_then(Value::as_str).map(String::from))
            .unwrap_or_else(|| "remote".to_string()),
        _ => "remote".to_string(),
    };

    emitter.emit(&CliEvent::SessionStarted {
            task_id,
            scope: parsed.scope.clone(),
            mode: detected_mode,
            ts: String::new(),
        },
    );

    let deadline = Instant::now() + Duration::from_secs(parsed.timeout_secs);
    let mut final_status = "running".to_string();
    while Instant::now() < deadline {
        let mut greq = client.get(format!("{base}/api/tasks/{task_id}"));
        if let Some(tok) = &parsed.token {
            greq = greq.bearer_auth(tok);
        }
        if let Ok(resp) = greq.send().await {
            if let Ok(v) = resp.json::<Value>().await {
                let st = extract_task_status(&v);
                if st != final_status {
                    final_status = st.clone();
                    emitter.emit(&CliEvent::Status {
                            task_id,
                            state: st.clone(),
                            detail: None,
                            ts: String::new(),
                        },
                    );
                }
                if matches!(st.as_str(), "done" | "completed" | "failed" | "stopped" | "cancelled") {
                    break;
                }
            }
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }

    let mut freq = client.get(format!("{base}/api/exploration/findings?task={task_id}"));
    if let Some(tok) = &parsed.token {
        freq = freq.bearer_auth(tok);
    }
    let findings: Vec<Value> = match freq.send().await {
        Ok(resp) => resp
            .json::<Value>()
            .await
            .map(|v| extract_findings_vec(&v))
            .unwrap_or_default(),
        Err(_) => Vec::new(),
    };

    let mut max_rank = 0u8;
    let mut max_sev = "none".to_string();
    for f in &findings {
        let sev = f.get("severity").and_then(Value::as_str).unwrap_or("info");
        let r = severity_rank(sev);
        if r > max_rank {
            max_rank = r;
            max_sev = sev.to_ascii_lowercase();
        }
    }

    let threshold = if parsed.exit_on_severity == "none" {
        u8::MAX
    } else {
        severity_rank(&parsed.exit_on_severity)
    };
    let code = if max_rank >= threshold && threshold > 0 {
        EXIT_THRESHOLD_BREACHED
    } else if matches!(final_status.as_str(), "done" | "completed") {
        EXIT_OK
    } else {
        EXIT_ERROR
    };

    emitter.emit(&CliEvent::Done {
            task_id,
            status: final_status,
            findings_count: findings.len(),
            highest_severity: max_sev,
            exit_code: code,
            ts: String::new(),
        },
    );

    ExitCode::from(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_run_args_enforces_scope_and_authorized() {
        let missing_scope = vec!["run".into(), "--authorized".into()];
        assert!(parse_run_args(&missing_scope).is_err());

        let missing_auth = vec!["run".into(), "--scope".into(), "lab.local".into()];
        assert!(parse_run_args(&missing_auth).is_err());

        let ok = vec![
            "run".into(),
            "--scope".into(),
            "a.local,b.local".into(),
            "--authorized".into(),
            "--json-events".into(),
            "--exit-on-severity".into(),
            "medium".into(),
            "test lab".into(),
        ];
        let parsed = parse_run_args(&ok).unwrap().unwrap();
        assert_eq!(parsed.scope, vec!["a.local", "b.local"]);
        assert!(parsed.authorized);
        assert!(parsed.json_events);
        assert_eq!(parsed.exit_on_severity, "medium");
        assert_eq!(parsed.goal, "test lab");
    }
}

#[cfg(test)]
mod tui_flag_tests {
    use super::*;

    #[test]
    fn parse_run_args_accepts_tui_flag() {
        let args: Vec<String> = vec![
            "run",
            "--scope",
            "https://staging.example",
            "--authorized",
            "--tui",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let parsed = parse_run_args(&args).expect("parse ok").expect("some");
        assert!(parsed.tui);
        assert!(parsed.authorized);
    }

    #[test]
    fn extract_helpers_support_both_full_and_lite_shapes() {
        assert_eq!(extract_task_status(&json!({"status": "completed"})), "completed");
        assert_eq!(extract_task_status(&json!({"task": {"status": "done"}})), "done");
        assert_eq!(extract_task_status(&json!({})), "running");

        let arr = extract_findings_vec(&json!([{"severity": "high"}]));
        assert_eq!(arr.len(), 1);
        let wrapped = extract_findings_vec(&json!({"findings": [{"severity": "critical"}, {"severity": "low"}]}));
        assert_eq!(wrapped.len(), 2);
    }
}
