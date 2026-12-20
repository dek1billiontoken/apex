//! Ecosystem bridge & reporting CLI subcommands:
//! - `apex export`: downloads findings in `sarif`, `redguard-json`, `defectdojo`, `jira`, `json`, or `csv`.
//! - `apex import-reddog`: uploads a `reddog` JSON or SARIF report to `POST /api/tasks/{id}/import/reddog`.

use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use reqwest::Client;

pub const EXIT_OK: u8 = 0;
pub const EXIT_ERROR: u8 = 1;

const VALID_FORMATS: &[&str] = &[
    "sarif",
    "sarif-evidence",
    "redguard-json",
    "defectdojo",
    "jira",
    "json",
    "csv",
    "markdown",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportArgs {
    pub server: String,
    pub token: Option<String>,
    pub task_id: Option<i64>,
    pub format: String,
    pub output: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportReddogArgs {
    pub server: String,
    pub token: Option<String>,
    pub task_id: i64,
    pub file: PathBuf,
    pub min_severity: Option<String>,
    pub include_suppressed: bool,
    pub include_baseline: bool,
}

fn default_server() -> String {
    std::env::var("APEX_SERVER_URL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "http://127.0.0.1:8787".to_string())
}

fn default_token() -> Option<String> {
    std::env::var("APEX_API_TOKEN")
        .ok()
        .filter(|s| !s.trim().is_empty())
}

pub fn parse_export_args(args: &[String]) -> Result<Option<ExportArgs>, String> {
    let mut server = default_server();
    let mut token = default_token();
    let mut task_id: Option<i64> = None;
    let mut format = "sarif".to_string();
    let mut output: Option<PathBuf> = None;

    let mut i = 1; // args[0] == "export"
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_export_help();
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
            "--task-id" => {
                i += 1;
                let raw = args.get(i).ok_or("--task-id requires a value")?;
                let parsed: i64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --task-id {raw:?}"))?;
                if parsed <= 0 {
                    return Err("--task-id must be positive".to_string());
                }
                task_id = Some(parsed);
            }
            "-f" | "--format" => {
                i += 1;
                format = args
                    .get(i)
                    .ok_or("--format requires a value")?
                    .trim()
                    .to_ascii_lowercase();
            }
            "-o" | "--output" => {
                i += 1;
                output = Some(PathBuf::from(
                    args.get(i).ok_or("--output requires a value")?,
                ));
            }
            other => return Err(format!("unknown export flag {other:?}")),
        }
        i += 1;
    }

    if !VALID_FORMATS.contains(&format.as_str()) {
        return Err(format!(
            "unsupported --format {format:?}; expected one of: {}",
            VALID_FORMATS.join(", ")
        ));
    }

    Ok(Some(ExportArgs {
        server: server.trim_end_matches('/').to_string(),
        token,
        task_id,
        format,
        output,
    }))
}

pub fn parse_import_reddog_args(args: &[String]) -> Result<Option<ImportReddogArgs>, String> {
    let mut server = default_server();
    let mut token = default_token();
    let mut task_id: Option<i64> = None;
    let mut file: Option<PathBuf> = None;
    let mut min_severity: Option<String> = None;
    let mut include_suppressed = false;
    let mut include_baseline = false;

    let mut i = 1; // args[0] == "import-reddog"
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_import_reddog_help();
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
            "--task-id" => {
                i += 1;
                let raw = args.get(i).ok_or("--task-id requires a value")?;
                let parsed: i64 = raw
                    .parse()
                    .map_err(|_| format!("invalid --task-id {raw:?}"))?;
                if parsed <= 0 {
                    return Err("--task-id must be positive".to_string());
                }
                task_id = Some(parsed);
            }
            "--file" => {
                i += 1;
                file = Some(PathBuf::from(args.get(i).ok_or("--file requires a value")?));
            }
            "--min-severity" => {
                i += 1;
                min_severity = Some(
                    args.get(i)
                        .ok_or("--min-severity requires a value")?
                        .trim()
                        .to_ascii_lowercase(),
                );
            }
            "--include-suppressed" => include_suppressed = true,
            "--include-baseline" => include_baseline = true,
            other => return Err(format!("unknown import-reddog flag {other:?}")),
        }
        i += 1;
    }

    let task_id = task_id.ok_or("--task-id is required")?;
    let file = file.ok_or("--file is required")?;

    Ok(Some(ImportReddogArgs {
        server: server.trim_end_matches('/').to_string(),
        token,
        task_id,
        file,
        min_severity,
        include_suppressed,
        include_baseline,
    }))
}

fn build_client() -> Result<Client, String> {
    Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

pub async fn run_export_cli(args: &[String]) -> ExitCode {
    let parsed = match parse_export_args(args) {
        Ok(Some(v)) => v,
        Ok(None) => return ExitCode::from(EXIT_OK),
        Err(e) => {
            eprintln!("apex export: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let client = match build_client() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("apex export: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let mut url = format!(
        "{}/api/exploration/findings/export?format={}",
        parsed.server, parsed.format
    );
    if let Some(tid) = parsed.task_id {
        url.push_str(&format!("&task_id={tid}"));
    }

    let mut req = client.get(&url);
    if let Some(ref tok) = parsed.token {
        req = req.bearer_auth(tok);
    }

    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("apex export: request failed: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        eprintln!("apex export: server returned {status}: {body}");
        return ExitCode::from(EXIT_ERROR);
    }

    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            eprintln!("apex export: failed to read response body: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    if let Some(out_path) = parsed.output {
        if let Some(parent) = out_path.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        if let Err(e) = fs::write(&out_path, &bytes) {
            eprintln!("apex export: failed to write {}: {e}", out_path.display());
            return ExitCode::from(EXIT_ERROR);
        }
        eprintln!(
            "apex export: wrote {} bytes ({}) to {}",
            bytes.len(),
            parsed.format,
            out_path.display()
        );
    } else if let Err(e) = io::stdout().write_all(&bytes) {
        eprintln!("apex export: failed to write stdout: {e}");
        return ExitCode::from(EXIT_ERROR);
    }

    ExitCode::from(EXIT_OK)
}

pub async fn run_import_reddog_cli(args: &[String]) -> ExitCode {
    let parsed = match parse_import_reddog_args(args) {
        Ok(Some(v)) => v,
        Ok(None) => return ExitCode::from(EXIT_OK),
        Err(e) => {
            eprintln!("apex import-reddog: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let payload = match fs::read(&parsed.file) {
        Ok(b) => b,
        Err(e) => {
            eprintln!(
                "apex import-reddog: failed to read {}: {e}",
                parsed.file.display()
            );
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let client = match build_client() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("apex import-reddog: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let mut url = format!(
        "{}/api/tasks/{}/import/reddog?include_suppressed={}&include_baseline={}",
        parsed.server, parsed.task_id, parsed.include_suppressed, parsed.include_baseline
    );
    if let Some(ref sev) = parsed.min_severity {
        url.push_str(&format!("&min_severity={sev}"));
    }

    let mut req = client
        .post(&url)
        .header("content-type", "application/json")
        .body(payload);
    if let Some(ref tok) = parsed.token {
        req = req.bearer_auth(tok);
    }

    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("apex import-reddog: request failed: {e}");
            return ExitCode::from(EXIT_ERROR);
        }
    };

    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        eprintln!("apex import-reddog: server returned {status}: {text}");
        return ExitCode::from(EXIT_ERROR);
    }

    println!("{text}");
    ExitCode::from(EXIT_OK)
}

fn print_export_help() {
    println!(
        "\
Usage: apex export [flags]

Export findings from an APEX server in enterprise & Red<->Blue formats.

Flags:
  --server URL          APEX server base URL (env APEX_SERVER_URL, default http://127.0.0.1:8787)
  --token TOKEN         Bearer API token (env APEX_API_TOKEN)
  --task-id ID          Optional task ID filter
  -f, --format FORMAT   sarif | sarif-evidence | redguard-json | defectdojo | jira | json | csv | markdown (default: sarif)
  -o, --output PATH     Write output to file (defaults to stdout)
  -h, --help            Show this help message"
    );
}

fn print_import_reddog_help() {
    println!(
        "\
Usage: apex import-reddog --task-id ID --file PATH [flags]

Import a reddog-report.json or SARIF 2.1.0 report into an APEX task to build a grey-box verification plan.

Flags:
  --server URL            APEX server base URL (env APEX_SERVER_URL, default http://127.0.0.1:8787)
  --token TOKEN           Bearer API token (env APEX_API_TOKEN)
  --task-id ID            Target APEX task ID (required)
  --file PATH             Path to reddog JSON or SARIF file (required)
  --min-severity LEVEL    Minimum finding severity (low|medium|high|critical)
  --include-suppressed    Include suppressed SAST findings
  --include-baseline      Include baseline SAST findings
  -h, --help              Show this help message"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| v.to_string()).collect()
    }

    #[test]
    fn parse_export_accepts_valid_formats() {
        let parsed = parse_export_args(&s(&[
            "export",
            "--server",
            "http://localhost:8787/",
            "--task-id",
            "42",
            "--format",
            "defectdojo",
            "--output",
            "/tmp/out.json",
        ]))
        .expect("parse export")
        .expect("some args");
        assert_eq!(parsed.server, "http://localhost:8787");
        assert_eq!(parsed.task_id, Some(42));
        assert_eq!(parsed.format, "defectdojo");
        assert_eq!(parsed.output, Some(PathBuf::from("/tmp/out.json")));
    }

    #[test]
    fn parse_export_rejects_bad_format() {
        let err = parse_export_args(&s(&["export", "--format", "xml"])).unwrap_err();
        assert!(err.contains("unsupported --format"));
    }

    #[test]
    fn parse_import_reddog_requires_task_and_file() {
        assert!(parse_import_reddog_args(&s(&["import-reddog"])).is_err());
        let parsed = parse_import_reddog_args(&s(&[
            "import-reddog",
            "--task-id",
            "7",
            "--file",
            "reddog-report.json",
            "--min-severity",
            "high",
            "--include-baseline",
        ]))
        .expect("parse import")
        .expect("some args");
        assert_eq!(parsed.task_id, 7);
        assert_eq!(parsed.file, PathBuf::from("reddog-report.json"));
        assert_eq!(parsed.min_severity.as_deref(), Some("high"));
        assert!(parsed.include_baseline);
        assert!(!parsed.include_suppressed);
    }
}
