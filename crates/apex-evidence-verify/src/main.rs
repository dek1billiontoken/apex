//! `apex-evidence-verify` checks a findings Markdown ZIP (md-zip export) offline.
//!
//! It needs only the ZIP: no database, no running APEX, no credentials and no
//! network. It reads the archive in place and never extracts it.
//!
//! Exit status:
//!   0  every binding present is consistent, or the export binds no traffic
//!      (the result line then reads "no-bound-traffic")
//!   1  a check failed, the SHA-256 did not match, or the input was refused
//!      (unreadable, not a supported ZIP, over a limit)
//!   2  usage error
//!   3  -require-bindings was set and the export binds no traffic

use apex_evidence::exportverify::{
    MAX_ENTRIES_CEILING, Outcome, Pin, ResultSummary, default_limits, parse_pin, verify_file,
};
use std::io::Write;
use std::path::Path;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut stdout = std::io::stdout().lock();
    let mut stderr = std::io::stderr().lock();
    let code = run(&args, &mut stdout, &mut stderr);
    std::process::exit(code);
}

fn usage(stderr: &mut dyn Write, limits: &apex_evidence::exportverify::Limits) {
    let _ = writeln!(stderr, "usage: apex-evidence-verify [flags] findings.zip");
    let _ = writeln!(stderr, "  -json");
    let _ = writeln!(stderr, "    \tprint the result as JSON");
    let _ = writeln!(
        stderr,
        "  -max-archive-bytes int\n    \trefuse a ZIP file larger than this (default {})",
        limits.max_archive_bytes
    );
    let _ = writeln!(
        stderr,
        "  -max-entries int\n    \trefuse a ZIP with more entries than this (at most {}) (default {})",
        MAX_ENTRIES_CEILING, limits.max_entries
    );
    let _ = writeln!(
        stderr,
        "  -max-expanded-bytes int\n    \trefuse a ZIP whose entries expand past this in total (default {})",
        limits.max_expanded_bytes
    );
    let _ = writeln!(
        stderr,
        "  -max-manifest-bytes int\n    \tfail a binding whose manifest.json is larger than this (default {})",
        limits.max_manifest_bytes
    );
    let _ = writeln!(
        stderr,
        "  -require-bindings\n    \texit 3 when the export binds no traffic"
    );
    let _ = writeln!(
        stderr,
        "  -sha256 string\n    \tSHA-256 of the ZIP the sender gave you through a channel you trust"
    );
}

fn take_val(args: &[String], i: &mut usize, attached: Option<&str>, flag: &str) -> Result<String, String> {
    if let Some(v) = attached {
        return Ok(v.to_string());
    }
    if *i + 1 >= args.len() {
        return Err(format!("flag needs an argument: {flag}"));
    }
    *i += 1;
    Ok(args[*i].clone())
}

fn run(args: &[String], stdout: &mut dyn Write, stderr: &mut dyn Write) -> i32 {
    let mut limits = default_limits();
    let defaults = limits;
    let mut expected = String::new();
    let mut as_json = false;
    let mut require_bindings = false;
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            positional.extend(args[i + 1..].iter().cloned());
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            positional.push(arg.clone());
            i += 1;
            continue;
        }
        let trimmed = arg.strip_prefix("--").unwrap_or_else(|| &arg[1..]);
        let (name, attached) = match trimmed.split_once('=') {
            Some((k, v)) => (k, Some(v)),
            None => (trimmed, None),
        };
        match name {
            "h" | "help" => {
                usage(stderr, &defaults);
                return 2;
            }
            "json" => as_json = true,
            "require-bindings" => require_bindings = true,
            "sha256" => match take_val(args, &mut i, attached, arg) {
                Ok(v) => expected = v,
                Err(e) => {
                    let _ = writeln!(stderr, "{e}");
                    usage(stderr, &defaults);
                    return 2;
                }
            },
            "max-archive-bytes" => match take_val(args, &mut i, attached, arg)
                .and_then(|v| v.parse::<i64>().map_err(|e| format!("invalid -max-archive-bytes: {e}")))
            {
                Ok(v) => limits.max_archive_bytes = v,
                Err(e) => {
                    let _ = writeln!(stderr, "{e}");
                    usage(stderr, &defaults);
                    return 2;
                }
            },
            "max-entries" => match take_val(args, &mut i, attached, arg)
                .and_then(|v| v.parse::<usize>().map_err(|e| format!("invalid -max-entries: {e}")))
            {
                Ok(v) => limits.max_entries = v,
                Err(e) => {
                    let _ = writeln!(stderr, "{e}");
                    usage(stderr, &defaults);
                    return 2;
                }
            },
            "max-manifest-bytes" => match take_val(args, &mut i, attached, arg)
                .and_then(|v| v.parse::<i64>().map_err(|e| format!("invalid -max-manifest-bytes: {e}")))
            {
                Ok(v) => limits.max_manifest_bytes = v,
                Err(e) => {
                    let _ = writeln!(stderr, "{e}");
                    usage(stderr, &defaults);
                    return 2;
                }
            },
            "max-expanded-bytes" => match take_val(args, &mut i, attached, arg)
                .and_then(|v| v.parse::<i64>().map_err(|e| format!("invalid -max-expanded-bytes: {e}")))
            {
                Ok(v) => limits.max_expanded_bytes = v,
                Err(e) => {
                    let _ = writeln!(stderr, "{e}");
                    usage(stderr, &defaults);
                    return 2;
                }
            },
            _ => {
                let _ = writeln!(stderr, "flag provided but not defined: -{name}");
                usage(stderr, &defaults);
                return 2;
            }
        }
        i += 1;
    }

    if positional.len() != 1 {
        usage(stderr, &defaults);
        return 2;
    }
    if let Err(err) = parse_pin(&expected) {
        let _ = writeln!(stderr, "apex-evidence-verify: -sha256: {err}");
        return 2;
    }

    let res = verify_file(Path::new(&positional[0]), &expected, limits);
    if as_json {
        if let Ok(pretty) = serde_json::to_string_pretty(&res) {
            let _ = writeln!(stdout, "{pretty}");
        }
    } else {
        print_text(stdout, &res);
    }

    match res.outcome {
        Outcome::Pass => 0,
        Outcome::NoBoundTraffic => {
            if require_bindings {
                3
            } else {
                0
            }
        }
        Outcome::Fail | Outcome::Refused => 1,
    }
}

fn outcome_str(o: Outcome) -> &'static str {
    match o {
        Outcome::Pass => "pass",
        Outcome::Fail => "fail",
        Outcome::NoBoundTraffic => "no-bound-traffic",
        Outcome::Refused => "refused",
    }
}

fn print_text(w: &mut dyn Write, res: &ResultSummary) {
    if res.outcome == Outcome::Refused {
        let _ = writeln!(w, "refused: {}", res.refusal);
    }
    if !res.sha256.is_empty() {
        let _ = writeln!(w, "archive sha256: {} ({} bytes)", res.sha256, res.archive_bytes);
        match res.pin {
            Pin::Matched => {
                let _ = writeln!(
                    w,
                    "independent digest: matched; these are the bytes the supplied SHA-256 names"
                );
            }
            Pin::Mismatched => {
                let _ = writeln!(
                    w,
                    "independent digest: MISMATCHED; this is not the file the supplied SHA-256 names"
                );
            }
            Pin::Absent => {
                let _ = writeln!(
                    w,
                    "independent digest: absent; no -sha256 was given, so nothing ties this file to the sender's copy"
                );
            }
        }
    }
    if res.outcome != Outcome::Refused {
        let _ = writeln!(
            w,
            "entries: {} ({} outside evidence/, read for ZIP integrity only)",
            res.entries, res.other_entries
        );
        let _ = writeln!(
            w,
            "bindings checked: {}, consistent with their manifest: {}",
            res.bindings_checked, res.bindings_consistent
        );
        if res.identity_not_recomputed > 0 {
            let _ = writeln!(
                w,
                "snapshot identity not recomputed for {} binding(s): the snapshot has fields this version does not know",
                res.identity_not_recomputed
            );
        }
        for f in &res.failures {
            let _ = writeln!(w, "FAIL {f}");
        }
        if res.failures_omitted > 0 {
            let _ = writeln!(w, "FAIL {} further reason(s) not shown", res.failures_omitted);
        }
    }
    let _ = writeln!(w, "result: {}", outcome_str(res.outcome));
    match res.outcome {
        Outcome::Pass => {
            let _ = writeln!(
                w,
                "note: a pass covers the bindings present. It cannot show that a finding or binding was left out, that the capture is authentic, or that the finding is correct."
            );
        }
        Outcome::NoBoundTraffic => {
            let _ = writeln!(w, "note: this export binds no traffic, so no traffic was checked.");
        }
        Outcome::Fail | Outcome::Refused => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    fn report_only_zip() -> (tempfile::TempDir, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("findings.zip");
        let mut buf = Vec::new();
        {
            let cur = std::io::Cursor::new(&mut buf);
            let mut zw = ZipWriter::new(cur);
            zw.start_file("low_Report_only_3.md", SimpleFileOptions::default())
                .unwrap();
            zw.write_all(b"# No traffic bound\n").unwrap();
            zw.finish().unwrap();
        }
        std::fs::write(&path, &buf).unwrap();
        let digest = hex::encode(Sha256::digest(&buf));
        (dir, path.to_string_lossy().to_string(), digest)
    }

    #[test]
    fn test_exit_status() {
        let (_dir, path, digest) = report_only_zip();
        let not_zip_dir = tempfile::tempdir().unwrap();
        let not_zip = not_zip_dir.path().join("notes.zip");
        std::fs::write(&not_zip, b"not an archive, long enough to hold a record").unwrap();
        let not_zip_str = not_zip.to_string_lossy().to_string();
        let absent_str = not_zip_dir
            .path()
            .join("absent.zip")
            .to_string_lossy()
            .to_string();
        let zeros = "0".repeat(64);

        let cases: Vec<(&str, Vec<&str>, i32, &str)> = vec![
            ("report-only export", vec![&path], 0, "result: no-bound-traffic"),
            (
                "report-only export, pin matched",
                vec!["-sha256", &digest, &path],
                0,
                "independent digest: matched",
            ),
            (
                "report-only export, bindings required",
                vec!["-require-bindings", &path],
                3,
                "bindings checked: 0",
            ),
            (
                "pin omitted is explicit",
                vec![&path],
                0,
                "independent digest: absent",
            ),
            (
                "pin mismatch",
                vec!["-sha256", &zeros, &path],
                1,
                "independent digest: MISMATCHED",
            ),
            (
                "refused input",
                vec![&not_zip_str],
                1,
                "refused: not a ZIP archive",
            ),
            (
                "missing file",
                vec![&absent_str],
                1,
                "refused: cannot open archive",
            ),
            (
                "over a limit",
                vec!["-max-archive-bytes", "10", &path],
                1,
                "byte limit",
            ),
            ("malformed pin", vec!["-sha256", "abc", &path], 2, ""),
            ("no archive", vec![], 2, ""),
            ("unknown flag", vec!["-extract", &path], 2, ""),
        ];

        for (name, args, code, want) in cases {
            let args_s: Vec<String> = args.into_iter().map(String::from).collect();
            let mut stdout = Vec::new();
            let mut stderr = Vec::new();
            let got = run(&args_s, &mut stdout, &mut stderr);
            let out_s = String::from_utf8_lossy(&stdout);
            let err_s = String::from_utf8_lossy(&stderr);
            assert_eq!(got, code, "{name}: exit {got}, want {code}\nstdout: {out_s}\nstderr: {err_s}");
            assert!(
                out_s.contains(want),
                "{name}: stdout lacks {want:?}:\n{out_s}"
            );
            if code == 2 {
                assert!(
                    stdout.is_empty() && !stderr.is_empty(),
                    "{name}: usage error belongs on stderr\nstdout: {out_s}\nstderr: {err_s}"
                );
            }
        }
    }

    #[test]
    fn test_json_output() {
        let (_dir, path, digest) = report_only_zip();
        let args = vec![
            "-json".to_string(),
            "-sha256".to_string(),
            digest.clone(),
            path,
        ];
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let code = run(&args, &mut stdout, &mut stderr);
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&stderr));
        let v: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
        assert_eq!(v["outcome"], "no-bound-traffic");
        assert_eq!(v["sha256"], digest);
        assert_eq!(v["pin"], "matched");
        assert_eq!(v["bindings_checked"], 0);
        assert!(v["failures"].is_array());
    }
}
