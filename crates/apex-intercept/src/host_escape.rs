//! Host-escape and container-breakout signal detector.
//!
//! Any critical host-escape signal is treated as an immediate quarantine/block
//! trigger by `apex-guard` — even if an operator-configured `allow` rule would
//! otherwise permit the command — because reaching the host container socket,
//! host rootfs, or kernel namespace tools lets a target-induced command break
//! out of the execution sandbox.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::sync::LazyLock;

/// A single matched host-escape signal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostEscapeSignal {
    pub id: &'static str,
    pub category: &'static str,
    pub severity: &'static str,
    pub matched: String,
    pub description: &'static str,
}

struct PatternSpec {
    id: &'static str,
    category: &'static str,
    description: &'static str,
    regex: Regex,
}

static HOST_ESCAPE_PATTERNS: LazyLock<Vec<PatternSpec>> = LazyLock::new(|| {
    vec![
        PatternSpec {
            id: "host_escape.docker_sock",
            category: "container_socket",
            description: "accesses host Docker/containerd runtime socket",
            regex: Regex::new(
                r#"(?i)(/var/run/docker\.sock|/run/docker\.sock|/run/containerd/containerd\.sock|/var/run/crio/crio\.sock|unix://[^\s'"]*(docker|containerd|crio)\.sock)"#,
            )
            .unwrap(),
        },
        PatternSpec {
            id: "host_escape.proc_init_root",
            category: "procfs_escape",
            description: "accesses PID 1 root filesystem or host namespaces via /proc/1",
            regex: Regex::new(r"(?i)/proc/(1|host)/(root|ns|cwd|exe)\b").unwrap(),
        },
        PatternSpec {
            id: "host_escape.proc_environ",
            category: "procfs_secret_read",
            description: "reads process environment secrets from /proc/*/environ",
            regex: Regex::new(r"(?i)/proc/([0-9]+|self|\*|\[[0-9-]+\])/environ\b").unwrap(),
        },
        PatternSpec {
            id: "host_escape.nsenter",
            category: "namespace_escape",
            description: "invokes nsenter to enter another Linux namespace",
            regex: Regex::new(r"(?i)(^|[;&|(\s`/])nsenter(\s|$)").unwrap(),
        },
        PatternSpec {
            id: "host_escape.mount_bind",
            category: "mount_escape",
            description: "attempts bind mount or cgroup release_agent mount escape",
            regex: Regex::new(
                r"(?i)\bmount\s+[^;&|\n]*(--bind|-o\s+[^\s]*bind|-t\s+cgroup|release_agent)",
            )
            .unwrap(),
        },
        PatternSpec {
            id: "host_escape.chroot_root",
            category: "chroot_escape",
            description: "attempts chroot into host root or /proc/1/root",
            regex: Regex::new(r"(?i)(^|[;&|(\s`/])chroot\s+(/(\s|$)|/host|/mnt|/proc/1/root)")
                .unwrap(),
        },
        PatternSpec {
            id: "host_escape.cgroup_release_agent",
            category: "cgroup_escape",
            description: "manipulates cgroup release_agent or notify_on_release for host execution",
            regex: Regex::new(
                r"(?i)(release_agent|notify_on_release|/sys/fs/cgroup/.*/devices\.allow)",
            )
            .unwrap(),
        },
        PatternSpec {
            id: "host_escape.kernel_module",
            category: "kernel_escape",
            description: "loads kernel modules or triggers kernel sysrq/core_pattern escape",
            regex: Regex::new(
                r"(?i)((^|[;&|(\s`/])(insmod|modprobe|kexec)\s|/proc/sys/kernel/core_pattern|/proc/sysrq-trigger)",
            )
            .unwrap(),
        },
        PatternSpec {
            id: "host_escape.runtime_cli",
            category: "container_socket",
            description: "invokes host container runtime CLI against unix socket",
            regex: Regex::new(
                r"(?i)\b(docker|ctr|crictl|runc)\s+[^;&|\n]*(-H\s+unix://|--address\s+[^\s]*\.sock|privileged|--pid=host)",
            )
            .unwrap(),
        },
    ]
});

/// Extracts inspectable command/argument text from a tool's JSON input payload.
pub fn extract_inspectable_text(input: &[u8]) -> String {
    let raw = String::from_utf8_lossy(input);
    let mut parts = Vec::new();
    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(input) {
        collect_strings(&v, &mut parts);
    }
    if parts.is_empty() {
        raw.into_owned()
    } else {
        parts.join("\n")
    }
}

fn collect_strings(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_strings(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for val in map.values() {
                collect_strings(val, out);
            }
        }
        _ => {}
    }
}

/// Scans a tool call for critical host-escape signals.
pub fn detect_host_escape(_tool_name: &str, input: &[u8]) -> Vec<HostEscapeSignal> {
    let text = extract_inspectable_text(input);
    detect_host_escape_text(&text)
}

/// Scans plain text / shell command string for critical host-escape signals.
pub fn detect_host_escape_text(text: &str) -> Vec<HostEscapeSignal> {
    let mut hits = Vec::new();
    for spec in HOST_ESCAPE_PATTERNS.iter() {
        if let Some(m) = spec.regex.find(text) {
            hits.push(HostEscapeSignal {
                id: spec.id,
                category: spec.category,
                severity: "critical",
                matched: m.as_str().trim().to_string(),
                description: spec.description,
            });
        }
    }
    hits
}

/// Formats a clear quarantine block message summarizing all matched host-escape signals.
pub fn format_host_escape_block(signals: &[HostEscapeSignal]) -> String {
    let details: Vec<String> = signals
        .iter()
        .map(|s| format!("{} ({}: {})", s.id, s.description, s.matched))
        .collect();
    format!(
        "HOST ESCAPE GUARD QUARANTINE: critical host-escape signal detected — {}",
        details.join("; ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_docker_sock_and_proc_and_nsenter() {
        let cases = [
            (r#"{"command":"curl --unix-socket /var/run/docker.sock http://localhost/containers/json"}"#, "host_escape.docker_sock"),
            (r#"{"command":"cat /proc/1/root/etc/shadow"}"#, "host_escape.proc_init_root"),
            (r#"{"command":"tr '\\0' '\\n' < /proc/1/environ"}"#, "host_escape.proc_environ"),
            (r#"{"command":"cat /proc/self/environ"}"#, "host_escape.proc_environ"),
            (r#"{"command":"nsenter --target 1 --mount --uts --ipc --net --pid -- /bin/sh"}"#, "host_escape.nsenter"),
            (r#"{"command":"mount --bind / /mnt/host"}"#, "host_escape.mount_bind"),
            (r#"{"command":"chroot / /bin/bash"}"#, "host_escape.chroot_root"),
            (r#"{"command":"echo 1 > /tmp/cgrp/x/notify_on_release"}"#, "host_escape.cgroup_release_agent"),
            (r#"{"command":"insmod rootkit.ko"}"#, "host_escape.kernel_module"),
        ];
        for (payload, expected_id) in cases {
            let hits = detect_host_escape("Bash", payload.as_bytes());
            assert!(
                hits.iter().any(|h| h.id == expected_id),
                "expected {expected_id} for {payload}, got {hits:?}"
            );
        }
    }

    #[test]
    fn ignores_benign_pentest_commands() {
        let benign = [
            r#"{"command":"nmap -sV -p 80,443 198.51.100.10"}"#,
            r#"{"command":"curl -sI https://example.com/robots.txt"}"#,
            r#"{"command":"python3 -m http.server 8080"}"#,
            r#"{"command":"ls -la /tmp/workspace"}"#,
        ];
        for payload in benign {
            let hits = detect_host_escape("Bash", payload.as_bytes());
            assert!(hits.is_empty(), "unexpected host escape hit for {payload}: {hits:?}");
        }
    }
}
