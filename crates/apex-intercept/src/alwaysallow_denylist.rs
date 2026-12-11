use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

static ALWAYS_ALLOW_DENYLIST_COMMANDS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        // Shells and command interpreters
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "ash",
        "mksh",
        "rbash",
        "posh",
        "yash",
        "csh",
        "tcsh",
        // Wrapper commands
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
        // Scripting runtimes
        "python",
        "python2",
        "python3",
        "perl",
        "ruby",
        "node",
        "nodejs",
        "deno",
        "bun",
        "php",
        "lua",
        "luajit",
        "tclsh",
        "wish",
        "awk",
        "gawk",
        "mawk",
        "nawk",
        "sed",
        "gsed",
        "expect",
        "pwsh",
        "powershell",
        "osascript",
        "Rscript",
        "julia",
        "elixir",
        "erl",
        "escript",
        // Network clients and transfer tools
        "curl",
        "wget",
        "fetch",
        "http",
        "httpie",
        "xh",
        "aria2c",
        "nc",
        "ncat",
        "netcat",
        "socat",
        "telnet",
        "ssh",
        "scp",
        "sftp",
        "rsync",
        "ftp",
        "tftp",
        // Text editors
        "vi",
        "vim",
        "nvim",
        "nano",
        "emacs",
        "ed",
        "ex",
        // Destructive filesystem commands
        "rm",
        "rmdir",
        "mv",
        "cp",
        "chmod",
        "chown",
        "chgrp",
        "ln",
        "dd",
        "mkfs",
        "fdisk",
        "parted",
        "wipefs",
        "shred",
        "truncate",
        "tee",
        // Package managers and build runners
        "apt",
        "apt-get",
        "dpkg",
        "yum",
        "dnf",
        "rpm",
        "apk",
        "pacman",
        "brew",
        "pip",
        "pip3",
        "npm",
        "npx",
        "yarn",
        "pnpm",
        "cargo",
        "go",
        "make",
        "cmake",
        "ninja",
        "bazel",
        "gradle",
        "mvn",
        // Container and system control
        "docker",
        "podman",
        "kubectl",
        "helm",
        "systemctl",
        "service",
        "kill",
        "pkill",
        "killall",
        // Git and archive extractors
        "git",
        "tar",
        "unzip",
        // Database CLIs
        "psql",
        "mysql",
        "sqlite3",
        "mongosh",
        "redis-cli",
    ])
});

static ALWAYS_ALLOW_DENYLIST_TOOLS: LazyLock<HashSet<&'static str>> =
    LazyLock::new(|| HashSet::from(["Bash", "Write", "Edit", "MultiEdit", "shell_open", "shell_send", "ExecuteExtraTool", "Monitor"]));

pub fn is_denylisted_command(cmd: &str) -> bool {
    let base = Path::new(cmd.trim())
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if base.is_empty() || base == "." || base == "/" {
        return false;
    }
    if ALWAYS_ALLOW_DENYLIST_COMMANDS.contains(base) {
        return true;
    }
    if let Some(prefix) = base.strip_suffix(|c: char| c.is_ascii_digit() || c == '.') {
        let trimmed = base.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        if !trimmed.is_empty()
            && (trimmed == "python"
                || trimmed == "php"
                || trimmed == "ruby"
                || trimmed == "perl"
                || trimmed == "node"
                || trimmed == "lua")
        {
            return true;
        }
        let _ = prefix;
    }
    false
}

pub fn is_denylisted_tool(tool: &str) -> bool {
    ALWAYS_ALLOW_DENYLIST_TOOLS.contains(tool.trim())
}

/// Derives the argv pattern an "always allow" of a pending call would create:
/// Bash only, one simple command, a non-empty prefix whose program is not
/// denylisted (Go: `AlwaysAllowPrefix`).
pub fn always_allow_prefix(tool_name: &str, input: &[u8]) -> Result<Vec<String>, String> {
    if tool_name != "Bash" {
        return Err("always allow applies to Bash commands only".to_string());
    }
    #[derive(serde::Deserialize)]
    struct In {
        #[serde(default)]
        command: String,
    }
    let parsed: In = serde_json::from_slice(input)
        .map_err(|e| format!("the tool input is not a Bash call: {}", e))?;
    let prefix = crate::argv::argv_prefix(&parsed.command)
        .map_err(|e| format!("no prefix can be derived from this command: {}", e))?;
    if prefix.is_empty() {
        return Err("no prefix can be derived from this command".to_string());
    }
    crate::argv::check_argv_allow(&prefix)?;
    Ok(prefix)
}

#[cfg(test)]
mod always_allow_tests {
    use super::*;

    #[test]
    fn prefix_is_bash_only_and_denylist_checked() {
        assert!(always_allow_prefix("Write", b"{}").is_err());
        assert!(always_allow_prefix("Bash", b"not json").is_err());
        assert!(always_allow_prefix("Bash", br#"{"command":"bash -c id"}"#).is_err());
        let p = always_allow_prefix("Bash", br#"{"command":"nmap -sV 10.0.0.1"}"#).unwrap();
        assert_eq!(p.first().map(String::as_str), Some("nmap"));
    }
}
