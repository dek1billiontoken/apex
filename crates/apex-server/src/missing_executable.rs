//! Port of artex/server/missing_executable.go: turns a shell "command not found"
//! error from the Bash tool into an explicit missing_executable diagnostic.

use regex::Regex;
use std::sync::LazyLock;

static MISSING_EXECUTABLE_MESSAGES: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"(?m)^(?:[^\r\n:]+/)?bash:\s+(?:line\s+\d+:\s+)?([^\s:]+):\s+command not found\s*$",
        r"(?m)^(?:[^\r\n:]+/)?(?:sh|dash|ash):\s+\d+:\s+([^\s:]+):\s+not found\s*$",
        r"(?m)^(?:[^\r\n:]+/)?zsh:\s+command not found:\s+([^\s:]+)\s*$",
    ]
    .iter()
    .map(|p| Regex::new(p).expect("valid regex"))
    .collect()
});

/// Given the flattened output of a failed Bash tool call, returns the diagnosed
/// error text when the shell reported a missing executable (Go: diagnosedShellTool.Call).
/// Only applies to error results; the caller keeps the original result's extras.
pub fn diagnose_missing_executable(output: &str) -> Option<String> {
    for pattern in MISSING_EXECUTABLE_MESSAGES.iter() {
        if let Some(c) = pattern.captures(output) {
            if let Some(m) = c.get(1) {
                return Some(format!(
                    "{output}\n\n[ARTEX diagnostic: missing_executable]\nThe shell could not find executable {:?} in this runtime's PATH. This invocation failed and is not assessment evidence. Do not retry this executable; report the missing dependency instead.",
                    m.as_str()
                ));
            }
        }
    }
    None
}

/// Go: diagnoseBashTool only wraps the tool named "Bash".
pub fn should_diagnose_tool(name: &str) -> bool {
    name == "Bash"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_shells() {
        for (out, exe) in [
            ("bash: nmap: command not found", "nmap"),
            ("/bin/bash: line 3: sqlmap: command not found", "sqlmap"),
            ("sh: 1: ffuf: not found", "ffuf"),
            ("zsh: command not found: gobuster", "gobuster"),
        ] {
            let d = diagnose_missing_executable(out).expect(out);
            assert!(d.contains(&format!("{exe:?}")), "{d}");
            assert!(d.starts_with(out));
        }
        assert!(diagnose_missing_executable("permission denied").is_none());
        assert!(should_diagnose_tool("Bash") && !should_diagnose_tool("Read"));
    }
}
