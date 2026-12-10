pub mod cancelcause;
pub mod constraints;
pub mod data_envelope;
pub mod providerstop;
pub mod runinfo;
pub mod session;
pub mod spill;
pub mod taskclock;
pub mod terminalreason;
pub mod untrusted_boundary;
pub mod untrusted_prompt;

pub(crate) fn first_line(s: &str, max_len: usize) -> String {
    let line = s.lines().next().unwrap_or("").trim();
    if max_len == 0 || line.chars().count() <= max_len {
        return line.to_string();
    }
    let mut out: String = line.chars().take(max_len).collect();
    out.push_str("...");
    out
}
