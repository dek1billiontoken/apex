//! Port of artex/server/killswitch_unix.go, killswitch_prctl_linux.go,
//! killswitch_prctl_unix_other.go and killswitch_other.go.
use crate::execpriv::ExecPrivilege;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration, Instant};

/// agent.ExecTaskEnv: the task id the planner/worker put in every Bash it starts.
pub const EXEC_TASK_ENV: &str = "ARTEX_EXEC_TASK";

#[derive(Debug, Clone, Default)]
pub struct ProcEntry {
    pub pid: i32,
    pub ppid: i32,
    pub pgrp: i32,
    pub stat: String,
    pub uids: Vec<i64>,
    pub cwd: String,
    pub task: String,
}

impl ProcEntry {
    pub fn is_zombie(&self) -> bool {
        self.stat == "Z" || self.stat == "X"
    }
    pub fn has_uid(&self, uid: i64) -> bool {
        self.uids.contains(&uid)
    }
}

pub fn read_proc_table() -> Vec<ProcEntry> {
    let Ok(rd) = std::fs::read_dir("/proc") else { return Vec::new() };
    let mut out = Vec::new();
    for e in rd.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.starts_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        let Ok(pid) = name.parse::<i32>() else { continue };
        if pid <= 1 {
            continue;
        }
        let base = Path::new("/proc").join(&name);
        let Ok(s) = std::fs::read_to_string(base.join("stat")) else { continue };
        let Some(rp) = s.rfind(')') else { continue };
        if rp + 2 >= s.len() {
            continue;
        }
        let f: Vec<&str> = s[rp + 2..].split_whitespace().collect();
        if f.len() < 3 {
            continue;
        }
        let (Ok(ppid), Ok(pgrp)) = (f[1].parse(), f[2].parse()) else { continue };
        let mut pe = ProcEntry { pid, ppid, pgrp, stat: f[0].to_string(), ..Default::default() };
        if let Ok(c) = std::fs::read_link(base.join("cwd")) {
            pe.cwd = c.to_string_lossy().into_owned();
        }
        if let Ok(env) = std::fs::read(base.join("environ")) {
            let prefix = format!("{EXEC_TASK_ENV}=");
            for kv in env.split(|b| *b == 0) {
                if let Some(v) = kv.strip_prefix(prefix.as_bytes()) {
                    pe.task = String::from_utf8_lossy(v).into_owned();
                    break;
                }
            }
        }
        if let Ok(st) = std::fs::read_to_string(base.join("status")) {
            if let Some(line) = st.lines().find(|l| l.starts_with("Uid:")) {
                pe.uids = line[4..].split_whitespace().filter_map(|u| u.parse().ok()).collect();
            }
        }
        out.push(pe);
    }
    out
}

/// Absolute task dir with symlinks resolved, or "" for none.
pub fn resolve_task_dir(task_dir: &str) -> String {
    if task_dir.trim().is_empty() {
        return String::new();
    }
    let Ok(abs) = std::path::absolute(task_dir) else { return String::new() };
    std::fs::canonicalize(&abs).unwrap_or(abs).to_string_lossy().into_owned()
}

/// Picks the processes of one task from a process table (see Go doc comment).
pub fn select_task_procs(
    procs: &[ProcEntry],
    self_pid: i32,
    self_pgid: i32,
    task_dir: &str,
    privilege: &ExecPrivilege,
) -> (Vec<i32>, Vec<i32>) {
    if task_dir.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let p = Path::new(task_dir);
    let task_id = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let tasks_root = format!("{}/", p.parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default());
    let task_of = |e: &ProcEntry| -> String {
        if !e.task.is_empty() {
            return e.task.clone();
        }
        match e.cwd.strip_prefix(&tasks_root) {
            Some(rest) => rest.split('/').next().unwrap_or("").to_string(),
            None => String::new(),
        }
    };
    let mut children: HashMap<i32, Vec<&ProcEntry>> = HashMap::new();
    for e in procs {
        children.entry(e.ppid).or_default().push(e);
    }
    // Depth-first in table order, like the Go recursive walk.
    #[allow(clippy::too_many_arguments)]
    fn walk(
        parent: i32,
        owner: &str,
        children: &HashMap<i32, Vec<&ProcEntry>>,
        ctx: &mut (Vec<i32>, HashSet<i32>, HashSet<i32>),
        self_pid: i32,
        task_id: &str,
        privilege: &ExecPrivilege,
        task_of: &dyn Fn(&ProcEntry) -> String,
    ) {
        let Some(chs) = children.get(&parent) else { return };
        for ch in chs {
            if ch.pid == self_pid || ctx.2.contains(&ch.pid) {
                continue;
            }
            ctx.2.insert(ch.pid);
            let own = if owner.is_empty() { task_of(ch) } else { owner.to_string() };
            if own == task_id
                && !ch.is_zombie()
                && (!privilege.enabled || ch.has_uid(privilege.uid as i64))
            {
                ctx.1.insert(ch.pid);
                ctx.0.push(ch.pid);
            }
            walk(ch.pid, &own, children, ctx, self_pid, task_id, privilege, task_of);
        }
    }
    let mut ctx = (Vec::new(), HashSet::new(), HashSet::new());
    walk(self_pid, "", &children, &mut ctx, self_pid, &task_id, privilege, &task_of);
    let (pids, selected, _) = ctx;

    let mut whole: HashMap<i32, bool> = HashMap::new();
    for e in procs {
        if e.pgrp <= 1 || e.pgrp == self_pgid || e.is_zombie() {
            continue;
        }
        let cur = whole.get(&e.pgrp).copied();
        if cur.is_none() || cur == Some(true) {
            whole.insert(e.pgrp, selected.contains(&e.pid));
        }
    }
    let mut groups = Vec::new();
    let mut added = HashSet::new();
    for e in procs {
        if selected.contains(&e.pid) && whole.get(&e.pgrp) == Some(&true) && added.insert(e.pgrp) {
            groups.push(e.pgrp);
        }
    }
    (pids, groups)
}

pub fn find_local_task_procs(task_dir: &str, privilege: &ExecPrivilege) -> (Vec<i32>, Vec<i32>) {
    let dir = resolve_task_dir(task_dir);
    if dir.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let (me, pg) = unsafe { (libc::getpid(), libc::getpgrp()) };
    select_task_procs(&read_proc_table(), me, pg, &dir, privilege)
}

pub fn find_local_task_pids(task_dir: &str, privilege: &ExecPrivilege) -> Vec<i32> {
    find_local_task_procs(task_dir, privilege).0
}

fn signal_task_procs(pids: &[i32], groups: &[i32], sig: i32) {
    for g in groups {
        unsafe { libc::kill(-g, sig) };
    }
    for p in pids {
        unsafe { libc::kill(*p, sig) };
    }
}

/// Terminates the live local processes of one task: SIGTERM, poll up to 2 s,
/// then SIGKILL rounds. Linux only; a no-op elsewhere.
pub fn kill_local_task_processes(task_dir: &str, privilege: &ExecPrivilege) -> Result<(), String> {
    if !cfg!(target_os = "linux") {
        return Ok(());
    }
    let (mut pids, mut groups) = find_local_task_procs(task_dir, privilege);
    if pids.is_empty() {
        std::thread::sleep(Duration::from_millis(40));
        (pids, groups) = find_local_task_procs(task_dir, privilege);
        if pids.is_empty() {
            return Ok(());
        }
    }
    signal_task_procs(&pids, &groups, libc::SIGTERM);
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if find_local_task_pids(task_dir, privilege).is_empty() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    for _ in 0..15 {
        let (rem, rg) = find_local_task_procs(task_dir, privilege);
        if rem.is_empty() {
            return Ok(());
        }
        signal_task_procs(&rem, &rg, libc::SIGKILL);
        std::thread::sleep(Duration::from_millis(30));
    }
    if !find_local_task_pids(task_dir, privilege).is_empty() {
        return Err("some local task processes survived SIGKILL".into());
    }
    Ok(())
}

/// Marks the server a Linux child subreaper (PR_SET_CHILD_SUBREAPER) so escaped
/// task daemons stay its descendants. No-op elsewhere.
pub fn enable_local_kill_subreaper() {
    #[cfg(target_os = "linux")]
    {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| unsafe {
            libc::prctl(libc::PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pe(pid: i32, ppid: i32, pgrp: i32, stat: &str, uids: &[i64], cwd: &str, task: &str) -> ProcEntry {
        ProcEntry { pid, ppid, pgrp, stat: stat.into(), uids: uids.to_vec(), cwd: cwd.into(), task: task.into() }
    }

    #[test]
    fn select_task_procs_keeps_other_tasks() {
        let exe = [10001; 4];
        let root = [0; 4];
        let procs = vec![
            pe(100, 1, 100, "S", &root, "/data", ""),
            pe(200, 100, 200, "S", &exe, "/data/tasks/1/main", ""),
            pe(201, 200, 200, "S", &exe, "/tmp", ""),
            pe(202, 100, 202, "S", &exe, "/", "1"),
            pe(203, 200, 200, "Z", &exe, "/data/tasks/1/main", ""),
            pe(204, 100, 204, "S", &root, "/data/tasks/1/main", ""),
            pe(300, 100, 300, "S", &exe, "/data/tasks/10/main", ""),
            pe(301, 300, 300, "S", &exe, "/data/tasks/1/i4", ""),
            pe(302, 100, 200, "S", &exe, "/data/tasks/10/i2", "10"),
            pe(303, 100, 303, "S", &exe, "/data/tasks/1/main", "10"),
            pe(400, 1, 400, "S", &exe, "/data/tasks/1/main", ""),
            pe(401, 1, 401, "S", &exe, "/tmp", ""),
            pe(500, 100, 500, "S", &exe, "/data", ""),
        ];
        let privl = ExecPrivilege { enabled: true, uid: 10001, gid: 10001 };
        let none = ExecPrivilege::default();
        let cases: Vec<(&str, &ExecPrivilege, Vec<i32>, Vec<i32>)> = vec![
            ("/data/tasks/1", &privl, vec![200, 201, 202], vec![202]),
            ("/data/tasks/1", &none, vec![200, 201, 202, 204], vec![202, 204]),
            ("/data/tasks/10", &privl, vec![300, 301, 302, 303], vec![300, 303]),
            ("", &privl, vec![], vec![]),
        ];
        for (dir, p, want_p, want_g) in cases {
            let (mut pids, mut grps) = select_task_procs(&procs, 100, 100, dir, p);
            pids.sort();
            grps.sort();
            assert_eq!((pids, grps), (want_p, want_g), "{dir}");
        }
    }
}
