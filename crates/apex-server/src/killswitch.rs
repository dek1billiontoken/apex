use crate::execpriv::ExecPrivilege;
use std::path::Path;

pub const EXEC_TASK_ENV: &str = "ARTEX_EXEC_TASK";

/// Marks the server process as a Linux child subreaper (`PR_SET_CHILD_SUBREAPER`)
/// so orphaned descendants created via `setsid`, `nohup`, or double-fork are
/// reparented to this process instead of PID 1 and remain visible for
/// deterministic termination on Pause/Stop.
#[cfg(target_os = "linux")]
pub fn enable_local_kill_subreaper() {
    use std::sync::Once;
    static SUBREAPER_ONCE: Once = Once::new();
    SUBREAPER_ONCE.call_once(|| {
        const PR_SET_CHILD_SUBREAPER: nix::libc::c_int = 36;
        // SAFETY: `prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0)` is a safe process attribute call on Linux.
        unsafe {
            nix::libc::prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);
        }
    });
}

#[cfg(not(target_os = "linux"))]
pub fn enable_local_kill_subreaper() {}

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use nix::sys::signal::{kill, Signal};
    use nix::unistd::Pid;
    use std::collections::{HashMap, HashSet};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};

    #[derive(Debug, Clone, Default)]
    pub struct ProcEntry {
        pub pid: i32,
        pub ppid: i32,
        pub pgrp: i32,
        pub stat: String,
        pub uids: Vec<i32>,
        pub cwd: String,
        pub task: String,
    }

    impl ProcEntry {
        pub fn is_zombie(&self) -> bool {
            self.stat == "Z" || self.stat == "X"
        }

        pub fn has_uid(&self, uid: i32) -> bool {
            self.uids.contains(&uid)
        }
    }

    pub fn read_proc_table() -> Vec<ProcEntry> {
        let Ok(entries) = fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let env_prefix = format!("{EXEC_TASK_ENV}=");

        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if !name_str.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(pid) = name_str.parse::<i32>() else {
                continue;
            };
            if pid <= 1 {
                continue;
            }
            let proc_dir = Path::new("/proc").join(name_str);
            let Ok(stat_raw) = fs::read_to_string(proc_dir.join("stat")) else {
                continue;
            };
            let Some(rparen) = stat_raw.rfind(')') else {
                continue;
            };
            if rparen + 2 >= stat_raw.len() {
                continue;
            }
            let fields: Vec<&str> = stat_raw[rparen + 2..].split_whitespace().collect();
            if fields.len() < 3 {
                continue;
            }
            let Ok(ppid) = fields[1].parse::<i32>() else {
                continue;
            };
            let Ok(pgrp) = fields[2].parse::<i32>() else {
                continue;
            };

            let mut pe = ProcEntry {
                pid,
                ppid,
                pgrp,
                stat: fields[0].to_string(),
                uids: Vec::new(),
                cwd: String::new(),
                task: String::new(),
            };

            if let Ok(cwd) = fs::read_link(proc_dir.join("cwd")) {
                pe.cwd = cwd.to_string_lossy().into_owned();
            }
            if let Ok(env_raw) = fs::read(proc_dir.join("environ")) {
                for kv_bytes in env_raw.split(|&b| b == 0) {
                    if let Ok(kv) = std::str::from_utf8(kv_bytes) {
                        if let Some(v) = kv.strip_prefix(&env_prefix) {
                            pe.task = v.to_string();
                            break;
                        }
                    }
                }
            }
            if let Ok(status_raw) = fs::read_to_string(proc_dir.join("status")) {
                for line in status_raw.lines() {
                    if let Some(rest) = line.strip_prefix("Uid:") {
                        for uf in rest.split_whitespace() {
                            if let Ok(u) = uf.parse::<i32>() {
                                pe.uids.push(u);
                            }
                        }
                        break;
                    }
                }
            }
            out.push(pe);
        }
        out
    }

    pub fn resolve_task_dir(task_dir: &Path) -> Option<PathBuf> {
        let s = task_dir.to_string_lossy();
        if s.trim().is_empty() {
            return None;
        }
        let abs = if task_dir.is_absolute() {
            task_dir.to_path_buf()
        } else {
            std::env::current_dir().ok()?.join(task_dir)
        };
        Some(fs::canonicalize(&abs).unwrap_or(abs))
    }

    /// Selects the processes and whole process groups belonging to `task_dir`
    /// from a `/proc` snapshot.
    pub fn select_task_procs(
        procs: &[ProcEntry],
        self_pid: i32,
        self_pgid: i32,
        task_dir: &Path,
        priv_cfg: &ExecPrivilege,
    ) -> (Vec<i32>, Vec<i32>) {
        let Some(task_id) = task_dir.file_name().and_then(|n| n.to_str()) else {
            return (Vec::new(), Vec::new());
        };
        if task_id.is_empty() {
            return (Vec::new(), Vec::new());
        }
        let tasks_root = match task_dir.parent() {
            Some(p) => format!("{}{}", p.display(), std::path::MAIN_SEPARATOR),
            None => return (Vec::new(), Vec::new()),
        };

        let task_of = |p: &ProcEntry| -> String {
            if !p.task.is_empty() {
                return p.task.clone();
            }
            let Some(rest) = p.cwd.strip_prefix(&tasks_root) else {
                return String::new();
            };
            rest.split(std::path::MAIN_SEPARATOR)
                .next()
                .unwrap_or("")
                .to_string()
        };

        let mut children: HashMap<i32, Vec<&ProcEntry>> = HashMap::new();
        for p in procs {
            children.entry(p.ppid).or_default().push(p);
        }

        let mut selected: HashSet<i32> = HashSet::new();
        let mut seen: HashSet<i32> = HashSet::new();
        let mut pids = Vec::new();

        fn walk<'a>(
            parent: i32,
            owner: &str,
            self_pid: i32,
            task_id: &str,
            priv_cfg: &ExecPrivilege,
            children: &HashMap<i32, Vec<&'a ProcEntry>>,
            task_of: &dyn Fn(&ProcEntry) -> String,
            selected: &mut HashSet<i32>,
            seen: &mut HashSet<i32>,
            pids: &mut Vec<i32>,
        ) {
            let Some(ch_list) = children.get(&parent) else {
                return;
            };
            for &ch in ch_list {
                if ch.pid == self_pid || seen.contains(&ch.pid) {
                    continue;
                }
                seen.insert(ch.pid);
                let own = if owner.is_empty() {
                    task_of(ch)
                } else {
                    owner.to_string()
                };
                if own == task_id
                    && !ch.is_zombie()
                    && (!priv_cfg.enabled || ch.has_uid(priv_cfg.uid as i32))
                {
                    selected.insert(ch.pid);
                    pids.push(ch.pid);
                }
                walk(
                    ch.pid, &own, self_pid, task_id, priv_cfg, children, task_of, selected, seen,
                    pids,
                );
            }
        }

        walk(
            self_pid,
            "",
            self_pid,
            task_id,
            priv_cfg,
            &children,
            &task_of,
            &mut selected,
            &mut seen,
            &mut pids,
        );

        let mut whole: HashMap<i32, bool> = HashMap::new();
        for p in procs {
            if p.pgrp <= 1 || p.pgrp == self_pgid || p.is_zombie() {
                continue;
            }
            let entry = whole.entry(p.pgrp).or_insert(true);
            if *entry {
                *entry = selected.contains(&p.pid);
            }
        }

        let mut added: HashSet<i32> = HashSet::new();
        let mut groups = Vec::new();
        for p in procs {
            if selected.contains(&p.pid)
                && whole.get(&p.pgrp).copied().unwrap_or(false)
                && added.insert(p.pgrp)
            {
                groups.push(p.pgrp);
            }
        }
        (pids, groups)
    }

    pub fn find_local_task_procs(
        task_dir: &Path,
        priv_cfg: &ExecPrivilege,
    ) -> (Vec<i32>, Vec<i32>) {
        let Some(dir) = resolve_task_dir(task_dir) else {
            return (Vec::new(), Vec::new());
        };
        let self_pid = std::process::id() as i32;
        let self_pgid = nix::unistd::getpgrp().as_raw();
        select_task_procs(&read_proc_table(), self_pid, self_pgid, &dir, priv_cfg)
    }

    pub fn find_local_task_pids(task_dir: &Path, priv_cfg: &ExecPrivilege) -> Vec<i32> {
        find_local_task_procs(task_dir, priv_cfg).0
    }

    fn signal_task_procs(pids: &[i32], groups: &[i32], sig: Signal) {
        for &pgid in groups {
            let _ = kill(Pid::from_raw(-pgid), sig);
        }
        for &pid in pids {
            let _ = kill(Pid::from_raw(pid), sig);
        }
    }

    /// Terminates live local processes of one task (including `setsid`, `nohup`,
    /// and nested double-fork daemons) using `/proc` directly, leaving other tasks
    /// alone. Sends `SIGTERM`, polls up to 2s, then loops `SIGKILL`.
    pub fn kill_local_task_processes(
        task_dir: &Path,
        priv_cfg: &ExecPrivilege,
    ) -> Result<(), String> {
        if !cfg!(target_os = "linux") {
            return Ok(());
        }
        let (mut pids, mut groups) = find_local_task_procs(task_dir, priv_cfg);
        if pids.is_empty() {
            std::thread::sleep(Duration::from_millis(40));
            let next = find_local_task_procs(task_dir, priv_cfg);
            pids = next.0;
            groups = next.1;
            if pids.is_empty() {
                return Ok(());
            }
        }
        signal_task_procs(&pids, &groups, Signal::SIGTERM);

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if find_local_task_pids(task_dir, priv_cfg).is_empty() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(25));
        }

        for _ in 0..15 {
            let (rem, rem_groups) = find_local_task_procs(task_dir, priv_cfg);
            if rem.is_empty() {
                return Ok(());
            }
            signal_task_procs(&rem, &rem_groups, Signal::SIGKILL);
            std::thread::sleep(Duration::from_millis(30));
        }

        if !find_local_task_pids(task_dir, priv_cfg).is_empty() {
            return Err("some local task processes survived SIGKILL".to_string());
        }
        Ok(())
    }
}

#[cfg(unix)]
pub use unix_impl::{
    find_local_task_pids, find_local_task_procs, kill_local_task_processes, read_proc_table,
    resolve_task_dir, select_task_procs, ProcEntry,
};

#[cfg(not(unix))]
pub fn kill_local_task_processes(_task_dir: &Path, _priv_cfg: &ExecPrivilege) -> Result<(), String> {
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn select_task_procs_isolates_subtrees_and_groups() {
        let procs = vec![
            ProcEntry {
                pid: 100,
                ppid: 1,
                pgrp: 100,
                stat: "S".to_string(),
                uids: vec![0],
                cwd: "/".to_string(),
                task: String::new(),
            },
            ProcEntry {
                pid: 101,
                ppid: 100,
                pgrp: 101,
                stat: "S".to_string(),
                uids: vec![65532],
                cwd: "/tasks/t1/main".to_string(),
                task: "t1".to_string(),
            },
            ProcEntry {
                pid: 102,
                ppid: 101,
                pgrp: 101,
                stat: "S".to_string(),
                uids: vec![65532],
                cwd: "/tmp".to_string(),
                task: String::new(),
            },
            ProcEntry {
                pid: 201,
                ppid: 100,
                pgrp: 201,
                stat: "S".to_string(),
                uids: vec![65532],
                cwd: "/tasks/t2/main".to_string(),
                task: "t2".to_string(),
            },
        ];
        let priv_cfg = ExecPrivilege {
            enabled: true,
            uid: 65532,
            gid: 65532,
        };
        let (pids, groups) =
            select_task_procs(&procs, 100, 100, Path::new("/tasks/t1"), &priv_cfg);
        assert_eq!(pids, vec![101, 102]);
        assert_eq!(groups, vec![101]);
    }
}
