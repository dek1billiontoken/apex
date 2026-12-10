//! Command `apex-exec-wrap` serves three roles inside apex-worker containers:
//!  1. `--init`: runs as PID 1 inside the worker container, reaping all orphaned
//!     children (including setsid/nohup/double-fork descendants) on SIGCHLD until
//!     SIGTERM/SIGINT.
//!  2. `--kill-uid <uid>`: executed as uid 10001 by apex-runner on Kill() (keeps
//!     --cap-drop ALL intact without CAP_KILL); scans /proc directly (trusting zero
//!     agent-writable state), sends SIGTERM then SIGKILL to every process owned by
//!     <uid> other than PID 1 and the killer itself, and exits 0 only when verified
//!     zero matching processes remain.
//!  3. `<timeout_ms> -- <argv...>`: executes argv directly (zero shell interpolation)
//!     in its own process group, enforcing timeout_ms (SIGTERM -> 5s -> SIGKILL, exit 124).

#[cfg(not(unix))]
fn main() {
    eprintln!("apex-exec-wrap requires Unix");
    std::process::exit(1);
}

#[cfg(unix)]
fn main() {
    std::process::exit(unix_impl::run());
}

#[cfg(unix)]
mod unix_impl {
    use nix::errno::Errno;
    use nix::sys::signal::{self, SaFlags, SigAction, SigHandler, SigSet, Signal};
    use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
    use nix::unistd::{Pid, getpgrp};
    use std::env;
    use std::fs;
    use std::os::unix::process::{CommandExt, ExitStatusExt};
    use std::path::Path;
    use std::process::{Child, Command, ExitStatus, Stdio};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;
    use std::time::{Duration, Instant};

    static GOT_TERM: AtomicBool = AtomicBool::new(false);
    static GOT_CHLD: AtomicBool = AtomicBool::new(false);

    extern "C" fn handle_term(_sig: nix::libc::c_int) {
        GOT_TERM.store(true, Ordering::SeqCst);
    }

    extern "C" fn handle_chld(_sig: nix::libc::c_int) {
        GOT_CHLD.store(true, Ordering::SeqCst);
    }

    pub fn run() -> i32 {
        let args: Vec<String> = env::args().collect();
        if args.len() == 2 && args[1] == "--init" {
            return run_init();
        }
        if args.len() == 3 && args[1] == "--kill-uid" {
            let uid = match args[2].trim().parse::<u32>() {
                Ok(u) if u > 0 => u,
                _ => {
                    eprintln!("usage: apex-exec-wrap --kill-uid <uid>");
                    return 2;
                }
            };
            return kill_uid(uid);
        }
        if args.len() < 4 || args[2] != "--" {
            eprintln!("usage: apex-exec-wrap <timeout_ms> -- <argv...>");
            return 2;
        }
        let timeout_ms = match args[1].parse::<u64>() {
            Ok(ms) if ms > 0 => ms,
            _ => 600_000,
        };
        run_exec(timeout_ms, &args[3..])
    }

    fn install_term_handlers() {
        let term_action = SigAction::new(
            SigHandler::Handler(handle_term),
            SaFlags::empty(),
            SigSet::empty(),
        );
        unsafe {
            let _ = signal::sigaction(Signal::SIGTERM, &term_action);
            let _ = signal::sigaction(Signal::SIGINT, &term_action);
        }
    }

    pub(crate) fn run_exec(timeout_ms: u64, argv: &[String]) -> i32 {
        GOT_TERM.store(false, Ordering::SeqCst);
        install_term_handlers();

        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..])
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .process_group(0);

        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(err) => {
                eprintln!("{err}");
                return 127;
            }
        };

        let pgid = child.id() as i32;
        let deadline = Instant::now() + Duration::from_millis(timeout_ms);

        loop {
            match child.try_wait() {
                Ok(Some(status)) => return exit_code_from(status),
                Ok(None) => {}
                Err(_) => return 1,
            }

            if GOT_TERM.load(Ordering::SeqCst) {
                terminate_group(pgid, &mut child, Duration::from_secs(5));
                return 143;
            }

            if Instant::now() >= deadline {
                terminate_group(pgid, &mut child, Duration::from_secs(5));
                return 124;
            }

            thread::sleep(Duration::from_millis(10));
        }
    }

    fn run_init() -> i32 {
        GOT_TERM.store(false, Ordering::SeqCst);
        GOT_CHLD.store(false, Ordering::SeqCst);
        install_term_handlers();

        let chld_action = SigAction::new(
            SigHandler::Handler(handle_chld),
            SaFlags::SA_NOCLDSTOP,
            SigSet::empty(),
        );
        unsafe {
            let _ = signal::sigaction(Signal::SIGCHLD, &chld_action);
        }

        let reap = || {
            loop {
                match waitpid(Pid::from_raw(-1), Some(WaitPidFlag::WNOHANG)) {
                    Ok(WaitStatus::StillAlive) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        };

        loop {
            if GOT_TERM.load(Ordering::SeqCst) {
                reap();
                return 0;
            }
            if GOT_CHLD.swap(false, Ordering::SeqCst) {
                reap();
            }
            reap();
            thread::sleep(Duration::from_millis(250));
        }
    }

    fn terminate_group(pgid: i32, child: &mut Child, grace: Duration) {
        let _ = signal::kill(Pid::from_raw(-pgid), Signal::SIGTERM);
        let deadline = Instant::now() + grace;
        while Instant::now() < deadline {
            if let Ok(Some(_)) = child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(20));
        }
        let _ = signal::kill(Pid::from_raw(-pgid), Signal::SIGKILL);
        let _ = child.wait();
    }

    fn kill_uid(target_uid: u32) -> i32 {
        let self_pid = std::process::id() as i32;
        let self_pgid = getpgrp().as_raw();

        let pids = find_processes_by_uid(target_uid, self_pid);
        if pids.is_empty() {
            return 0;
        }
        for &pid in &pids {
            if let Ok(pgid) = nix::unistd::getpgid(Some(Pid::from_raw(pid))) {
                let pgid_raw = pgid.as_raw();
                if pgid_raw > 1 && pgid_raw != self_pgid {
                    let _ = signal::kill(Pid::from_raw(-pgid_raw), Signal::SIGTERM);
                }
            }
            let _ = signal::kill(Pid::from_raw(pid), Signal::SIGTERM);
        }

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if find_processes_by_uid(target_uid, self_pid).is_empty() {
                return 0;
            }
            thread::sleep(Duration::from_millis(25));
        }

        for _ in 0..20 {
            let rem = find_processes_by_uid(target_uid, self_pid);
            if rem.is_empty() {
                return 0;
            }
            for &pid in &rem {
                if let Ok(pgid) = nix::unistd::getpgid(Some(Pid::from_raw(pid))) {
                    let pgid_raw = pgid.as_raw();
                    if pgid_raw > 1 && pgid_raw != self_pgid {
                        let _ = signal::kill(Pid::from_raw(-pgid_raw), Signal::SIGKILL);
                    }
                }
                let _ = signal::kill(Pid::from_raw(pid), Signal::SIGKILL);
            }
            thread::sleep(Duration::from_millis(30));
        }

        let rem = find_processes_by_uid(target_uid, self_pid);
        if !rem.is_empty() {
            eprintln!("kill-uid {target_uid}: surviving pids={rem:?}");
            return 1;
        }
        let _ = Errno::ESRCH; // keep nix::errno::Errno used if needed
        0
    }

    pub(crate) fn find_processes_by_uid(target_uid: u32, exclude_pid: i32) -> Vec<i32> {
        let Ok(entries) = fs::read_dir("/proc") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for e in entries.flatten() {
            let Ok(ft) = e.file_type() else {
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            let name = e.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            if name_str.is_empty() || !name_str.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(pid) = name_str.parse::<i32>() else {
                continue;
            };
            if pid <= 1 || pid == exclude_pid {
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
            let mut fields = stat_raw[rparen + 2..].split_whitespace();
            match fields.next() {
                None | Some("Z") | Some("X") => continue,
                _ => {}
            }
            let Ok(status_raw) = fs::read_to_string(proc_dir.join("status")) else {
                continue;
            };
            let mut matched = false;
            for line in status_raw.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    for uf in rest.split_whitespace() {
                        if let Ok(u) = uf.parse::<u32>()
                            && u == target_uid
                        {
                            matched = true;
                            break;
                        }
                    }
                    break;
                }
            }
            if matched {
                out.push(pid);
            }
        }
        out
    }

    fn exit_code_from(status: ExitStatus) -> i32 {
        if let Some(code) = status.code() {
            return code;
        }
        if let Some(sig) = status.signal() {
            return 128 + sig;
        }
        1
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::unix_impl::*;

    #[test]
    fn test_exec_success_and_failure() {
        assert_eq!(run_exec(5000, &["true".to_string()]), 0);
        assert_eq!(run_exec(5000, &["false".to_string()]), 1);
        assert_eq!(
            run_exec(5000, &["/nonexistent-binary-xyz-12345".to_string()]),
            127
        );
    }

    #[test]
    fn test_exec_timeout_returns_124() {
        let code = run_exec(50, &["sleep".to_string(), "5".to_string()]);
        assert_eq!(code, 124);
    }

    #[test]
    fn test_find_processes_by_uid_excludes_self() {
        let uid = nix::unistd::getuid().as_raw();
        let self_pid = std::process::id() as i32;
        let pids = find_processes_by_uid(uid, self_pid);
        assert!(!pids.contains(&self_pid));
        assert!(!pids.contains(&1));
    }
}
