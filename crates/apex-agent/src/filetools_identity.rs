use std::sync::RwLock;

/// Whether per-thread file-tool identity switching is supported on this platform.
/// Matches Go's `fileIdentitySupported` (Linux only).
#[cfg(target_os = "linux")]
pub const FILE_IDENTITY_SUPPORTED: bool = true;

#[cfg(not(target_os = "linux"))]
pub const FILE_IDENTITY_SUPPORTED: bool = false;

/// The uid and gid the file tools access files as (matching Go's `FileToolIdentity`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApexFileToolIdentity {
    pub uid: u32,
    pub gid: u32,
}

static FILE_TOOL_IDENTITY: RwLock<Option<ApexFileToolIdentity>> = RwLock::new(None);

/// Sets the identity of the file tools; `None` restores the server's own identity.
pub fn set_file_tool_identity(id: Option<ApexFileToolIdentity>) {
    *FILE_TOOL_IDENTITY.write().unwrap() = id;
}

/// Returns the currently configured file-tool identity, if any.
pub fn get_file_tool_identity() -> Option<ApexFileToolIdentity> {
    *FILE_TOOL_IDENTITY.read().unwrap()
}

/// Reports whether the file tools can run as another identity on this platform.
pub fn file_tool_identity_supported() -> bool {
    FILE_IDENTITY_SUPPORTED
}

/// Runs `f` with the configured file-tool identity, or directly when none is
/// set. When it returns `Err`, `f` did not run. Matches Go's
/// `RunAsFileToolIdentity`.
pub fn run_as_file_tool_identity<F, R>(f: F) -> anyhow::Result<R>
where
    F: FnOnce() -> R + Send,
    R: Send,
{
    let Some(id) = get_file_tool_identity() else {
        return Ok(f());
    };
    run_with_file_identity(id, f)
}

/// Runs `f` on a dedicated OS thread whose Linux per-thread filesystem uid,
/// filesystem gid, and supplementary groups are set to `id` (and verified via
/// read-back). Because the thread exits immediately when `f` returns or panics,
/// no other thread inherits the changed ids and nothing has to be restored.
/// Panics in `f` are re-raised in the caller.
#[cfg(target_os = "linux")]
pub fn run_with_file_identity<F, R>(id: ApexFileToolIdentity, f: F) -> anyhow::Result<R>
where
    F: FnOnce() -> R + Send,
    R: Send,
{
    let outcome = std::thread::scope(|s| {
        let handle = s.spawn(move || -> anyhow::Result<R> {
            enter_file_identity(id)?;
            Ok(f())
        });
        handle.join()
    });
    match outcome {
        Ok(res) => res,
        Err(panic_payload) => std::panic::resume_unwind(panic_payload),
    }
}

/// Sets the calling thread's supplementary groups, fsgid, and fsuid on Linux
/// and reads them back to confirm they took effect.
///
/// Uses raw `SYS_setgroups` so only the calling thread is modified (glibc's
/// `setgroups` wrapper synchronizes across all threads via NPTL signals).
#[cfg(target_os = "linux")]
pub fn enter_file_identity(id: ApexFileToolIdentity) -> anyhow::Result<()> {
    let uid = id.uid as libc::uid_t;
    let gid = id.gid as libc::gid_t;
    let gids = [gid];

    // SAFETY: Raw Linux per-thread SYS_setgroups with valid 1-element gid slice.
    let sg_rc = unsafe { libc::syscall(libc::SYS_setgroups, gids.len(), gids.as_ptr()) };
    if sg_rc != 0 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!("file tool identity: setgroups: {err}");
    }

    // setfsgid / setfsuid return the previous id and do not set errno on failure;
    // passing -1 queries the current id without modifying it.
    // SAFETY: Standard Linux per-thread syscalls.
    unsafe {
        libc::setfsgid(gid);
        libc::setfsuid(uid);
    }
    let cur_gid = unsafe { libc::setfsgid(u32::MAX as libc::gid_t) } as u32;
    let cur_uid = unsafe { libc::setfsuid(u32::MAX as libc::uid_t) } as u32;

    let groups = current_thread_groups()?;
    if cur_uid != id.uid || cur_gid != id.gid || groups.len() != 1 || groups[0] != id.gid {
        anyhow::bail!(
            "file tool identity {}:{} did not take effect (fsuid {}, fsgid {}, groups {:?})",
            id.uid,
            id.gid,
            cur_uid,
            cur_gid,
            groups
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn current_thread_groups() -> anyhow::Result<Vec<u32>> {
    // SAFETY: getgroups(0, null) returns the number of supplementary groups.
    let count = unsafe { libc::getgroups(0, std::ptr::null_mut()) };
    if count < 0 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!("file tool identity: getgroups: {err}");
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let mut buf = vec![0 as libc::gid_t; count as usize];
    // SAFETY: buf has capacity `count`.
    let n = unsafe { libc::getgroups(count, buf.as_mut_ptr()) };
    if n < 0 {
        let err = std::io::Error::last_os_error();
        anyhow::bail!("file tool identity: getgroups: {err}");
    }
    buf.truncate(n as usize);
    Ok(buf.into_iter().map(|g| g as u32).collect())
}

/// On non-Linux platforms, per-thread filesystem ids do not exist; fail closed
/// whenever an identity is requested.
#[cfg(not(target_os = "linux"))]
pub fn run_with_file_identity<F, R>(_id: ApexFileToolIdentity, _f: F) -> anyhow::Result<R>
where
    F: FnOnce() -> R + Send,
    R: Send,
{
    anyhow::bail!("the file tools cannot run as another identity on this platform")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_file_tool_identity_unset_runs_directly() {
        set_file_tool_identity(None);
        assert_eq!(get_file_tool_identity(), None);
        assert_eq!(file_tool_identity_supported(), cfg!(target_os = "linux"));
        let val = run_as_file_tool_identity(|| 42).unwrap();
        assert_eq!(val, 42);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn test_non_root_identity_switch_fails_closed_without_running_closure() {
        // When running unprivileged (uid != 0), requesting a different uid/gid
        // must fail closed without invoking the closure.
        let euid = unsafe { libc::geteuid() };
        if euid != 0 {
            let mut ran = false;
            let res = run_with_file_identity(
                ApexFileToolIdentity {
                    uid: euid.saturating_add(1),
                    gid: 65534,
                },
                || {
                    ran = true;
                },
            );
            assert!(res.is_err(), "unprivileged identity switch should fail closed");
            assert!(!ran, "closure must not run when enter_file_identity fails");
        }
    }
}
