//! Port of artex/server/envseal.go, envseal_linux.go, envseal_other.go.

use crate::env_scrub::{is_secret_name, SECRET_ENV};

pub const SEAL_FD_ENV: &str = "ARTEX_SEALED_FD";
pub const SEAL_MAX_PAYLOAD: usize = 16 << 10;

#[derive(Debug)]
pub enum SealError {
    Unsupported,
    Other(String),
}

impl std::fmt::Display for SealError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SealError::Unsupported => f.write_str(
                "replacing the process environment is not supported on this platform",
            ),
            SealError::Other(s) => f.write_str(s),
        }
    }
}

/// Keeps the secrets out of the process environment block (re-exec with the
/// values handed over through an inherited pipe). Call first in main.
pub fn seal_process_env() {
    if let Some(raw) = std::env::var_os(SEAL_FD_ENV) {
        unsafe { std::env::remove_var(SEAL_FD_ENV) };
        if let Err(e) = restore_sealed_env(&raw.to_string_lossy()) {
            tracing::error!("[env] sealed environment handoff failed: {e}");
            std::process::exit(1);
        }
        return;
    }
    let kvs: Vec<String> = SECRET_ENV
        .iter()
        .filter_map(|k| std::env::var(k).ok().map(|v| format!("{k}={v}")))
        .collect();
    if kvs.is_empty() {
        return;
    }
    let payload = encode_sealed_env(&kvs);
    if payload.len() > SEAL_MAX_PAYLOAD {
        tracing::warn!("[env] server environment not sealed: the secrets are too large for the handoff; they remain readable from /proc/<pid>/environ");
        return;
    }
    let env: Vec<String> = std::env::vars().map(|(k, v)| format!("{k}={v}")).collect();
    match reexec_sealed(without_secret_env(&env), &payload) {
        SealError::Unsupported => tracing::warn!(
            "[env] server environment not sealed on this platform: secrets remain in the process environment"
        ),
        e => tracing::warn!(
            "[env] server environment not sealed ({e}): secrets remain readable from /proc/<pid>/environ"
        ),
    }
}

fn restore_sealed_env(raw: &str) -> Result<(), String> {
    let fd: i32 = raw
        .parse()
        .ok()
        .filter(|f| *f >= 0)
        .ok_or_else(|| format!("bad descriptor {raw:?}"))?;
    use std::io::Read;
    use std::os::fd::FromRawFd;
    // SAFETY: the descriptor was inherited for exactly this purpose.
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut data = Vec::new();
    f.read_to_end(&mut data).map_err(|e| e.to_string())?;
    drop(f);
    for kv in decode_sealed_env(&data)? {
        let (k, v) = kv.split_once('=').unwrap_or((&kv, ""));
        unsafe { std::env::set_var(k, v) };
    }
    Ok(())
}

pub fn encode_sealed_env(kvs: &[String]) -> Vec<u8> {
    let mut b = Vec::new();
    for kv in kvs {
        b.extend_from_slice(kv.as_bytes());
        b.push(0);
    }
    b
}

pub fn decode_sealed_env(mut b: &[u8]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let i = b
            .iter()
            .position(|c| *c == 0)
            .ok_or("sealed environment is not terminated")?;
        let entry = String::from_utf8_lossy(&b[..i]).into_owned();
        b = &b[i + 1..];
        match entry.split_once('=') {
            Some((name, _)) if is_secret_name(name) => out.push(entry),
            _ => return Err("unexpected entry in the sealed environment".into()),
        }
    }
    Ok(out)
}

pub fn without_secret_env(env: &[String]) -> Vec<String> {
    env.iter()
        .filter(|kv| !is_secret_name(kv.split_once('=').map(|x| x.0).unwrap_or(kv)))
        .cloned()
        .collect()
}

#[cfg(target_os = "linux")]
fn reexec_sealed(mut env: Vec<String>, payload: &[u8]) -> SealError {
    use std::ffi::CString;
    let mut fds = [0i32; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), 0) } != 0 {
        return SealError::Other(format!("pipe: {}", std::io::Error::last_os_error()));
    }
    let (rfd, wfd) = (fds[0], fds[1]);
    let mut b = payload;
    while !b.is_empty() {
        let n = unsafe { libc::write(wfd, b.as_ptr().cast(), b.len()) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            unsafe { libc::close(rfd); libc::close(wfd) };
            return SealError::Other(format!("handoff write: {e}"));
        }
        b = &b[n as usize..];
    }
    unsafe { libc::close(wfd) };
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            unsafe { libc::close(rfd) };
            return SealError::Other(format!("locate the server binary: {e}"));
        }
    };
    env.push(format!("{SEAL_FD_ENV}={rfd}"));
    let cs = |s: &str| CString::new(s.as_bytes().to_vec()).unwrap_or_default();
    let exe_c = cs(&exe.to_string_lossy());
    let args: Vec<CString> = std::env::args().map(|a| cs(&a)).collect();
    let envc: Vec<CString> = env.iter().map(|e| cs(e)).collect();
    let mut argv: Vec<*const libc::c_char> = args.iter().map(|c| c.as_ptr()).collect();
    argv.push(std::ptr::null());
    let mut envp: Vec<*const libc::c_char> = envc.iter().map(|c| c.as_ptr()).collect();
    envp.push(std::ptr::null());
    unsafe { libc::execve(exe_c.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
    let e = std::io::Error::last_os_error();
    unsafe { libc::close(rfd) };
    SealError::Other(format!("exec: {e}"))
}

#[cfg(not(target_os = "linux"))]
fn reexec_sealed(_env: Vec<String>, _payload: &[u8]) -> SealError {
    SealError::Unsupported
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_env_roundtrip_and_rejects_unknown() {
        let kvs = vec!["ARTEX_PG_DSN=postgres://x\ny".to_string(), "OPENAI_API_KEY=".to_string()];
        assert_eq!(decode_sealed_env(&encode_sealed_env(&kvs)).unwrap(), kvs);
        assert!(decode_sealed_env(b"PATH=/bin\0").is_err());
        assert!(decode_sealed_env(b"ARTEX_PG_DSN=x").is_err());
    }

    #[test]
    fn without_secret_env_drops_secrets() {
        let env = vec!["PATH=/bin".into(), "ARTEX_SECRET_KEY=k".into(), "HOME=/root".into()];
        assert_eq!(without_secret_env(&env), vec!["PATH=/bin", "HOME=/root"]);
    }
}
