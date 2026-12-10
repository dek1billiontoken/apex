use std::env;
use tracing::warn;

use crate::env_scrub::{is_secret_name, without_secret_env, SECRET_ENV};

/// Inherited descriptor name that carries the sealed values across re-exec.
pub const SEAL_FD_ENV: &str = "ARTEX_SEALED_FD";

/// Keeps the handoff well inside a pipe buffer (64 KiB on Linux) so the write
/// before exec never blocks.
pub const SEAL_MAX_PAYLOAD: usize = 16 << 10;

pub const ERR_SEAL_UNSUPPORTED: &str =
    "replacing the process environment is not supported on this platform";

/// Keeps startup secrets out of `/proc/<pid>/environ` on Linux by re-executing
/// the server once with secrets stripped from the kernel environment block and
/// passed over an inherited pipe.
pub fn seal_process_env() {
    if let Ok(raw) = env::var(SEAL_FD_ENV) {
        // SAFETY: Called during single-threaded startup before spawning tasks.
        unsafe {
            env::remove_var(SEAL_FD_ENV);
        }
        if let Err(err) = restore_sealed_env(&raw) {
            eprintln!("[env] sealed environment handoff failed: {err}");
            std::process::exit(1);
        }
        return;
    }

    let mut kvs = Vec::new();
    for &k in SECRET_ENV {
        if let Ok(v) = env::var(k) {
            kvs.push(format!("{k}={v}"));
        }
    }
    if kvs.is_empty() {
        return;
    }

    let payload = encode_sealed_env(&kvs);
    if payload.len() > SEAL_MAX_PAYLOAD {
        warn!("[env] server environment not sealed: the secrets are too large for the handoff; they remain readable from /proc/<pid>/environ");
        return;
    }

    let current_env: Vec<String> = env::vars().map(|(k, v)| format!("{k}={v}")).collect();
    let clean_env = without_secret_env(&current_env);
    match reexec_sealed(&clean_env, &payload) {
        Ok(()) => {}
        Err(err) if err == ERR_SEAL_UNSUPPORTED => {
            warn!("[env] server environment not sealed on this platform: secrets remain in the process environment");
        }
        Err(err) => {
            warn!("[env] server environment not sealed ({err}): secrets remain readable from /proc/<pid>/environ");
        }
    }
}

/// Reads the handoff from the descriptor named by `raw` and restores the
/// values into the process environment.
#[cfg(unix)]
pub fn restore_sealed_env(raw: &str) -> Result<(), String> {
    use std::io::Read;
    use std::os::unix::io::FromRawFd;

    let fd: i32 = raw
        .parse()
        .map_err(|_| format!("bad descriptor {raw:?}"))?;
    if fd < 0 {
        return Err(format!("bad descriptor {raw:?}"));
    }
    // SAFETY: `fd` was inherited from the pre-exec parent via `SEAL_FD_ENV`.
    let mut f = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut data = Vec::new();
    f.read_to_end(&mut data).map_err(|e| e.to_string())?;
    drop(f);

    let kvs = decode_sealed_env(&data)?;
    for kv in kvs {
        if let Some((k, v)) = kv.split_once('=') {
            // SAFETY: Called during single-threaded startup before spawning tasks.
            unsafe {
                env::set_var(k, v);
            }
        }
    }
    Ok(())
}

#[cfg(not(unix))]
pub fn restore_sealed_env(_raw: &str) -> Result<(), String> {
    Err(ERR_SEAL_UNSUPPORTED.to_string())
}

/// Writes `NAME=VALUE` entries, each terminated by a NUL byte.
pub fn encode_sealed_env(kvs: &[String]) -> Vec<u8> {
    let mut b = Vec::new();
    for kv in kvs {
        b.extend_from_slice(kv.as_bytes());
        b.push(0);
    }
    b
}

/// Parses `encode_sealed_env`'s output. Only names in `SECRET_ENV` are accepted.
pub fn decode_sealed_env(mut b: &[u8]) -> Result<Vec<String>, String> {
    let mut kvs = Vec::new();
    while !b.is_empty() {
        let Some(idx) = b.iter().position(|&c| c == 0) else {
            return Err("sealed environment is not terminated".to_string());
        };
        let entry = std::str::from_utf8(&b[..idx])
            .map_err(|_| "sealed environment is not valid utf-8".to_string())?
            .to_string();
        b = &b[idx + 1..];
        let Some((name, _)) = entry.split_once('=') else {
            return Err("unexpected entry in the sealed environment".to_string());
        };
        if !is_secret_name(name) {
            return Err("unexpected entry in the sealed environment".to_string());
        }
        kvs.push(entry);
    }
    Ok(kvs)
}

#[cfg(target_os = "linux")]
fn reexec_sealed(env: &[String], payload: &[u8]) -> Result<(), String> {
    use std::ffi::CString;
    use std::os::unix::io::IntoRawFd;

    let (rfd_owned, wfd_owned) = nix::unistd::pipe().map_err(|e| format!("pipe: {e}"))?;
    let rfd = rfd_owned.into_raw_fd();
    let wfd = wfd_owned.into_raw_fd();

    if let Err(err) = write_fully(wfd, payload) {
        let _ = nix::unistd::close(rfd);
        let _ = nix::unistd::close(wfd);
        return Err(format!("handoff write: {err}"));
    }
    let _ = nix::unistd::close(wfd);

    let exe = env::current_exe().map_err(|e| {
        let _ = nix::unistd::close(rfd);
        format!("locate the server binary: {e}")
    })?;
    let exe_c = CString::new(exe.as_os_str().as_encoded_bytes()).map_err(|e| {
        let _ = nix::unistd::close(rfd);
        format!("executable path contains NUL: {e}")
    })?;

    let mut args_c = Vec::new();
    for arg in env::args_os() {
        args_c.push(CString::new(arg.as_encoded_bytes()).map_err(|e| {
            let _ = nix::unistd::close(rfd);
            format!("arg contains NUL: {e}")
        })?);
    }
    if args_c.is_empty() {
        args_c.push(exe_c.clone());
    }

    let mut env_c = Vec::with_capacity(env.len() + 1);
    for kv in env {
        if let Ok(c) = CString::new(kv.as_str()) {
            env_c.push(c);
        }
    }
    let fd_kv = CString::new(format!("{SEAL_FD_ENV}={rfd}")).unwrap();
    env_c.push(fd_kv);

    let err = nix::unistd::execve(&exe_c, &args_c, &env_c).unwrap_err();
    let _ = nix::unistd::close(rfd);
    Err(format!("exec: {err}"))
}

#[cfg(target_os = "linux")]
fn write_fully(fd: std::os::unix::io::RawFd, mut b: &[u8]) -> Result<(), String> {
    use std::os::unix::io::BorrowedFd;
    // SAFETY: `fd` is an open pipe write-end owned by the caller.
    let borrowed = unsafe { BorrowedFd::borrow_raw(fd) };
    while !b.is_empty() {
        let n = nix::unistd::write(borrowed, b).map_err(|e| e.to_string())?;
        b = &b[n..];
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn reexec_sealed(_env: &[String], _payload: &[u8]) -> Result<(), String> {
    Err(ERR_SEAL_UNSUPPORTED.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_and_decode_sealed_env_roundtrip() {
        let kvs = vec![
            "ARTEX_PG_DSN=postgres://u:p@host/db".to_string(),
            "OPENAI_API_KEY=sk-123".to_string(),
        ];
        let encoded = encode_sealed_env(&kvs);
        let decoded = decode_sealed_env(&encoded).unwrap();
        assert_eq!(decoded, kvs);
    }

    #[test]
    fn decode_sealed_env_rejects_unterminated_and_non_secret_names() {
        assert!(decode_sealed_env(b"ARTEX_PG_DSN=foo").is_err());
        assert!(decode_sealed_env(b"NOT_A_SECRET=foo\0").is_err());
        assert!(decode_sealed_env(b"NO_EQUALS\0").is_err());
    }
}
