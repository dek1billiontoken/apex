//! CA key permission hardening (port of Go `traffic/cakey_unix.go`).
//!
//! Go uses `os.Root`; here every directory component is `lstat`-checked as a
//! real directory (never a symlink) and the file is opened with `O_NOFOLLOW`,
//! compared by (dev, inode) before and after the open, and never chmodded in
//! place: a file not at `perm` is replaced by a fresh copy renamed over it.



use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

pub use crate::ca::CA_KEY_NAME;

fn err(msg: String) -> io::Error {
    io::Error::other(msg)
}

fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// Refuses anything but a regular file with a single link.
pub fn single_link_regular(name: &str, md: &fs::Metadata) -> io::Result<()> {
    if !md.file_type().is_file() {
        return Err(err(format!("{name} is not a regular file")));
    }
    if md.nlink() != 1 {
        return Err(err(format!(
            "{name} has {} links: a hard link shares its mode with another file",
            md.nlink()
        )));
    }
    Ok(())
}

/// Checks `root/name` is a real directory, not a symlink.
pub fn open_real_dir(root: &Path, name: &str) -> io::Result<std::path::PathBuf> {
    let p = root.join(name);
    let md = fs::symlink_metadata(&p)?;
    if !md.file_type().is_dir() {
        return Err(err(format!("{name} is not a directory")));
    }
    Ok(p)
}

/// Sets `root/dirs.../mitmproxy-ca.pem` to 0600 with the checks above.
pub fn restrict_ca_key(root: &Path, dirs: &[&str]) -> io::Result<()> {
    let mut r = root.to_path_buf();
    let mut shown = std::path::PathBuf::new();
    for d in dirs {
        shown.push(d);
        r = open_real_dir(&r, d).map_err(|e| {
            if e.kind() == io::ErrorKind::NotFound { e } else { err(format!("{}: {e}", shown.display())) }
        })?;
    }
    restrict_file_shown(&r, CA_KEY_NAME, &shown.join(CA_KEY_NAME).display().to_string(), 0o600)
}

/// Sets `root/name` to `perm` with the same checks as `restrict_ca_key`.
pub fn restrict_file(root: &Path, name: &str, perm: u32) -> io::Result<()> {
    restrict_file_shown(root, name, name, perm)
}

fn restrict_file_shown(r: &Path, file: &str, shown: &str, perm: u32) -> io::Result<()> {
    let path = r.join(file);
    let want = fs::symlink_metadata(&path)?;
    single_link_regular(shown, &want)?;
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(&path)?;
    let fi = f.metadata()?;
    if !same_file(&want, &fi) {
        return Err(err(format!("{shown} changed while it was opened")));
    }
    single_link_regular(shown, &fi)?;
    let after = fs::symlink_metadata(&path)?;
    if !same_file(&fi, &after) {
        return Err(err(format!("{shown} changed while it was opened")));
    }
    single_link_regular(shown, &after)?;
    if fi.permissions().mode() & 0o777 == perm {
        return Ok(());
    }
    replace_file(r, file, f, &fi, perm)
}

fn replace_file(r: &Path, file: &str, mut f: File, fi: &fs::Metadata, perm: u32) -> io::Result<()> {
    let tmp = r.join(format!(".{file}.{}.tmp", uuid::Uuid::new_v4().simple()));
    let res = (|| {
        let mut nf = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(perm)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        std::os::unix::fs::fchown(&nf, Some(fi.uid()), Some(fi.gid()))?;
        nf.set_permissions(fs::Permissions::from_mode(perm))?;
        io::copy(&mut f, &mut nf)?;
        nf.flush()?;
        nf.sync_all()?;
        drop(nf);
        fs::rename(&tmp, r.join(file))
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restricts_key_by_replacing() {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir(d.path().join("_ca")).unwrap();
        let k = d.path().join("_ca").join(CA_KEY_NAME);
        fs::write(&k, b"key").unwrap();
        fs::set_permissions(&k, fs::Permissions::from_mode(0o644)).unwrap();
        let ino = fs::metadata(&k).unwrap().ino();
        restrict_ca_key(d.path(), &["_ca"]).unwrap();
        let md = fs::metadata(&k).unwrap();
        assert_eq!(md.permissions().mode() & 0o777, 0o600);
        assert_ne!(md.ino(), ino, "never chmodded in place");
        assert_eq!(fs::read(&k).unwrap(), b"key");
    }

    #[test]
    fn refuses_hard_link_and_symlink() {
        let d = tempfile::tempdir().unwrap();
        let k = d.path().join(CA_KEY_NAME);
        fs::write(&k, b"key").unwrap();
        fs::hard_link(&k, d.path().join("other")).unwrap();
        assert!(restrict_ca_key(d.path(), &[]).is_err());
        fs::create_dir(d.path().join("real")).unwrap();
        std::os::unix::fs::symlink(d.path().join("real"), d.path().join("_ca")).unwrap();
        assert!(restrict_ca_key(d.path(), &["_ca"]).is_err());
    }

    #[test]
    fn missing_is_not_found() {
        let d = tempfile::tempdir().unwrap();
        let e = restrict_ca_key(d.path(), &["_ca"]).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::NotFound);
    }
}
