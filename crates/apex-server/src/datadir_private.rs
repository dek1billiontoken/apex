use std::path::Path;

/// Data subdirectories only the server process reads: Norma's transcripts and
/// the noa compression archives.
pub const PRIVATE_DATA_DIRS: &[&str] = &["transcripts", "noa"];

/// Stops Norma's Grep from installing ripgrep (`npm install -g @vscode/ripgrep`)
/// by setting `NORMA_RIPGREP_NO_INSTALL=1`.
pub fn disable_norma_ripgrep_install() {
    // SAFETY: Called during server initialization.
    unsafe {
        std::env::set_var("NORMA_RIPGREP_NO_INSTALL", "1");
    }
}

/// Keeps `<data_dir>/transcripts` and `<data_dir>/noa` owner-only.
///
/// On Unix, each directory keeps at most `0o700` and each regular single-link
/// file keeps at most `0o600`; narrower modes are preserved. Missing top
/// directories are created `0o700`. Every operation runs through directory-fd
/// relative `openat`/`fstatat`/`fchmod` with `O_NOFOLLOW` so symlinks and hard
/// links are refused and outside files are never modified.
#[cfg(unix)]
pub fn lock_down_private_data_dirs(data_dir: &Path) -> Result<(), String> {
    use nix::fcntl::{openat, AtFlags, OFlag};
    use nix::sys::stat::{fchmod, fstat, fstatat, mkdirat, FileStat, Mode, SFlag};
    use nix::unistd::Uid;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let s = data_dir.to_string_lossy();
    if s.trim().is_empty() {
        return Ok(());
    }
    std::fs::create_dir_all(data_dir)
        .map_err(|e| format!("create data dir {}: {e}", data_dir.display()))?;

    let root_raw = nix::fcntl::open(
        data_dir,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW,
        Mode::empty(),
    )
    .map_err(|e| format!("open data dir {}: {e}", data_dir.display()))?;
    // SAFETY: `root_raw` is a newly opened file descriptor.
    let root_fd = unsafe { OwnedFd::from_raw_fd(root_raw) };

    let euid = Uid::effective().as_raw();
    let mut errs: Vec<String> = Vec::new();

    for &name in PRIVATE_DATA_DIRS {
        let shown = data_dir.join(name);
        match mkdirat(Some(root_fd.as_raw_fd()), name, Mode::from_bits_truncate(0o700)) {
            Ok(()) => {}
            Err(nix::errno::Errno::EEXIST) => {}
            Err(e) => {
                errs.push(format!("create {}: {e}", shown.display()));
                continue;
            }
        }
        let dir_fd = match open_real_dir(&root_fd, name) {
            Ok(fd) => fd,
            Err(e) => {
                errs.push(format!("open {}: {e}", shown.display()));
                continue;
            }
        };
        if let Err(e) = lock_down_private_tree(dir_fd, &shown, euid) {
            errs.push(e);
        }
    }

    if errs.is_empty() {
        return Ok(());
    }
    return Err(errs.join("\n"));

    fn open_real_dir(parent: &OwnedFd, name: &str) -> Result<OwnedFd, String> {
        let st = fstatat(Some(parent.as_raw_fd()), name, AtFlags::AT_SYMLINK_NOFOLLOW)
            .map_err(|e| format!("{name}: {e}"))?;
        let ftype = SFlag::from_bits_truncate(st.st_mode);
        if ftype.contains(SFlag::S_IFLNK) || !ftype.contains(SFlag::S_IFDIR) {
            return Err(format!("{name} is not a directory"));
        }
        let raw = openat(
            Some(parent.as_raw_fd()),
            name,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW,
            Mode::empty(),
        )
        .map_err(|e| format!("{name}: {e}"))?;
        // SAFETY: `raw` is a newly opened file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let opened_st = fstat(fd.as_raw_fd()).map_err(|e| format!("stat {name}: {e}"))?;
        if opened_st.st_dev != st.st_dev || opened_st.st_ino != st.st_ino {
            return Err(format!("{name} changed while it was opened"));
        }
        Ok(fd)
    }

    fn narrow_mode(fd: &OwnedFd, allowed: u32) -> Result<(), nix::Error> {
        let st = fstat(fd.as_raw_fd())?;
        let perm = st.st_mode & 0o777;
        if (perm & allowed) == perm {
            return Ok(());
        }
        let narrowed = perm & allowed;
        fchmod(fd.as_raw_fd(), Mode::from_bits_truncate(narrowed))
    }

    fn private_single_link_file(shown: &Path, st: &FileStat) -> Result<(), String> {
        let ftype = SFlag::from_bits_truncate(st.st_mode);
        if !ftype.contains(SFlag::S_IFREG) || ftype.contains(SFlag::S_IFLNK) {
            return Err(format!(
                "{} is not a regular file or a directory: left as it is",
                shown.display()
            ));
        }
        if st.st_nlink != 1 {
            return Err(format!(
                "{} is hard-linked: it shares its mode with another file, left as it is",
                shown.display()
            ));
        }
        Ok(())
    }

    fn lock_down_private_file(
        dir_fd: &OwnedFd,
        name: &str,
        shown: &Path,
        want: &FileStat,
    ) -> Result<(), String> {
        private_single_link_file(shown, want)?;
        let raw = openat(
            Some(dir_fd.as_raw_fd()),
            name,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_NOCTTY,
            Mode::empty(),
        )
        .map_err(|e| format!("open {}: {e}", shown.display()))?;
        // SAFETY: `raw` is a newly opened file descriptor.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let st = fstat(fd.as_raw_fd()).map_err(|e| format!("stat {}: {e}", shown.display()))?;
        if st.st_dev != want.st_dev || st.st_ino != want.st_ino {
            return Err(format!(
                "{} changed while it was opened: left as it is",
                shown.display()
            ));
        }
        private_single_link_file(shown, &st)?;
        narrow_mode(&fd, 0o600).map_err(|e| format!("chmod {}: {e}", shown.display()))?;
        Ok(())
    }

    fn lock_down_private_tree(
        dir_fd: OwnedFd,
        shown: &Path,
        euid: u32,
    ) -> Result<(), String> {
        let st = fstat(dir_fd.as_raw_fd()).map_err(|e| format!("stat {}: {e}", shown.display()))?;
        if st.st_uid != euid {
            return Err(format!(
                "{} is not owned by the server's uid {euid}: left as it is",
                shown.display()
            ));
        }
        let mut errs: Vec<String> = Vec::new();
        if let Err(e) = narrow_mode(&dir_fd, 0o700) {
            errs.push(format!("chmod {}: {e}", shown.display()));
        }

        let rd = match std::fs::read_dir(shown) {
            Ok(r) => r,
            Err(e) => {
                errs.push(format!("read {}: {e}", shown.display()));
                return Err(errs.join("\n"));
            }
        };

        for entry_res in rd {
            let entry = match entry_res {
                Ok(e) => e,
                Err(e) => {
                    errs.push(format!("read {}: {e}", shown.display()));
                    continue;
                }
            };
            let name_os = entry.file_name();
            let Some(name) = name_os.to_str() else {
                continue;
            };
            let p = shown.join(name);
            let st = match fstatat(
                Some(dir_fd.as_raw_fd()),
                name,
                AtFlags::AT_SYMLINK_NOFOLLOW,
            ) {
                Ok(s) => s,
                Err(nix::errno::Errno::ENOENT) => continue,
                Err(e) => {
                    errs.push(format!("lstat {}: {e}", p.display()));
                    continue;
                }
            };
            let ftype = SFlag::from_bits_truncate(st.st_mode);
            if ftype.contains(SFlag::S_IFLNK) {
                errs.push(format!(
                    "{} is not a regular file or a directory (symlink): left as it is",
                    p.display()
                ));
            } else if ftype.contains(SFlag::S_IFDIR) {
                let sub_raw = match openat(
                    Some(dir_fd.as_raw_fd()),
                    name,
                    OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW,
                    Mode::empty(),
                ) {
                    Ok(fd) => fd,
                    Err(e) => {
                        errs.push(format!("open {}: {e}", p.display()));
                        continue;
                    }
                };
                // SAFETY: `sub_raw` is a newly opened file descriptor.
                let sub_fd = unsafe { OwnedFd::from_raw_fd(sub_raw) };
                if let Err(e) = lock_down_private_tree(sub_fd, &p, euid) {
                    errs.push(e);
                }
            } else if ftype.contains(SFlag::S_IFREG) {
                if let Err(e) = lock_down_private_file(&dir_fd, name, &p, &st) {
                    errs.push(e);
                }
            } else {
                errs.push(format!(
                    "{} is not a regular file or a directory: left as it is",
                    p.display()
                ));
            }
        }

        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("\n"))
        }
    }
}

#[cfg(not(unix))]
pub fn lock_down_private_data_dirs(data_dir: &Path) -> Result<(), String> {
    if data_dir.as_os_str().is_empty() {
        return Ok(());
    }
    for &name in PRIVATE_DATA_DIRS {
        std::fs::create_dir_all(data_dir.join(name))
            .map_err(|e| format!("create {}: {e}", data_dir.join(name).display()))?;
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use tempfile::TempDir;

    fn mk_mode_dir(p: &Path, mode: u32) {
        fs::create_dir_all(p).unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn write_mode(p: &Path, mode: u32) {
        fs::write(p, b"data").unwrap();
        fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mode_of(p: &Path) -> u32 {
        fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn narrows_tree_and_preserves_narrower_modes() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path();
        let tr = dir.join("transcripts");
        mk_mode_dir(&tr.join("exp1-main"), 0o755);
        mk_mode_dir(&tr, 0o755);
        write_mode(&tr.join("exp1-worker.jsonl"), 0o644);
        write_mode(&tr.join("exp1-main/part.jsonl"), 0o664);
        write_mode(&tr.join("script.sh"), 0o755);
        write_mode(&tr.join("read-only.jsonl"), 0o400);
        mk_mode_dir(&tr.join("narrow"), 0o500);

        lock_down_private_data_dirs(dir).unwrap();

        assert_eq!(mode_of(&tr), 0o700);
        assert_eq!(mode_of(&tr.join("exp1-main")), 0o700);
        assert_eq!(mode_of(&tr.join("exp1-worker.jsonl")), 0o600);
        assert_eq!(mode_of(&tr.join("exp1-main/part.jsonl")), 0o600);
        assert_eq!(mode_of(&tr.join("script.sh")), 0o600);
        assert_eq!(mode_of(&tr.join("read-only.jsonl")), 0o400);
        assert_eq!(mode_of(&tr.join("narrow")), 0o500);
        assert_eq!(mode_of(&dir.join("noa")), 0o700);

        // Idempotent on second run.
        lock_down_private_data_dirs(dir).unwrap();
    }

    #[test]
    fn refuses_symlinks_and_hardlinks_without_touching_outside_targets() {
        let tmp = TempDir::new().unwrap();
        let dir = tmp.path().join("data");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&dir).unwrap();
        let out_dir = outside.join("dir");
        mk_mode_dir(&out_dir, 0o755);
        write_mode(&out_dir.join("secret.jsonl"), 0o644);
        let out_file = outside.join("file.jsonl");
        write_mode(&out_file, 0o644);
        let out_linked = outside.join("linked.jsonl");
        write_mode(&out_linked, 0o644);

        // transcripts is a symlink to an outside directory.
        symlink(&out_dir, dir.join("transcripts")).unwrap();

        // noa is real; inside it a symlinked file, symlinked dir, hard-linked file, and own file.
        let noa = dir.join("noa");
        mk_mode_dir(&noa, 0o755);
        symlink(&out_file, noa.join("link.jsonl")).unwrap();
        symlink(&out_dir, noa.join("linkdir")).unwrap();
        fs::hard_link(&out_linked, noa.join("hard.jsonl")).unwrap();
        write_mode(&noa.join("own.jsonl"), 0o644);

        let err = lock_down_private_data_dirs(&dir).unwrap_err();
        assert!(err.contains("transcripts is not a directory"), "{err}");
        assert!(
            err.contains("link.jsonl is not a regular file or a directory"),
            "{err}"
        );
        assert!(
            err.contains("linkdir is not a regular file or a directory"),
            "{err}"
        );
        assert!(err.contains("hard.jsonl is hard-linked"), "{err}");

        // Outside targets untouched.
        assert_eq!(mode_of(&out_dir), 0o755);
        assert_eq!(mode_of(&out_dir.join("secret.jsonl")), 0o644);
        assert_eq!(mode_of(&out_file), 0o644);
        assert_eq!(mode_of(&out_linked), 0o644);

        // Valid tree entries still narrowed.
        assert_eq!(mode_of(&noa), 0o700);
        assert_eq!(mode_of(&noa.join("own.jsonl")), 0o600);
        assert!(fs::symlink_metadata(dir.join("transcripts"))
            .unwrap()
            .file_type()
            .is_symlink());
    }
}
