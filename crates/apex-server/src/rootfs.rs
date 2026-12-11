//! A directory handle whose operations are confined to its own subtree, the
//! counterpart of Go's `os.Root` for the chat upload and ask_operator code.
//!
//! Every path is relative to the root and walked one component at a time with
//! `openat(O_NOFOLLOW)`, so a symlink in any component (including a swapped
//! directory) is refused instead of followed, and `..` or an absolute path is
//! rejected outright. This is stricter than `os.Root`, which follows links that
//! stay inside the root; both callers refuse such links anyway.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path};

use nix::fcntl::{AtFlags, OFlag, openat};
use nix::sys::stat::{FileStat, Mode, SFlag, fstat, fstatat, mkdirat};
use nix::unistd::{UnlinkatFlags, unlinkat};

fn errno_err(e: nix::errno::Errno) -> io::Error {
    io::Error::from_raw_os_error(e as i32)
}

/// Result of [`Root::lstat`]: the fields the callers look at.
#[derive(Debug, Clone, Copy)]
pub struct RootStat {
    pub mode: u32,
    pub size: i64,
    pub dev: u64,
    pub ino: u64,
}

impl RootStat {
    fn from_stat(st: &FileStat) -> Self {
        Self {
            mode: st.st_mode as u32,
            size: st.st_size as i64,
            dev: st.st_dev as u64,
            ino: st.st_ino as u64,
        }
    }

    fn kind(&self) -> SFlag {
        SFlag::from_bits_truncate(self.mode as _) & SFlag::S_IFMT
    }

    pub fn is_dir(&self) -> bool {
        self.kind() == SFlag::S_IFDIR
    }

    pub fn is_symlink(&self) -> bool {
        self.kind() == SFlag::S_IFLNK
    }

    pub fn is_regular(&self) -> bool {
        self.kind() == SFlag::S_IFREG
    }
}

pub struct Root {
    fd: OwnedFd,
}

impl Root {
    /// Opens `dir` as a root. The path itself may traverse symlinks (the data
    /// directory is the operator's choice); everything below it may not.
    pub fn open(dir: &Path) -> io::Result<Root> {
        let raw = nix::fcntl::open(
            dir,
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(errno_err)?;
        // SAFETY: `raw` is a freshly opened descriptor that nothing else owns.
        Ok(Root {
            fd: unsafe { OwnedFd::from_raw_fd(raw) },
        })
    }

    fn components<'a>(rel: &'a Path) -> io::Result<Vec<&'a OsStr>> {
        let mut out = Vec::new();
        for c in rel.components() {
            match c {
                Component::Normal(s) => out.push(s),
                Component::CurDir => {}
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "path escapes from the parent",
                    ));
                }
            }
        }
        Ok(out)
    }

    fn open_dir_at(parent: i32, name: &OsStr) -> io::Result<OwnedFd> {
        let raw = openat(
            Some(parent),
            name.as_bytes(),
            OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(errno_err)?;
        // SAFETY: `raw` is a freshly opened descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(raw) })
    }

    /// Walks every component but the last. Returns the directory that holds the
    /// last component (`None` when `rel` has no components) and its name.
    fn parent_of<'a>(&self, rel: &'a Path) -> io::Result<(Option<OwnedFd>, Option<&'a OsStr>)> {
        let comps = Self::components(rel)?;
        let Some((last, dirs)) = comps.split_last() else {
            return Ok((None, None));
        };
        let mut cur: Option<OwnedFd> = None;
        for d in dirs {
            let base = cur.as_ref().map_or(self.fd.as_raw_fd(), |f| f.as_raw_fd());
            cur = Some(Self::open_dir_at(base, d)?);
        }
        Ok((cur, Some(last)))
    }

    fn with_parent<T>(
        &self,
        rel: &Path,
        f: impl FnOnce(i32, Option<&OsStr>) -> io::Result<T>,
    ) -> io::Result<T> {
        let (parent, name) = self.parent_of(rel)?;
        let base = parent
            .as_ref()
            .map_or(self.fd.as_raw_fd(), |p| p.as_raw_fd());
        f(base, name)
    }

    /// `lstat` of `rel`; an empty or `.` path stats the root itself.
    pub fn lstat(&self, rel: &Path) -> io::Result<RootStat> {
        self.with_parent(rel, |base, name| match name {
            None => fstat(base)
                .map(|s| RootStat::from_stat(&s))
                .map_err(errno_err),
            Some(n) => fstatat(Some(base), n.as_bytes(), AtFlags::AT_SYMLINK_NOFOLLOW)
                .map(|s| RootStat::from_stat(&s))
                .map_err(errno_err),
        })
    }

    pub fn mkdir(&self, rel: &Path, mode: u32) -> io::Result<()> {
        self.with_parent(rel, |base, name| match name {
            None => Err(io::Error::from_raw_os_error(
                nix::errno::Errno::EEXIST as i32,
            )),
            Some(n) => mkdirat(
                Some(base),
                n.as_bytes(),
                Mode::from_bits_truncate(mode as _),
            )
            .map_err(errno_err),
        })
    }

    /// Opens a subdirectory as a new root; no component may be a symlink.
    pub fn open_root(&self, rel: &Path) -> io::Result<Root> {
        self.with_parent(rel, |base, name| match name {
            None => Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path")),
            Some(n) => Ok(Root {
                fd: Self::open_dir_at(base, n)?,
            }),
        })
    }

    fn open_file(&self, rel: &Path, flags: OFlag, mode: u32) -> io::Result<File> {
        self.with_parent(rel, |base, name| {
            let n =
                name.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty path"))?;
            let raw = openat(
                Some(base),
                n.as_bytes(),
                flags | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
                Mode::from_bits_truncate(mode as _),
            )
            .map_err(errno_err)?;
            // SAFETY: `raw` is a freshly opened descriptor that nothing else owns.
            Ok(File::from(unsafe { OwnedFd::from_raw_fd(raw) }))
        })
    }

    /// Creates a new file for writing; fails if the name exists (even as a
    /// dangling symlink).
    pub fn create_new(&self, rel: &Path, mode: u32) -> io::Result<File> {
        self.open_file(rel, OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL, mode)
    }

    pub fn open_read(&self, rel: &Path) -> io::Result<File> {
        self.open_file(rel, OFlag::O_RDONLY, 0)
    }

    pub fn remove(&self, rel: &Path) -> io::Result<()> {
        self.with_parent(rel, |base, name| {
            let n =
                name.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty path"))?;
            unlinkat(Some(base), n.as_bytes(), UnlinkatFlags::NoRemoveDir).map_err(errno_err)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn confines_paths_and_refuses_symlinks() {
        let outside = tempfile::tempdir().unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret"), "x").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("link")).unwrap();
        std::os::unix::fs::symlink("nonexistent", dir.path().join("dangling")).unwrap();
        let root = Root::open(dir.path()).unwrap();

        assert!(root.lstat(Path::new("../x")).is_err());
        assert!(root.lstat(Path::new("/etc/passwd")).is_err());
        assert!(root.lstat(Path::new("link")).unwrap().is_symlink());
        assert!(root.lstat(Path::new("link/secret")).is_err());
        assert!(root.open_read(Path::new("link/secret")).is_err());
        assert!(root.create_new(Path::new("link/new"), 0o644).is_err());
        assert!(root.create_new(Path::new("dangling"), 0o644).is_err());
        assert!(root.lstat(Path::new(".")).unwrap().is_dir());
        assert!(!outside.path().join("new").exists());

        root.mkdir(Path::new("sub"), 0o755).unwrap();
        let e = root.mkdir(Path::new("sub"), 0o755).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        let mut f = root.create_new(Path::new("sub/a.txt"), 0o644).unwrap();
        f.write_all(b"hi").unwrap();
        drop(f);
        let mut s = String::new();
        root.open_read(Path::new("./sub/a.txt"))
            .unwrap()
            .read_to_string(&mut s)
            .unwrap();
        assert_eq!(s, "hi");
        assert!(root.lstat(Path::new("sub/a.txt")).unwrap().is_regular());
        let sub = root.open_root(Path::new("sub")).unwrap();
        assert_eq!(sub.lstat(Path::new("a.txt")).unwrap().size, 2);
        sub.remove(Path::new("a.txt")).unwrap();
        assert_eq!(
            sub.lstat(Path::new("a.txt")).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(root.open_root(Path::new("link")).is_err());
    }
}
