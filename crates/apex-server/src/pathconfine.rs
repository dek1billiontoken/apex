//! Port of artex/server/pathconfine.go (loadSkillsConfined lives with the skills
//! handlers owned by another module; this file provides the confinement primitives).
use std::io;
use std::path::{Component, Path, PathBuf};

#[derive(Debug)]
pub enum ConfineError {
    /// errPathEscape ("invalid path").
    Escape,
    /// The root itself could not be resolved.
    Io(io::Error),
}

impl std::fmt::Display for ConfineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfineError::Escape => f.write_str("invalid path"),
            ConfineError::Io(e) => write!(f, "{e}"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct ConfinedPath {
    pub real_root: PathBuf,
    pub real_path: PathBuf,
    pub entry_path: PathBuf,
    pub exists: bool,
}

/// Lexical clean (Go filepath.Clean semantics for absolute paths).
fn clean(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in p.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() {
                    out.push("..");
                }
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

pub fn is_within_root(real_root: &Path, target: &Path) -> bool {
    let r = clean(real_root);
    let t = clean(target);
    t == r || t.starts_with(&r)
}

pub fn resolve_real_root(root: &Path) -> io::Result<PathBuf> {
    let abs = std::path::absolute(root)?;
    Ok(clean(&std::fs::canonicalize(abs)?))
}

pub fn split_rel_segments(rel: &str, trim_leading_slash: bool) -> Result<Vec<String>, ConfineError> {
    if rel.contains('\0') {
        return Err(ConfineError::Escape);
    }
    let rel = rel.trim();
    // Windows drive-letter prefix.
    #[cfg(windows)]
    {
        let b = rel.as_bytes();
        if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
            return Err(ConfineError::Escape);
        }
    }
    let slashed = rel.replace('\\', "/");
    let slashed: &str = if trim_leading_slash {
        slashed.trim_start_matches('/')
    } else if slashed.starts_with('/') {
        return Err(ConfineError::Escape);
    } else {
        &slashed
    };
    if slashed.is_empty() || slashed == "." {
        return Ok(Vec::new());
    }
    let mut segs = Vec::new();
    for seg in slashed.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return Err(ConfineError::Escape);
        }
        segs.push(seg.to_string());
    }
    Ok(segs)
}

fn is_not_found_or_notdir(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ENOTDIR)
}

/// Resolves rel beneath root, evaluating symlinks per component and verifying
/// every resolution stays within root.
pub fn resolve_within_root(root: &Path, rel: &str, trim_leading_slash: bool) -> Result<ConfinedPath, ConfineError> {
    let real_root = resolve_real_root(root).map_err(ConfineError::Io)?;
    let segs = split_rel_segments(rel, trim_leading_slash)?;
    if segs.is_empty() {
        return Ok(ConfinedPath { real_root: real_root.clone(), real_path: real_root.clone(), entry_path: real_root, exists: true });
    }
    let mut cur = real_root.clone();
    for (i, seg) in segs.iter().enumerate() {
        let candidate = cur.join(seg);
        let md = match std::fs::symlink_metadata(&candidate) {
            Ok(m) => m,
            Err(e) if is_not_found_or_notdir(&e) => {
                let mut full = cur.clone();
                for s in &segs[i..] {
                    full.push(s);
                }
                let full = clean(&full);
                if !is_within_root(&real_root, &full) {
                    return Err(ConfineError::Escape);
                }
                return Ok(ConfinedPath { real_root, real_path: full.clone(), entry_path: full, exists: false });
            }
            Err(_) => return Err(ConfineError::Escape),
        };
        if md.file_type().is_symlink() {
            let target = std::fs::canonicalize(&candidate).map_err(|_| ConfineError::Escape)?;
            let target = clean(&target);
            if !is_within_root(&real_root, &target) {
                return Err(ConfineError::Escape);
            }
            if i == segs.len() - 1 {
                return Ok(ConfinedPath { real_root, real_path: target, entry_path: candidate, exists: true });
            }
            cur = target;
            continue;
        }
        cur = candidate;
    }
    if !is_within_root(&real_root, &cur) {
        return Err(ConfineError::Escape);
    }
    Ok(ConfinedPath { real_root, real_path: cur.clone(), entry_path: cur, exists: true })
}

/// Resolves <skillDir>/<name>; a missing skillDir yields exists=false (404, not 400).
pub fn resolve_skill_dir(skill_dir: &Path, name: &str) -> Result<ConfinedPath, ConfineError> {
    match resolve_within_root(skill_dir, name, false) {
        Ok(cp) => Ok(cp),
        Err(ConfineError::Io(e)) if e.kind() == io::ErrorKind::NotFound => Ok(ConfinedPath::default()),
        Err(_) => Err(ConfineError::Escape),
    }
}

/// Resolves <skillDir>/<name>/<relFile>; returns (skill_exists, path).
pub fn resolve_skill_file(skill_dir: &Path, name: &str, rel_file: &str) -> Result<(bool, ConfinedPath), ConfineError> {
    let dir = resolve_skill_dir(skill_dir, name)?;
    if !dir.exists {
        return Ok((false, ConfinedPath::default()));
    }
    match std::fs::metadata(&dir.real_path) {
        Ok(m) if m.is_dir() => {}
        _ => return Ok((false, ConfinedPath::default())),
    }
    match resolve_within_root(&dir.real_path, rel_file, false) {
        Ok(cp) => Ok((true, cp)),
        Err(_) => Err(ConfineError::Escape),
    }
}

/// Formats a filesystem error without leaking absolute paths.
pub fn safe_fs_err(err: &io::Error) -> String {
    if let Some(code) = err.raw_os_error() {
        return io::Error::from_raw_os_error(code).to_string();
    }
    "filesystem error".to_string()
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn split_rejects_escapes() {
        assert!(split_rel_segments("../x", false).is_err());
        assert!(split_rel_segments("a/..\\..\\b", false).is_err());
        assert!(split_rel_segments("/abs", false).is_err());
        assert_eq!(split_rel_segments("/abs", true).unwrap(), vec!["abs"]);
        assert!(split_rel_segments("a\0b", false).is_err());
        assert_eq!(split_rel_segments(" ./a//b/. ", false).unwrap(), vec!["a", "b"]);
        assert!(split_rel_segments(".", false).unwrap().is_empty());
    }

    #[test]
    fn resolve_within_root_symlinks() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("root");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/f.txt"), "x").unwrap();
        let outside = d.path().join("outside");
        std::fs::create_dir(&outside).unwrap();
        symlink(&outside, root.join("esc")).unwrap();
        symlink(root.join("sub"), root.join("in")).unwrap();
        symlink(root.join("nope"), root.join("broken")).unwrap();

        let cp = resolve_within_root(&root, "sub/f.txt", false).unwrap();
        assert!(cp.exists);
        let cp = resolve_within_root(&root, "in/f.txt", false).unwrap();
        assert!(cp.real_path.ends_with("sub/f.txt"));
        let cp = resolve_within_root(&root, "new/dir/file", false).unwrap();
        assert!(!cp.exists);
        assert!(matches!(resolve_within_root(&root, "esc/x", false), Err(ConfineError::Escape)));
        assert!(matches!(resolve_within_root(&root, "esc", false), Err(ConfineError::Escape)));
        assert!(matches!(resolve_within_root(&root, "broken", false), Err(ConfineError::Escape)));
        let cp = resolve_within_root(&root, "in", false).unwrap();
        assert!(cp.entry_path.ends_with("in") && cp.real_path.ends_with("sub"));
    }

    #[test]
    fn skill_dir_missing_is_not_exists() {
        let d = tempfile::tempdir().unwrap();
        let cp = resolve_skill_dir(&d.path().join("nope"), "x").unwrap();
        assert!(!cp.exists);
        let (ok, _) = resolve_skill_file(d.path(), "x", "a").unwrap();
        assert!(!ok);
        std::fs::create_dir(d.path().join("x")).unwrap();
        assert!(resolve_skill_file(d.path(), "x", "../y").is_err());
        assert!(resolve_skill_file(d.path(), "x", "SKILL.md").unwrap().0);
    }
}
