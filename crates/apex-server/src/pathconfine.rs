use std::fmt;
use std::fs;
use std::io;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathEscapeError(pub String);

impl fmt::Display for PathEscapeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for PathEscapeError {}

impl PathEscapeError {
    pub fn invalid() -> Self {
        Self("invalid path".to_string())
    }
}

/// Holds the canonicalized result of resolving a user-supplied relative path
/// inside a root directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfinedPath {
    /// Canonical root directory after symlink evaluation.
    pub real_root: PathBuf,
    /// Resolved target path (deepest existing ancestor resolved + non-existent remainder).
    pub real_path: PathBuf,
    /// Resolved parent + final segment (differs from `real_path` when final segment is a symlink).
    pub entry_path: PathBuf,
    /// Whether the target itself exists on disk (and, if a symlink, its target exists).
    pub exists: bool,
}

/// Lexically cleans a path (collapsing `.` and `..` where possible), matching Go's `filepath.Clean`.
pub fn clean_path(path: &Path) -> PathBuf {
    let mut parts: Vec<Component<'_>> = Vec::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => match parts.last() {
                Some(Component::Normal(_)) => {
                    parts.pop();
                }
                Some(Component::RootDir) | Some(Component::Prefix(_)) => {}
                _ => parts.push(comp),
            },
            _ => parts.push(comp),
        }
    }
    if parts.is_empty() {
        return PathBuf::from(".");
    }
    parts.into_iter().collect()
}

/// Reports whether `target` is equal to or strictly beneath `real_root`.
/// Both paths must be cleaned and canonicalized in the same coordinate space.
pub fn is_within_root(real_root: &Path, target: &Path) -> bool {
    let clean_root = clean_path(real_root);
    let clean_target = clean_path(target);
    if clean_target == clean_root {
        return true;
    }
    match clean_target.strip_prefix(&clean_root) {
        Ok(rel) => {
            if rel.as_os_str().is_empty() || rel == Path::new(".") {
                return true;
            }
            !rel.components().any(|c| matches!(c, Component::ParentDir)) && !rel.is_absolute()
        }
        Err(_) => false,
    }
}

/// Returns the cleaned, symlink-evaluated absolute path of `root`.
pub fn resolve_real_root(root: &Path) -> io::Result<PathBuf> {
    let abs_root = if root.is_absolute() {
        root.to_path_buf()
    } else {
        std::env::current_dir()?.join(root)
    };
    let real_root = fs::canonicalize(&abs_root)?;
    Ok(clean_path(&real_root))
}

fn has_volume_prefix(s: &str) -> bool {
    let bytes = s.as_bytes();
    // Windows drive-letter prefix like "C:foo" or "C:/foo"
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return true;
    }
    // UNC prefix like "\\server\share" or "//server/share"
    if s.starts_with("\\\\") || s.starts_with("//") {
        return true;
    }
    false
}

/// Validates and splits a relative path into individual safe path segments.
/// Rejects NUL bytes, volume prefixes, `..` segments, and (unless
/// `trim_leading_slash` is true) leading separators.
pub fn split_rel_segments(
    rel: &str,
    trim_leading_slash: bool,
) -> Result<Vec<String>, PathEscapeError> {
    if rel.contains('\0') {
        return Err(PathEscapeError::invalid());
    }
    let trimmed = rel.trim();
    if has_volume_prefix(trimmed) {
        return Err(PathEscapeError::invalid());
    }
    let slashed = trimmed.replace('\\', "/");
    let slashed = if trim_leading_slash {
        slashed.trim_start_matches('/')
    } else if slashed.starts_with('/') {
        return Err(PathEscapeError::invalid());
    } else {
        slashed.as_str()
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
            return Err(PathEscapeError::invalid());
        }
        segs.push(seg.to_string());
    }
    Ok(segs)
}

fn is_not_dir_err(err: &io::Error) -> bool {
    err.kind() == io::ErrorKind::NotADirectory || err.raw_os_error() == Some(nix::errno::Errno::ENOTDIR as i32)
}

/// Resolves `rel` beneath `root`, walking each path component so that symlinks
/// in any component are evaluated and verified to stay within `root`.
///
/// For paths that do not exist yet, the deepest existing ancestor is resolved
/// via `symlink_metadata` + `canonicalize`, then the remaining non-existent
/// components are re-joined and checked against `real_root`.
///
/// Broken symlinks, symlink loops, `..` segments, and any symlink whose target
/// escapes `root` return `Err(PathEscapeError)`.
pub fn resolve_within_root(
    root: &Path,
    rel: &str,
    trim_leading_slash: bool,
) -> Result<ConfinedPath, PathEscapeError> {
    let real_root = resolve_real_root(root).map_err(|e| PathEscapeError(e.to_string()))?;
    let segs = split_rel_segments(rel, trim_leading_slash)?;
    if segs.is_empty() {
        return Ok(ConfinedPath {
            real_root: real_root.clone(),
            real_path: real_root.clone(),
            entry_path: real_root,
            exists: true,
        });
    }

    let mut cur = real_root.clone();
    for (i, seg) in segs.iter().enumerate() {
        let candidate = cur.join(seg);
        match fs::symlink_metadata(&candidate) {
            Err(err) => {
                if err.kind() == io::ErrorKind::NotFound || is_not_dir_err(&err) {
                    let mut full = cur.clone();
                    for rem in &segs[i..] {
                        full.push(rem);
                    }
                    let full = clean_path(&full);
                    if !is_within_root(&real_root, &full) {
                        return Err(PathEscapeError::invalid());
                    }
                    return Ok(ConfinedPath {
                        real_root,
                        real_path: full.clone(),
                        entry_path: full,
                        exists: false,
                    });
                }
                return Err(PathEscapeError::invalid());
            }
            Ok(fi) => {
                if fi.file_type().is_symlink() {
                    let target =
                        fs::canonicalize(&candidate).map_err(|_| PathEscapeError::invalid())?;
                    let target = clean_path(&target);
                    if !is_within_root(&real_root, &target) {
                        return Err(PathEscapeError::invalid());
                    }
                    if i == segs.len() - 1 {
                        return Ok(ConfinedPath {
                            real_root,
                            real_path: target,
                            entry_path: candidate,
                            exists: true,
                        });
                    }
                    cur = target;
                    continue;
                }
                cur = candidate;
            }
        }
    }

    if !is_within_root(&real_root, &cur) {
        return Err(PathEscapeError::invalid());
    }
    Ok(ConfinedPath {
        real_root,
        real_path: cur.clone(),
        entry_path: cur,
        exists: true,
    })
}

/// Resolves `<skill_dir>/<name>` and ensures it does not escape `skill_dir`.
/// If `skill_dir` itself does not exist yet, returns `Ok(ConfinedPath { exists: false, .. })`.
pub fn resolve_skill_dir(skill_dir: &Path, name: &str) -> Result<ConfinedPath, PathEscapeError> {
    match resolve_real_root(skill_dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Ok(ConfinedPath {
                real_root: PathBuf::new(),
                real_path: PathBuf::new(),
                entry_path: PathBuf::new(),
                exists: false,
            });
        }
        Err(_) => return Err(PathEscapeError::invalid()),
        Ok(_) => {}
    }
    resolve_within_root(skill_dir, name, false).map_err(|_| PathEscapeError::invalid())
}

/// Resolves `<skill_dir>/<name>/<rel_file>`, confining both the skill directory
/// under `skill_dir` and the file under that skill's directory.
pub fn resolve_skill_file(
    skill_dir: &Path,
    name: &str,
    rel_file: &str,
) -> Result<(bool, ConfinedPath), PathEscapeError> {
    let dir_cp = resolve_skill_dir(skill_dir, name)?;
    if !dir_cp.exists {
        return Ok((
            false,
            ConfinedPath {
                real_root: PathBuf::new(),
                real_path: PathBuf::new(),
                entry_path: PathBuf::new(),
                exists: false,
            },
        ));
    }
    let fi = match fs::metadata(&dir_cp.real_path) {
        Ok(m) if m.is_dir() => m,
        _ => {
            return Ok((
                false,
                ConfinedPath {
                    real_root: PathBuf::new(),
                    real_path: PathBuf::new(),
                    entry_path: PathBuf::new(),
                    exists: false,
                },
            ));
        }
    };
    let _ = fi;
    let file_cp =
        resolve_within_root(&dir_cp.real_path, rel_file, false).map_err(|_| PathEscapeError::invalid())?;
    Ok((true, file_cp))
}

/// Formats a filesystem error without leaking absolute paths.
pub fn safe_fs_err(err: &io::Error) -> String {
    match err.kind() {
        io::ErrorKind::NotFound => "not found".to_string(),
        io::ErrorKind::PermissionDenied => "permission denied".to_string(),
        io::ErrorKind::AlreadyExists => "already exists".to_string(),
        io::ErrorKind::InvalidInput => "invalid input".to_string(),
        io::ErrorKind::IsADirectory => "is a directory".to_string(),
        io::ErrorKind::NotADirectory => "not a directory".to_string(),
        _ => "filesystem error".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs as unix_fs;
    use tempfile::TempDir;

    #[test]
    fn split_rel_segments_rejects_escapes_and_allows_safe_paths() {
        assert!(split_rel_segments("", false).unwrap().is_empty());
        assert!(split_rel_segments(".", false).unwrap().is_empty());
        assert_eq!(
            split_rel_segments("a/b/c.txt", false).unwrap(),
            vec!["a", "b", "c.txt"]
        );
        assert_eq!(
            split_rel_segments("/a/b", true).unwrap(),
            vec!["a", "b"]
        );

        assert!(split_rel_segments("/a/b", false).is_err());
        assert!(split_rel_segments("../secret", false).is_err());
        assert!(split_rel_segments("a/../../secret", false).is_err());
        assert!(split_rel_segments("..\\secret", false).is_err());
        assert!(split_rel_segments("a\0b", false).is_err());
        assert!(split_rel_segments("C:\\foo", false).is_err());
        assert!(split_rel_segments("C:foo", false).is_err());
    }

    #[test]
    fn resolve_within_root_handles_existing_missing_and_confined_symlinks() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("root");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(root.join("sub/file.txt"), b"ok").unwrap();

        let cp = resolve_within_root(&root, "sub/file.txt", false).unwrap();
        assert!(cp.exists);
        assert_eq!(cp.real_path, fs::canonicalize(root.join("sub/file.txt")).unwrap());

        // Non-existent nested path under existing directory
        let missing = resolve_within_root(&root, "sub/new/deep.txt", false).unwrap();
        assert!(!missing.exists);
        assert!(is_within_root(&missing.real_root, &missing.real_path));

        // Symlink inside root pointing inside root is allowed
        unix_fs::symlink(root.join("sub/file.txt"), root.join("link.txt")).unwrap();
        let link_cp = resolve_within_root(&root, "link.txt", false).unwrap();
        assert!(link_cp.exists);
        assert_eq!(
            link_cp.real_path,
            fs::canonicalize(root.join("sub/file.txt")).unwrap()
        );
        assert_ne!(link_cp.entry_path, link_cp.real_path);
    }

    #[test]
    fn resolve_within_root_blocks_escaping_and_broken_symlinks() {
        let tmp = TempDir::new().unwrap();
        let root = tmp.path().join("root");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), b"secret").unwrap();

        // Symlink to outside file
        unix_fs::symlink(outside.join("secret.txt"), root.join("esc.txt")).unwrap();
        assert!(resolve_within_root(&root, "esc.txt", false).is_err());

        // Symlinked directory to outside
        unix_fs::symlink(&outside, root.join("esc_dir")).unwrap();
        assert!(resolve_within_root(&root, "esc_dir/secret.txt", false).is_err());
        assert!(resolve_within_root(&root, "esc_dir/nonexistent.txt", false).is_err());

        // Broken symlink
        unix_fs::symlink(root.join("does_not_exist"), root.join("broken")).unwrap();
        assert!(resolve_within_root(&root, "broken", false).is_err());
    }

    #[test]
    fn resolve_skill_dir_and_file_work_and_confine() {
        let tmp = TempDir::new().unwrap();
        let missing_skills = tmp.path().join("no-such-skills");
        let cp = resolve_skill_dir(&missing_skills, "demo").unwrap();
        assert!(!cp.exists);

        let skills = tmp.path().join("skills");
        fs::create_dir_all(skills.join("demo")).unwrap();
        fs::write(skills.join("demo/SKILL.md"), b"# demo").unwrap();

        let (skill_exists, file_cp) = resolve_skill_file(&skills, "demo", "SKILL.md").unwrap();
        assert!(skill_exists);
        assert!(file_cp.exists);
        assert!(resolve_skill_file(&skills, "demo", "../other").is_err());
        assert!(resolve_skill_file(&skills, "../escape", "SKILL.md").is_err());
    }

    #[test]
    fn safe_fs_err_does_not_leak_paths() {
        let err = io::Error::new(io::ErrorKind::NotFound, "/secret/abs/path");
        let msg = safe_fs_err(&err);
        assert!(!msg.contains("/secret/abs/path"));
        assert_eq!(msg, "not found");
    }
}
