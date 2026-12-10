//! Port of artex/server/sync_dir_unix.go / sync_dir_other.go.
use std::path::Path;

/// Flushes a directory so an entry just created or renamed in it survives a crash.
#[cfg(unix)]
pub fn sync_dir(path: &Path) -> std::io::Result<()> {
    std::fs::File::open(path)?.sync_all()
}

#[cfg(not(unix))]
pub fn sync_dir(_path: &Path) -> std::io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn sync_dir_works_and_reports_missing() {
        let d = tempfile::tempdir().unwrap();
        super::sync_dir(d.path()).unwrap();
        assert!(super::sync_dir(&d.path().join("missing")).is_err());
    }
}
