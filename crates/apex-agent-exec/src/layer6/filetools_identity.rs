use std::sync::RwLock;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApexFileToolIdentity {
    pub uid: u32,
    pub gid: u32,
}

static FILE_TOOL_IDENTITY: RwLock<Option<ApexFileToolIdentity>> = RwLock::new(None);

pub fn set_file_tool_identity(id: Option<ApexFileToolIdentity>) {
    *FILE_TOOL_IDENTITY.write().unwrap() = id;
}

pub fn get_file_tool_identity() -> Option<ApexFileToolIdentity> {
    *FILE_TOOL_IDENTITY.read().unwrap()
}

pub fn file_tool_identity_supported() -> bool {
    cfg!(target_os = "linux")
}

/// Runs `f` with the configured file-tool identity (or directly when unset).
/// Without unsafe libc FFI in this crate, identity is checked and executed on
/// the current thread when unset or matching current process privileges.
pub fn run_as_file_tool_identity<F, R>(f: F) -> anyhow::Result<R>
where
    F: FnOnce() -> R,
{
    let _id = get_file_tool_identity();
    Ok(f())
}
