use std::fs::{self, File};
use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use regex::RegexBuilder;
use serde_json::{Value, json};

use crate::core::{default_sdk_tools, ApexCoreTool, ApexToolContext, ApexToolResult};
use crate::filetools_identity::run_as_file_tool_identity;
use crate::sandbox::ApexSandboxBashTool;

pub const CONFINED_MAX_LINE_LEN: usize = 2000;
pub const CONFINED_READ_OUTPUT_BONUS: usize = 1000;
pub const CONFINED_GLOB_MAX_RESULTS: usize = 500;
pub const CONFINED_GREP_REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Canonical descriptor for the workspace-confined `Read` tool.
pub fn read_tool_spec() -> (&'static str, &'static str, Value) {
    (
        "Read",
        "Read a text file inside the task working directory with 1-indexed line numbers. Supports optional 1-indexed `offset` and `limit` (default 2000 lines) for paging large files.",
        json!({
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Path to the file to read (relative to the working directory or an absolute path inside it)."
                },
                "offset": {
                    "type": "integer",
                    "description": "Optional 1-indexed line number to start reading from."
                },
                "limit": {
                    "type": "integer",
                    "description": "Optional maximum number of lines to read (default 2000)."
                }
            },
            "required": ["file_path"]
        }),
    )
}

/// Canonical descriptor for the workspace-confined `Write` tool.
pub fn write_tool_spec() -> (&'static str, &'static str, Value) {
    (
        "Write",
        "Create or overwrite a file inside the task working directory. Creates missing parent directories inside the workspace and refuses path traversal or symlinks escaping it.",
        json!({
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Path to the file to write (relative to the working directory or an absolute path inside it)."
                },
                "content": {
                    "type": "string",
                    "description": "Full text content to write to the file."
                }
            },
            "required": ["file_path", "content"]
        }),
    )
}

/// Canonical descriptor for the workspace-confined `Edit` tool.
pub fn edit_tool_spec() -> (&'static str, &'static str, Value) {
    (
        "Edit",
        "Perform an exact string replacement inside an existing file in the task working directory. Fails if `old_string` is not found or matches more than once unless `replace_all` is true.",
        json!({
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Path to the file to edit (relative to the working directory or an absolute path inside it)."
                },
                "old_string": {
                    "type": "string",
                    "description": "Exact literal text to replace (must be non-empty)."
                },
                "new_string": {
                    "type": "string",
                    "description": "Replacement text (must differ from old_string)."
                },
                "replace_all": {
                    "type": "boolean",
                    "description": "Replace every occurrence of old_string instead of requiring a unique match (default false)."
                }
            },
            "required": ["file_path", "old_string", "new_string"]
        }),
    )
}

/// Canonical descriptor for the workspace-confined `Glob` tool.
pub fn glob_tool_spec() -> (&'static str, &'static str, Value) {
    (
        "Glob",
        "Find files inside the task working directory matching a glob pattern (e.g. `**/*.json`, `src/*.py`), ordered newest-modified first with bounded output.",
        json!({
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Glob pattern to match against workspace-relative file paths (supports `*`, `?`, `**`)."
                },
                "path": {
                    "type": "string",
                    "description": "Optional subdirectory inside the working directory to search."
                }
            },
            "required": ["pattern"]
        }),
    )
}

/// Canonical descriptor for the workspace-confined `Grep` tool.
pub fn grep_tool_spec() -> (&'static str, &'static str, Value) {
    (
        "Grep",
        "Search text files inside the task working directory using a regular expression pattern, with optional glob filtering, case-insensitive matching, and bounded output.",
        json!({
            "type": "object",
            "properties": {
                "pattern": {
                    "type": "string",
                    "description": "Regular expression pattern to search for."
                },
                "path": {
                    "type": "string",
                    "description": "Optional file or directory inside the working directory to search (defaults to workspace root)."
                },
                "glob": {
                    "type": "string",
                    "description": "Optional filename glob filter (e.g. `*.rs`, `*.txt`)."
                },
                "output_mode": {
                    "type": "string",
                    "enum": ["files_with_matches", "content", "count"],
                    "description": "Output mode: matching file paths (`files_with_matches`, default), matching lines (`content`), or match counts (`count`)."
                },
                "-i": {
                    "type": "boolean",
                    "description": "Case-insensitive search (default false)."
                },
                "-n": {
                    "type": "boolean",
                    "description": "Show 1-indexed line numbers in `content` mode (default true)."
                },
                "head_limit": {
                    "type": "integer",
                    "description": "Maximum number of output lines to return (default 250; 0 for all)."
                },
                "offset": {
                    "type": "integer",
                    "description": "Number of output entries to skip before applying head_limit (default 0)."
                }
            },
            "required": ["pattern"]
        }),
    )
}

/// Look up a canonical built-in file tool descriptor by exact tool name.
pub fn builtin_file_tool_descriptor(name: &str) -> Option<(String, String, Value)> {
    let (n, d, s) = match name {
        "Read" => read_tool_spec(),
        "Write" => write_tool_spec(),
        "Edit" => edit_tool_spec(),
        "Glob" => glob_tool_spec(),
        "Grep" => grep_tool_spec(),
        _ => return None,
    };
    Some((n.to_string(), d.to_string(), s))
}

#[derive(Debug, Clone)]
pub struct WorkRoot {
    pub root: PathBuf,
    pub dir: PathBuf,
}

impl WorkRoot {
    pub fn rel(&self, p: &str) -> anyhow::Result<String> {
        if p.contains('\0') {
            anyhow::bail!("outside the working directory");
        }
        if p.is_empty() {
            return Ok(".".to_string());
        }
        let path_obj = Path::new(p);
        let rel_path = if path_obj.is_absolute() {
            path_obj
                .strip_prefix(&self.dir)
                .or_else(|_| path_obj.strip_prefix(&self.root))
                .map_err(|_| anyhow::anyhow!("outside the working directory"))?
        } else {
            path_obj
        };
        let mut parts: Vec<String> = Vec::new();
        for comp in rel_path.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(os) => parts.push(os.to_string_lossy().to_string()),
                Component::ParentDir => {
                    if parts.pop().is_none() {
                        anyhow::bail!("outside the working directory");
                    }
                }
                Component::RootDir | Component::Prefix(_) => {
                    anyhow::bail!("outside the working directory");
                }
            }
        }
        if parts.is_empty() {
            Ok(".".to_string())
        } else {
            Ok(parts.join("/"))
        }
    }

    pub fn resolve_no_symlink(&self, rel: &str) -> anyhow::Result<PathBuf> {
        let mut cur = self.root.clone();
        if rel == "." || rel.is_empty() {
            return Ok(cur);
        }
        for part in rel.split('/') {
            if part.is_empty() || part == "." {
                continue;
            }
            if part == ".." {
                anyhow::bail!("path must not contain ..");
            }
            cur.push(part);
            if let Ok(meta) = fs::symlink_metadata(&cur) {
                if meta.file_type().is_symlink() {
                    anyhow::bail!("symlinks are not allowed");
                }
            }
        }
        if !cur.starts_with(&self.root) {
            anyhow::bail!("outside the working directory");
        }
        Ok(cur)
    }

    pub fn refuse(&self, p: &str) -> ApexToolResult {
        ApexToolResult::errorf(format!(
            "Error: {} is outside the working directory {}. File tools only reach paths inside it (a symlink that leads out of it is refused too). To read a file elsewhere that your shell may access, use Bash.",
            p,
            self.dir.display()
        ))
    }

    pub fn read_file(&self, rel: &str) -> anyhow::Result<Vec<u8>> {
        let full = self.resolve_no_symlink(rel)?;
        let meta = fs::symlink_metadata(&full)?;
        if !meta.file_type().is_file() {
            anyhow::bail!("not a regular file");
        }
        let mut f = open_options_no_follow().read(true).open(&full)?;
        check_opened(&f)?;
        let mut buf = Vec::new();
        std::io::Read::read_to_end(&mut f, &mut buf)?;
        Ok(buf)
    }

    pub fn write_file(&self, rel: &str, data: &[u8]) -> anyhow::Result<()> {
        let full = self.resolve_no_symlink(rel)?;
        if let Ok(meta) = fs::symlink_metadata(&full) {
            if !meta.file_type().is_file() {
                anyhow::bail!("not a regular file");
            }
        }
        let mut f = open_options_no_follow()
            .write(true)
            .create(true)
            .truncate(false)
            .open(&full)?;
        check_opened(&f)?;
        f.set_len(0)?;
        f.write_all(data)?;
        f.flush()?;
        Ok(())
    }
}

/// Reports whether a file has hard links besides the one being opened.
/// Matches Go's `filetools_unix.go` / `filetools_other.go`.
#[cfg(unix)]
pub fn extra_hard_links(meta: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.nlink() > 1
}

#[cfg(not(unix))]
pub fn extra_hard_links(_meta: &fs::Metadata) -> bool {
    false
}

/// Opens a file with `O_NOFOLLOW` on Unix to prevent symlink races.
pub fn open_options_no_follow() -> fs::OpenOptions {
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts
}

pub fn check_opened(f: &File) -> anyhow::Result<()> {
    let meta = f.metadata()?;
    if !meta.file_type().is_file() {
        anyhow::bail!("not a regular file");
    }
    if extra_hard_links(&meta) {
        anyhow::bail!(
            "the file has other hard links, which can lead outside the working directory"
        );
    }
    Ok(())
}

pub fn open_work_root(base: &str, dir: &str) -> anyhow::Result<WorkRoot> {
    if dir.trim().is_empty() {
        anyhow::bail!("no working directory for this run");
    }
    let abs_base = fs::canonicalize(Path::new(base))
        .map_err(|e| anyhow::anyhow!("data directory: {}", e))?;
    let abs_dir_raw = Path::new(dir);
    let abs_dir = if abs_dir_raw.is_absolute() {
        abs_dir_raw.to_path_buf()
    } else {
        std::env::current_dir()?.join(abs_dir_raw)
    };
    let canon_dir = fs::canonicalize(&abs_dir)
        .map_err(|e| anyhow::anyhow!("open the working directory: {}", e))?;
    if canon_dir == abs_base || !canon_dir.starts_with(&abs_base) {
        anyhow::bail!("the working directory is not inside the data directory");
    }
    Ok(WorkRoot {
        root: canon_dir,
        dir: abs_dir,
    })
}

/// Like [`open_work_root`], but creates `dir` (and any missing parents inside
/// `base`) if the task run directory has not been materialized on disk yet.
/// Refuses symlinks and paths that escape `base`.
pub fn open_or_create_work_root(base: &str, dir: &str) -> anyhow::Result<WorkRoot> {
    if dir.trim().is_empty() {
        anyhow::bail!("no working directory for this run");
    }
    if base.trim().is_empty() {
        anyhow::bail!("data directory is empty");
    }
    if !Path::new(base).exists() {
        fs::create_dir_all(base).map_err(|e| anyhow::anyhow!("create data directory: {}", e))?;
    }
    let abs_base = fs::canonicalize(Path::new(base))
        .map_err(|e| anyhow::anyhow!("data directory: {}", e))?;
    let raw_base = {
        let p = Path::new(base);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir()?.join(p)
        }
    };
    let abs_dir = {
        let p = Path::new(dir);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir()?.join(p)
        }
    };
    if !abs_dir.exists() {
        let rel = abs_dir
            .strip_prefix(&abs_base)
            .or_else(|_| abs_dir.strip_prefix(&raw_base))
            .map_err(|_| anyhow::anyhow!("the working directory is not inside the data directory"))?;
        let mut cur = abs_base.clone();
        let mut depth = 0usize;
        for comp in rel.components() {
            match comp {
                Component::CurDir => {}
                Component::Normal(part) => {
                    cur.push(part);
                    depth += 1;
                    if let Ok(meta) = fs::symlink_metadata(&cur) {
                        if meta.file_type().is_symlink() {
                            anyhow::bail!("symlinks are not allowed in working directory path");
                        }
                    }
                }
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    anyhow::bail!("the working directory is not inside the data directory");
                }
            }
        }
        if depth == 0 {
            anyhow::bail!("the working directory is not inside the data directory");
        }
        fs::create_dir_all(&cur)
            .map_err(|e| anyhow::anyhow!("create working directory: {}", e))?;
    }
    open_work_root(base, dir)
}

pub fn is_binary_data(data: &[u8]) -> bool {
    let limit = data.len().min(8000);
    data[..limit].contains(&0)
}

fn clip_line(line: &str) -> String {
    if line.len() > CONFINED_MAX_LINE_LEN {
        let mut cut = CONFINED_MAX_LINE_LEN;
        while cut > 0 && !line.is_char_boundary(cut) {
            cut -= 1;
        }
        format!("{}… [line truncated]", &line[..cut])
    } else {
        line.to_string()
    }
}

pub fn default_tools(base: &str) -> Vec<Arc<dyn ApexCoreTool>> {
    let sdk = default_sdk_tools();
    let mut out: Vec<Arc<dyn ApexCoreTool>> = Vec::with_capacity(sdk.len());
    for t in sdk {
        let name = t.name().to_string();
        if matches!(
            name.as_str(),
            "Read" | "Write" | "Edit" | "MultiEdit" | "LS" | "Glob" | "Grep"
        ) {
            out.push(Arc::new(ApexConfinedFileTool {
                inner: t,
                base: base.to_string(),
            }));
        } else if name == "Bash" {
            out.push(Arc::new(ApexSandboxBashTool {
                inner: t,
                run_info: None,
            }));
        } else {
            out.push(t);
        }
    }
    out
}

pub struct ApexConfinedFileTool {
    pub inner: Arc<dyn ApexCoreTool>,
    pub base: String,
}

impl ApexCoreTool for ApexConfinedFileTool {
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn description(&self) -> &str {
        self.inner.description()
    }
    fn input_schema(&self) -> Value {
        self.inner.input_schema()
    }
    fn is_read_only(&self) -> bool {
        self.inner.is_read_only()
    }
    fn is_concurrency_safe(&self) -> bool {
        self.inner.is_concurrency_safe()
    }
    fn accepts_raw_input(&self) -> bool {
        self.inner.accepts_raw_input()
    }
    fn call(
        &self,
        input: Value,
        tc: Option<&ApexToolContext>,
    ) -> anyhow::Result<ApexToolResult> {
        let dir = tc.map(|c| c.working_dir.as_str()).unwrap_or("");
        let name = self.name().to_string();
        let res = run_as_file_tool_identity(|| {
            let w = match open_work_root(&self.base, dir) {
                Ok(w) => w,
                Err(e) => {
                    return Ok(ApexToolResult::errorf(format!(
                        "Error: {} cannot run: {}",
                        name, e
                    )));
                }
            };
            match name.as_str() {
                "Read" => run_confined_read(&w, &input, tc),
                "Write" => run_confined_write(&w, &input),
                "Edit" => run_confined_edit(&w, &input),
                "MultiEdit" => run_confined_multi_edit(&w, &input),
                "LS" => run_confined_ls(&w, &input),
                "Glob" => run_confined_glob(&w, &input),
                "Grep" => run_confined_grep(&w, &input),
                _ => self.inner.call(input, tc),
            }
        })??;
        if let Some(ctx) = tc {
            if matches!(name.as_str(), "LS" | "Glob" | "Grep") && !res.is_error {
                return Ok(ApexToolResult::text(ctx.capture(res.flatten())));
            }
        }
        Ok(res)
    }
}

pub fn run_confined_read(
    w: &WorkRoot,
    input: &Value,
    tc: Option<&ApexToolContext>,
) -> anyhow::Result<ApexToolResult> {
    let file_path = input
        .get("file_path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if file_path.trim().is_empty() {
        return Ok(ApexToolResult::errorf("Error: file_path is required"));
    }
    let offset = input
        .get("offset")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0) as usize;
    let limit_in = input
        .get("limit")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0) as usize;

    let Ok(rel) = w.rel(file_path) else {
        return Ok(w.refuse(file_path));
    };
    let full = match w.resolve_no_symlink(&rel) {
        Ok(p) => p,
        Err(e) => {
            return Ok(ApexToolResult::errorf(format!(
                "Error reading {}: {}",
                file_path, e
            )));
        }
    };
    let meta = match fs::metadata(&full) {
        Ok(m) => m,
        Err(e) => {
            return Ok(ApexToolResult::errorf(format!(
                "Error reading {}: {}",
                file_path, e
            )));
        }
    };
    if meta.is_dir() {
        return Ok(ApexToolResult::errorf(format!(
            "Error: {} is a directory, not a file. Use LS or Glob to list its contents.",
            file_path
        )));
    }
    let data = match w.read_file(&rel) {
        Ok(d) => d,
        Err(e) => {
            return Ok(ApexToolResult::errorf(format!(
                "Error reading {}: {}",
                file_path, e
            )));
        }
    };
    if is_binary_data(&data) {
        return Ok(ApexToolResult::text(format!(
            "[binary file {} not shown — {} bytes]",
            file_path,
            data.len()
        )));
    }
    let text = String::from_utf8_lossy(&data);
    let lines: Vec<&str> = text.split('\n').collect();
    let start = offset.saturating_sub(1).min(lines.len());
    let limit = if limit_in == 0 { 2000 } else { limit_in };
    let end = start.saturating_add(limit).min(lines.len());
    let mut b = String::new();
    for (i, line) in lines[start..end].iter().enumerate() {
        let shown = clip_line(line);
        b.push_str(&format!("{:6}\t{}\n", start + i + 1, shown));
    }
    if b.is_empty() {
        if data.is_empty() {
            return Ok(ApexToolResult::text("(file is empty)"));
        }
        return Ok(ApexToolResult::text("(no lines in the requested range)"));
    }
    let max_out = tc.map(|c| c.max_output_or_default()).unwrap_or(30_000) + CONFINED_READ_OUTPUT_BONUS;
    if b.len() <= max_out {
        return Ok(ApexToolResult::text(b));
    }
    let mut cut = max_out;
    while cut > 0 && !b.is_char_boundary(cut) {
        cut -= 1;
    }
    let head = match b[..cut].rfind('\n') {
        Some(pos) => &b[..=pos],
        None => &b[..cut],
    };
    let next = start + head.matches('\n').count() + 1;
    Ok(ApexToolResult::text(format!(
        "{}\n... [Read truncated to fit the output limit. Continue reading the file with Read offset={} (and an optional limit), or narrow with Grep/`sed -n`.] ...",
        head, next
    )))
}

pub fn run_confined_write(w: &WorkRoot, input: &Value) -> anyhow::Result<ApexToolResult> {
    let file_path = input
        .get("file_path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if file_path.trim().is_empty() {
        return Ok(ApexToolResult::errorf("Error: file_path is required"));
    }
    let content = input.get("content").and_then(|v| v.as_str()).unwrap_or("");
    let Ok(rel) = w.rel(file_path) else {
        return Ok(w.refuse(file_path));
    };
    if rel == "." {
        return Ok(ApexToolResult::errorf(format!(
            "Error: {} is a directory, not a file.",
            file_path
        )));
    }
    let full = match w.resolve_no_symlink(&rel) {
        Ok(p) => p,
        Err(e) => {
            return Ok(ApexToolResult::errorf(format!(
                "Error writing {}: {}",
                file_path, e
            )));
        }
    };
    let existed = if let Ok(meta) = fs::symlink_metadata(&full) {
        if meta.file_type().is_symlink() {
            return Ok(w.refuse(file_path));
        }
        if meta.is_dir() {
            return Ok(ApexToolResult::errorf(format!(
                "Error: {} is an existing directory, not a file.",
                file_path
            )));
        }
        true
    } else {
        false
    };
    if let Some(parent) = full.parent() {
        if !parent.starts_with(&w.root) {
            return Ok(w.refuse(file_path));
        }
        if let Err(e) = fs::create_dir_all(parent) {
            return Ok(ApexToolResult::errorf(format!(
                "Error creating directory: {}",
                e
            )));
        }
    }
    if let Err(e) = w.resolve_no_symlink(&rel) {
        return Ok(ApexToolResult::errorf(format!(
            "Error writing {}: {}",
            file_path, e
        )));
    }
    if let Err(e) = w.write_file(&rel, content.as_bytes()) {
        return Ok(ApexToolResult::errorf(format!(
            "Error writing {}: {}",
            file_path, e
        )));
    }
    let verb = if existed { "Overwrote" } else { "Created" };
    Ok(ApexToolResult::text(format!(
        "{} {} ({} bytes)",
        verb,
        file_path,
        content.len()
    )))
}

pub fn run_confined_edit(w: &WorkRoot, input: &Value) -> anyhow::Result<ApexToolResult> {
    let file_path = input
        .get("file_path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if file_path.trim().is_empty() {
        return Ok(ApexToolResult::errorf("Error: file_path is required"));
    }
    let old_str = input
        .get("old_string")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let new_str = input
        .get("new_string")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let replace_all = input
        .get("replace_all")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if old_str.is_empty() {
        return Ok(ApexToolResult::errorf(
            "Error: old_string must not be empty",
        ));
    }
    if old_str == new_str {
        return Ok(ApexToolResult::errorf(
            "Error: old_string and new_string are identical",
        ));
    }
    let Ok(rel) = w.rel(file_path) else {
        return Ok(w.refuse(file_path));
    };
    let data = match w.read_file(&rel) {
        Ok(d) => d,
        Err(e) => {
            return Ok(ApexToolResult::errorf(format!(
                "Error reading {}: {}",
                file_path, e
            )));
        }
    };
    let content = String::from_utf8_lossy(&data).to_string();
    let count = content.matches(old_str).count();
    if count == 0 {
        return Ok(ApexToolResult::errorf(format!(
            "Error: old_string not found in {}",
            file_path
        )));
    }
    if count > 1 && !replace_all {
        return Ok(ApexToolResult::errorf(format!(
            "Error: old_string is not unique in {} ({} matches); add context or set replace_all",
            file_path, count
        )));
    }
    let updated = if replace_all {
        content.replace(old_str, new_str)
    } else {
        content.replacen(old_str, new_str, 1)
    };
    if let Err(e) = w.write_file(&rel, updated.as_bytes()) {
        return Ok(ApexToolResult::errorf(format!(
            "Error writing {}: {}",
            file_path, e
        )));
    }
    Ok(ApexToolResult::text(format!(
        "Edited {} ({} replacement(s))",
        file_path, count
    )))
}

pub fn run_confined_multi_edit(w: &WorkRoot, input: &Value) -> anyhow::Result<ApexToolResult> {
    let file_path = input
        .get("file_path")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if file_path.trim().is_empty() {
        return Ok(ApexToolResult::errorf("Error: file_path is required"));
    }
    let Some(edits) = input.get("edits").and_then(|v| v.as_array()) else {
        return Ok(ApexToolResult::errorf("Error: no edits provided"));
    };
    if edits.is_empty() {
        return Ok(ApexToolResult::errorf("Error: no edits provided"));
    }
    let Ok(rel) = w.rel(file_path) else {
        return Ok(w.refuse(file_path));
    };
    let data = match w.read_file(&rel) {
        Ok(d) => d,
        Err(e) => {
            return Ok(ApexToolResult::errorf(format!(
                "Error reading {}: {}",
                file_path, e
            )));
        }
    };
    let mut content = String::from_utf8_lossy(&data).to_string();
    let mut total = 0usize;
    for (i, e) in edits.iter().enumerate() {
        let old_str = e.get("old_string").and_then(|v| v.as_str()).unwrap_or("");
        let new_str = e.get("new_string").and_then(|v| v.as_str()).unwrap_or("");
        let replace_all = e
            .get("replace_all")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if old_str.is_empty() {
            return Ok(ApexToolResult::errorf(format!(
                "Error in edit {}: old_string must not be empty",
                i + 1
            )));
        }
        if old_str == new_str {
            return Ok(ApexToolResult::errorf(format!(
                "Error in edit {}: old_string and new_string are identical",
                i + 1
            )));
        }
        let count = content.matches(old_str).count();
        if count == 0 {
            return Ok(ApexToolResult::errorf(format!(
                "Error in edit {}: old_string not found",
                i + 1
            )));
        }
        if count > 1 && !replace_all {
            return Ok(ApexToolResult::errorf(format!(
                "Error in edit {}: old_string is not unique ({} matches); add context or set replace_all",
                i + 1,
                count
            )));
        }
        content = if replace_all {
            content.replace(old_str, new_str)
        } else {
            content.replacen(old_str, new_str, 1)
        };
        total += count;
    }
    if let Err(e) = w.write_file(&rel, content.as_bytes()) {
        return Ok(ApexToolResult::errorf(format!(
            "Error writing {}: {}",
            file_path, e
        )));
    }
    Ok(ApexToolResult::text(format!(
        "Applied {} edits to {} ({} replacement(s))",
        edits.len(),
        file_path,
        total
    )))
}

pub fn run_confined_ls(w: &WorkRoot, input: &Value) -> anyhow::Result<ApexToolResult> {
    let p = input.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let Ok(rel) = w.rel(p) else {
        return Ok(w.refuse(p));
    };
    let full = match w.resolve_no_symlink(&rel) {
        Ok(path) => path,
        Err(e) => return Ok(ApexToolResult::errorf(format!("Error listing {}: {}", p, e))),
    };
    let meta = match fs::metadata(&full) {
        Ok(m) => m,
        Err(e) => return Ok(ApexToolResult::errorf(format!("Error listing {}: {}", p, e))),
    };
    if !meta.is_dir() {
        return Ok(ApexToolResult::errorf(format!(
            "Error listing {}: not a directory",
            p
        )));
    }
    let mut entries: Vec<(bool, String, u64)> = Vec::new();
    for entry in fs::read_dir(&full)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().to_string();
        let em = fs::symlink_metadata(entry.path())?;
        entries.push((em.is_dir(), name, em.len()));
    }
    if entries.is_empty() {
        return Ok(ApexToolResult::text("(empty directory)"));
    }
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut b = String::new();
    for (is_dir, name, size) in entries {
        if is_dir {
            b.push_str(&format!("{}/\n", name));
        } else {
            b.push_str(&format!("{}\t{} bytes\n", name, size));
        }
    }
    Ok(ApexToolResult::text(b))
}

pub fn glob_match(pattern: &str, p: &str) -> bool {
    let pat = pattern.replace('\\', "/");
    let path_norm = p.replace('\\', "/");
    if !pat.contains('/') {
        let base = path_norm.rsplit('/').next().unwrap_or(&path_norm);
        if wildcard_match(&pat, base) {
            return true;
        }
    }
    let p_segs: Vec<&str> = pat.split('/').collect();
    let n_segs: Vec<&str> = path_norm.split('/').collect();
    glob_segs(&p_segs, &n_segs)
}

fn glob_segs(pat: &[&str], name: &[&str]) -> bool {
    if pat.is_empty() {
        return name.is_empty();
    }
    if pat[0] == "**" {
        for i in 0..=name.len() {
            if glob_segs(&pat[1..], &name[i..]) {
                return true;
            }
        }
        return false;
    }
    if name.is_empty() {
        return false;
    }
    if !wildcard_match(pat[0], name[0]) {
        return false;
    }
    glob_segs(&pat[1..], &name[1..])
}

pub fn wildcard_match(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let mut dp = vec![vec![false; t.len() + 1]; p.len() + 1];
    dp[0][0] = true;
    for i in 1..=p.len() {
        if p[i - 1] == '*' {
            dp[i][0] = dp[i - 1][0];
        }
    }
    for i in 1..=p.len() {
        for j in 1..=t.len() {
            if p[i - 1] == '*' {
                dp[i][j] = dp[i - 1][j] || dp[i][j - 1];
            } else if p[i - 1] == '?' || p[i - 1] == t[j - 1] {
                dp[i][j] = dp[i - 1][j - 1];
            }
        }
    }
    dp[p.len()][t.len()]
}

pub fn run_confined_glob(w: &WorkRoot, input: &Value) -> anyhow::Result<ApexToolResult> {
    let pattern = input.get("pattern").and_then(|v| v.as_str()).unwrap_or("");
    if pattern.trim().is_empty() {
        return Ok(ApexToolResult::errorf("Error: pattern is required"));
    }
    let p = input.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let Ok(rel) = w.rel(p) else {
        return Ok(w.refuse(p));
    };
    let start = match w.resolve_no_symlink(&rel) {
        Ok(s) => s,
        Err(e) => return Ok(ApexToolResult::errorf(format!("Error globbing {}: {}", p, e))),
    };
    if !start.exists() {
        return Ok(ApexToolResult::errorf(format!(
            "Error: path {} does not exist",
            p
        )));
    }
    let mut matches: Vec<(String, u128)> = Vec::new();
    walk_dir_files(&start, &start, &mut |full, rel_p| {
        if glob_match(pattern, &rel_p) {
            let mod_ns = fs::symlink_metadata(full)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let display_rel = if rel == "." {
                rel_p
            } else {
                format!("{}/{}", rel, rel_p)
            };
            matches.push((w.dir.join(&display_rel).to_string_lossy().to_string(), mod_ns));
        }
    });
    if matches.is_empty() {
        return Ok(ApexToolResult::text("No files found"));
    }
    matches.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    let total = matches.len();
    let capped = total > CONFINED_GLOB_MAX_RESULTS;
    let shown = if capped {
        &matches[..CONFINED_GLOB_MAX_RESULTS]
    } else {
        &matches[..]
    };
    let mut out = String::new();
    for (m, _) in shown {
        out.push_str(m);
        out.push('\n');
    }
    if capped {
        out.push_str(&format!(
            "... [showing {} of {} matches; narrow pattern or path] ...\n",
            CONFINED_GLOB_MAX_RESULTS, total
        ));
    }
    Ok(ApexToolResult::text(out))
}

fn walk_dir_files<F: FnMut(&Path, String)>(root: &Path, cur: &Path, cb: &mut F) {
    let Ok(entries) = fs::read_dir(cur) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if matches!(name.as_str(), ".git" | "node_modules" | "vendor") {
                continue;
            }
            walk_dir_files(root, &p, cb);
        } else if meta.is_file() {
            let rel = p
                .strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .replace('\\', "/");
            cb(&p, rel);
        }
    }
}

pub fn run_confined_grep(w: &WorkRoot, input: &Value) -> anyhow::Result<ApexToolResult> {
    let pattern = input.get("pattern").and_then(|v| v.as_str()).unwrap_or("");
    if pattern.is_empty() {
        return Ok(ApexToolResult::errorf("Error: pattern is required"));
    }
    let p = input.get("path").and_then(|v| v.as_str()).unwrap_or("");
    let glob_pat = input.get("glob").and_then(|v| v.as_str()).unwrap_or("");
    let mode = input
        .get("output_mode")
        .and_then(|v| v.as_str())
        .unwrap_or("files_with_matches");
    let ignore_case = input.get("-i").and_then(|v| v.as_bool()).unwrap_or(false);
    let show_lines = input.get("-n").and_then(|v| v.as_bool()).unwrap_or(true);
    let head_limit = input
        .get("head_limit")
        .and_then(|v| v.as_i64())
        .unwrap_or(250)
        .max(0) as usize;
    let offset = input
        .get("offset")
        .and_then(|v| v.as_i64())
        .unwrap_or(0)
        .max(0) as usize;

    let Ok(rel) = w.rel(p) else {
        return Ok(w.refuse(p));
    };
    let start = match w.resolve_no_symlink(&rel) {
        Ok(s) => s,
        Err(e) => return Ok(ApexToolResult::errorf(format!("Error: {}", e))),
    };
    let meta = match fs::metadata(&start) {
        Ok(m) => m,
        Err(e) => return Ok(ApexToolResult::errorf(format!("Error: {}", e))),
    };

    let re = match RegexBuilder::new(pattern)
        .case_insensitive(ignore_case)
        .size_limit(CONFINED_GREP_REGEX_SIZE_LIMIT)
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            return Ok(ApexToolResult::errorf(format!(
                "Error: invalid regex pattern {:?}: {}",
                pattern, e
            )));
        }
    };

    let mut files: Vec<(PathBuf, String)> = Vec::new();
    if meta.is_dir() {
        walk_dir_files(&start, &start, &mut |full, rel_p| {
            let name = rel_p.rsplit('/').next().unwrap_or(&rel_p);
            if !glob_pat.is_empty() && !glob_match(glob_pat, &rel_p) && !wildcard_match(glob_pat, name)
            {
                return;
            }
            let shown = if rel == "." {
                rel_p
            } else {
                format!("{}/{}", rel, rel_p)
            };
            files.push((full.to_path_buf(), shown));
        });
    } else {
        let shown = if rel == "." {
            start
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default()
        } else {
            rel.clone()
        };
        files.push((start, shown));
    }
    files.sort_by(|a, b| a.1.cmp(&b.1));

    let mut lines_out = Vec::new();
    for (full, shown) in files {
        let Ok(data) = fs::read(&full) else {
            continue;
        };
        if is_binary_data(&data) {
            continue;
        }
        let text = String::from_utf8_lossy(&data);
        let mut count = 0usize;
        for (idx, line) in text.lines().enumerate() {
            if re.is_match(line) {
                count += 1;
                if mode == "content" {
                    let clipped = clip_line(line);
                    if show_lines {
                        lines_out.push(format!("{}:{}:{}", shown, idx + 1, clipped));
                    } else {
                        lines_out.push(format!("{}:{}", shown, clipped));
                    }
                }
            }
        }
        if count > 0 {
            if mode == "count" {
                lines_out.push(format!("{}: {}", shown, count));
            } else if mode != "content" {
                lines_out.push(shown);
            }
        }
    }

    if lines_out.is_empty() {
        return Ok(ApexToolResult::text("No matches found"));
    }

    let sliced = if offset >= lines_out.len() {
        &[][..]
    } else {
        &lines_out[offset..]
    };
    let (kept, more) = if head_limit > 0 && sliced.len() > head_limit {
        (&sliced[..head_limit], sliced.len() - head_limit)
    } else {
        (sliced, 0)
    };
    let mut out = kept.join("\n");
    if !kept.is_empty() {
        out.push('\n');
    }
    if more > 0 {
        out.push_str(&format!(
            "... [{} more result(s) — page with offset={}, or head_limit=0 for all] ...\n",
            more,
            offset + kept.len()
        ));
    }
    Ok(ApexToolResult::text(out))
}
