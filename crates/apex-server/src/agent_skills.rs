//! Live runtime Skills loader, path-confined reference reader, prompt catalog
//! formatter, and `CoreTool` implementations (`Skill` and `list_skills`).
//!
//! Matches ARTEX's skill conventions (`crates/apex-agent/src/deferred.rs`,
//! `toolrag.rs`, and `crates/apex-db/src/skill_usage.rs`):
//! * `Skill` loads a skill's `SKILL.md` instructions (or a bundled reference
//!   file via `file`) on demand, optionally invokes an unlock hook, and
//!   records usage to `skill_usage` when a DB is attached.
//! * `list_skills` returns the structured catalog of skills visible to the
//!   agent, with optional keyword filtering.
//! * `format_skills_catalog` and `format_skill_index_block` format the
//!   available skills catalog for system prompts.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use apex_agent::deferred::skill_index_block;
use apex_db::DB;
use apex_db::skill_usage::SkillUsage;
use apex_support::harness::CoreTool;
use apex_support::llm::Context;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tracing::warn;

use crate::tool_registry::{RunScope, ToolDescriptor};

/// Primary ARTEX skill tool name (matches `apex-agent/src/deferred.rs` and `toolrag.rs`).
pub const SKILL_TOOL_NAME: &str = "Skill";

/// Companion skill catalog discovery tool name.
pub const LIST_SKILLS_TOOL_NAME: &str = "list_skills";

/// Default maximum bytes read from a skill's `SKILL.md` or bundled reference file.
pub const DEFAULT_MAX_SKILL_BYTES: usize = 128 * 1024;

/// Maximum recursion depth when enumerating bundled files inside a skill directory.
const MAX_BUNDLED_FILE_DEPTH: usize = 4;

/// Maximum number of bundled files enumerated per skill.
const MAX_BUNDLED_FILES: usize = 128;

/// Built-in agents bound to `Skill` and `list_skills` on first seed.
pub const SKILL_TOOL_AGENTS: &[&str] = &[
    "worker",
    "planner",
    "mainagent",
    "auto",
    "pentest",
    "reporter",
];

pub const SKILL_TOOL_DESCRIPTION: &str = "Load a domain skill's full instructions (`SKILL.md`) or one of its bundled reference/script files on demand. Pass `name` to load a skill (for example `{\"name\": \"api-recon\"}`), optionally pass `file` to read a bundled reference inside that skill directory (for example `{\"name\": \"api-recon\", \"file\": \"reference.md\"}`), or omit `name` to list all available skills.";

pub const LIST_SKILLS_TOOL_DESCRIPTION: &str = "List all available skills with their names, descriptions, required MCP servers, and bundled reference files. Optionally filter by keyword with `query`.";

pub fn skill_tool_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "name": {
                "type": "string",
                "description": "Skill name to load (e.g. 'api-recon', 'nuclei-scan'). Omit or leave empty to list available skills."
            },
            "file": {
                "type": "string",
                "description": "Optional relative path to a bundled file inside the skill directory (e.g. 'reference.md' or 'references/tracing.md')."
            },
            "args": {
                "type": "string",
                "description": "Optional task-specific context or arguments for the skill."
            }
        }
    })
}

pub fn list_skills_tool_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "query": {
                "type": "string",
                "description": "Optional case-insensitive substring filter over skill names and descriptions."
            }
        }
    })
}

/// Tool descriptors seeded into the `tools` table by `tool_registry::seed_tools`.
pub fn skill_tool_descriptors() -> Vec<ToolDescriptor> {
    vec![
        ToolDescriptor {
            name: SKILL_TOOL_NAME,
            description: SKILL_TOOL_DESCRIPTION.to_string(),
            schema: skill_tool_schema(),
            agents: SKILL_TOOL_AGENTS,
        },
        ToolDescriptor {
            name: LIST_SKILLS_TOOL_NAME,
            description: LIST_SKILLS_TOOL_DESCRIPTION.to_string(),
            schema: list_skills_tool_schema(),
            agents: SKILL_TOOL_AGENTS,
        },
    ]
}

/// Parsed metadata for a single filesystem skill.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkillMeta {
    /// Directory name under `skill_dir`.
    pub dir_name: String,
    /// Display/invocation name from frontmatter `name` (defaults to `dir_name`).
    pub name: String,
    /// Summary description from frontmatter `description`.
    pub description: String,
    /// MCP server names declared in frontmatter `mcps` (if any).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mcps: Vec<String>,
    /// Any additional frontmatter fields preserved verbatim.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
    /// Bundled supporting files inside the skill directory (relative paths, excluding `SKILL.md`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
}

/// Full loaded skill including parsed metadata and markdown body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedSkill {
    pub meta: SkillMeta,
    pub body: String,
    pub raw: String,
}

// ---------------------------------------------------------------------------
// Path confinement
// ---------------------------------------------------------------------------

/// Validates a skill directory name, rejecting traversal segments, path
/// separators, NUL bytes, and empty names.
pub fn validate_skill_name(name: &str) -> Result<(), String> {
    let trimmed = name.trim();
    if trimmed.is_empty()
        || trimmed != name
        || trimmed == "."
        || trimmed == ".."
        || trimmed.contains("..")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains('\0')
    {
        return Err(format!("invalid skill name {name:?}"));
    }
    Ok(())
}

/// Validates a relative path inside a skill directory, rejecting absolute
/// paths, parent traversal (`..`), backslashes, and NUL bytes.
pub fn validate_skill_rel_path(rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') || rel.starts_with('/') {
        return Err(format!("invalid skill file path {rel:?}"));
    }
    let mut clean = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("path traversal rejected: {rel:?}"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(format!("invalid skill file path {rel:?}"));
    }
    Ok(clean)
}

fn canonical_skill_dir(root: &Path, name: &str) -> Result<PathBuf, String> {
    validate_skill_name(name)?;
    let root_canon = fs::canonicalize(root)
        .map_err(|e| format!("skills directory {} unavailable: {e}", root.display()))?;
    let candidate = root_canon.join(name);
    if !candidate.exists() {
        return Err(format!("skill {name:?} not found"));
    }
    let canon = fs::canonicalize(&candidate)
        .map_err(|e| format!("cannot resolve skill {name:?}: {e}"))?;
    if !canon.starts_with(&root_canon) || canon == root_canon {
        return Err(format!("skill {name:?} escapes skills root"));
    }
    if !canon.is_dir() {
        return Err(format!("skill {name:?} is not a directory"));
    }
    Ok(canon)
}

fn canonical_skill_file(root: &Path, skill_name: &str, rel_file: &str) -> Result<PathBuf, String> {
    let clean_rel = validate_skill_rel_path(rel_file)?;
    let skill_dir = canonical_skill_dir(root, skill_name)?;
    let candidate = skill_dir.join(&clean_rel);
    if !candidate.exists() {
        return Err(format!(
            "file {rel_file:?} not found in skill {skill_name:?}"
        ));
    }
    let canon = fs::canonicalize(&candidate)
        .map_err(|e| format!("cannot resolve file {rel_file:?} in skill {skill_name:?}: {e}"))?;
    if !canon.starts_with(&skill_dir) || canon == skill_dir {
        return Err(format!(
            "file {rel_file:?} escapes skill directory {skill_name:?}"
        ));
    }
    if canon.is_dir() {
        return Err(format!(
            "path {rel_file:?} in skill {skill_name:?} is a directory"
        ));
    }
    Ok(canon)
}

// ---------------------------------------------------------------------------
// YAML frontmatter parser
// ---------------------------------------------------------------------------

fn unquote_yaml_scalar(raw: &str) -> String {
    let s = raw.trim();
    if s.len() >= 2 && s.starts_with('"') && s.ends_with('"') {
        let inner = &s[1..s.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some('t') => out.push('\t'),
                    Some('r') => out.push('\r'),
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some(other) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => out.push('\\'),
                }
            } else {
                out.push(c);
            }
        }
        return out;
    }
    if s.len() >= 2 && s.starts_with('\'') && s.ends_with('\'') {
        return s[1..s.len() - 1].replace("''", "'");
    }
    s.to_string()
}

fn parse_mcps_value(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    inner
        .split(',')
        .map(|s| unquote_yaml_scalar(s).trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Parses a `SKILL.md` file with optional `---` YAML frontmatter into
/// `(`[`SkillMeta`]`, markdown body)`.
pub fn parse_skill_markdown(dir_name: &str, raw: &str) -> (SkillMeta, String) {
    let normalized = raw.replace("\r\n", "\n");
    let mut name = dir_name.to_string();
    let mut description = String::new();
    let mut mcps: Vec<String> = Vec::new();
    let mut extra: BTreeMap<String, String> = BTreeMap::new();

    let (frontmatter, body) = if let Some(rest) = normalized.strip_prefix("---\n") {
        if let Some(end_idx) = rest.find("\n---\n") {
            (Some(&rest[..end_idx]), rest[end_idx + 5..].trim_start_matches('\n'))
        } else if let Some(stripped) = rest.strip_suffix("\n---") {
            (Some(stripped), "")
        } else {
            (None, normalized.as_str())
        }
    } else {
        (None, normalized.as_str())
    };

    if let Some(fm) = frontmatter {
        let mut current_list_key: Option<String> = None;
        for line in fm.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if let Some(item) = trimmed.strip_prefix("- ") {
                if current_list_key.as_deref() == Some("mcps") {
                    let val = unquote_yaml_scalar(item);
                    if !val.is_empty() {
                        mcps.push(val);
                    }
                }
                continue;
            }
            current_list_key = None;
            let Some((k, v)) = trimmed.split_once(':') else {
                continue;
            };
            let key = k.trim().to_ascii_lowercase();
            let val_raw = v.trim();
            match key.as_str() {
                "name" => {
                    let parsed = unquote_yaml_scalar(val_raw);
                    if !parsed.is_empty() {
                        name = parsed;
                    }
                }
                "description" => {
                    description = unquote_yaml_scalar(val_raw);
                }
                "mcps" => {
                    if val_raw.is_empty() {
                        current_list_key = Some("mcps".to_string());
                    } else {
                        mcps.extend(parse_mcps_value(val_raw));
                    }
                }
                other if !other.is_empty() => {
                    extra.insert(other.to_string(), unquote_yaml_scalar(val_raw));
                }
                _ => {}
            }
        }
    }

    let meta = SkillMeta {
        dir_name: dir_name.to_string(),
        name,
        description,
        mcps,
        extra,
        files: Vec::new(),
    };
    (meta, body.to_string())
}

// ---------------------------------------------------------------------------
// SkillStore
// ---------------------------------------------------------------------------

/// Filesystem-backed skill loader with path confinement and optional visibility
/// filtering.
#[derive(Debug, Clone)]
pub struct SkillStore {
    root: PathBuf,
    allowed_skills: Option<HashSet<String>>,
    max_file_bytes: usize,
}

impl SkillStore {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            allowed_skills: None,
            max_file_bytes: DEFAULT_MAX_SKILL_BYTES,
        }
    }

    pub fn with_allowed_skills(mut self, allowed: Option<HashSet<String>>) -> Self {
        self.allowed_skills = allowed;
        self
    }

    pub fn with_max_file_bytes(mut self, max_bytes: usize) -> Self {
        self.max_file_bytes = max_bytes.max(1024);
        self
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn is_allowed(&self, dir_name: &str, frontmatter_name: &str) -> bool {
        let Some(allowed) = &self.allowed_skills else {
            return true;
        };
        allowed.contains(dir_name) || allowed.contains(frontmatter_name)
    }

    /// Lists all valid, visible skills in `root` sorted by name.
    pub fn list_skills(&self) -> Result<Vec<SkillMeta>, String> {
        if !self.root.exists() {
            return Ok(Vec::new());
        }
        let root_canon = fs::canonicalize(&self.root)
            .map_err(|e| format!("cannot access skills root {}: {e}", self.root.display()))?;
        let entries = fs::read_dir(&root_canon)
            .map_err(|e| format!("cannot read skills root {}: {e}", root_canon.display()))?;

        let mut skills = Vec::new();
        for entry in entries.flatten() {
            let dir_name = entry.file_name().to_string_lossy().to_string();
            if dir_name.starts_with('.') || validate_skill_name(&dir_name).is_err() {
                continue;
            }
            let Ok(skill_canon) = fs::canonicalize(entry.path()) else {
                continue;
            };
            if !skill_canon.starts_with(&root_canon)
                || skill_canon == root_canon
                || !skill_canon.is_dir()
            {
                continue;
            }
            let skill_md = skill_canon.join("SKILL.md");
            let Ok(md_canon) = fs::canonicalize(&skill_md) else {
                continue;
            };
            if !md_canon.starts_with(&skill_canon) || !md_canon.is_file() {
                continue;
            }
            let Ok(raw) = read_bounded_utf8(&md_canon, self.max_file_bytes) else {
                continue;
            };
            let (mut meta, _body) = parse_skill_markdown(&dir_name, &raw);
            if !self.is_allowed(&meta.dir_name, &meta.name) {
                continue;
            }
            meta.files = collect_bundled_files(&skill_canon);
            skills.push(meta);
        }
        skills.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.dir_name.cmp(&b.dir_name)));
        Ok(skills)
    }

    /// Loads one skill by directory name or frontmatter name.
    pub fn load_skill(&self, requested: &str) -> Result<LoadedSkill, String> {
        validate_skill_name(requested)?;
        let name = requested;

        // Fast path: directory name matches requested directly.
        if let Ok(skill_canon) = canonical_skill_dir(&self.root, name) {
            let loaded = self.load_from_canonical_dir(name, &skill_canon)?;
            if !self.is_allowed(&loaded.meta.dir_name, &loaded.meta.name) {
                return Err(format!("skill {name:?} is not enabled for this agent"));
            }
            return Ok(loaded);
        }

        // Fallback: match by frontmatter `name` in case it differs from directory name.
        for meta in self.list_skills()? {
            if meta.name.eq_ignore_ascii_case(name) {
                let skill_canon = canonical_skill_dir(&self.root, &meta.dir_name)?;
                return self.load_from_canonical_dir(&meta.dir_name, &skill_canon);
            }
        }

        Err(format!("skill {name:?} not found"))
    }

    fn load_from_canonical_dir(
        &self,
        dir_name: &str,
        skill_canon: &Path,
    ) -> Result<LoadedSkill, String> {
        let md_path = canonical_skill_file(&self.root, dir_name, "SKILL.md")?;
        let raw = read_bounded_utf8(&md_path, self.max_file_bytes)?;
        let (mut meta, body) = parse_skill_markdown(dir_name, &raw);
        meta.files = collect_bundled_files(skill_canon);
        Ok(LoadedSkill { meta, body, raw })
    }

    /// Reads a bundled reference/script file from inside a visible skill
    /// directory with strict path and symlink confinement.
    pub fn read_skill_file(&self, skill_name: &str, rel_path: &str) -> Result<String, String> {
        let loaded = self.load_skill(skill_name)?;
        let file_path = canonical_skill_file(&self.root, &loaded.meta.dir_name, rel_path)?;
        read_bounded_utf8(&file_path, self.max_file_bytes)
    }

    /// Formats the visible skills catalog for injection into system prompts.
    pub fn format_catalog(&self) -> Result<String, String> {
        let skills = self.list_skills()?;
        Ok(format_skills_catalog(&skills))
    }
}

fn read_bounded_utf8(path: &Path, max_bytes: usize) -> Result<String, String> {
    let data = fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if data.len() <= max_bytes {
        return Ok(String::from_utf8_lossy(&data).into_owned());
    }
    let slice = &data[..max_bytes];
    let mut text = String::from_utf8_lossy(slice).into_owned();
    text.push_str("\n...[truncated]");
    Ok(text)
}

fn collect_bundled_files(skill_canon: &Path) -> Vec<String> {
    let mut out = Vec::new();
    collect_bundled_rec(skill_canon, skill_canon, 0, &mut out);
    out.sort();
    out
}

fn collect_bundled_rec(
    skill_canon: &Path,
    dir: &Path,
    depth: usize,
    out: &mut Vec<String>,
) {
    if depth > MAX_BUNDLED_FILE_DEPTH || out.len() >= MAX_BUNDLED_FILES {
        return;
    }
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    for ent in rd.flatten() {
        if out.len() >= MAX_BUNDLED_FILES {
            break;
        }
        let fname = ent.file_name().to_string_lossy().to_string();
        if fname.starts_with('.') {
            continue;
        }
        let Ok(canon) = fs::canonicalize(ent.path()) else {
            continue;
        };
        if !canon.starts_with(skill_canon) {
            continue;
        }
        if canon.is_dir() {
            collect_bundled_rec(skill_canon, &canon, depth + 1, out);
        } else if canon.is_file() {
            let Ok(rel) = canon.strip_prefix(skill_canon) else {
                continue;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            if rel_str == "SKILL.md" {
                continue;
            }
            out.push(rel_str);
        }
    }
}

// ---------------------------------------------------------------------------
// Prompt catalog formatting helpers
// ---------------------------------------------------------------------------

/// Formats a detailed Markdown skills catalog for system prompts, showing each
/// skill's name, description, required MCP servers (if any), and bundled file
/// count.
pub fn format_skills_catalog(skills: &[SkillMeta]) -> String {
    if skills.is_empty() {
        return String::new();
    }
    let mut out = String::from(
        "## Available Skills\n\n\
         Before executing a specialized workflow or hunting a vulnerability class, call the `Skill` tool (`Skill {\"name\": \"<skill>\"}`) and follow its phases.\n\n",
    );
    for s in skills {
        out.push_str("- **");
        out.push_str(&s.name);
        out.push_str("**");
        if !s.description.is_empty() {
            out.push_str(": ");
            out.push_str(&s.description);
        }
        if !s.mcps.is_empty() {
            out.push_str(" (requires MCP: ");
            out.push_str(&s.mcps.join(", "));
            out.push(')');
        }
        if !s.files.is_empty() {
            out.push_str(&format!(" [{} bundled file(s)]", s.files.len()));
        }
        out.push('\n');
    }
    out
}

/// Formats the compact ARTEX skill-index block using `apex_agent::deferred::skill_index_block`.
pub fn format_skill_index_block(skills: &[SkillMeta]) -> String {
    let names: Vec<String> = skills.iter().map(|s| s.name.clone()).collect();
    skill_index_block(&names)
}

// ---------------------------------------------------------------------------
// DB visibility helper
// ---------------------------------------------------------------------------

/// Resolves the skill visibility allowlist for `agent_key` from Postgres
/// (`agent_skill_visibility`).
///
/// * Returns `Some(enabled_set)` when the agent has explicit visibility rows.
/// * Returns `None` when the agent has no visibility rows configured (or DB
///   lookup fails), allowing all filesystem skills in `skill_dir`.
pub async fn resolve_allowed_skills_from_db(db: &DB, agent_key: &str) -> Option<HashSet<String>> {
    if agent_key.trim().is_empty() {
        return None;
    }
    let agent = match db.get_agent_by_key(agent_key).await {
        Ok(Some(a)) => a,
        _ => return None,
    };
    let rows: Vec<(String, bool)> = match sqlx::query_as(
        "SELECT skill_name, enabled FROM agent_skill_visibility WHERE agent_id = $1",
    )
    .bind(agent.id)
    .fetch_all(&db.pool)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            warn!(agent = %agent_key, err = %e, "[skills] failed to read agent_skill_visibility");
            return None;
        }
    };
    if rows.is_empty() {
        return None;
    }
    let enabled = rows
        .into_iter()
        .filter_map(|(name, on)| on.then_some(name))
        .collect();
    Some(enabled)
}

// ---------------------------------------------------------------------------
// CoreTool implementations: `Skill` and `list_skills`
// ---------------------------------------------------------------------------

/// Optional callback invoked whenever a skill is successfully loaded (for
/// unlocking skill-gated deferred MCP tools).
pub type OnSkillUnlock = Arc<dyn Fn(&str) + Send + Sync>;

/// Live `CoreTool` implementing ARTEX's `Skill` tool.
pub struct SkillTool {
    skill_dir: PathBuf,
    db: Option<Arc<DB>>,
    scope: RunScope,
    static_allowed: Option<HashSet<String>>,
    max_file_bytes: usize,
    on_unlock: Option<OnSkillUnlock>,
}

impl SkillTool {
    pub fn new(skill_dir: impl Into<PathBuf>, scope: RunScope) -> Self {
        Self {
            skill_dir: skill_dir.into(),
            db: None,
            scope,
            static_allowed: None,
            max_file_bytes: DEFAULT_MAX_SKILL_BYTES,
            on_unlock: None,
        }
    }

    pub fn with_db(mut self, db: Arc<DB>) -> Self {
        self.db = Some(db);
        self
    }

    pub fn with_allowed_skills(mut self, allowed: HashSet<String>) -> Self {
        self.static_allowed = Some(allowed);
        self
    }

    pub fn with_max_file_bytes(mut self, max_bytes: usize) -> Self {
        self.max_file_bytes = max_bytes;
        self
    }

    pub fn with_on_unlock(mut self, cb: OnSkillUnlock) -> Self {
        self.on_unlock = Some(cb);
        self
    }

    async fn build_store(&self) -> SkillStore {
        let allowed = if self.static_allowed.is_some() {
            self.static_allowed.clone()
        } else if let Some(db) = &self.db {
            resolve_allowed_skills_from_db(db, &self.scope.agent_key).await
        } else {
            None
        };
        SkillStore::new(&self.skill_dir)
            .with_allowed_skills(allowed)
            .with_max_file_bytes(self.max_file_bytes)
    }

    async fn record_usage(&self, skill_name: &str, args_len: i32, found: bool) {
        let Some(db) = &self.db else {
            return;
        };
        let usage = SkillUsage {
            skill: skill_name.to_string(),
            agent_key: self.scope.agent_key.clone(),
            task_id: self.scope.task_id,
            exploration_id: self.scope.exploration_id,
            intent_id: self.scope.intent_id,
            session_id: self.scope.session_id.clone(),
            args_len,
            found,
        };
        if let Err(e) = db.insert_skill_usage(&usage).await {
            warn!(skill = %skill_name, err = %e, "[skills] failed to record skill_usage");
        }
    }
}

#[async_trait]
impl CoreTool for SkillTool {
    fn name(&self) -> &str {
        SKILL_TOOL_NAME
    }

    fn description(&self) -> &str {
        SKILL_TOOL_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        skill_tool_schema()
    }

    async fn execute(&self, _ctx: &Context, input: Value) -> Result<String, String> {
        let name = input
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let file = input
            .get("file")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_string();
        let args = input
            .get("args")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let store = self.build_store().await;

        if name.is_empty() {
            let skills = store.list_skills()?;
            if skills.is_empty() {
                return Ok("No skills are currently available.".to_string());
            }
            return Ok(format_skills_catalog(&skills));
        }

        // Reject invalid/traversal skill names before touching filesystem or usage ledger.
        validate_skill_name(&name)?;

        if !file.is_empty() {
            let content = store.read_skill_file(&name, &file)?;
            return Ok(format!("# Skill `{name}` — `{file}`\n\n{content}"));
        }

        match store.load_skill(&name) {
            Ok(loaded) => {
                if let Some(cb) = &self.on_unlock {
                    cb(&loaded.meta.name);
                }
                self.record_usage(&loaded.meta.name, args.len() as i32, true)
                    .await;

                let mut out = format!("# Skill: {}\n", loaded.meta.name);
                if !loaded.meta.description.is_empty() {
                    out.push_str(&format!("Description: {}\n", loaded.meta.description));
                }
                if !loaded.meta.mcps.is_empty() {
                    out.push_str(&format!(
                        "Required MCP servers: {}\n",
                        loaded.meta.mcps.join(", ")
                    ));
                }
                if !loaded.meta.files.is_empty() {
                    out.push_str(&format!(
                        "Bundled files (load with Skill {{\"name\": \"{}\", \"file\": \"<path>\"}}): {}\n",
                        loaded.meta.name,
                        loaded.meta.files.join(", ")
                    ));
                }
                if !args.is_empty() {
                    out.push_str(&format!("Arguments: {args}\n"));
                }
                out.push('\n');
                out.push_str(&loaded.body);
                Ok(out)
            }
            Err(err) => {
                self.record_usage(&name, args.len() as i32, false).await;
                let available: Vec<String> = store
                    .list_skills()
                    .unwrap_or_default()
                    .into_iter()
                    .map(|s| s.name)
                    .collect();
                if available.is_empty() {
                    Err(err)
                } else {
                    Err(format!(
                        "{err}. Available skills: {}",
                        available.join(", ")
                    ))
                }
            }
        }
    }
}

/// Live `CoreTool` implementing `list_skills` for structured skill discovery.
pub struct ListSkillsTool {
    skill_dir: PathBuf,
    db: Option<Arc<DB>>,
    scope: RunScope,
    static_allowed: Option<HashSet<String>>,
}

impl ListSkillsTool {
    pub fn new(skill_dir: impl Into<PathBuf>, scope: RunScope) -> Self {
        Self {
            skill_dir: skill_dir.into(),
            db: None,
            scope,
            static_allowed: None,
        }
    }

    pub fn with_db(mut self, db: Arc<DB>) -> Self {
        self.db = Some(db);
        self
    }

    pub fn with_allowed_skills(mut self, allowed: HashSet<String>) -> Self {
        self.static_allowed = Some(allowed);
        self
    }

    async fn build_store(&self) -> SkillStore {
        let allowed = if self.static_allowed.is_some() {
            self.static_allowed.clone()
        } else if let Some(db) = &self.db {
            resolve_allowed_skills_from_db(db, &self.scope.agent_key).await
        } else {
            None
        };
        SkillStore::new(&self.skill_dir).with_allowed_skills(allowed)
    }
}

#[async_trait]
impl CoreTool for ListSkillsTool {
    fn name(&self) -> &str {
        LIST_SKILLS_TOOL_NAME
    }

    fn description(&self) -> &str {
        LIST_SKILLS_TOOL_DESCRIPTION
    }

    fn input_schema(&self) -> Value {
        list_skills_tool_schema()
    }

    async fn execute(&self, _ctx: &Context, input: Value) -> Result<String, String> {
        let query = input
            .get("query")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();

        let store = self.build_store().await;
        let mut skills = store.list_skills()?;
        if !query.is_empty() {
            skills.retain(|s| {
                s.name.to_ascii_lowercase().contains(&query)
                    || s.description.to_ascii_lowercase().contains(&query)
                    || s.mcps
                        .iter()
                        .any(|m| m.to_ascii_lowercase().contains(&query))
            });
        }
        let payload = json!({
            "count": skills.len(),
            "skills": skills,
        });
        serde_json::to_string_pretty(&payload).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    fn repo_skills_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("skills")
    }

    #[test]
    fn loads_real_repo_skills_directory_and_frontmatter() {
        let dir = repo_skills_dir();
        assert!(dir.is_dir(), "expected repo skills/ dir at {}", dir.display());

        let store = SkillStore::new(&dir);
        let skills = store.list_skills().unwrap();
        assert!(
            skills.len() >= 10,
            "expected at least 10 bundled skills, got {}",
            skills.len()
        );

        let api_recon = skills
            .iter()
            .find(|s| s.name == "api-recon")
            .expect("api-recon skill present");
        assert!(api_recon.description.contains("API endpoints"));
        assert!(
            api_recon.files.iter().any(|f| f == "reference.md"),
            "expected reference.md in bundled files: {:?}",
            api_recon.files
        );
        assert!(
            api_recon
                .files
                .iter()
                .any(|f| f == "scripts/harvest_static.py"),
            "expected scripts/harvest_static.py in bundled files: {:?}",
            api_recon.files
        );

        let rea = skills.iter().find(|s| s.name == "rea").expect("rea skill");
        assert_eq!(rea.mcps, vec!["rea".to_string()]);

        let loaded = store.load_skill("api-recon").unwrap();
        assert!(loaded.body.contains("# API Recon"));
        assert!(!loaded.body.starts_with("---"));

        let ref_content = store.read_skill_file("api-recon", "reference.md").unwrap();
        assert!(!ref_content.trim().is_empty());

        let pw_ref = store
            .read_skill_file("playwright-cli", "references/tracing.md")
            .unwrap();
        assert!(!pw_ref.trim().is_empty());

        let catalog = format_skills_catalog(&skills);
        assert!(catalog.contains("**api-recon**"));
        assert!(catalog.contains("(requires MCP: rea)"));

        let idx = format_skill_index_block(&skills);
        assert!(idx.contains("Skill {\"name\": \"<skill>\"}"));
        assert!(idx.contains("api-recon"));
    }

    #[test]
    fn rejects_directory_traversal_and_symlink_escapes() {
        let tmp = tempfile::tempdir().unwrap();
        let skills_root = tmp.path().join("skills");
        let demo_dir = skills_root.join("demo");
        fs::create_dir_all(demo_dir.join("refs")).unwrap();
        fs::write(
            demo_dir.join("SKILL.md"),
            "---\nname: demo\ndescription: Demo skill\n---\n\n# Demo body\n",
        )
        .unwrap();
        fs::write(demo_dir.join("refs/guide.md"), "safe guide content").unwrap();

        let secret = tmp.path().join("secret.txt");
        fs::write(&secret, "TOP-SECRET").unwrap();

        let store = SkillStore::new(&skills_root);

        // Valid loads succeed.
        assert_eq!(
            store.read_skill_file("demo", "refs/guide.md").unwrap(),
            "safe guide content"
        );

        // Traversal via skill name rejected.
        for bad_name in [
            "",
            ".",
            "..",
            "../secret",
            "demo/refs",
            "demo\\refs",
            "bad\0name",
            " demo",
        ] {
            assert!(
                store.load_skill(bad_name).is_err(),
                "expected bad skill name {bad_name:?} to fail"
            );
        }

        // Traversal via bundled file path rejected.
        for bad_file in [
            "",
            "../secret.txt",
            "../../secret.txt",
            "refs/../../secret.txt",
            "/etc/passwd",
            "refs\\guide.md",
            "refs/a\0b.md",
            "refs", // directory, not file
        ] {
            assert!(
                store.read_skill_file("demo", bad_file).is_err(),
                "expected bad file path {bad_file:?} to fail"
            );
        }

        // Symlink escape outside skill directory rejected.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&secret, demo_dir.join("escape.txt")).unwrap();
            let err = store.read_skill_file("demo", "escape.txt").unwrap_err();
            assert!(
                err.contains("escapes skill directory"),
                "expected escape error, got: {err}"
            );

            // Escaping symlinked skill directory is ignored by list_skills and rejected by load_skill.
            let outside_dir = tmp.path().join("outside-skill");
            fs::create_dir_all(&outside_dir).unwrap();
            fs::write(outside_dir.join("SKILL.md"), "---\nname: evil\n---\nbody").unwrap();
            std::os::unix::fs::symlink(&outside_dir, skills_root.join("evil")).unwrap();

            let listed = store.list_skills().unwrap();
            assert!(
                !listed.iter().any(|s| s.dir_name == "evil"),
                "escaping symlink dir must not appear in list_skills"
            );
            assert!(store.load_skill("evil").is_err());
        }
    }

    #[tokio::test]
    async fn skill_and_list_skills_core_tools_work_end_to_end() {
        let dir = repo_skills_dir();
        let scope = RunScope {
            agent_key: "worker".to_string(),
            ..Default::default()
        };

        let unlocked = Arc::new(AtomicBool::new(false));
        let unlocked_flag = Arc::clone(&unlocked);
        let skill_tool = SkillTool::new(&dir, scope.clone()).with_on_unlock(Arc::new(move |n| {
            if n == "api-recon" {
                unlocked_flag.store(true, Ordering::SeqCst);
            }
        }));

        let ctx = Context::background();

        // Empty name returns formatted skills catalog.
        let catalog = skill_tool.execute(&ctx, json!({})).await.unwrap();
        assert!(catalog.contains("**api-recon**"));

        // Loading a real skill returns instructions, metadata, and fires unlock callback.
        let body = skill_tool
            .execute(&ctx, json!({"name": "api-recon", "args": "https://target"}))
            .await
            .unwrap();
        assert!(body.contains("# Skill: api-recon"));
        assert!(body.contains("Bundled files"));
        assert!(body.contains("Arguments: https://target"));
        assert!(unlocked.load(Ordering::SeqCst));

        // Loading a bundled reference file works.
        let ref_out = skill_tool
            .execute(&ctx, json!({"name": "api-recon", "file": "reference.md"}))
            .await
            .unwrap();
        assert!(ref_out.contains("# Skill `api-recon` — `reference.md`"));

        // Traversal attempt via Skill tool returns an error.
        let trav = skill_tool
            .execute(
                &ctx,
                json!({"name": "api-recon", "file": "../../Cargo.toml"}),
            )
            .await
            .unwrap_err();
        assert!(trav.contains("traversal") || trav.contains("invalid"), "{trav}");

        // Missing skill returns helpful error with available list.
        let miss = skill_tool
            .execute(&ctx, json!({"name": "nonexistent-skill-xyz"}))
            .await
            .unwrap_err();
        assert!(miss.contains("not found"));
        assert!(miss.contains("api-recon"));

        // list_skills with query filter works.
        let list_tool = ListSkillsTool::new(&dir, scope);
        let listed_raw = list_tool
            .execute(&ctx, json!({"query": "nuclei"}))
            .await
            .unwrap();
        let listed: Value = serde_json::from_str(&listed_raw).unwrap();
        assert!(listed["count"].as_u64().unwrap() >= 1);
        assert!(
            listed["skills"]
                .as_array()
                .unwrap()
                .iter()
                .any(|s| s["name"] == "nuclei-scan")
        );
    }

    #[tokio::test]
    async fn visibility_allowlist_restricts_skills() {
        let dir = repo_skills_dir();
        let scope = RunScope {
            agent_key: "worker".to_string(),
            ..Default::default()
        };
        let mut allowed = HashSet::new();
        allowed.insert("api-recon".to_string());

        let skill_tool = SkillTool::new(&dir, scope.clone()).with_allowed_skills(allowed.clone());
        let list_tool = ListSkillsTool::new(&dir, scope).with_allowed_skills(allowed);
        let ctx = Context::background();

        let listed: Value =
            serde_json::from_str(&list_tool.execute(&ctx, json!({})).await.unwrap()).unwrap();
        assert_eq!(listed["count"], 1);
        assert_eq!(listed["skills"][0]["name"], "api-recon");

        // Allowed skill succeeds.
        assert!(
            skill_tool
                .execute(&ctx, json!({"name": "api-recon"}))
                .await
                .is_ok()
        );
        // Hidden skill is denied.
        let err = skill_tool
            .execute(&ctx, json!({"name": "nuclei-scan"}))
            .await
            .unwrap_err();
        assert!(err.contains("not enabled"), "{err}");
    }

    #[test]
    fn frontmatter_parser_handles_lists_quotes_and_plain_markdown() {
        let raw = "---\nname: \"custom-skill\"\ndescription: \"Handles \\\"quoted\\\" text\"\nmcps:\n  - rea\n  - scopesentry\nauthor: apex\n---\n\nBody text here.\n";
        let (meta, body) = parse_skill_markdown("fallback", raw);
        assert_eq!(meta.name, "custom-skill");
        assert_eq!(meta.description, "Handles \"quoted\" text");
        assert_eq!(meta.mcps, vec!["rea".to_string(), "scopesentry".to_string()]);
        assert_eq!(meta.extra.get("author").map(String::as_str), Some("apex"));
        assert_eq!(body, "Body text here.\n");

        let plain = "# No frontmatter\nJust content.";
        let (meta2, body2) = parse_skill_markdown("plain-dir", plain);
        assert_eq!(meta2.name, "plain-dir");
        assert!(meta2.description.is_empty());
        assert_eq!(body2, plain);
    }
}
