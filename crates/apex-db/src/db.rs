use std::sync::LazyLock;
use std::time::Duration;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgConnection, PgPool, Postgres, Row, Transaction};
use url::Url;

use crate::browser_mcp::{BROWSER_MCP_COMMAND, BROWSER_MCP_SEED_ARGS};
use crate::error::{DbError, Result};
use crate::migrate::{EMBEDDED_MIGRATIONS, apply_migrations};

pub const SCHEMA_SQL: &str = include_str!("../schema.sql");
pub const SCHEMA_MIGRATION_LOCK_KEY: i64 = 7_337_741_001;
pub const MAX_OPEN_CONNS: u32 = 32;

pub fn dsn() -> Result<(String, String)> {
    apex_config::postgres_dsn().map_err(DbError::Config)
}

pub fn suffix_test_database(suffix: &str) {
    let Ok(v) = std::env::var("ARTEX_PG_DSN") else {
        return;
    };
    let v = v.trim();
    if v.is_empty() {
        return;
    }
    let Ok(mut u) = Url::parse(v) else {
        return;
    };
    if u.path().is_empty() || u.path() == "/" {
        return;
    }
    let db_name = u.path().trim_start_matches('/').to_string();
    u.set_path(&format!("/{db_name}_{suffix}"));
    unsafe {
        std::env::set_var("ARTEX_PG_DSN", u.as_str());
    }
}

#[derive(Clone, Debug)]
pub struct DB {
    pub pool: PgPool,
}

impl DB {
    pub async fn open(dsn: &str) -> Result<Self> {
        Self::open_with_migrations(dsn, EMBEDDED_MIGRATIONS).await
    }

    pub async fn open_with_migrations(dsn: &str, migrations: &[(&str, &str)]) -> Result<Self> {
        ensure_database(dsn).await?;

        let opts: PgConnectOptions = dsn.parse().map_err(|e| {
            DbError::InvalidArgument(format!(
                "invalid postgres DSN ({}): {e}",
                apex_config::redact(dsn)
            ))
        })?;

        let pool = PgPoolOptions::new()
            .max_connections(MAX_OPEN_CONNS)
            .min_connections(1)
            .max_lifetime(Duration::from_secs(30 * 60))
            .idle_timeout(Duration::from_secs(5 * 60))
            .connect_with(opts)
            .await
            .map_err(|e| {
                DbError::Other(format!("ping postgres ({}): {e}", apex_config::redact(dsn)))
            })?;

        let db = Self { pool: pool.clone() };
        let mut conn = pool.acquire().await?;
        sqlx::query("SELECT pg_advisory_lock($1)")
            .bind(SCHEMA_MIGRATION_LOCK_KEY)
            .execute(&mut *conn)
            .await
            .map_err(|e| DbError::Other(format!("advisory lock: {e}")))?;

        let init_res: Result<()> = async {
            apply_schema_with_retry(&mut conn)
                .await
                .map_err(|e| DbError::Other(format!("apply schema: {e}")))?;
            apply_migrations(&mut conn, migrations)
                .await
                .map_err(|e| DbError::Other(format!("apply migrations: {e}")))?;
            db.seed_builtins()
                .await
                .map_err(|e| DbError::Other(format!("seed builtins: {e}")))?;
            Ok(())
        }
        .await;

        let _ = sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(SCHEMA_MIGRATION_LOCK_KEY)
            .execute(&mut *conn)
            .await;

        init_res?;
        Ok(db)
    }

    pub async fn close(&self) {
        self.pool.close().await;
    }
}

pub(crate) async fn coordinate_with_schema_migration(
    tx: &mut Transaction<'_, Postgres>,
) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(SCHEMA_MIGRATION_LOCK_KEY)
        .execute(&mut **tx)
        .await
        .map_err(|e| DbError::Other(format!("coordinate with schema migration: {e}")))?;
    Ok(())
}

async fn apply_schema_with_retry(conn: &mut PgConnection) -> Result<()> {
    let delays = [
        Duration::from_millis(100),
        Duration::from_millis(250),
        Duration::from_millis(500),
        Duration::from_secs(1),
    ];
    let mut attempt = 0;
    loop {
        match sqlx::raw_sql(SCHEMA_SQL).execute(&mut *conn).await {
            Ok(_) => return Ok(()),
            Err(e) => {
                let is_deadlock = e
                    .as_database_error()
                    .and_then(|d| d.code())
                    .is_some_and(|c| c == "40P01");
                if !is_deadlock || attempt >= delays.len() {
                    return Err(DbError::Sqlx(e));
                }
                tokio::time::sleep(delays[attempt]).await;
                attempt += 1;
            }
        }
    }
}

async fn ensure_database(dsn: &str) -> Result<()> {
    let Ok(mut u) = Url::parse(dsn) else {
        return Ok(());
    };
    let db_name = u.path().trim_start_matches('/').to_string();
    if db_name.is_empty() || db_name == "postgres" {
        return Ok(());
    }
    u.set_path("/postgres");
    let Ok(opts) = u.as_str().parse::<PgConnectOptions>() else {
        return Ok(());
    };
    let Ok(admin) = PgPoolOptions::new()
        .max_connections(1)
        .connect_with(opts)
        .await
    else {
        return Ok(());
    };
    let exists: bool = sqlx::query_scalar("SELECT true FROM pg_database WHERE datname=$1")
        .bind(&db_name)
        .fetch_optional(&admin)
        .await
        .ok()
        .flatten()
        .unwrap_or(false);
    if !exists {
        let sql = create_database_sql(&db_name);
        if let Err(e) = sqlx::raw_sql(&sql).execute(&admin).await {
            return Err(DbError::Other(format!("create database {db_name:?}: {e}")));
        }
    }
    Ok(())
}

pub fn create_database_sql(name: &str) -> String {
    format!("CREATE DATABASE \"{}\"", name.replace('"', "\"\""))
}

struct PromptVar {
    name: &'static str,
    desc: &'static str,
    example: &'static str,
    source: &'static str,
}

struct BuiltinAgent {
    key: &'static str,
    name: &'static str,
    role: &'static str,
    desc: &'static str,
    vars: &'static [PromptVar],
    interactive_shell: bool,
    run_seconds: Option<i32>,
}

const BUILTIN_AGENTS: &[BuiltinAgent] = &[
    BuiltinAgent {
        key: "goals",
        name: "Goal Decomposer",
        role: "goals",
        desc: "Breaks a penetration testing task's goal into several independent, verifiable sub-goals.",
        vars: &[PromptVar {
            name: "EngagementDescription",
            desc: "Task description (test target/background)",
            example: "Test the example.com site",
            source: "exploration",
        }],
        interactive_shell: false,
        run_seconds: None,
    },
    BuiltinAgent {
        key: "planner",
        name: "Planner",
        role: "planner",
        desc: "Reads the posture, judges goals, and only adds exploration intents when there is a genuinely uncovered new direction (one planning loop per task).",
        vars: &[
            PromptVar {
                name: "Goal",
                desc: "Overall task goal",
                example: "Gain admin access to example.com",
                source: "exploration",
            },
            PromptVar {
                name: "AssetSummary",
                desc: "Asset count/type distribution summary (optional)",
                example: "domain:3 ip:5 site:2",
                source: "distilled",
            },
        ],
        interactive_shell: false,
        run_seconds: None,
    },
    BuiltinAgent {
        key: "mainagent",
        name: "Main",
        role: "main",
        desc: "Human-machine interface: observes progress and turns human intent into hints or high-priority intents.",
        vars: &[
            PromptVar {
                name: "Goal",
                desc: "Current task goal",
                example: "Gain admin access to example.com",
                source: "exploration",
            },
            PromptVar {
                name: "AssetSummary",
                desc: "Initial posture summary (optional)",
                example: "domain:3 ip:5",
                source: "distilled",
            },
            PromptVar {
                name: "FindingsSummary",
                desc: "Confirmed vulnerability summary (optional)",
                example: "high:1 medium:2",
                source: "distilled",
            },
        ],
        interactive_shell: false,
        run_seconds: None,
    },
    BuiltinAgent {
        key: "worker",
        name: "Worker",
        role: "worker",
        desc: "Picks up one intent and executes it, writes discovered facts/vulnerabilities back to the knowledge graph, then stops.",
        vars: &[
            PromptVar {
                name: "ProxyAddr",
                desc: "Recorded proxy address (drives the if/else dual wording)",
                example: "127.0.0.1:8080",
                source: "runtime",
            },
            PromptVar {
                name: "WorkerName",
                desc: "Worker self-identifier (optional)",
                example: "worker-1",
                source: "runtime",
            },
        ],
        interactive_shell: false,
        run_seconds: None,
    },
    BuiltinAgent {
        key: "auto",
        name: "Auto",
        role: "assistant",
        desc: "Platform operations assistant: manages tasks (create/view/pause/hint) and assets with tools, and can create/modify skills, custom tools, and MCP.",
        vars: &[],
        interactive_shell: false,
        run_seconds: None,
    },
    BuiltinAgent {
        key: "pentest",
        name: "Penetration Testing",
        role: "assistant",
        desc: "Solo pentest agent: single-handedly walks the full chain from recon → attack surface → deep exploitation → verification → wrap-up, with its own planning, execution, and adversarial verification.",
        vars: &[],
        interactive_shell: true,
        run_seconds: Some(0),
    },
];

pub const RECURSIVE_FORCE_DELETE_PATTERN: &str = r"(?i)\brm\b.{0,80}(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*|-[a-z]*r[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*f[a-z]*|-[a-z]*f[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*r[a-z]*|--recursive|--no-preserve-root)";
pub const OLD_RECURSIVE_FORCE_DELETE_PATTERN: &str = r"(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)";

pub const KILL_ALL_PROCESSES_PATTERN: &str = r"\bkill\s+(?i:-(?:9|KILL|SIGKILL)|-[sn]\s+(?:9|KILL|SIGKILL)|--signal[=\s]+(?:9|KILL|SIGKILL))\s+(?:--\s+)?-1\b|\bkillall\s+-9\b";
pub const OLD_KILL_ALL_PROCESSES_PATTERN: &str = r"\bkill\s+-9\s+-1\b|\bkillall\s+-9\b";

pub const FLUSH_FIREWALL_PATTERN: &str = r#"\biptables(?:\s+-[^\s|&;"\\]*(?:\s+[^-\s|&;"\\][^\s|&;"\\]*)?){0,8}?\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b"#;
pub const OLD_FLUSH_FIREWALL_PATTERN: &str =
    r"\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b";

pub const CURL_DELETE_PATTERN: &str = r#"(?i)\bcurl\b[^|\n&;"]{0,300}(?:(?-i:-[0-46BGIJLMNORSVZafgijklnpqsv#]*X)\s*DELETE\b|--request[=\s]+DELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE"#;
pub const OLD_CURL_DELETE_PATTERN: &str = r#"(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE"#;

pub const PYTHON_HTTP_DELETE_PATTERN: &str = r#"(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(|\brequest\s*\((?:\s|\\[nrt])*\\?['"]DELETE\\?['"]"#;
pub const OLD_PYTHON_HTTP_DELETE_PATTERN: &str = r"(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(";

pub const JS_DELETE_METHOD_PATTERN: &str =
    r#"(?i)axios\.delete\s*\(|method\\?['"]?\s*[:=]\s*\\?['"]DELETE\\?['"]"#;
pub const OLD_JS_DELETE_METHOD_PATTERN: &str =
    r#"(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]"#;

pub const DESTRUCTIVE_SYSTEM_COMMANDS_PATTERN: &str = r#"(?i)\b(?:rm\s+(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*|-[a-z]*r[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*f[a-z]*|-[a-z]*f[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*r[a-z]*)\s+/|mkfs|dd\s+if=|shutdown|reboot)|:\(\)\s*\{|>[|&]?\s*(?:\\?"|')?/dev/(?:(?:sd[a-z]{1,3}|x?vd[a-z]{1,2}|hd[a-z])\d*\b|nvme\d|mmcblk\d)"#;
pub const V4_DESTRUCTIVE_SYSTEM_COMMANDS_PATTERN: &str = r"(?i)\b(?:rm\s+(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*|-[a-z]*r[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*f[a-z]*|-[a-z]*f[a-z]*(?:\s+-+[a-z][a-z-]*)*?\s+-+[a-z]*r[a-z]*)\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)";
pub const OLD_DESTRUCTIVE_SYSTEM_COMMANDS_PATTERN: &str =
    r"(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)";

pub const DELETE_ENDPOINT_PATH_PATTERN: &str =
    r#"(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)"#;

pub static PIPE_INTO_SHELL_PATTERN: LazyLock<String> = LazyLock::new(pipe_into_shell_regex);

pub fn pipe_into_shell_regex() -> String {
    let value = r#"[{,]\s*"command"\s*:\s*""#;
    let unit = r#"(?:[^"\\]|\\.)"#;
    let ws = r"(?:\s|\\[nrt])";
    let sp = format!("{ws}+");
    let word = r#"(?:[^\s"\\;|&]|\\[^nrt])+"#;
    let dir = r#"(?:[^\s"\\;|&()<>]*/)?"#;
    let dash = format!("-{word}");
    let assign = format!(r"[a-z_]\w*={word}?");
    let opts = |alts: &[&str]| -> String { format!("(?:{sp}(?:{}))*", alts.join("|")) };
    let valued = |flags: &str| -> String { format!("{flags}{sp}{word}") };

    let w_sudo = format!(
        "(?:sudo|doas){}",
        opts(&[
            &valued("-[a-z]*[ugCDhprtTUR]"),
            &valued("--(?:user|group|chdir|host|prompt|role|type|other-user|chroot|close-from)"),
            &dash,
            &assign
        ])
    );
    let w_env = format!(
        "env{}",
        opts(&[
            &valued("-[a-z]*[uC]"),
            &valued("--(?:unset|chdir)"),
            &dash,
            &assign
        ])
    );
    let w_exec = format!("exec{}", opts(&[&valued("-a"), &dash]));
    let w_cmd = format!("command{}", opts(&["-p"]));
    let w_setsid = format!("(?:setsid|nohup){}", opts(&[&dash]));
    let w_busybox = "busybox".to_string();
    let w_stdbuf = format!("stdbuf{}", opts(&[&valued("-[ioe]"), &dash]));
    let w_nice = format!("nice{}", opts(&[&valued("-n"), &dash]));
    let w_timeout = format!(
        r"timeout{}{sp}\d[\d.]*[smhd]?",
        opts(&[&valued("-[ks]"), &dash])
    );
    let wrappers = [
        w_sudo, w_env, w_exec, w_cmd, w_setsid, w_busybox, w_stdbuf, w_nice, w_timeout,
    ];
    let wrap = format!("(?:{dir}(?:{}){sp})*", wrappers.join("|"));
    let shell = format!("{dir}(?:sh|bash|dash|ash|zsh|ksh|mksh|csh|tcsh|yash|rbash|fish)");
    let no_script = opts(&[
        &format!("(?-i:[-+][a-zA-Z]*[oO]){sp}{word}"),
        "(?-i:[-+][abd-zA-Z]+)",
        "--?",
        "--(?:login|norc|noprofile|posix|restricted|verbose)",
    ]);
    let stdin_flag = "(?-i:-[abd-zA-Z]*s[abd-zA-Z]*)";
    let parsed = format!(r#"{value}{unit}*;{ws}*{wrap}{shell}{no_script}{ws}*(?:;|")"#);
    let stdin = format!(
        r#"{value}(?:{unit}*(?:[;|&({{]|\\n))?{ws}*{wrap}{shell}{no_script}{sp}{stdin_flag}(?:[\s;"<>|&)]|\\[nrt])"#
    );
    let not_pipe = r#"(?:[^"\\|]|\\.)"#;
    let raw = format!(
        r##"{value}(?:{not_pipe}|\|+{not_pipe})*\|(?:&|\\u0026)?{ws}*{wrap}{shell}{no_script}{ws}*(?:[;&|)<>"#]|\\[nrt]|\\u00(?:26|3[ce])|\d+[<>])"##
    );
    format!("(?i){parsed}|{stdin}|{raw}")
}

impl DB {
    pub(crate) async fn seed_builtins(&self) -> Result<()> {
        for a in BUILTIN_AGENTS {
            let row = sqlx::query(
                "INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
                 VALUES ($1, $2, NULLIF($3,''), $4, true, true, $5, COALESCE($6, 1200))
                 ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description
                 RETURNING id",
            )
            .bind(a.key)
            .bind(a.name)
            .bind(a.desc)
            .bind(a.role)
            .bind(a.interactive_shell)
            .bind(a.run_seconds)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| DbError::Other(format!("agent {}: {e}", a.key)))?;

            let agent_id: i64 = row.try_get(0)?;
            for v in a.vars {
                sqlx::query(
                    "INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source)
                     VALUES ($1, $2, $3, $4, $5)
                     ON CONFLICT (agent_id, var_name) DO UPDATE
                       SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source",
                )
                .bind(agent_id)
                .bind(v.name)
                .bind(v.desc)
                .bind(v.example)
                .bind(v.source)
                .execute(&self.pool)
                .await
                .map_err(|e| DbError::Other(format!("agent {} var {}: {e}", a.key, v.name)))?;
            }
        }

        sqlx::query(
            "DELETE FROM agent_prompt_vars WHERE var_name IN ('EngagementTitle', 'CoverageGaps', 'Now')",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::Other(format!("cleanup renamed vars: {e}")))?;

        if self
            .get_setting("interactive_shell_default_v1")
            .await
            .ok()
            .flatten()
            .as_deref()
            != Some("true")
        {
            sqlx::query(
                "UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker')",
            )
            .execute(&self.pool)
            .await
            .map_err(|e| DbError::Other(format!("seed interactive_shell defaults: {e}")))?;
            let _ = self
                .set_setting("interactive_shell_default_v1", "true")
                .await;
        }

        sqlx::query(
            "INSERT INTO mcp_servers(name, transport, command, args, env, enabled)
             VALUES ('browser', 'stdio', $1, $2::jsonb, '{}'::jsonb, false)
             ON CONFLICT (name) DO NOTHING",
        )
        .bind(BROWSER_MCP_COMMAND)
        .bind(BROWSER_MCP_SEED_ARGS)
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::Other(format!("seed browser mcp: {e}")))?;

        self.migrate_stock_browser_mcp().await?;
        self.seed_builtin_skill_visibility().await?;
        self.seed_default_intercept_rules().await?;
        self.seed_persistence_approval_rules().await?;
        self.seed_default_intercept_rules_v2().await?;
        self.seed_default_intercept_rules_v3().await?;
        self.seed_default_intercept_rules_v4().await?;
        self.seed_default_intercept_rules_v5().await?;
        self.seed_default_intercept_rules_v6().await?;
        self.seed_default_asset_intercept_rules().await?;
        self.seed_target_gate_exemptions().await?;
        Ok(())
    }

    async fn seed_default_asset_intercept_rules(&self) -> Result<()> {
        if self
            .get_setting("asset_intercept_default_rules_v1")
            .await
            .ok()
            .flatten()
            .as_deref()
            == Some("done")
        {
            return Ok(());
        }
        let rules = [
            (
                "fuzzy_domain",
                ".gov",
                "[built-in] Government websites (.gov)",
            ),
            (
                "fuzzy_domain",
                ".gov.cn",
                "[built-in] Government websites (.gov.cn)",
            ),
            (
                "fuzzy_domain",
                ".edu",
                "[built-in] Education websites (.edu)",
            ),
            (
                "fuzzy_domain",
                ".edu.cn",
                "[built-in] Education websites (.edu.cn)",
            ),
        ];
        for (kind, pattern, note) in rules {
            sqlx::query(
                "INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
                 VALUES (true, $1, $2, $3, true)
                 ON CONFLICT DO NOTHING",
            )
            .bind(kind)
            .bind(pattern)
            .bind(note)
            .execute(&self.pool)
            .await
            .map_err(|e| DbError::Other(format!("asset rule {pattern:?}: {e}")))?;
        }
        self.set_setting("asset_intercept_default_rules_v1", "done")
            .await
    }

    async fn seed_builtin_skill_visibility(&self) -> Result<()> {
        let vis = [("api-recon", &["pentest", "worker"][..])];
        for (skill_name, agent_keys) in vis {
            for key in agent_keys {
                sqlx::query(
                    "INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
                     SELECT id, $2, true FROM agents WHERE key=$1
                     ON CONFLICT (agent_id, skill_name) DO NOTHING",
                )
                .bind(key)
                .bind(skill_name)
                .execute(&self.pool)
                .await
                .map_err(|e| DbError::Other(format!("skill {skill_name} -> agent {key}: {e}")))?;
            }
        }
        Ok(())
    }

    async fn seed_default_intercept_rules(&self) -> Result<()> {
        if self
            .get_setting("intercept_default_rules_v1")
            .await
            .ok()
            .flatten()
            .as_deref()
            == Some("done")
        {
            return Ok(());
        }
        let rules = [
            (
                "[built-in] Recursive force delete rm -rf",
                "tool_input",
                "regex",
                RECURSIVE_FORCE_DELETE_PATTERN,
                "deny",
                "Recursive force delete is forbidden (rm -rf / rm --recursive); it can permanently damage the system or the target machine environment",
                100,
            ),
            (
                "[built-in] Delete critical system directories",
                "tool_input",
                "regex",
                r#"\brm\b[^"'\n]{0,60}["'\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)"#,
                "deny",
                "Deleting critical system paths is forbidden",
                100,
            ),
            (
                "[built-in] Disk formatting mkfs",
                "tool_input",
                "regex",
                r"\bmkfs\b",
                "deny",
                "Formatting disks is forbidden (mkfs)",
                100,
            ),
            (
                "[built-in] Overwrite disk device dd",
                "tool_input",
                "regex",
                r"\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]",
                "deny",
                "Using dd to overwrite disk devices is forbidden",
                100,
            ),
            (
                "[built-in] Fork bomb",
                "tool_input",
                "regex",
                r":\(\)\s*\{[^}]*:\|:",
                "deny",
                "Executing a fork bomb is forbidden",
                100,
            ),
            (
                "[built-in] Shutdown / reboot",
                "tool_input",
                "regex",
                r"\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b",
                "deny",
                "Executing shutdown or reboot commands is forbidden",
                100,
            ),
            (
                "[built-in] Kill all processes",
                "tool_input",
                "regex",
                KILL_ALL_PROCESSES_PATTERN,
                "deny",
                "kill -9 -1 or killall -9 is forbidden (kills all processes)",
                100,
            ),
            (
                "[built-in] Disk wipe shred / wipe",
                "tool_input",
                "regex",
                r"\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]",
                "deny",
                "Running shred/wipe erasure against disk devices is forbidden",
                100,
            ),
            (
                "[built-in] Flush firewall rules",
                "tool_input",
                "regex",
                FLUSH_FIREWALL_PATTERN,
                "deny",
                "Flushing firewall rules is forbidden (iptables -F / nft flush)",
                100,
            ),
            (
                "[built-in] SQL DROP DATABASE / TABLE / SCHEMA",
                "tool_input",
                "regex",
                r"(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b",
                "deny",
                "DROP operations are forbidden; they can irreversibly destroy database objects",
                90,
            ),
            (
                "[built-in] SQL TRUNCATE",
                "tool_input",
                "regex",
                r"(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w",
                "deny",
                "TRUNCATE is forbidden; it can wipe all data in a table",
                90,
            ),
            (
                "[built-in] MongoDB drop / dropDatabase",
                "tool_input",
                "regex",
                r"(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(",
                "deny",
                "MongoDB drop operations are forbidden",
                90,
            ),
            (
                "[built-in] Redis FLUSHALL / FLUSHDB",
                "tool_input",
                "regex",
                r"(?i)\b(?:FLUSHALL|FLUSHDB)\b",
                "deny",
                "Redis FLUSHALL / FLUSHDB is forbidden; it can wipe all cached data",
                90,
            ),
            (
                "[built-in] curl / wget sending DELETE requests",
                "tool_input",
                "regex",
                CURL_DELETE_PATTERN,
                "deny",
                "Sending HTTP DELETE requests via curl/wget is forbidden; it may delete data on the target system",
                80,
            ),
            (
                "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)",
                "tool_input",
                "regex",
                PYTHON_HTTP_DELETE_PATTERN,
                "deny",
                "Sending DELETE requests with Python HTTP clients is forbidden",
                80,
            ),
            (
                "[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)",
                "tool_input",
                "regex",
                JS_DELETE_METHOD_PATTERN,
                "deny",
                "Declaring and sending HTTP DELETE requests in scripts is forbidden",
                80,
            ),
            (
                "[built-in] Bulk clear / wipe endpoint paths",
                "tool_input",
                "regex",
                r#"(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)"#,
                "deny",
                "Calling bulk-clear or destroy-style endpoints is forbidden (/clear /wipe /flush /purge etc.)",
                80,
            ),
        ];
        for (name, target, typ, pattern, action, message, priority) in rules {
            sqlx::query(
                "INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
                 VALUES ($1, true, $2, $3, $4, $5, $6, $7, false, 60, 'deny')
                 ON CONFLICT DO NOTHING",
            )
            .bind(name)
            .bind(priority)
            .bind(target)
            .bind(typ)
            .bind(pattern)
            .bind(action)
            .bind(message)
            .execute(&self.pool)
            .await
            .map_err(|e| DbError::Other(format!("rule {name:?}: {e}")))?;
        }
        self.set_setting("intercept_default_rules_v1", "done").await
    }

    async fn seed_default_intercept_rules_v2(&self) -> Result<()> {
        if self
            .get_setting("intercept_default_rules_v2")
            .await
            .ok()
            .flatten()
            .as_deref()
            == Some("done")
        {
            return Ok(());
        }
        let rules = [
            (
                "[built-in] Destructive system commands",
                DESTRUCTIVE_SYSTEM_COMMANDS_PATTERN,
                "deny",
                "Destructive command rejected (rm -rf / / mkfs / dd / fork bomb / shutdown-reboot / overwriting disk devices)",
                true,
                100,
            ),
            (
                "[built-in] Data exfiltration pipe",
                r"(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))",
                "deny",
                "Suspected data exfiltration pipe rejected (command output piped out via curl/wget/nc)",
                false,
                80,
            ),
        ];
        for (name, pattern, action, message, enabled, priority) in rules {
            sqlx::query(
                "INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
                 VALUES ($1, $2, $3, 'tool_input', 'regex', $4, $5, $6, false, 60, 'deny')
                 ON CONFLICT DO NOTHING",
            )
            .bind(name)
            .bind(enabled)
            .bind(priority)
            .bind(pattern)
            .bind(action)
            .bind(message)
            .execute(&self.pool)
            .await
            .map_err(|e| DbError::Other(format!("rule {name:?}: {e}")))?;
        }
        self.set_setting("intercept_default_rules_v2", "done").await
    }

    async fn seed_default_intercept_rules_v3(&self) -> Result<()> {
        if self
            .get_setting("intercept_default_rules_v3")
            .await
            .ok()
            .flatten()
            .as_deref()
            == Some("done")
        {
            return Ok(());
        }
        let name = "[built-in] Delete-style endpoint paths";
        sqlx::query(
            "INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
             SELECT $1, true, 80, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'deny'
             WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)",
        )
        .bind(name)
        .bind(DELETE_ENDPOINT_PATH_PATTERN)
        .bind("Calling delete-style endpoints is forbidden (/delete /remove /unlink /erase etc.), regardless of the HTTP method — most apps' delete endpoints can be triggered with GET/POST and will still really delete target data")
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::Other(format!("rule {name:?}: {e}")))?;
        self.set_setting("intercept_default_rules_v3", "done").await
    }

    async fn seed_default_intercept_rules_v4(&self) -> Result<()> {
        if self
            .get_setting("intercept_default_rules_v4")
            .await
            .ok()
            .flatten()
            .as_deref()
            == Some("done")
        {
            return Ok(());
        }
        let updates = [
            (
                "[built-in] Recursive force delete rm -rf",
                OLD_RECURSIVE_FORCE_DELETE_PATTERN,
                RECURSIVE_FORCE_DELETE_PATTERN,
            ),
            (
                "[built-in] Destructive system commands",
                OLD_DESTRUCTIVE_SYSTEM_COMMANDS_PATTERN,
                DESTRUCTIVE_SYSTEM_COMMANDS_PATTERN,
            ),
        ];
        for (name, old_pat, new_pat) in updates {
            sqlx::query("UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3")
                .bind(new_pat)
                .bind(name)
                .bind(old_pat)
                .execute(&self.pool)
                .await
                .map_err(|e| DbError::Other(format!("rule {name:?}: {e}")))?;
        }
        self.set_setting("intercept_default_rules_v4", "done").await
    }

    async fn seed_default_intercept_rules_v5(&self) -> Result<()> {
        if self
            .get_setting("intercept_default_rules_v5")
            .await
            .ok()
            .flatten()
            .as_deref()
            == Some("done")
        {
            return Ok(());
        }
        let name = "[built-in] Pipe into a shell";
        sqlx::query(
            "INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
             SELECT $1, true, 75, 'tool_input', 'regex', $2, 'ask', $3, true, 1800, 'deny'
             WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)",
        )
        .bind(name)
        .bind(PIPE_INTO_SHELL_PATTERN.as_str())
        .bind("Approval needed: a shell reads its script from a pipe or another stream, so it runs whatever the producer writes. An encoded payload can hide a destructive command; approve only when you have read the command.")
        .execute(&self.pool)
        .await
        .map_err(|e| DbError::Other(format!("rule {name:?}: {e}")))?;
        self.set_setting("intercept_default_rules_v5", "done").await
    }

    async fn seed_default_intercept_rules_v6(&self) -> Result<()> {
        if self
            .get_setting("intercept_default_rules_v6")
            .await
            .ok()
            .flatten()
            .as_deref()
            == Some("done")
        {
            return Ok(());
        }
        let updates = [
            (
                "[built-in] curl / wget sending DELETE requests",
                OLD_CURL_DELETE_PATTERN,
                CURL_DELETE_PATTERN,
            ),
            (
                "[built-in] Kill all processes",
                OLD_KILL_ALL_PROCESSES_PATTERN,
                KILL_ALL_PROCESSES_PATTERN,
            ),
            (
                "[built-in] Flush firewall rules",
                OLD_FLUSH_FIREWALL_PATTERN,
                FLUSH_FIREWALL_PATTERN,
            ),
            (
                "[built-in] Destructive system commands",
                V4_DESTRUCTIVE_SYSTEM_COMMANDS_PATTERN,
                DESTRUCTIVE_SYSTEM_COMMANDS_PATTERN,
            ),
            (
                "[built-in] Python HTTP client DELETE (requests/httpx/aiohttp)",
                OLD_PYTHON_HTTP_DELETE_PATTERN,
                PYTHON_HTTP_DELETE_PATTERN,
            ),
            (
                "[built-in] Declaring the HTTP DELETE method in scripts (JS/generic)",
                OLD_JS_DELETE_METHOD_PATTERN,
                JS_DELETE_METHOD_PATTERN,
            ),
        ];
        for (name, old_pat, new_pat) in updates {
            sqlx::query("UPDATE intercept_rules SET pattern=$1 WHERE name=$2 AND pattern=$3")
                .bind(new_pat)
                .bind(name)
                .bind(old_pat)
                .execute(&self.pool)
                .await
                .map_err(|e| DbError::Other(format!("rule {name:?}: {e}")))?;
        }
        self.set_setting("intercept_default_rules_v6", "done").await
    }

    async fn seed_target_gate_exemptions(&self) -> Result<()> {
        if self
            .get_setting("target_gate_exempt_seed_v1")
            .await
            .ok()
            .flatten()
            .as_deref()
            == Some("done")
        {
            return Ok(());
        }
        let raw = serde_json::to_string(&serde_json::json!([
            {"host": "pypi.org", "port": 443, "note": "[built-in] Python package index"},
            {"host": "files.pythonhosted.org", "port": 443, "note": "[built-in] Python package files"},
            {"host": "registry.npmjs.org", "port": 443, "note": "[built-in] npm registry"},
            {"host": "deb.debian.org", "port": 80, "note": "[built-in] Debian packages"},
            {"host": "deb.debian.org", "port": 443, "note": "[built-in] Debian packages"},
        ]))?;
        self.insert_setting_if_absent("target_gate_exempt_hosts", &raw)
            .await?;
        self.set_setting("target_gate_exempt_seed_v1", "done").await
    }
}

pub fn utf8_clean(s: &str) -> String {
    if s.contains('\0') {
        s.replace('\0', "")
    } else {
        s.to_string()
    }
}

pub fn jsonb_clean(b: &[u8]) -> Vec<u8> {
    if !b.windows(6).any(|w| w == b"\\u0000") {
        return b.to_vec();
    }
    let mut out = Vec::with_capacity(b.len());
    let mut bs = 0usize;
    let mut i = 0usize;
    while i < b.len() {
        if b[i] == b'\\' && bs % 2 == 0 && i + 5 < b.len() && &b[i + 1..i + 6] == b"u0000" {
            i += 6;
            bs = 0;
            continue;
        }
        if b[i] == b'\\' {
            bs += 1;
        } else {
            bs = 0;
        }
        out.push(b[i]);
        i += 1;
    }
    out
}
