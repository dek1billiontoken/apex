use sqlx::Row;

use crate::db::DB;
use crate::error::{DbError, Result};

pub const BROWSER_MCP_NAME: &str = "browser";
pub const BROWSER_MCP_COMMAND: &str = "playwright-mcp";
pub const BROWSER_MCP_DIRECT_BIN_SETTING: &str = "browser_mcp_direct_bin_v1";
pub const BROWSER_MCP_SEED_ARGS: &str = r#"["--headless","--browser","chromium"]"#;

fn is_npx_meta_flag(a: &str) -> bool {
    matches!(a, "-y" | "--yes" | "--" | "-q" | "--quiet")
}

pub(crate) fn playwright_mcp_package_index(args: &[String]) -> Option<usize> {
    for (i, a) in args.iter().enumerate() {
        if is_npx_meta_flag(a) {
            continue;
        }
        if a == "@playwright/mcp" || a.starts_with("@playwright/mcp@") {
            return Some(i);
        }
        return None;
    }
    None
}

pub(crate) fn rewrite_stock_npx_browser_mcp(
    command: &str,
    args: &[String],
) -> (String, Vec<String>, bool) {
    if command != "npx" {
        return (command.to_string(), args.to_vec(), false);
    }
    let Some(idx) = playwright_mcp_package_index(args) else {
        return (command.to_string(), args.to_vec(), false);
    };
    let mut rest = args[idx + 1..].to_vec();
    if !has_cli_flag(&rest, "--headless") {
        rest.push("--headless".to_string());
    }
    if !has_cli_flag(&rest, "--browser") {
        rest.push("--browser".to_string());
        rest.push("chromium".to_string());
    }
    (BROWSER_MCP_COMMAND.to_string(), rest, true)
}

pub(crate) fn rewrite_browser_mcp_row(
    command: &str,
    args: &[String],
) -> (String, Vec<String>, bool) {
    let (cmd, mut out, mut ok) = rewrite_stock_npx_browser_mcp(command, args);
    if cmd == BROWSER_MCP_COMMAND && !has_cli_flag(&out, "--browser") {
        out.push("--browser".to_string());
        out.push("chromium".to_string());
        ok = true;
    }
    (cmd, out, ok)
}

pub(crate) fn has_cli_flag(args: &[String], flag: &str) -> bool {
    let eq = format!("{flag}=");
    args.iter().any(|a| a == flag || a.starts_with(&eq))
}

impl DB {
    pub(crate) async fn migrate_stock_browser_mcp(&self) -> Result<()> {
        if self
            .get_setting(BROWSER_MCP_DIRECT_BIN_SETTING)
            .await?
            .as_deref()
            == Some("done")
        {
            return Ok(());
        }
        let row =
            sqlx::query("SELECT COALESCE(command,''), args::text FROM mcp_servers WHERE name=$1")
                .bind(BROWSER_MCP_NAME)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| DbError::Other(format!("read browser mcp: {e}")))?;

        let Some(row) = row else {
            return self
                .set_setting(BROWSER_MCP_DIRECT_BIN_SETTING, "done")
                .await;
        };

        let command: String = row.try_get(0)?;
        let args_raw: Option<String> = row.try_get(1)?;
        let args: Vec<String> = match args_raw {
            Some(ref s) if !s.is_empty() => match serde_json::from_str(s) {
                Ok(v) => v,
                Err(_) => {
                    return self
                        .set_setting(BROWSER_MCP_DIRECT_BIN_SETTING, "done")
                        .await;
                }
            },
            _ => Vec::new(),
        };

        let (new_command, new_args, ok) = rewrite_browser_mcp_row(&command, &args);
        if ok {
            let raw = serde_json::to_string(&new_args)
                .map_err(|e| DbError::Other(format!("encode browser mcp args: {e}")))?;
            sqlx::query("UPDATE mcp_servers SET command=$1, args=$2::jsonb WHERE name=$3")
                .bind(&new_command)
                .bind(&raw)
                .bind(BROWSER_MCP_NAME)
                .execute(&self.pool)
                .await
                .map_err(|e| DbError::Other(format!("update browser mcp: {e}")))?;
        }
        self.set_setting(BROWSER_MCP_DIRECT_BIN_SETTING, "done")
            .await
    }
}
