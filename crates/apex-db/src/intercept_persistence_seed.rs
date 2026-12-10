use crate::db::DB;
use crate::error::{DbError, Result};

impl DB {
    pub(crate) async fn seed_persistence_approval_rules(&self) -> Result<()> {
        if self
            .get_setting("intercept_persistence_rules_v1")
            .await?
            .as_deref()
            == Some("done")
        {
            return Ok(());
        }
        let rules = [
            (
                "[built-in] Persistent change: custom tool",
                r"^(?:create_custom_tool|update_custom_tool)$",
                "Approval needed: the agent asks to create or change a custom tool. It is stored on the platform and its code runs on this server in later calls. Approve only code you have read.",
            ),
            (
                "[built-in] Persistent change: MCP server",
                r"^(?:create_mcp|update_mcp)$",
                "Approval needed: the agent asks to add or change an MCP server. A stdio entry starts its command on this server; an HTTP or SSE entry sends its headers to its URL.",
            ),
            (
                "[built-in] Persistent change: skill",
                r"^(?:create_skill|update_skill_file)$",
                "Approval needed: the agent asks to create or change a skill file. Every agent that sees the skill loads its content as instructions.",
            ),
        ];

        for (name, pattern, message) in rules {
            sqlx::query(
                "INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
                 SELECT $1, true, 95, 'tool_name', 'regex', $2, 'ask', $3, false, 60, 'deny'
                 WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)",
            )
            .bind(name)
            .bind(pattern)
            .bind(message)
            .execute(&self.pool)
            .await
            .map_err(|e| DbError::Other(format!("rule {name:?}: {e}")))?;
        }
        self.set_setting("intercept_persistence_rules_v1", "done")
            .await
    }
}
