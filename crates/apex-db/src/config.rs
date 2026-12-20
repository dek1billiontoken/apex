use std::collections::{HashMap, HashSet};
use std::time::Duration;

use apex_llmpolicy::Options;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::{Postgres, Row, Transaction};

use crate::db::DB;
use crate::error::{DbError, Result};
use crate::llmretry::RetryOverride;
use crate::secrets::{
    COL_LLM_HEADERS, COL_LLM_KEY, COL_LLM_PROXY, COL_MCP_ENV, open_secret, seal_secret,
};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LLMProfile {
    #[serde(flatten)]
    pub options: Options,
    pub id: i64,
    pub name: String,
    pub format: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub base_url: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub proxy: String,
    pub model: String,
    #[serde(skip)]
    pub api_key: String,
    #[serde(skip)]
    pub custom_headers: String,
    #[serde(skip)]
    pub clear_custom_headers: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub api_key_hint: String,
    pub rate_per_second: f64,
    pub rate_per_minute: f64,
    pub context_window_k: i32,
    pub thinking_type: String,
    pub reasoning_effort: String,
    pub is_default: bool,
    pub priority: i32,
    pub pool_exclude: bool,
    pub streaming: bool,
    pub max_tokens: i32,
    pub max_tokens_field: String,
    pub session_header_key: String,
    pub user_agent: String,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub price_input_per_m: f64,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub price_output_per_m: f64,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub price_cache_read_per_m: f64,
    #[serde(default, skip_serializing_if = "is_zero_f64")]
    pub price_cache_write_per_m: f64,
    #[serde(default)]
    pub retry: RetryOverride,
}

fn is_zero_f64(v: &f64) -> bool {
    *v == 0.0
}

const PROFILE_RETRY_COLS: &str = "COALESCE(retry_connect_attempts,0),COALESCE(retry_connect_interval_ms,0),COALESCE(retry_empty_attempts,0),COALESCE(retry_empty_interval_ms,0),COALESCE(retry_stream_attempts,0),COALESCE(retry_stream_interval_ms,0)";
const PROFILE_COLS: &str = "id,name,format,COALESCE(base_url,''),COALESCE(proxy,''),model,COALESCE(api_key_hint,''),rate_per_second,rate_per_minute,context_window_k,COALESCE(reasoning_effort,''),is_default,priority,pool_exclude,COALESCE(thinking_type,''),COALESCE(streaming,true),COALESCE(max_tokens,0),COALESCE(max_tokens_field,''),COALESCE(session_header_key,''),COALESCE(retry_connect_attempts,0),COALESCE(retry_connect_interval_ms,0),COALESCE(retry_empty_attempts,0),COALESCE(retry_empty_interval_ms,0),COALESCE(retry_stream_attempts,0),COALESCE(retry_stream_interval_ms,0),COALESCE(price_input_per_m,0)::float8,COALESCE(price_output_per_m,0)::float8,COALESCE(price_cache_read_per_m,0)::float8,COALESCE(price_cache_write_per_m,0)::float8,COALESCE(user_agent,''),COALESCE(custom_headers,''),COALESCE(session_header_mode,'off'),COALESCE(session_recovery_mode,'off'),COALESCE(prompt_cache_key_mode,'off')";
const PROFILE_COLS_KEY: &str = "id,name,format,COALESCE(base_url,''),COALESCE(proxy,''),model,COALESCE(api_key,''),rate_per_second,rate_per_minute,context_window_k,COALESCE(reasoning_effort,''),is_default,priority,pool_exclude,COALESCE(thinking_type,''),COALESCE(streaming,true),COALESCE(max_tokens,0),COALESCE(max_tokens_field,''),COALESCE(session_header_key,''),COALESCE(retry_connect_attempts,0),COALESCE(retry_connect_interval_ms,0),COALESCE(retry_empty_attempts,0),COALESCE(retry_empty_interval_ms,0),COALESCE(retry_stream_attempts,0),COALESCE(retry_stream_interval_ms,0),COALESCE(price_input_per_m,0)::float8,COALESCE(price_output_per_m,0)::float8,COALESCE(price_cache_read_per_m,0)::float8,COALESCE(price_cache_write_per_m,0)::float8,COALESCE(user_agent,''),COALESCE(custom_headers,''),COALESCE(session_header_mode,'off'),COALESCE(session_recovery_mode,'off'),COALESCE(prompt_cache_key_mode,'off')";

fn scan_profile(row: &sqlx::postgres::PgRow, with_key: bool) -> Result<LLMProfile> {
    let _ = PROFILE_RETRY_COLS;
    let mut p = LLMProfile::default();
    p.id = row.try_get(0)?;
    p.name = row.try_get(1)?;
    p.format = row.try_get(2)?;
    p.base_url = row.try_get(3)?;
    p.proxy = row.try_get(4)?;
    p.model = row.try_get(5)?;
    let secret_or_hint: String = row.try_get(6)?;
    if with_key {
        p.api_key = secret_or_hint;
    } else {
        p.api_key_hint = secret_or_hint;
    }
    p.rate_per_second = row.try_get(7)?;
    p.rate_per_minute = row.try_get(8)?;
    p.context_window_k = row.try_get(9)?;
    p.reasoning_effort = row.try_get(10)?;
    p.is_default = row.try_get(11)?;
    p.priority = row.try_get(12)?;
    p.pool_exclude = row.try_get(13)?;
    p.thinking_type = row.try_get(14)?;
    p.streaming = row.try_get(15)?;
    p.max_tokens = row.try_get(16)?;
    p.max_tokens_field = row.try_get(17)?;
    p.session_header_key = row.try_get(18)?;
    p.retry.connect.attempts = row.try_get(19)?;
    p.retry.connect.interval_ms = row.try_get(20)?;
    p.retry.empty.attempts = row.try_get(21)?;
    p.retry.empty.interval_ms = row.try_get(22)?;
    p.retry.stream.attempts = row.try_get(23)?;
    p.retry.stream.interval_ms = row.try_get(24)?;
    p.price_input_per_m = row.try_get(25)?;
    p.price_output_per_m = row.try_get(26)?;
    p.price_cache_read_per_m = row.try_get(27)?;
    p.price_cache_write_per_m = row.try_get(28)?;
    p.user_agent = row.try_get(29)?;
    p.custom_headers = row.try_get(30)?;
    p.options.session_header_mode = row.try_get(31)?;
    p.options.session_recovery_mode = row.try_get(32)?;
    p.options.prompt_cache_key_mode = row.try_get(33)?;

    p.proxy = open_secret(&COL_LLM_PROXY, &p.proxy)?;
    if !with_key {
        return Ok(p);
    }
    p.custom_headers = open_secret(&COL_LLM_HEADERS, &p.custom_headers)?;
    p.api_key = open_secret(&COL_LLM_KEY, &p.api_key)?;
    Ok(p)
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Agent {
    pub id: i64,
    pub key: String,
    pub name: String,
    pub description: String,
    pub role: String,
    pub builtin: bool,
    pub enabled: bool,
    pub llm_profile_id: Option<i64>,
    pub max_turns: i32,
    pub run_seconds: i32,
    pub web_search: bool,
    pub interactive_shell: bool,
    pub wrapup_prompt: String,
    pub wrapup_max_turns: i32,
    pub task_timeout_wrapup_prompt: String,
    pub task_timeout_wrapup_max_turns: i32,
    pub trigger_run_mode: String,
    pub trigger_merge_mode: String,
    pub trigger_max_parallel: i32,
}

const AGENT_COLS: &str = "id,key,name,COALESCE(description,''),role,builtin,enabled,COALESCE(max_turns,0),COALESCE(run_seconds,600),COALESCE(web_search,false),COALESCE(interactive_shell,false),COALESCE(wrapup_prompt,''),COALESCE(wrapup_max_turns,0),COALESCE(task_timeout_wrapup_prompt,''),COALESCE(task_timeout_wrapup_max_turns,0),COALESCE(trigger_run_mode,'serial'),COALESCE(trigger_merge_mode,'all'),COALESCE(trigger_max_parallel,5),llm_profile_id";

fn scan_agent(row: &sqlx::postgres::PgRow) -> Result<Agent> {
    Ok(Agent {
        id: row.try_get(0)?,
        key: row.try_get(1)?,
        name: row.try_get(2)?,
        description: row.try_get(3)?,
        role: row.try_get(4)?,
        builtin: row.try_get(5)?,
        enabled: row.try_get(6)?,
        max_turns: row.try_get(7)?,
        run_seconds: row.try_get(8)?,
        web_search: row.try_get(9)?,
        interactive_shell: row.try_get(10)?,
        wrapup_prompt: row.try_get(11)?,
        wrapup_max_turns: row.try_get(12)?,
        task_timeout_wrapup_prompt: row.try_get(13)?,
        task_timeout_wrapup_max_turns: row.try_get(14)?,
        trigger_run_mode: row.try_get(15)?,
        trigger_merge_mode: row.try_get(16)?,
        trigger_max_parallel: row.try_get(17)?,
        llm_profile_id: row.try_get(18)?,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptVar {
    pub name: String,
    pub description: String,
    pub example: String,
    pub source: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PromptVersion {
    pub version: i32,
    pub template_text: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    pub ts: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MCPServer {
    pub id: i64,
    pub name: String,
    pub transport: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub command: String,
    pub args: Value,
    pub env: Value,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    pub enabled: bool,
    pub insecure: bool,
    pub timeout_seconds: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_connect_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_connect_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_connect_err: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MCPTool {
    pub name: String,
    pub description: String,
}

pub(crate) async fn lock_llm_profile_for_reference(
    tx: &mut Transaction<'_, Postgres>,
    profile_id: Option<i64>,
) -> Result<()> {
    let Some(pid) = profile_id else {
        return Ok(());
    };
    let locked: Option<i64> =
        sqlx::query_scalar("SELECT id FROM llm_profiles WHERE id=$1 FOR KEY SHARE")
            .bind(pid)
            .fetch_optional(&mut **tx)
            .await?;
    if locked.is_none() {
        return Err(DbError::NotFound("LLM profile not found".into()));
    }
    Ok(())
}

impl DB {
    pub async fn list_profiles(&self) -> Result<Vec<LLMProfile>> {
        let sql = format!("SELECT {PROFILE_COLS} FROM llm_profiles ORDER BY id");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_all(&self.pool).await?;
        rows.iter().map(|r| scan_profile(r, false)).collect()
    }

    pub async fn active_profile(&self) -> Result<Option<LLMProfile>> {
        let sql = format!("SELECT {PROFILE_COLS_KEY} FROM llm_profiles WHERE is_default LIMIT 1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_optional(&self.pool).await?;
        row.as_ref().map(|r| scan_profile(r, true)).transpose()
    }

    pub async fn profile_by_id(&self, id: i64) -> Result<Option<LLMProfile>> {
        let sql = format!("SELECT {PROFILE_COLS_KEY} FROM llm_profiles WHERE id=$1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(id).fetch_optional(&self.pool).await?;
        row.as_ref().map(|r| scan_profile(r, true)).transpose()
    }

    pub async fn pool_profiles(&self) -> Result<Vec<LLMProfile>> {
        let sql = format!(
            "SELECT {PROFILE_COLS_KEY} FROM llm_profiles
             WHERE (COALESCE(api_key,'') <> '' OR format='ollama') AND (is_default OR NOT pool_exclude)
             ORDER BY is_default DESC, priority DESC, id ASC"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_all(&self.pool).await?;
        rows.iter().map(|r| scan_profile(r, true)).collect()
    }

    pub async fn save_profile(&self, p: &mut LLMProfile) -> Result<i64> {
        p.options = p.options.normalize(&p.session_header_key)?;
        p.api_key = p.api_key.trim().to_string();
        let mut hint = p.api_key_hint.clone();
        if p.api_key.len() >= 4 {
            hint = format!("…{}", &p.api_key[p.api_key.len() - 4..]);
        }
        let key = seal_secret(&COL_LLM_KEY, &p.api_key)?;
        let proxy = seal_secret(&COL_LLM_PROXY, &p.proxy)?;

        let mut replace_headers = !p.custom_headers.is_empty() || p.clear_custom_headers;
        if p.format != "bedrock-gateway" {
            p.custom_headers.clear();
            replace_headers = true;
        }
        let header_value = if replace_headers {
            seal_secret(&COL_LLM_HEADERS, &p.custom_headers)?
        } else {
            String::new()
        };
        let r = p.retry.clamped();
        if p.id == 0 {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO llm_profiles(name,format,base_url,proxy,model,api_key,api_key_hint,rate_per_second,rate_per_minute,context_window_k,reasoning_effort,priority,pool_exclude,thinking_type,streaming,max_tokens,max_tokens_field,session_header_key,retry_connect_attempts,retry_connect_interval_ms,retry_empty_attempts,retry_empty_interval_ms,retry_stream_attempts,retry_stream_interval_ms,user_agent,custom_headers,session_header_mode,session_recovery_mode,prompt_cache_key_mode)
                 VALUES ($1,$2,NULLIF($3,''),NULLIF($4,''),$5,NULLIF($6,''),NULLIF($7,''),$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25,$26,$27,$28,$29) RETURNING id",
            )
            .bind(&p.name)
            .bind(&p.format)
            .bind(&p.base_url)
            .bind(&proxy)
            .bind(&p.model)
            .bind(&key)
            .bind(&hint)
            .bind(p.rate_per_second)
            .bind(p.rate_per_minute)
            .bind(p.context_window_k)
            .bind(&p.reasoning_effort)
            .bind(p.priority)
            .bind(p.pool_exclude)
            .bind(&p.thinking_type)
            .bind(p.streaming)
            .bind(p.max_tokens)
            .bind(&p.max_tokens_field)
            .bind(&p.session_header_key)
            .bind(r.connect.attempts)
            .bind(r.connect.interval_ms)
            .bind(r.empty.attempts)
            .bind(r.empty.interval_ms)
            .bind(r.stream.attempts)
            .bind(r.stream.interval_ms)
            .bind(&p.user_agent)
            .bind(&header_value)
            .bind(&p.options.session_header_mode)
            .bind(&p.options.session_recovery_mode)
            .bind(&p.options.prompt_cache_key_mode)
            .fetch_one(&self.pool)
            .await?;
            self.save_profile_prices(id, p).await?;
            return Ok(id);
        }

        if p.api_key.is_empty() {
            sqlx::query(
                "UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,
                 api_key=CASE WHEN $2='bedrock-gateway' AND (format <> $2 OR COALESCE(base_url,'') <> $3) THEN '' ELSE api_key END,
                 api_key_hint=CASE WHEN $2='bedrock-gateway' AND (format <> $2 OR COALESCE(base_url,'') <> $3) THEN '' ELSE api_key_hint END,
                 rate_per_second=$6,rate_per_minute=$7,context_window_k=$8,reasoning_effort=$9,priority=$10,pool_exclude=$11,
                 thinking_type=$12,streaming=$13,max_tokens=$14,max_tokens_field=$15,session_header_key=$16,
                 retry_connect_attempts=$17,retry_connect_interval_ms=$18,retry_empty_attempts=$19,retry_empty_interval_ms=$20,
                 retry_stream_attempts=$21,retry_stream_interval_ms=$22,user_agent=$23,
                 custom_headers=CASE WHEN $25 THEN $26 WHEN format <> $2 OR COALESCE(base_url,'') <> $3 THEN '' ELSE custom_headers END,
                 session_header_mode=$27,session_recovery_mode=$28,prompt_cache_key_mode=$29 WHERE id=$24",
            )
            .bind(&p.name)
            .bind(&p.format)
            .bind(&p.base_url)
            .bind(&proxy)
            .bind(&p.model)
            .bind(p.rate_per_second)
            .bind(p.rate_per_minute)
            .bind(p.context_window_k)
            .bind(&p.reasoning_effort)
            .bind(p.priority)
            .bind(p.pool_exclude)
            .bind(&p.thinking_type)
            .bind(p.streaming)
            .bind(p.max_tokens)
            .bind(&p.max_tokens_field)
            .bind(&p.session_header_key)
            .bind(r.connect.attempts)
            .bind(r.connect.interval_ms)
            .bind(r.empty.attempts)
            .bind(r.empty.interval_ms)
            .bind(r.stream.attempts)
            .bind(r.stream.interval_ms)
            .bind(&p.user_agent)
            .bind(p.id)
            .bind(replace_headers)
            .bind(&header_value)
            .bind(&p.options.session_header_mode)
            .bind(&p.options.session_recovery_mode)
            .bind(&p.options.prompt_cache_key_mode)
            .execute(&self.pool)
            .await?;
            self.save_profile_prices(p.id, p).await?;
            return Ok(p.id);
        }

        sqlx::query(
            "UPDATE llm_profiles SET name=$1,format=$2,base_url=NULLIF($3,''),proxy=NULLIF($4,''),model=$5,api_key=$6,api_key_hint=$7,
             rate_per_second=$8,rate_per_minute=$9,context_window_k=$10,reasoning_effort=$11,priority=$12,pool_exclude=$13,
             thinking_type=$14,streaming=$15,max_tokens=$16,max_tokens_field=$17,session_header_key=$18,
             retry_connect_attempts=$19,retry_connect_interval_ms=$20,retry_empty_attempts=$21,retry_empty_interval_ms=$22,
             retry_stream_attempts=$23,retry_stream_interval_ms=$24,user_agent=$25,
             custom_headers=CASE WHEN $27 THEN $28 WHEN format <> $2 OR COALESCE(base_url,'') <> $3 THEN '' ELSE custom_headers END,
             session_header_mode=$29,session_recovery_mode=$30,prompt_cache_key_mode=$31 WHERE id=$26",
        )
        .bind(&p.name)
        .bind(&p.format)
        .bind(&p.base_url)
        .bind(&proxy)
        .bind(&p.model)
        .bind(&key)
        .bind(&hint)
        .bind(p.rate_per_second)
        .bind(p.rate_per_minute)
        .bind(p.context_window_k)
        .bind(&p.reasoning_effort)
        .bind(p.priority)
        .bind(p.pool_exclude)
        .bind(&p.thinking_type)
        .bind(p.streaming)
        .bind(p.max_tokens)
        .bind(&p.max_tokens_field)
        .bind(&p.session_header_key)
        .bind(r.connect.attempts)
        .bind(r.connect.interval_ms)
        .bind(r.empty.attempts)
        .bind(r.empty.interval_ms)
        .bind(r.stream.attempts)
        .bind(r.stream.interval_ms)
        .bind(&p.user_agent)
        .bind(p.id)
        .bind(replace_headers)
        .bind(&header_value)
        .bind(&p.options.session_header_mode)
        .bind(&p.options.session_recovery_mode)
        .bind(&p.options.prompt_cache_key_mode)
        .execute(&self.pool)
        .await?;
        self.save_profile_prices(p.id, p).await?;
        Ok(p.id)
    }

    async fn save_profile_prices(&self, id: i64, p: &LLMProfile) -> Result<()> {
        sqlx::query(
            "UPDATE llm_profiles SET price_input_per_m=($1),price_output_per_m=($2),price_cache_read_per_m=($3),price_cache_write_per_m=($4) WHERE id=$5",
        )
        .bind(p.price_input_per_m)
        .bind(p.price_output_per_m)
        .bind(p.price_cache_read_per_m)
        .bind(p.price_cache_write_per_m)
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn delete_profile(&self, id: i64) -> Result<()> {
        const MAX_ATTEMPTS: usize = 8;
        let fut = async {
            for _ in 0..MAX_ATTEMPTS {
                let retry = self.delete_profile_once(id).await?;
                if !retry {
                    return Ok(());
                }
            }
            Err(DbError::Conflict(format!(
                "LLM profile references changed while deleting; retry the request: profile {id}"
            )))
        };
        tokio::time::timeout(Duration::from_secs(15), fut)
            .await
            .map_err(|_| DbError::Other("delete profile timed out".into()))?
    }

    async fn delete_profile_once(&self, id: i64) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let locked_tasks: HashSet<i64> = sqlx::query_scalar(
            "SELECT t.id FROM tasks t
             WHERE t.llm_profile_id=$1
                OR t.active_llm_profile_id=$1
                OR EXISTS (SELECT 1 FROM task_llm_profiles x WHERE x.task_id=t.id AND x.profile_id=$1)
             ORDER BY t.id FOR UPDATE OF t",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .collect();

        let locked_agents: HashSet<i64> = sqlx::query_scalar(
            "SELECT id FROM agents WHERE llm_profile_id=$1 ORDER BY id FOR UPDATE",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .collect();

        let locked_convs: HashSet<i64> = sqlx::query_scalar(
            "SELECT id FROM conversations WHERE llm_profile_id=$1 ORDER BY id FOR UPDATE",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?
        .into_iter()
        .collect();

        let is_default: Option<bool> =
            sqlx::query_scalar("SELECT is_default FROM llm_profiles WHERE id=$1 FOR UPDATE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(is_default) = is_default else {
            return Err(DbError::NotFound("LLM profile not found".into()));
        };
        if is_default {
            return Err(DbError::Conflict(
                "cannot delete the active LLM profile; activate another profile first".into(),
            ));
        }

        let refs: Vec<(String, i64)> = sqlx::query_as(
            "SELECT ref_kind, ref_id FROM (
                SELECT 'task'::text AS ref_kind, t.id AS ref_id
                FROM tasks t
                WHERE t.llm_profile_id=$1
                   OR t.active_llm_profile_id=$1
                   OR EXISTS (SELECT 1 FROM task_llm_profiles x WHERE x.task_id=t.id AND x.profile_id=$1)
                UNION ALL
                SELECT 'agent', a.id FROM agents a WHERE a.llm_profile_id=$1
                UNION ALL
                SELECT 'conversation', c.id FROM conversations c WHERE c.llm_profile_id=$1
             ) refs ORDER BY ref_kind, ref_id",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;

        for (kind, row_id) in refs {
            let locked = match kind.as_str() {
                "task" => locked_tasks.contains(&row_id),
                "agent" => locked_agents.contains(&row_id),
                "conversation" => locked_convs.contains(&row_id),
                _ => false,
            };
            if !locked {
                return Ok(true);
            }
        }

        let affected: Vec<(i64, i32, bool)> = sqlx::query_as(
            "SELECT x.task_id, x.position, COALESCE(t.active_llm_profile_id=$1, false)
             FROM task_llm_profiles x
             JOIN tasks t ON t.id=x.task_id
             WHERE x.profile_id=$1
             ORDER BY x.task_id",
        )
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;

        sqlx::query("DELETE FROM llm_profiles WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;

        for (task_id, position, was_active) in affected {
            if !was_active {
                sqlx::query("UPDATE tasks SET llm_chain_revision=llm_chain_revision+1 WHERE id=$1")
                    .bind(task_id)
                    .execute(&mut *tx)
                    .await?;
                continue;
            }
            let next: Option<i64> = sqlx::query_scalar(
                "SELECT profile_id FROM task_llm_profiles
                 WHERE task_id=$1 AND position>$2 AND status='ready'
                 ORDER BY position LIMIT 1",
            )
            .bind(task_id)
            .bind(position)
            .fetch_optional(&mut *tx)
            .await?;

            if let Some(next_id) = next {
                sqlx::query(
                    "UPDATE tasks SET active_llm_profile_id=$2, llm_profile_id=$2, llm_chain_revision=llm_chain_revision+1 WHERE id=$1",
                )
                .bind(task_id)
                .bind(next_id)
                .execute(&mut *tx)
                .await?;
            } else {
                sqlx::query("DELETE FROM task_llm_profiles WHERE task_id=$1")
                    .bind(task_id)
                    .execute(&mut *tx)
                    .await?;
                sqlx::query(
                    "UPDATE tasks SET active_llm_profile_id=NULL, llm_profile_id=NULL, llm_chain_revision=llm_chain_revision+1 WHERE id=$1",
                )
                .bind(task_id)
                .execute(&mut *tx)
                .await?;
            }
        }
        tx.commit().await?;
        Ok(false)
    }

    pub async fn set_active_profile(&self, id: i64) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE llm_profiles SET is_default=false WHERE is_default")
            .execute(&mut *tx)
            .await?;
        let res = sqlx::query("UPDATE llm_profiles SET is_default=true WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        if res.rows_affected() != 1 {
            return Err(DbError::NotFound("LLM profile not found".into()));
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn list_agents(&self) -> Result<Vec<Agent>> {
        let sql = format!("SELECT {AGENT_COLS} FROM agents ORDER BY id");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_all(&self.pool).await?;
        rows.iter().map(scan_agent).collect()
    }

    pub async fn get_agent_by_key(&self, key: &str) -> Result<Option<Agent>> {
        let sql = format!("SELECT {AGENT_COLS} FROM agents WHERE key=$1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(key).fetch_optional(&self.pool).await?;
        row.as_ref().map(scan_agent).transpose()
    }

    pub async fn agent_binding_counts(
        &self,
    ) -> Result<(HashMap<i64, i64>, HashMap<i64, i64>, HashMap<String, i64>)> {
        let mut mcp = HashMap::new();
        let mut skill = HashMap::new();
        let mut tools = HashMap::new();

        let rows: Vec<(i64, i64)> = sqlx::query_as(
            "SELECT agent_id, count(DISTINCT resource_id)::bigint FROM agent_visibility WHERE resource_kind='mcp' AND enabled GROUP BY agent_id",
        )
        .fetch_all(&self.pool)
        .await?;
        for (id, n) in rows {
            mcp.insert(id, n);
        }

        let rows: Vec<(i64, i64)> = sqlx::query_as(
            "SELECT agent_id, count(*)::bigint FROM agent_skill_visibility WHERE enabled GROUP BY agent_id",
        )
        .fetch_all(&self.pool)
        .await?;
        for (id, n) in rows {
            skill.insert(id, n);
        }

        let rows: Vec<(String, i64)> = sqlx::query_as(
            "SELECT elem, count(*)::bigint FROM tools, jsonb_array_elements_text(agents) AS elem GROUP BY elem",
        )
        .fetch_all(&self.pool)
        .await?;
        for (k, n) in rows {
            tools.insert(k, n);
        }
        Ok((mcp, skill, tools))
    }

    pub async fn create_agent(&self, key: &str, name: &str, description: &str) -> Result<Agent> {
        let sql = format!(
            "INSERT INTO agents(key, name, description, role, builtin, enabled)
             VALUES ($1, $2, NULLIF($3,''), 'assistant', false, true)
             RETURNING {AGENT_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(key)
            .bind(name)
            .bind(description)
            .fetch_one(&self.pool)
            .await?;
        scan_agent(&row)
    }

    pub async fn update_agent_meta(&self, key: &str, name: &str, description: &str) -> Result<()> {
        sqlx::query("UPDATE agents SET name=$2, description=NULLIF($3,'') WHERE key=$1 AND builtin=false")
            .bind(key)
            .bind(name)
            .bind(description)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn delete_agent(&self, key: &str) -> Result<()> {
        sqlx::query("DELETE FROM agents WHERE key=$1 AND builtin=false")
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_agent_max_turns(&self, key: &str, max_turns: i32) -> Result<()> {
        let max_turns = max_turns.max(0);
        sqlx::query("UPDATE agents SET max_turns=$1 WHERE key=$2")
            .bind(max_turns)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_agent_llm_profile(&self, key: &str, id: Option<i64>) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        let agent_id: Option<i64> =
            sqlx::query_scalar("SELECT id FROM agents WHERE key=$1 FOR UPDATE")
                .bind(key)
                .fetch_optional(&mut *tx)
                .await?;
        let Some(agent_id) = agent_id else {
            tx.commit().await?;
            return Ok(());
        };
        lock_llm_profile_for_reference(&mut tx, id).await?;
        sqlx::query("UPDATE agents SET llm_profile_id=$1 WHERE id=$2")
            .bind(id)
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn set_agent_web_search(&self, key: &str, on: bool) -> Result<()> {
        sqlx::query("UPDATE agents SET web_search=$1 WHERE key=$2")
            .bind(on)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_agent_interactive_shell(&self, key: &str, on: bool) -> Result<()> {
        sqlx::query("UPDATE agents SET interactive_shell=$1 WHERE key=$2")
            .bind(on)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_agent_wrapup_prompt(&self, key: &str, prompt: &str) -> Result<()> {
        sqlx::query("UPDATE agents SET wrapup_prompt=$1 WHERE key=$2")
            .bind(prompt)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_agent_wrapup_max_turns(&self, key: &str, n: i32) -> Result<()> {
        sqlx::query("UPDATE agents SET wrapup_max_turns=$1 WHERE key=$2")
            .bind(n)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_agent_task_timeout_wrapup(
        &self,
        key: &str,
        prompt: &str,
        max_turns: i32,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE agents SET task_timeout_wrapup_prompt=$1, task_timeout_wrapup_max_turns=$2 WHERE key=$3",
        )
        .bind(prompt)
        .bind(max_turns)
        .bind(key)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn set_agent_run_seconds(&self, key: &str, run_secs: i32) -> Result<()> {
        let run_secs = run_secs.max(0);
        sqlx::query("UPDATE agents SET run_seconds=$1 WHERE key=$2")
            .bind(run_secs)
            .bind(key)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn set_agent_trigger_behavior(
        &self,
        key: &str,
        run_mode: &str,
        merge_mode: &str,
        max_parallel: i32,
    ) -> Result<()> {
        let run_mode = match run_mode {
            "serial" | "parallel" => run_mode,
            _ => "serial",
        };
        let merge_mode = match merge_mode {
            "by_task" | "all" | "none" => merge_mode,
            _ => "by_task",
        };
        let max_parallel = max_parallel.max(0);
        sqlx::query(
            "UPDATE agents SET trigger_run_mode=$1, trigger_merge_mode=$2, trigger_max_parallel=$3 WHERE key=$4",
        )
        .bind(run_mode)
        .bind(merge_mode)
        .bind(max_parallel)
        .bind(key)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn prompt_vars(&self, agent_id: i64) -> Result<Vec<PromptVar>> {
        let rows = sqlx::query(
            "SELECT var_name,COALESCE(description,''),COALESCE(example,''),source FROM agent_prompt_vars WHERE agent_id=$1 ORDER BY var_name",
        )
        .bind(agent_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(PromptVar {
                    name: r.try_get(0)?,
                    description: r.try_get(1)?,
                    example: r.try_get(2)?,
                    source: r.try_get(3)?,
                })
            })
            .collect()
    }

    pub async fn current_prompt(&self, agent_id: i64) -> Result<String> {
        let tmpl: Option<String> = sqlx::query_scalar(
            "SELECT p.template_text FROM agents a JOIN agent_prompts p ON p.id=a.current_prompt_id WHERE a.id=$1",
        )
        .bind(agent_id)
        .fetch_optional(&self.pool)
        .await?
        .flatten();
        Ok(tmpl.unwrap_or_default())
    }

    pub async fn seed_prompt_if_empty(&self, agent_id: i64, tmpl: &str) -> Result<()> {
        let cur: Option<i64> =
            sqlx::query_scalar("SELECT current_prompt_id FROM agents WHERE id=$1")
                .bind(agent_id)
                .fetch_one(&self.pool)
                .await?;
        if cur.is_some() {
            return Ok(());
        }
        let _ = self
            .save_prompt(agent_id, tmpl, "built-in default", "system")
            .await?;
        Ok(())
    }

    pub async fn reset_prompt_to_default(&self, agent_id: i64, tmpl: &str) -> Result<i32> {
        self.save_prompt(agent_id, tmpl, "restore to built-in default", "system")
            .await
    }

    pub async fn save_prompt(
        &self,
        agent_id: i64,
        template: &str,
        note: &str,
        by: &str,
    ) -> Result<i32> {
        let mut tx = self.pool.begin().await?;
        let ver: i32 = sqlx::query_scalar(
            "SELECT COALESCE(max(version),0)+1 FROM agent_prompts WHERE agent_id=$1",
        )
        .bind(agent_id)
        .fetch_one(&mut *tx)
        .await?;
        let pid: i64 = sqlx::query_scalar(
            "INSERT INTO agent_prompts(agent_id,version,template_text,note,updated_by) VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,'')) RETURNING id",
        )
        .bind(agent_id)
        .bind(ver)
        .bind(template)
        .bind(note)
        .bind(by)
        .fetch_one(&mut *tx)
        .await?;
        sqlx::query("UPDATE agents SET current_prompt_id=$1 WHERE id=$2")
            .bind(pid)
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(ver)
    }

    pub async fn list_prompt_versions(&self, agent_id: i64) -> Result<Vec<PromptVersion>> {
        let rows = sqlx::query(
            "SELECT version,template_text,COALESCE(note,''),created_at FROM agent_prompts WHERE agent_id=$1 ORDER BY version DESC",
        )
        .bind(agent_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(PromptVersion {
                    version: r.try_get(0)?,
                    template_text: r.try_get(1)?,
                    note: r.try_get(2)?,
                    ts: r.try_get(3)?,
                })
            })
            .collect()
    }

    pub async fn list_mcp(&self) -> Result<Vec<MCPServer>> {
        let rows = sqlx::query(
            "SELECT id,name,transport,COALESCE(command,''),args,env::text,COALESCE(url,''),enabled,insecure,COALESCE(timeout_seconds,120),last_connect_at,last_connect_ok,last_connect_err FROM mcp_servers ORDER BY id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let env_raw: String = r.try_get(5)?;
            let plain_env = open_secret(&COL_MCP_ENV, &env_raw)?;
            let env: Value =
                serde_json::from_str(&plain_env).unwrap_or_else(|_| serde_json::json!({}));
            out.push(MCPServer {
                id: r.try_get(0)?,
                name: r.try_get(1)?,
                transport: r.try_get(2)?,
                command: r.try_get(3)?,
                args: r.try_get(4)?,
                env,
                url: r.try_get(6)?,
                enabled: r.try_get(7)?,
                insecure: r.try_get(8)?,
                timeout_seconds: r.try_get(9)?,
                last_connect_at: r.try_get(10)?,
                last_connect_ok: r.try_get(11)?,
                last_connect_err: r.try_get(12)?,
                tools: Vec::new(),
            });
        }
        for m in &mut out {
            m.tools = self.mcp_tool_names(m.id).await.unwrap_or_default();
        }
        Ok(out)
    }

    pub async fn mcp_tool_names(&self, server_id: i64) -> Result<Vec<String>> {
        let names: Vec<String> = sqlx::query_scalar(
            "SELECT tool_name FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name",
        )
        .bind(server_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(names)
    }

    pub async fn mcp_tools_detailed(&self, server_id: i64) -> Result<Vec<MCPTool>> {
        let rows = sqlx::query(
            "SELECT tool_name, COALESCE(description,'') FROM mcp_tools_cache WHERE server_id=$1 ORDER BY tool_name",
        )
        .bind(server_id)
        .fetch_all(&self.pool)
        .await?;
        rows.into_iter()
            .map(|r| {
                Ok(MCPTool {
                    name: r.try_get(0)?,
                    description: r.try_get(1)?,
                })
            })
            .collect()
    }

    pub async fn save_mcp_tools(&self, server_id: i64, tools: &[MCPTool]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM mcp_tools_cache WHERE server_id=$1")
            .bind(server_id)
            .execute(&mut *tx)
            .await?;
        for t in tools {
            sqlx::query(
                "INSERT INTO mcp_tools_cache(server_id, tool_name, description) VALUES ($1,$2,$3)
                 ON CONFLICT (server_id, tool_name) DO UPDATE SET description=EXCLUDED.description",
            )
            .bind(server_id)
            .bind(&t.name)
            .bind(&t.description)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn update_mcp_health(&self, id: i64, ok: bool, err_msg: &str) -> Result<()> {
        sqlx::query(
            "UPDATE mcp_servers
             SET last_connect_at = now(), last_connect_ok = $2, last_connect_err = NULLIF($3, '')
             WHERE id = $1
               AND (last_connect_ok IS DISTINCT FROM $2 OR last_connect_err IS DISTINCT FROM NULLIF($3, '') OR last_connect_at IS NULL)",
        )
        .bind(id)
        .bind(ok)
        .bind(err_msg)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn save_mcp(&self, m: &MCPServer) -> Result<i64> {
        let args = if m.args.is_null() {
            serde_json::json!([])
        } else {
            m.args.clone()
        };
        let env_raw = if m.env.is_null() {
            "{}".to_string()
        } else {
            serde_json::to_string(&m.env)?
        };
        let env = seal_secret(&COL_MCP_ENV, &env_raw)?;
        let timeout = if m.timeout_seconds <= 0 {
            120
        } else {
            m.timeout_seconds
        };
        if m.id == 0 {
            let id: i64 = sqlx::query_scalar(
                "INSERT INTO mcp_servers(name,transport,command,args,env,url,enabled,insecure,timeout_seconds) VALUES ($1,$2,NULLIF($3,''),$4,$5::jsonb,NULLIF($6,''),$7,$8,$9) RETURNING id",
            )
            .bind(&m.name)
            .bind(&m.transport)
            .bind(&m.command)
            .bind(args)
            .bind(&env)
            .bind(&m.url)
            .bind(m.enabled)
            .bind(m.insecure)
            .bind(timeout)
            .fetch_one(&self.pool)
            .await?;
            return Ok(id);
        }
        sqlx::query(
            "UPDATE mcp_servers SET name=$1,transport=$2,command=NULLIF($3,''),args=$4,env=$5::jsonb,url=NULLIF($6,''),enabled=$7,insecure=$8,timeout_seconds=$9 WHERE id=$10",
        )
        .bind(&m.name)
        .bind(&m.transport)
        .bind(&m.command)
        .bind(args)
        .bind(&env)
        .bind(&m.url)
        .bind(m.enabled)
        .bind(m.insecure)
        .bind(timeout)
        .bind(m.id)
        .execute(&self.pool)
        .await?;
        Ok(m.id)
    }

    pub async fn delete_mcp(&self, id: i64) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM agent_visibility WHERE resource_kind='mcp' AND resource_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM mcp_servers WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn agent_skill_names(&self, agent_id: i64) -> Result<Vec<String>> {
        let out: Vec<String> = sqlx::query_scalar(
            "SELECT skill_name FROM agent_skill_visibility WHERE agent_id=$1 AND enabled ORDER BY skill_name",
        )
        .bind(agent_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(out)
    }

    pub async fn skill_agents(&self, skill_name: &str) -> Result<Vec<i64>> {
        let out: Vec<i64> = sqlx::query_scalar(
            "SELECT agent_id FROM agent_skill_visibility WHERE skill_name=$1 AND enabled",
        )
        .bind(skill_name)
        .fetch_all(&self.pool)
        .await?;
        Ok(out)
    }

    pub async fn set_agent_skill_visibility(&self, agent_id: i64, names: &[String]) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("UPDATE agent_skill_visibility SET enabled=false WHERE agent_id=$1")
            .bind(agent_id)
            .execute(&mut *tx)
            .await?;
        for name in names {
            sqlx::query(
                "INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,true)
                 ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=true",
            )
            .bind(agent_id)
            .bind(name)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn toggle_skill_visibility(
        &self,
        agent_id: i64,
        skill_name: &str,
        on: bool,
    ) -> Result<()> {
        sqlx::query(
            "INSERT INTO agent_skill_visibility(agent_id,skill_name,enabled) VALUES ($1,$2,$3)
             ON CONFLICT (agent_id,skill_name) DO UPDATE SET enabled=$3",
        )
        .bind(agent_id)
        .bind(skill_name)
        .bind(on)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn delete_skill_visibility(&self, skill_name: &str) -> Result<()> {
        sqlx::query("DELETE FROM agent_skill_visibility WHERE skill_name=$1")
            .bind(skill_name)
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    pub async fn agent_visible(&self, agent_id: i64, kind: &str) -> Result<Vec<i64>> {
        let out: Vec<i64> = sqlx::query_scalar(
            "SELECT resource_id FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND enabled",
        )
        .bind(agent_id)
        .bind(kind)
        .fetch_all(&self.pool)
        .await?;
        Ok(out)
    }

    pub async fn resource_agents(&self, kind: &str, resource_id: i64) -> Result<Vec<i64>> {
        let out: Vec<i64> = sqlx::query_scalar(
            "SELECT agent_id FROM agent_visibility WHERE resource_kind=$1 AND resource_id=$2 AND enabled",
        )
        .bind(kind)
        .bind(resource_id)
        .fetch_all(&self.pool)
        .await?;
        Ok(out)
    }

    pub async fn set_agent_visibility_kind(
        &self,
        agent_id: i64,
        kind: &str,
        resource_ids: &[i64],
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2")
            .bind(agent_id)
            .bind(kind)
            .execute(&mut *tx)
            .await?;
        for &rid in resource_ids {
            sqlx::query(
                "INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES ($1,$2,$3,true)
                 ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true",
            )
            .bind(agent_id)
            .bind(kind)
            .bind(rid)
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(())
    }

    pub async fn toggle_visibility(
        &self,
        agent_id: i64,
        kind: &str,
        resource_id: i64,
        on: bool,
    ) -> Result<()> {
        if on {
            sqlx::query(
                "INSERT INTO agent_visibility(agent_id,resource_kind,resource_id,enabled) VALUES ($1,$2,$3,true)
                 ON CONFLICT (agent_id,resource_kind,resource_id,mcp_tool_name) DO UPDATE SET enabled=true",
            )
            .bind(agent_id)
            .bind(kind)
            .bind(resource_id)
            .execute(&self.pool)
            .await?;
        } else {
            sqlx::query(
                "DELETE FROM agent_visibility WHERE agent_id=$1 AND resource_kind=$2 AND resource_id=$3",
            )
            .bind(agent_id)
            .bind(kind)
            .bind(resource_id)
            .execute(&self.pool)
            .await?;
        }
        Ok(())
    }
}
