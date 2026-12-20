use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::Result;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LLMContext {
    pub task_id: String,
    pub worker: String,
    pub model: String,
    pub profile: String,
    pub tool_count: i32,
    pub message_count: i32,
    pub system_static_bytes: i64,
    pub system_dynamic_bytes: i64,
    pub tools_bytes: i64,
    pub messages_user_bytes: i64,
    pub messages_assistant_bytes: i64,
    pub messages_other_bytes: i64,
    pub tool_result_bytes: i64,
    pub last_message_bytes: i64,
    pub input_tokens: i32,
    pub output_tokens: i32,
    pub cache_read: i32,
    pub cache_write: i32,
    pub status: String,
}

impl LLMContext {
    pub fn total_measured_bytes(&self) -> i64 {
        self.system_static_bytes
            + self.system_dynamic_bytes
            + self.tools_bytes
            + self.messages_user_bytes
            + self.messages_assistant_bytes
            + self.messages_other_bytes
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct LLMContextSectionShares {
    pub system_static: f64,
    pub system_dynamic: f64,
    pub tools: f64,
    pub messages_user: f64,
    pub messages_assistant: f64,
    pub messages_other: f64,
    pub tool_result_subset: f64,
}

pub fn compute_llm_context_shares(rows: &[LLMContext]) -> LLMContextSectionShares {
    let mut tot_input = 0.0_f64;
    let mut sys_stat = 0.0_f64;
    let mut sys_dyn = 0.0_f64;
    let mut tools = 0.0_f64;
    let mut msg_user = 0.0_f64;
    let mut msg_asst = 0.0_f64;
    let mut msg_other = 0.0_f64;
    let mut tool_res = 0.0_f64;

    for r in rows {
        let total_bytes = r.total_measured_bytes();
        if total_bytes <= 0 || r.input_tokens <= 0 {
            continue;
        }
        let inp = r.input_tokens as f64;
        let tb = total_bytes as f64;
        tot_input += inp;
        sys_stat += inp * (r.system_static_bytes as f64 / tb);
        sys_dyn += inp * (r.system_dynamic_bytes as f64 / tb);
        tools += inp * (r.tools_bytes as f64 / tb);
        msg_user += inp * (r.messages_user_bytes as f64 / tb);
        msg_asst += inp * (r.messages_assistant_bytes as f64 / tb);
        msg_other += inp * (r.messages_other_bytes as f64 / tb);
        tool_res += inp * (r.tool_result_bytes as f64 / tb);
    }

    if tot_input <= 0.0 {
        return LLMContextSectionShares::default();
    }

    LLMContextSectionShares {
        system_static: sys_stat / tot_input,
        system_dynamic: sys_dyn / tot_input,
        tools: tools / tot_input,
        messages_user: msg_user / tot_input,
        messages_assistant: msg_asst / tot_input,
        messages_other: msg_other / tot_input,
        tool_result_subset: tool_res / tot_input,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LLMContextGroupStat {
    pub worker: String,
    pub model: String,
    pub calls: i64,
    pub input_tokens_total: i64,
    pub output_tokens_total: i64,
    pub cache_read_total: i64,
    pub cache_write_total: i64,
    pub cache_read_ratio: f64,
    pub input_p50: f64,
    pub input_p90: f64,
    pub input_p99: f64,
    pub input_max: i32,
    pub avg_tool_count: f64,
    pub avg_message_count: f64,
    pub avg_last_message_bytes: f64,
    pub shares: LLMContextSectionShares,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LLMContextTaskStat {
    pub task_id: String,
    pub calls: i64,
    pub input_tokens_total: i64,
    pub cache_read_total: i64,
    pub cache_read_ratio: f64,
    pub input_p90: f64,
    pub input_max: i32,
    pub shares: LLMContextSectionShares,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LLMContextSummary {
    pub by_worker_model: Vec<LLMContextGroupStat>,
    pub top_tasks: Vec<LLMContextTaskStat>,
}

#[derive(Debug, Clone, Default)]
pub struct LLMContextQuery {
    pub days: i32,
    pub task_id: String,
    pub top_tasks: i32,
}

const LLM_CONTEXT_TOTAL_BYTES_EXPR: &str = "(system_static_bytes + system_dynamic_bytes + tools_bytes + messages_user_bytes + messages_assistant_bytes + messages_other_bytes)";

fn llm_context_shares_select() -> String {
    let tb = LLM_CONTEXT_TOTAL_BYTES_EXPR;
    let denom = format!(
        "NULLIF(SUM(CASE WHEN {tb} > 0 AND input_tokens > 0 THEN input_tokens::double precision ELSE 0 END), 0)"
    );
    let col_share = |col: &str| {
        format!(
            "COALESCE(SUM(CASE WHEN {tb} > 0 AND input_tokens > 0 THEN input_tokens * ({col}::double precision / {tb}::double precision) ELSE 0 END) / {denom}, 0)"
        )
    };
    [
        col_share("system_static_bytes"),
        col_share("system_dynamic_bytes"),
        col_share("tools_bytes"),
        col_share("messages_user_bytes"),
        col_share("messages_assistant_bytes"),
        col_share("messages_other_bytes"),
        col_share("tool_result_bytes"),
    ]
    .join(",\n    ")
}

enum CtxArg {
    I32(i32),
    Text(String),
}

impl DB {
    pub async fn insert_llm_context(&self, c: &LLMContext) -> Result<()> {
        let status = c.status.trim();
        let status = if status.is_empty() { "ok" } else { status };
        sqlx::query(
            "INSERT INTO llm_context(
                task_id, worker, model, profile,
                tool_count, message_count,
                system_static_bytes, system_dynamic_bytes, tools_bytes,
                messages_user_bytes, messages_assistant_bytes, messages_other_bytes,
                tool_result_bytes, last_message_bytes,
                input_tokens, output_tokens, cache_read, cache_write, status
             ) VALUES (
                NULLIF($1,''), NULLIF($2,''), NULLIF($3,''), NULLIF($4,''),
                $5, $6,
                $7, $8, $9,
                $10, $11, $12,
                $13, $14,
                $15, $16, $17, $18, $19
             )",
        )
        .bind(&c.task_id)
        .bind(&c.worker)
        .bind(&c.model)
        .bind(&c.profile)
        .bind(c.tool_count)
        .bind(c.message_count)
        .bind(c.system_static_bytes)
        .bind(c.system_dynamic_bytes)
        .bind(c.tools_bytes)
        .bind(c.messages_user_bytes)
        .bind(c.messages_assistant_bytes)
        .bind(c.messages_other_bytes)
        .bind(c.tool_result_bytes)
        .bind(c.last_message_bytes)
        .bind(c.input_tokens)
        .bind(c.output_tokens)
        .bind(c.cache_read)
        .bind(c.cache_write)
        .bind(status)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn llm_context_summary(&self, q: &LLMContextQuery) -> Result<LLMContextSummary> {
        let top_limit = q.top_tasks.clamp(1, 100);
        let top_limit = if q.top_tasks <= 0 { 20 } else { top_limit };

        let mut conds: Vec<String> = Vec::new();
        let mut args: Vec<CtxArg> = Vec::new();
        if q.days > 0 {
            args.push(CtxArg::I32(q.days));
            conds.push(format!("ts >= now() - make_interval(days => ${})", args.len()));
        }
        let tid = q.task_id.trim();
        if !tid.is_empty() {
            args.push(CtxArg::Text(tid.to_string()));
            conds.push(format!("COALESCE(task_id,'') = ${}", args.len()));
        }
        let where_clause = if conds.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", conds.join(" AND "))
        };
        let shares_select = llm_context_shares_select();

        let group_sql = format!(
            "SELECT COALESCE(NULLIF(worker,''),'(unknown)') AS w,
                    COALESCE(NULLIF(model,''),'(unknown)')  AS m,
                    COUNT(*),
                    COALESCE(SUM(input_tokens), 0)::bigint,
                    COALESCE(SUM(output_tokens), 0)::bigint,
                    COALESCE(SUM(cache_read), 0)::bigint,
                    COALESCE(SUM(cache_write), 0)::bigint,
                    COALESCE(SUM(cache_read)::double precision / NULLIF(SUM(input_tokens)::double precision, 0), 0),
                    COALESCE(PERCENTILE_CONT(0.50) WITHIN GROUP (ORDER BY input_tokens), 0),
                    COALESCE(PERCENTILE_CONT(0.90) WITHIN GROUP (ORDER BY input_tokens), 0),
                    COALESCE(PERCENTILE_CONT(0.99) WITHIN GROUP (ORDER BY input_tokens), 0),
                    COALESCE(MAX(input_tokens), 0)::int,
                    COALESCE(AVG(tool_count)::double precision, 0),
                    COALESCE(AVG(message_count)::double precision, 0),
                    COALESCE(AVG(last_message_bytes)::double precision, 0),
                    {shares_select}
             FROM llm_context{where_clause}
             GROUP BY w, m
             ORDER BY SUM(input_tokens) DESC, w ASC, m ASC"
        );
        let mut gq = sqlx::query(sqlx::AssertSqlSafe(group_sql.as_str()));
        for a in &args {
            gq = match a {
                CtxArg::I32(v) => gq.bind(*v),
                CtxArg::Text(s) => gq.bind(s.as_str()),
            };
        }
        let grows = gq.fetch_all(&self.pool).await?;
        let mut by_worker_model = Vec::with_capacity(grows.len());
        for r in grows {
            by_worker_model.push(LLMContextGroupStat {
                worker: r.try_get(0)?,
                model: r.try_get(1)?,
                calls: r.try_get(2)?,
                input_tokens_total: r.try_get(3)?,
                output_tokens_total: r.try_get(4)?,
                cache_read_total: r.try_get(5)?,
                cache_write_total: r.try_get(6)?,
                cache_read_ratio: r.try_get(7)?,
                input_p50: r.try_get(8)?,
                input_p90: r.try_get(9)?,
                input_p99: r.try_get(10)?,
                input_max: r.try_get(11)?,
                avg_tool_count: r.try_get(12)?,
                avg_message_count: r.try_get(13)?,
                avg_last_message_bytes: r.try_get(14)?,
                shares: LLMContextSectionShares {
                    system_static: r.try_get(15)?,
                    system_dynamic: r.try_get(16)?,
                    tools: r.try_get(17)?,
                    messages_user: r.try_get(18)?,
                    messages_assistant: r.try_get(19)?,
                    messages_other: r.try_get(20)?,
                    tool_result_subset: r.try_get(21)?,
                },
            });
        }

        let mut task_conds = conds;
        task_conds.push("COALESCE(task_id,'') <> ''".to_string());
        let limit_idx = args.len() + 1;
        let task_sql = format!(
            "SELECT task_id,
                    COUNT(*),
                    COALESCE(SUM(input_tokens), 0)::bigint,
                    COALESCE(SUM(cache_read), 0)::bigint,
                    COALESCE(SUM(cache_read)::double precision / NULLIF(SUM(input_tokens)::double precision, 0), 0),
                    COALESCE(PERCENTILE_CONT(0.90) WITHIN GROUP (ORDER BY input_tokens), 0),
                    COALESCE(MAX(input_tokens), 0)::int,
                    {shares_select}
             FROM llm_context
             WHERE {}
             GROUP BY task_id
             ORDER BY SUM(input_tokens) DESC, task_id ASC
             LIMIT ${limit_idx}",
            task_conds.join(" AND ")
        );
        let mut tq = sqlx::query(sqlx::AssertSqlSafe(task_sql.as_str()));
        for a in &args {
            tq = match a {
                CtxArg::I32(v) => tq.bind(*v),
                CtxArg::Text(s) => tq.bind(s.as_str()),
            };
        }
        let trows = tq.bind(top_limit).fetch_all(&self.pool).await?;
        let mut top_tasks = Vec::with_capacity(trows.len());
        for r in trows {
            top_tasks.push(LLMContextTaskStat {
                task_id: r.try_get(0)?,
                calls: r.try_get(1)?,
                input_tokens_total: r.try_get(2)?,
                cache_read_total: r.try_get(3)?,
                cache_read_ratio: r.try_get(4)?,
                input_p90: r.try_get(5)?,
                input_max: r.try_get(6)?,
                shares: LLMContextSectionShares {
                    system_static: r.try_get(7)?,
                    system_dynamic: r.try_get(8)?,
                    tools: r.try_get(9)?,
                    messages_user: r.try_get(10)?,
                    messages_assistant: r.try_get(11)?,
                    messages_other: r.try_get(12)?,
                    tool_result_subset: r.try_get(13)?,
                },
            });
        }

        Ok(LLMContextSummary {
            by_worker_model,
            top_tasks,
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_compute_llm_context_shares() {
        let row = LLMContext {
            system_static_bytes: 200,
            system_dynamic_bytes: 100,
            tools_bytes: 200,
            messages_user_bytes: 250,
            messages_assistant_bytes: 150,
            messages_other_bytes: 100,
            tool_result_bytes: 50,
            input_tokens: 1000,
            ..Default::default()
        };
        assert_eq!(row.total_measured_bytes(), 1000);
        let shares = compute_llm_context_shares(&[row]);
        assert!((shares.system_static - 0.2).abs() < 1e-9);
        assert!((shares.tools - 0.2).abs() < 1e-9);
        assert!((shares.tool_result_subset - 0.05).abs() < 1e-9);
    }
}
