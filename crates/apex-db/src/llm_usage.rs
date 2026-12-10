use std::collections::HashMap;

use chrono::{Duration, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::commands::ModelTokenStat;
use crate::db::DB;
use crate::error::Result;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LLMUsage {
    pub task_id: String,
    pub exploration_id: i64,
    pub worker: String,
    pub model: String,
    pub profile_name: String,
    pub latency_ms: i32,
    pub input_tokens: i32,
    pub output_tokens: i32,
    pub cache_read: i32,
    pub cache_write: i32,
    pub status: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileUsage {
    pub profile_name: String,
    pub calls: i64,
    pub tasks: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cost_eur: Option<f64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileDayUsage {
    pub profile_name: String,
    pub date: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JudgeDayUsage {
    pub date: String,
    pub calls: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct JudgeUsage {
    pub calls: i64,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub daily: Vec<JudgeDayUsage>,
}

pub fn parse_exp_id(s: &str) -> i64 {
    match s.parse::<i64>() {
        Ok(n) if n >= 0 => n,
        _ => 0,
    }
}

impl DB {
    pub async fn task_llm_spend(&self, task_id: &str) -> Result<(i64, i64)> {
        if task_id.is_empty() {
            return Ok((0, 0));
        }
        let row = sqlx::query(
            "SELECT COALESCE(SUM(input_tokens + output_tokens), 0)::bigint, COUNT(*)
             FROM llm_usage
             WHERE task_id=$1 AND worker IN ('planner', 'worker', 'judge', 'compactor')",
        )
        .bind(task_id)
        .fetch_one(&self.pool)
        .await?;
        Ok((row.try_get(0)?, row.try_get(1)?))
    }

    pub async fn insert_llm_usage(&self, u: &LLMUsage) -> Result<()> {
        let exp_id = if u.exploration_id > 0 {
            Some(u.exploration_id)
        } else {
            None
        };
        sqlx::query(
            "INSERT INTO llm_usage(task_id, exploration_id, worker, model, profile_name, latency_ms, input_tokens, output_tokens, cache_read, cache_write, status)
             VALUES (NULLIF($1,''),$2,NULLIF($3,''),NULLIF($4,''),NULLIF($5,''),$6,$7,$8,$9,$10,$11)",
        )
        .bind(&u.task_id)
        .bind(exp_id)
        .bind(&u.worker)
        .bind(&u.model)
        .bind(&u.profile_name)
        .bind(u.latency_ms)
        .bind(u.input_tokens)
        .bind(u.output_tokens)
        .bind(u.cache_read)
        .bind(u.cache_write)
        .bind(&u.status)
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub async fn token_by_model(&self, task_id: &str) -> Result<Vec<ModelTokenStat>> {
        let rows = if task_id.is_empty() {
            sqlx::query(
                "SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
                        COALESCE(SUM(input_tokens),0)::bigint, COALESCE(SUM(output_tokens),0)::bigint,
                        COALESCE(SUM(cache_read),0)::bigint, COALESCE(SUM(cache_write),0)::bigint
                 FROM llm_usage
                 WHERE task_id IS NULL OR task_id = ''
                 GROUP BY model
                 ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model",
            )
            .fetch_all(&self.pool)
            .await?
        } else {
            sqlx::query(
                "SELECT COALESCE(NULLIF(model,''),'(unknown)') AS model, COUNT(*) AS calls,
                        COALESCE(SUM(input_tokens),0)::bigint, COALESCE(SUM(output_tokens),0)::bigint,
                        COALESCE(SUM(cache_read),0)::bigint, COALESCE(SUM(cache_write),0)::bigint
                 FROM llm_usage
                 WHERE task_id = $1
                 GROUP BY model
                 ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC, model",
            )
            .bind(task_id)
            .fetch_all(&self.pool)
            .await?
        };

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(ModelTokenStat {
                model: r.try_get(0)?,
                calls: r.try_get(1)?,
                input_tokens: r.try_get(2)?,
                output_tokens: r.try_get(3)?,
                cache_read_tokens: r.try_get(4)?,
                cache_write_tokens: r.try_get(5)?,
            });
        }
        Ok(out)
    }

    pub async fn usage_by_profile(&self) -> Result<Vec<ProfileUsage>> {
        let rows = sqlx::query(
            "SELECT COALESCE(profile_name,'') AS profile_name, COUNT(*) AS calls,
                    COUNT(DISTINCT task_id) AS tasks,
                    COALESCE(SUM(input_tokens),0)::bigint, COALESCE(SUM(output_tokens),0)::bigint,
                    COALESCE(SUM(cache_read),0)::bigint, COALESCE(SUM(cache_write),0)::bigint
             FROM llm_usage
             GROUP BY profile_name
             ORDER BY SUM(input_tokens) + SUM(output_tokens) DESC",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut by_name: HashMap<String, ProfileUsage> = HashMap::with_capacity(rows.len());
        for r in rows {
            let p = ProfileUsage {
                profile_name: r.try_get(0)?,
                calls: r.try_get(1)?,
                tasks: r.try_get(2)?,
                input_tokens: r.try_get(3)?,
                output_tokens: r.try_get(4)?,
                cache_read_tokens: r.try_get(5)?,
                cache_write_tokens: r.try_get(6)?,
                cost_eur: None,
            };
            by_name.insert(p.profile_name.clone(), p);
        }

        let archived = self.archived_task_aggregates().await?;
        for aggregate in archived {
            for cold in aggregate.token_profiles {
                let current =
                    by_name
                        .entry(cold.profile_name.clone())
                        .or_insert_with(|| ProfileUsage {
                            profile_name: cold.profile_name.clone(),
                            ..Default::default()
                        });
                current.calls += cold.calls;
                current.tasks += cold.tasks;
                current.input_tokens += cold.input_tokens;
                current.output_tokens += cold.output_tokens;
                current.cache_read_tokens += cold.cache_read_tokens;
                current.cache_write_tokens += cold.cache_write_tokens;
            }
        }

        let mut out: Vec<ProfileUsage> = by_name.into_values().collect();
        apply_cost_eur(self, &mut out).await?;
        out.sort_by(|a, b| {
            let left = a.input_tokens + a.output_tokens;
            let right = b.input_tokens + b.output_tokens;
            right
                .cmp(&left)
                .then_with(|| a.profile_name.cmp(&b.profile_name))
        });
        Ok(out)
    }

    pub async fn usage_daily(&self, mut days: i32) -> Result<Vec<ProfileDayUsage>> {
        if days <= 0 {
            days = 365;
        }
        let rows = sqlx::query(
            "SELECT COALESCE(profile_name,'') AS profile_name,
                    to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
                    COALESCE(SUM(input_tokens),0)::bigint,
                    COALESCE(SUM(output_tokens),0)::bigint,
                    COALESCE(SUM(cache_read),0)::bigint
             FROM llm_usage
             WHERE ts >= now() - ($1 * interval '1 day')
             GROUP BY profile_name, day
             ORDER BY day",
        )
        .bind(days)
        .fetch_all(&self.pool)
        .await?;

        let mut by_key: HashMap<String, ProfileDayUsage> = HashMap::with_capacity(rows.len());
        for r in rows {
            let p = ProfileDayUsage {
                profile_name: r.try_get(0)?,
                date: r.try_get(1)?,
                input_tokens: r.try_get(2)?,
                output_tokens: r.try_get(3)?,
                cache_read_tokens: r.try_get(4)?,
            };
            let key = format!("{}\0{}", p.profile_name, p.date);
            by_key.insert(key, p);
        }

        let archived = self.archived_task_aggregates().await?;
        let cutoff = (Utc::now() - Duration::days(days as i64))
            .format("%Y-%m-%d")
            .to_string();
        for aggregate in archived {
            for cold in aggregate.token_daily {
                if cold.date < cutoff {
                    continue;
                }
                let key = format!("{}\0{}", cold.profile_name, cold.date);
                let current = by_key.entry(key).or_insert_with(|| ProfileDayUsage {
                    profile_name: cold.profile_name.clone(),
                    date: cold.date.clone(),
                    ..Default::default()
                });
                current.input_tokens += cold.input_tokens;
                current.output_tokens += cold.output_tokens;
                current.cache_read_tokens += cold.cache_read_tokens;
            }
        }

        let mut out: Vec<ProfileDayUsage> = by_key.into_values().collect();
        out.sort_by(|a, b| {
            a.date
                .cmp(&b.date)
                .then_with(|| a.profile_name.cmp(&b.profile_name))
        });
        Ok(out)
    }

    pub async fn judge_usage_stats(&self, mut days: i32) -> Result<JudgeUsage> {
        if days <= 0 {
            days = 30;
        }
        let row = sqlx::query(
            "SELECT COUNT(*),
                    COALESCE(SUM(input_tokens),0)::bigint,
                    COALESCE(SUM(output_tokens),0)::bigint,
                    COALESCE(SUM(cache_read),0)::bigint,
                    COALESCE(SUM(cache_write),0)::bigint
             FROM llm_usage
             WHERE worker = 'judge'",
        )
        .fetch_one(&self.pool)
        .await?;

        let mut u = JudgeUsage {
            calls: row.try_get(0)?,
            input_tokens: row.try_get(1)?,
            output_tokens: row.try_get(2)?,
            cache_read_tokens: row.try_get(3)?,
            cache_write_tokens: row.try_get(4)?,
            daily: Vec::new(),
        };

        let rows = sqlx::query(
            "SELECT to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD') AS day,
                    COUNT(*),
                    COALESCE(SUM(input_tokens),0)::bigint,
                    COALESCE(SUM(output_tokens),0)::bigint
             FROM llm_usage
             WHERE worker = 'judge' AND ts >= now() - ($1 * interval '1 day')
             GROUP BY day
             ORDER BY day",
        )
        .bind(days)
        .fetch_all(&self.pool)
        .await?;

        for r in rows {
            u.daily.push(JudgeDayUsage {
                date: r.try_get(0)?,
                calls: r.try_get(1)?,
                input_tokens: r.try_get(2)?,
                output_tokens: r.try_get(3)?,
            });
        }
        Ok(u)
    }
}

#[derive(Clone, Copy)]
struct ProfilePrices {
    inp: f64,
    outp: f64,
    cr: f64,
    cw: f64,
}

async fn apply_cost_eur(db: &DB, out: &mut [ProfileUsage]) -> Result<()> {
    let rows = sqlx::query(
        "SELECT name, COALESCE(price_input_per_m,0)::double precision,
                COALESCE(price_output_per_m,0)::double precision,
                COALESCE(price_cache_read_per_m,0)::double precision,
                COALESCE(price_cache_write_per_m,0)::double precision
         FROM llm_profiles",
    )
    .fetch_all(&db.pool)
    .await?;

    let mut by_name: HashMap<String, ProfilePrices> = HashMap::new();
    for r in rows {
        let name: String = r.try_get(0)?;
        by_name.entry(name).or_insert(ProfilePrices {
            inp: r.try_get(1)?,
            outp: r.try_get(2)?,
            cr: r.try_get(3)?,
            cw: r.try_get(4)?,
        });
    }

    for item in out {
        let Some(pr) = by_name.get(&item.profile_name) else {
            continue;
        };
        if pr.inp == 0.0 && pr.outp == 0.0 && pr.cr == 0.0 && pr.cw == 0.0 {
            continue;
        }
        let fresh = (item.input_tokens - item.cache_read_tokens - item.cache_write_tokens).max(0);
        let cost = (fresh as f64) / 1e6 * pr.inp
            + (item.output_tokens as f64) / 1e6 * pr.outp
            + (item.cache_read_tokens as f64) / 1e6 * pr.cr
            + (item.cache_write_tokens as f64) / 1e6 * pr.cw;
        item.cost_eur = Some(cost);
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_exp_id() {
        assert_eq!(parse_exp_id("42"), 42);
        assert_eq!(parse_exp_id("0"), 0);
        assert_eq!(parse_exp_id("-5"), 0);
        assert_eq!(parse_exp_id("abc"), 0);
    }
}
