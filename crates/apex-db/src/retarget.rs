use std::net::IpAddr;

use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Row};
use url::Url;

use crate::constants::KIND_GOAL;
use crate::db::DB;
use crate::error::{DbError, Result};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RetargetResult {
    pub task_id: i64,
    pub old_host: String,
    pub new_host: String,
    pub new_base_url: String,
    pub goals_updated: i32,
    pub constraints_updated: i32,
    pub scopes_updated: i32,
    pub updated_goal: String,
}

fn host_label_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

pub fn whole_host_matches(text: &str, host: &str) -> Vec<(usize, usize)> {
    if host.is_empty() {
        return Vec::new();
    }
    let Ok(re) = RegexBuilder::new(&regex::escape(host))
        .case_insensitive(true)
        .build()
    else {
        return Vec::new();
    };
    let ip = host.parse::<IpAddr>().is_ok();
    let v6 = ip && host.contains(':');
    let in_host = |c: u8| -> bool { host_label_byte(c) || (v6 && c == b':') };

    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for m in re.find_iter(text) {
        let start = m.start();
        let end = m.end();
        if start > 0 && (in_host(bytes[start - 1]) || (ip && bytes[start - 1] == b'.')) {
            continue;
        }
        let rest = &bytes[end..];
        if !rest.is_empty()
            && (in_host(rest[0])
                || (rest[0] == b'.' && rest.len() > 1 && host_label_byte(rest[1])))
        {
            continue;
        }
        out.push((start, end));
    }
    out
}

pub fn replace_host_case_insensitive(text: &str, old_host: &str, new_host: &str) -> (String, bool) {
    if old_host.is_empty() || new_host.is_empty() || old_host.eq_ignore_ascii_case(new_host) {
        return (text.to_string(), false);
    }
    let matches = whole_host_matches(text, old_host);
    if matches.is_empty() {
        return (text.to_string(), false);
    }
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for (start, end) in matches {
        out.push_str(&text[last..start]);
        out.push_str(new_host);
        last = end;
    }
    out.push_str(&text[last..]);
    (out, true)
}

pub fn retarget_goal(goal: &str, old_host: &str, new_host: &str, new_base_url: &str) -> String {
    let (updated, ok) = replace_host_case_insensitive(goal, old_host, new_host);
    if ok {
        return updated;
    }
    if !whole_host_matches(goal, new_host).is_empty() {
        return goal.to_string();
    }
    format!("{} [Target: {}]", goal.trim(), new_base_url.trim())
}

impl DB {
    pub async fn retarget_task(
        &self,
        task_id: i64,
        old_host: &str,
        new_base_url: &str,
    ) -> Result<RetargetResult> {
        let trimmed_new = new_base_url.trim();
        let u = Url::parse(trimmed_new)
            .map_err(|_| DbError::InvalidArgument(format!("invalid new base URL {:?}", new_base_url)))?;
        let Some(u_host) = u.host_str() else {
            return Err(DbError::InvalidArgument(format!(
                "invalid new base URL {:?}",
                new_base_url
            )));
        };
        let old_h = old_host.trim().trim_end_matches('.').to_lowercase();
        let new_h = u_host.trim().trim_end_matches('.').to_lowercase();
        if old_h.is_empty() {
            return Err(DbError::InvalidArgument("old_host is required".to_string()));
        }

        let mut tx: sqlx::Transaction<'_, Postgres> = self.pool.begin().await?;

        let row = sqlx::query(
            "SELECT exploration_id, goal FROM tasks WHERE id=$1 AND deleted_at IS NULL FOR UPDATE",
        )
        .bind(task_id)
        .fetch_one(&mut *tx)
        .await?;
        let exp_id: i64 = row.try_get(0)?;
        let cur_goal: String = row.try_get(1)?;

        let new_goal = retarget_goal(&cur_goal, &old_h, &new_h, trimmed_new);
        sqlx::query("UPDATE tasks SET goal=$1 WHERE id=$2")
            .bind(&new_goal)
            .bind(task_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("UPDATE explorations SET goal=$1 WHERE id=$2")
            .bind(&new_goal)
            .bind(exp_id)
            .execute(&mut *tx)
            .await?;

        let mut res = RetargetResult {
            task_id,
            old_host: old_h.clone(),
            new_host: new_h.clone(),
            new_base_url: trimmed_new.to_string(),
            goals_updated: 0,
            constraints_updated: 0,
            scopes_updated: 0,
            updated_goal: new_goal,
        };

        let goal_rows = sqlx::query(
            "SELECT id, payload FROM exploration_nodes WHERE exploration_id=$1 AND kind=$2 AND state='open'",
        )
        .bind(exp_id)
        .bind(KIND_GOAL)
        .fetch_all(&mut *tx)
        .await?;

        let mut goal_upds = Vec::new();
        for r in goal_rows {
            let id: i64 = r.try_get(0)?;
            let mut payload: serde_json::Value = r.try_get(1)?;
            if let Some(obj) = payload.as_object_mut()
                && let Some(txt) = obj.get("text").and_then(|v| v.as_str()).map(str::to_string)
            {
                let (updated, ok) = replace_host_case_insensitive(&txt, &old_h, &new_h);
                if ok {
                    obj.insert("text".to_string(), serde_json::Value::String(updated));
                    goal_upds.push((id, payload));
                }
            }
        }
        for (id, payload) in goal_upds {
            sqlx::query("UPDATE exploration_nodes SET payload=$1 WHERE id=$2")
                .bind(payload)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            res.goals_updated += 1;
        }

        let c_rows = sqlx::query("SELECT id, text FROM task_constraints WHERE exploration_id=$1")
            .bind(exp_id)
            .fetch_all(&mut *tx)
            .await?;
        let mut c_upds = Vec::new();
        for r in c_rows {
            let id: i64 = r.try_get(0)?;
            let txt: String = r.try_get(1)?;
            let (updated, ok) = replace_host_case_insensitive(&txt, &old_h, &new_h);
            if ok {
                c_upds.push((id, updated));
            }
        }
        for (id, txt) in c_upds {
            sqlx::query("UPDATE task_constraints SET text=$1 WHERE id=$2")
                .bind(&txt)
                .bind(id)
                .execute(&mut *tx)
                .await?;
            res.constraints_updated += 1;
        }

        let del_res = sqlx::query(
            "DELETE FROM task_scope WHERE task_id=$1 AND kind IN ('root_domain','subdomain') AND LOWER(domain)=$2",
        )
        .bind(task_id)
        .bind(&old_h)
        .execute(&mut *tx)
        .await?;
        res.scopes_updated += del_res.rows_affected() as i32;

        sqlx::query(
            "INSERT INTO task_scope(task_id, kind, domain, source, reason, expanded, approved_by_operator)
VALUES ($1, 'subdomain', $2, 'manual', 'retargeted to new instance', FALSE, TRUE)
ON CONFLICT (task_id, kind, COALESCE(domain,''), COALESCE(net::text,''), COALESCE(company_id,0), COALESCE(value,''))
DO UPDATE SET approved_by_operator = TRUE, source = 'manual', expanded = FALSE",
        )
        .bind(task_id)
        .bind(&new_h)
        .execute(&mut *tx)
        .await?;
        res.scopes_updated += 1;

        tx.commit().await?;
        Ok(res)
    }
}
