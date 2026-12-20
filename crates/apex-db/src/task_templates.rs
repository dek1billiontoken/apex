use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::{DbError, Result};
use crate::task_intercept::TaskInterceptRuleInput;

pub const MAX_TASK_TEMPLATE_NAME_RUNES: usize = 120;
pub const MAX_TASK_TEMPLATE_TEXT_RUNES: usize = 16000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskTemplate {
    pub id: i64,
    pub name: String,
    #[serde(skip)]
    pub nkey: String,
    pub description: String,
    pub goal: String,
    pub category_id: Option<i64>,
    pub intercept_rules: Vec<TaskInterceptRuleInput>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct TaskTemplateInput {
    pub name: String,
    pub description: String,
    pub goal: String,
    pub category_id: Option<i64>,
    pub intercept_rules: Vec<TaskInterceptRuleInput>,
}

#[derive(Debug, Clone, Default)]
pub struct TaskTemplatePatch {
    pub name: Option<String>,
    pub description: Option<String>,
    pub goal: Option<String>,
    pub category_id: Option<i64>,
    pub set_category_id: bool,
    pub intercept_rules: Vec<TaskInterceptRuleInput>,
    pub set_intercept_rules: bool,
}

const TASK_TEMPLATE_COLS: &str =
    "id, name, nkey, description, goal, category_id, intercept_rules, created_at, updated_at";

fn scan_task_template(row: &sqlx::postgres::PgRow) -> Result<TaskTemplate> {
    let rules_val: serde_json::Value = row.try_get(6)?;
    let intercept_rules: Vec<TaskInterceptRuleInput> = if rules_val.is_null() {
        Vec::new()
    } else {
        serde_json::from_value(rules_val)?
    };
    Ok(TaskTemplate {
        id: row.try_get(0)?,
        name: row.try_get(1)?,
        nkey: row.try_get(2)?,
        description: row.try_get(3)?,
        goal: row.try_get(4)?,
        category_id: row.try_get(5)?,
        intercept_rules,
        created_at: row.try_get(7)?,
        updated_at: row.try_get(8)?,
    })
}

pub fn task_template_name(name: &str) -> String {
    name.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn task_template_nkey(name: &str) -> String {
    task_template_name(name).to_lowercase()
}

fn normalize_task_template_input(mut inp: TaskTemplateInput) -> Result<(TaskTemplateInput, String)> {
    inp.name = task_template_name(&inp.name);
    inp.description = inp.description.trim().to_string();
    inp.goal = inp.goal.trim().to_string();
    if inp.name.is_empty() {
        return Err(DbError::TaskTemplateInvalid("name is required".to_string()));
    }
    if inp.name.chars().count() > MAX_TASK_TEMPLATE_NAME_RUNES {
        return Err(DbError::TaskTemplateInvalid(format!(
            "name exceeds {} characters",
            MAX_TASK_TEMPLATE_NAME_RUNES
        )));
    }
    if inp.description.is_empty() {
        return Err(DbError::TaskTemplateInvalid(
            "description is required".to_string(),
        ));
    }
    if inp.description.chars().count() > MAX_TASK_TEMPLATE_TEXT_RUNES {
        return Err(DbError::TaskTemplateInvalid(format!(
            "description exceeds {} characters",
            MAX_TASK_TEMPLATE_TEXT_RUNES
        )));
    }
    if inp.goal.is_empty() {
        return Err(DbError::TaskTemplateInvalid("goal is required".to_string()));
    }
    if inp.goal.chars().count() > MAX_TASK_TEMPLATE_TEXT_RUNES {
        return Err(DbError::TaskTemplateInvalid(format!(
            "goal exceeds {} characters",
            MAX_TASK_TEMPLATE_TEXT_RUNES
        )));
    }
    let nkey = task_template_nkey(&inp.name);
    Ok((inp, nkey))
}

fn normalize_task_template_patch(
    mut patch: TaskTemplatePatch,
) -> Result<(TaskTemplatePatch, Option<String>)> {
    if patch.name.is_none()
        && patch.description.is_none()
        && patch.goal.is_none()
        && !patch.set_category_id
        && !patch.set_intercept_rules
    {
        return Err(DbError::TaskTemplateInvalid(
            "no fields supplied".to_string(),
        ));
    }
    let mut nkey = None;
    if let Some(raw_name) = patch.name.take() {
        let name = task_template_name(&raw_name);
        if name.is_empty() {
            return Err(DbError::TaskTemplateInvalid("name is required".to_string()));
        }
        if name.chars().count() > MAX_TASK_TEMPLATE_NAME_RUNES {
            return Err(DbError::TaskTemplateInvalid(format!(
                "name exceeds {} characters",
                MAX_TASK_TEMPLATE_NAME_RUNES
            )));
        }
        nkey = Some(task_template_nkey(&name));
        patch.name = Some(name);
    }
    if let Some(raw_desc) = patch.description.take() {
        let desc = raw_desc.trim().to_string();
        if desc.is_empty() {
            return Err(DbError::TaskTemplateInvalid(
                "description is required".to_string(),
            ));
        }
        if desc.chars().count() > MAX_TASK_TEMPLATE_TEXT_RUNES {
            return Err(DbError::TaskTemplateInvalid(format!(
                "description exceeds {} characters",
                MAX_TASK_TEMPLATE_TEXT_RUNES
            )));
        }
        patch.description = Some(desc);
    }
    if let Some(raw_goal) = patch.goal.take() {
        let goal = raw_goal.trim().to_string();
        if goal.is_empty() {
            return Err(DbError::TaskTemplateInvalid("goal is required".to_string()));
        }
        if goal.chars().count() > MAX_TASK_TEMPLATE_TEXT_RUNES {
            return Err(DbError::TaskTemplateInvalid(format!(
                "goal exceeds {} characters",
                MAX_TASK_TEMPLATE_TEXT_RUNES
            )));
        }
        patch.goal = Some(goal);
    }
    Ok((patch, nkey))
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = err {
        return db_err.code().as_deref() == Some("23505");
    }
    false
}

impl DB {
    pub async fn create_task_template(&self, inp: TaskTemplateInput) -> Result<TaskTemplate> {
        let (inp, nkey) = normalize_task_template_input(inp)?;
        let rules_json = serde_json::to_value(&inp.intercept_rules)?;
        let q = format!(
            "INSERT INTO task_templates(name, nkey, description, goal, category_id, intercept_rules)
VALUES ($1,$2,$3,$4,$5,$6)
ON CONFLICT (nkey) DO NOTHING
RETURNING {}",
            TASK_TEMPLATE_COLS
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
            .bind(&inp.name)
            .bind(&nkey)
            .bind(&inp.description)
            .bind(&inp.goal)
            .bind(inp.category_id)
            .bind(rules_json)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => scan_task_template(&r),
            None => Err(DbError::TaskTemplateNameConflict),
        }
    }

    pub async fn list_task_templates(&self) -> Result<Vec<TaskTemplate>> {
        let q = format!(
            "SELECT {} FROM task_templates ORDER BY updated_at DESC, id DESC",
            TASK_TEMPLATE_COLS
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).fetch_all(&self.pool).await?;
        rows.iter().map(scan_task_template).collect()
    }

    pub async fn get_task_template(&self, id: i64) -> Result<Option<TaskTemplate>> {
        let q = format!("SELECT {} FROM task_templates WHERE id=$1", TASK_TEMPLATE_COLS);
        let row = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).bind(id).fetch_optional(&self.pool).await?;
        row.as_ref().map(scan_task_template).transpose()
    }

    pub async fn update_task_template(
        &self,
        id: i64,
        inp: TaskTemplateInput,
    ) -> Result<TaskTemplate> {
        let (inp, _) = normalize_task_template_input(inp)?;
        self.patch_task_template(
            id,
            TaskTemplatePatch {
                name: Some(inp.name),
                description: Some(inp.description),
                goal: Some(inp.goal),
                ..Default::default()
            },
        )
        .await
    }

    pub async fn patch_task_template(
        &self,
        id: i64,
        patch: TaskTemplatePatch,
    ) -> Result<TaskTemplate> {
        let (patch, nkey) = normalize_task_template_patch(patch)?;
        let rules_json = serde_json::to_value(&patch.intercept_rules)?;
        let q = format!(
            "UPDATE task_templates
SET name=CASE WHEN $2 THEN $3::text ELSE name END,
    nkey=CASE WHEN $2 THEN $4::text ELSE nkey END,
    description=CASE WHEN $5 THEN $6::text ELSE description END,
    goal=CASE WHEN $7 THEN $8::text ELSE goal END,
    category_id=CASE WHEN $9 THEN $10::bigint ELSE category_id END,
    intercept_rules=CASE WHEN $11 THEN $12::jsonb ELSE intercept_rules END
WHERE id=$1
RETURNING {}",
            TASK_TEMPLATE_COLS
        );
        let res = sqlx::query(sqlx::AssertSqlSafe(q.as_str()))
            .bind(id)
            .bind(patch.name.is_some())
            .bind(&patch.name)
            .bind(&nkey)
            .bind(patch.description.is_some())
            .bind(&patch.description)
            .bind(patch.goal.is_some())
            .bind(&patch.goal)
            .bind(patch.set_category_id)
            .bind(patch.category_id)
            .bind(patch.set_intercept_rules)
            .bind(rules_json)
            .fetch_optional(&self.pool)
            .await;
        match res {
            Ok(Some(r)) => scan_task_template(&r),
            Ok(None) => Err(DbError::TaskTemplateNotFound),
            Err(e) if is_unique_violation(&e) => Err(DbError::TaskTemplateNameConflict),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn delete_task_template(&self, id: i64) -> Result<bool> {
        let res = sqlx::query("DELETE FROM task_templates WHERE id=$1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }
}
