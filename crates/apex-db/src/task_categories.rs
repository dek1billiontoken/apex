use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Row};

use crate::db::DB;
use crate::error::{DbError, Result};

pub const MAX_TASK_CATEGORY_NAME_RUNES: usize = 80;
pub const MAX_TASK_CATEGORY_BATCH_SIZE: usize = 100;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskCategory {
    pub id: i64,
    pub name: String,
    #[serde(skip)]
    pub nkey: String,
    pub task_count: i64,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

const TASK_CATEGORY_COLS: &str = "category.id, category.name, category.nkey,
       count(task.id) FILTER (WHERE task.deleted_at IS NULL),
       category.created_at, category.updated_at";

fn scan_task_category(row: &sqlx::postgres::PgRow) -> Result<TaskCategory> {
    Ok(TaskCategory {
        id: row.try_get(0)?,
        name: row.try_get(1)?,
        nkey: row.try_get(2)?,
        task_count: row.try_get(3)?,
        created_at: row.try_get(4)?,
        updated_at: row.try_get(5)?,
    })
}

pub fn normalize_task_category_name(name: &str) -> Result<(String, String)> {
    let normalized: String = name.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return Err(DbError::TaskCategoryInvalid("name is required".to_string()));
    }
    if normalized.chars().count() > MAX_TASK_CATEGORY_NAME_RUNES {
        return Err(DbError::TaskCategoryInvalid(format!(
            "name exceeds {} characters",
            MAX_TASK_CATEGORY_NAME_RUNES
        )));
    }
    let nkey = normalized.to_lowercase();
    Ok((normalized, nkey))
}

fn is_unique_violation(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = err {
        return db_err.code().as_deref() == Some("23505");
    }
    false
}

impl DB {
    pub async fn create_task_category(&self, name: &str) -> Result<TaskCategory> {
        let (name, nkey) = normalize_task_category_name(name)?;
        let q = "WITH inserted AS (
    INSERT INTO task_categories(name, nkey)
    VALUES ($1,$2)
    ON CONFLICT (nkey) DO NOTHING
    RETURNING *
)
SELECT inserted.id, inserted.name, inserted.nkey, 0::bigint, inserted.created_at, inserted.updated_at
FROM inserted";
        let row = sqlx::query(q)
            .bind(&name)
            .bind(&nkey)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => scan_task_category(&r),
            None => Err(DbError::TaskCategoryNameConflict),
        }
    }

    pub async fn list_task_categories(&self) -> Result<Vec<TaskCategory>> {
        let q = format!(
            "SELECT {} FROM task_categories category
LEFT JOIN tasks task ON task.category_id=category.id
GROUP BY category.id
ORDER BY category.name, category.id",
            TASK_CATEGORY_COLS
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).fetch_all(&self.pool).await?;
        rows.iter().map(scan_task_category).collect()
    }

    pub async fn get_task_category(&self, id: i64) -> Result<Option<TaskCategory>> {
        let q = format!(
            "SELECT {} FROM task_categories category
LEFT JOIN tasks task ON task.category_id=category.id
WHERE category.id=$1
GROUP BY category.id",
            TASK_CATEGORY_COLS
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).bind(id).fetch_optional(&self.pool).await?;
        row.as_ref().map(scan_task_category).transpose()
    }

    pub async fn rename_task_category(&self, id: i64, name: &str) -> Result<TaskCategory> {
        let (name, nkey) = normalize_task_category_name(name)?;
        let q = "WITH updated AS (
    UPDATE task_categories SET name=$2, nkey=$3 WHERE id=$1 RETURNING *
)
SELECT updated.id, updated.name, updated.nkey,
       (SELECT count(*) FROM tasks WHERE category_id=updated.id AND deleted_at IS NULL),
       updated.created_at, updated.updated_at
FROM updated";
        let res = sqlx::query(q)
            .bind(id)
            .bind(&name)
            .bind(&nkey)
            .fetch_optional(&self.pool)
            .await;
        match res {
            Ok(Some(r)) => scan_task_category(&r),
            Ok(None) => Err(DbError::TaskCategoryNotFound),
            Err(e) if is_unique_violation(&e) => Err(DbError::TaskCategoryNameConflict),
            Err(e) => Err(e.into()),
        }
    }

    pub async fn delete_task_category(&self, id: i64) -> Result<bool> {
        let res = sqlx::query("DELETE FROM task_categories WHERE id=$1")
            .bind(id)
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn set_task_category(
        &self,
        task_id: i64,
        category_id: Option<i64>,
    ) -> Result<Option<TaskCategory>> {
        let Some(cat_id) = category_id else {
            let res = sqlx::query("UPDATE tasks SET category_id=NULL WHERE id=$1 AND deleted_at IS NULL")
                .bind(task_id)
                .execute(&self.pool)
                .await?;
            if res.rows_affected() == 0 {
                return Err(DbError::TaskCategoryTaskNotFound);
            }
            return Ok(None);
        };
        if cat_id <= 0 {
            return Err(DbError::TaskCategoryInvalid(
                "category id must be positive".to_string(),
            ));
        }
        let q = "WITH selected AS (
    SELECT * FROM task_categories WHERE id=$2
), updated AS (
    UPDATE tasks SET category_id=$2
    WHERE id=$1 AND deleted_at IS NULL AND EXISTS (SELECT 1 FROM selected)
    RETURNING id
)
SELECT selected.id, selected.name, selected.nkey,
       (SELECT count(*) FROM tasks WHERE category_id=selected.id AND deleted_at IS NULL),
       selected.created_at, selected.updated_at
FROM selected, updated";
        let row = sqlx::query(q)
            .bind(task_id)
            .bind(cat_id)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(r) => Ok(Some(scan_task_category(&r)?)),
            None => {
                let task_exists: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)",
                )
                .bind(task_id)
                .fetch_one(&self.pool)
                .await?;
                if !task_exists {
                    Err(DbError::TaskCategoryTaskNotFound)
                } else {
                    Err(DbError::TaskCategoryNotFound)
                }
            }
        }
    }

    pub async fn set_tasks_category(
        &self,
        task_ids: &[i64],
        category_id: Option<i64>,
    ) -> Result<(Vec<i64>, Option<TaskCategory>)> {
        if task_ids.is_empty() {
            return Err(DbError::TaskCategoryInvalid(
                "task ids are required".to_string(),
            ));
        }
        if task_ids.len() > MAX_TASK_CATEGORY_BATCH_SIZE {
            return Err(DbError::TaskCategoryInvalid(format!(
                "at most {} tasks per request",
                MAX_TASK_CATEGORY_BATCH_SIZE
            )));
        }
        for &id in task_ids {
            if id <= 0 {
                return Err(DbError::TaskCategoryInvalid(
                    "task id must be positive".to_string(),
                ));
            }
        }
        if let Some(cat_id) = category_id
            && cat_id <= 0
        {
            return Err(DbError::TaskCategoryInvalid(
                "category id must be positive".to_string(),
            ));
        }
        let mut tx: sqlx::Transaction<'_, Postgres> = self.pool.begin().await?;

        if let Some(cat_id) = category_id {
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM task_categories WHERE id=$1)")
                    .bind(cat_id)
                    .fetch_one(&mut *tx)
                    .await?;
            if !exists {
                return Err(DbError::TaskCategoryNotFound);
            }
        }

        let updated: Vec<i64> = sqlx::query_scalar(
            "UPDATE tasks SET category_id=$2
WHERE id=ANY($1::bigint[]) AND deleted_at IS NULL
RETURNING id",
        )
        .bind(task_ids)
        .bind(category_id)
        .fetch_all(&mut *tx)
        .await?;

        let category = if let Some(cat_id) = category_id {
            let q = format!(
                "SELECT {} FROM task_categories category
LEFT JOIN tasks task ON task.category_id=category.id
WHERE category.id=$1
GROUP BY category.id",
                TASK_CATEGORY_COLS
            );
            let row = sqlx::query(sqlx::AssertSqlSafe(q.as_str())).bind(cat_id).fetch_one(&mut *tx).await?;
            Some(scan_task_category(&row)?)
        } else {
            None
        };

        tx.commit().await?;
        Ok((updated, category))
    }
}
