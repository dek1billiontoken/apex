use std::collections::{HashMap, HashSet};
use std::io::BufRead;

use chrono::Utc;
use serde_json::{Map, Value};
use sqlx::{PgConnection, Row};

use crate::assets::normalize_url;
use crate::db::{DB, coordinate_with_schema_migration};
use crate::error::{DbError, Result};
use crate::finding_traffic_archive::{
    normalize_archived_finding_versions, restore_finding_traffic_tx,
};
use crate::intercept::is_model_reason;
use crate::target_pins::{revoke_task_pins_tx, settle_task_target_requests_tx};
use crate::task_archives::{
    ARCHIVE_READY, ARCHIVING, DELETING, RESTORING, TASK_ARCHIVE_FORMAT_VERSION,
    TASK_ARCHIVE_LLM_RECORDS_PATH, TaskArchiveSnapshot, is_task_archive_format_supported,
    json_i64, raw_row_count,
};

impl DB {
    pub async fn complete_task_archive(
        &self,
        archive_id: i64,
        snapshot: &TaskArchiveSnapshot,
        archive_path: &str,
        sha256: &str,
        original_size: i64,
        compressed_size: i64,
    ) -> Result<()> {
        if snapshot.format_version != TASK_ARCHIVE_FORMAT_VERSION {
            return Err(DbError::TaskArchiveFormatMismatch);
        }
        let counts_raw = serde_json::to_string(&snapshot.data_counts)?;
        let stats_raw = serde_json::to_string(&snapshot.aggregate_stats)?;

        let mut tx = self.pool.begin().await?;
        coordinate_with_schema_migration(&mut tx).await?;

        let row = sqlx::query(
            "SELECT archive.task_id,task.exploration_id,archive.state,to_jsonb(task)
             FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
             WHERE archive.id=$1 FOR UPDATE OF archive,task",
        )
        .bind(archive_id)
        .fetch_one(&mut *tx)
        .await?;

        let task_id: i64 = row.try_get(0)?;
        let exp_id: i64 = row.try_get(1)?;
        let state: String = row.try_get(2)?;

        // The write and read-back can take time. Never archive a task that was
        // edited or resumed since the repeatable-read snapshot was taken.
        let current_task: Value = row.try_get(3)?;
        if snapshot.tables.get("tasks").and_then(|rows| rows.get(0)) != Some(&current_task) {
            return Err(DbError::TaskArchiveState);
        }
        if state != ARCHIVING
            || task_id != snapshot.task_id
            || exp_id != snapshot.exploration_id
        {
            return Err(DbError::TaskArchiveState);
        }

        let dependent: Option<i64> = sqlx::query_scalar(
            "SELECT child.id FROM task_relations relation
             JOIN tasks child ON child.id=relation.task_id AND child.deleted_at IS NULL
             WHERE relation.source_task_id=$1 LIMIT 1",
        )
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await?;
        if dependent.is_some() {
            return Err(DbError::TaskArchiveDependent);
        }

        sqlx::query("LOCK TABLE assets, exploration_anchors IN SHARE ROW EXCLUSIVE MODE")
            .execute(&mut *tx)
            .await?;

        let task_id_str = task_id.to_string();
        sqlx::query("DELETE FROM intercept_pending WHERE COALESCE(task_id,'')=$1")
            .bind(&task_id_str)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM llm_records WHERE COALESCE(task_id,'')=$1")
            .bind(&task_id_str)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM llm_usage WHERE COALESCE(task_id,'')=$1 OR exploration_id=$2",
        )
        .bind(&task_id_str)
        .bind(exp_id)
        .execute(&mut *tx)
        .await?;

        for table in ["skill_usage", "tool_usage"] {
            let sql = format!("DELETE FROM {table} WHERE task_id=$1 OR exploration_id=$2");
            sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
                .bind(task_id)
                .bind(exp_id)
                .execute(&mut *tx)
                .await?;
        }

        sqlx::query("DELETE FROM side_question_sessions WHERE task_id=$1")
            .bind(task_id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM findings WHERE task_id=$1")
            .bind(task_id)
            .execute(&mut *tx)
            .await?;

        for (sql, bind_id) in [
            (
                "DELETE FROM task_relations WHERE task_id=$1 OR source_task_id=$1",
                task_id,
            ),
            ("DELETE FROM task_asset_links WHERE task_id=$1", task_id),
            ("DELETE FROM task_llm_profiles WHERE task_id=$1", task_id),
            ("DELETE FROM task_scope WHERE task_id=$1", task_id),
            (
                "DELETE FROM planner_progress WHERE exploration_id=$1",
                exp_id,
            ),
            (
                "DELETE FROM task_constraints WHERE exploration_id=$1",
                exp_id,
            ),
            ("DELETE FROM activity WHERE exploration_id=$1", exp_id),
            (
                "DELETE FROM exploration_nodes WHERE exploration_id=$1",
                exp_id,
            ),
        ] {
            sqlx::query(sql).bind(bind_id).execute(&mut *tx).await?;
        }

        sqlx::query("UPDATE assets SET task_ids=array_remove(task_ids,$1) WHERE $1=ANY(task_ids)")
            .bind(task_id)
            .execute(&mut *tx)
            .await?;

        if !snapshot.exclusive_asset_ids.is_empty() {
            sqlx::query(
                "DELETE FROM assets asset
                 WHERE asset.id=ANY($2::bigint[]) AND asset.company_id IS NULL
                 AND NOT EXISTS (SELECT 1 FROM tasks task WHERE task.id<>$1 AND task.deleted_at IS NULL AND task.id=ANY(asset.task_ids))
                 AND NOT EXISTS (
                  SELECT 1 FROM exploration_anchors anchor JOIN exploration_nodes node ON node.id=anchor.node_id
                  JOIN tasks task ON task.exploration_id=node.exploration_id
                  WHERE anchor.asset_id=asset.id AND task.id<>$1 AND task.deleted_at IS NULL
                 )",
            )
            .bind(task_id)
            .bind(&snapshot.exclusive_asset_ids)
            .execute(&mut *tx)
            .await?;
        }

        sqlx::query("UPDATE explorations SET description='',goal='',status='open' WHERE id=$1")
            .bind(exp_id)
            .execute(&mut *tx)
            .await?;

        sqlx::query(
            "UPDATE tasks SET
              name='',category_id=NULL,description='',goal='',paused=true,queued=false,queued_at=NULL,queue_mode='',
              llm_profile_id=NULL,active_llm_profile_id=NULL,llm_chain_revision=llm_chain_revision+1,
              company_id=NULL,parent_ref=NULL,timeout_seconds=0,coverage_enabled=true,pinned_at=NULL,
              first_run_at=NULL,deadline_at=NULL,archived_at=now(),deleted_at=now()
             WHERE id=$1",
        )
        .bind(task_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            "UPDATE task_archives SET
              state=$2,phase='ready',progress=100,error='',archive_path=$3,sha256=$4,
              original_size=$5,compressed_size=$6,data_counts=$7::jsonb,aggregate_stats=$8::jsonb,
              format_version=$9,archived_at=now(),warnings='[]'
             WHERE id=$1",
        )
        .bind(archive_id)
        .bind(ARCHIVE_READY)
        .bind(archive_path)
        .bind(sha256)
        .bind(original_size)
        .bind(compressed_size)
        .bind(&counts_raw)
        .bind(&stats_raw)
        .bind(snapshot.format_version)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(())
    }

    pub async fn restore_task_archive(
        &self,
        archive_id: i64,
        snapshot: &TaskArchiveSnapshot,
        remaining_timeout_seconds: i64,
    ) -> Result<Vec<String>> {
        self.restore_task_archive_inner::<&[u8]>(
            archive_id,
            snapshot,
            remaining_timeout_seconds,
            None,
        )
        .await
    }

    pub async fn restore_task_archive_with_llm_records<R: BufRead>(
        &self,
        archive_id: i64,
        snapshot: &TaskArchiveSnapshot,
        remaining_timeout_seconds: i64,
        llm_records: R,
    ) -> Result<Vec<String>> {
        self.restore_task_archive_inner(
            archive_id,
            snapshot,
            remaining_timeout_seconds,
            Some(llm_records),
        )
        .await
    }

    async fn restore_task_archive_inner<R: BufRead>(
        &self,
        archive_id: i64,
        snapshot: &TaskArchiveSnapshot,
        remaining_timeout_seconds: i64,
        llm_records: Option<R>,
    ) -> Result<Vec<String>> {
        if !is_task_archive_format_supported(snapshot.format_version) {
            return Err(DbError::TaskArchiveFormatMismatch);
        }
        let streamed_llm = snapshot
            .streamed_tables
            .get("llm_records")
            .map(String::as_str)
            .unwrap_or("");
        if (!snapshot.streamed_tables.is_empty() && snapshot.format_version < 2)
            || snapshot.streamed_tables.len() > 1
            || (snapshot.streamed_tables.len() == 1
                && streamed_llm != TASK_ARCHIVE_LLM_RECORDS_PATH)
        {
            return Err(DbError::TaskArchiveFormatMismatch);
        }
        if !streamed_llm.is_empty() && llm_records.is_none() {
            return Err(DbError::TaskArchiveFormatMismatch);
        }

        let mut tx = self.pool.begin().await?;
        coordinate_with_schema_migration(&mut tx).await?;

        let row = sqlx::query(
            "SELECT archive.task_id,task.exploration_id,archive.state
             FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
             WHERE archive.id=$1 FOR UPDATE OF archive,task",
        )
        .bind(archive_id)
        .fetch_one(&mut *tx)
        .await?;
        let task_id: i64 = row.try_get(0)?;
        let exp_id: i64 = row.try_get(1)?;
        let state: String = row.try_get(2)?;

        if state != RESTORING
            || task_id != snapshot.task_id
            || exp_id != snapshot.exploration_id
        {
            return Err(DbError::TaskArchiveState);
        }

        let mut warnings = Vec::new();
        let (asset_map, asset_warnings) =
            restore_archive_assets(&mut tx, task_id, snapshot.tables.get("assets")).await?;
        warnings.extend(asset_warnings);

        let mut task_rows = decode_archive_rows(snapshot.tables.get("tasks"))?;
        if task_rows.len() != 1 {
            return Err(DbError::InvalidArgument(
                "restore task row: expected one row".to_string(),
            ));
        }
        let mut task_row = task_rows.remove(0);

        if let Some(cat_id) = task_row.get("category_id").and_then(json_i64)
            && cat_id > 0
            && !row_exists(&mut tx, "task_categories", cat_id).await
        {
            task_row.insert("category_id".to_string(), Value::Null);
            warnings.push(format!(
                "task category {cat_id} has been deleted; restored as uncategorized"
            ));
        }
        if let Some(comp_id) = task_row.get("company_id").and_then(json_i64)
            && comp_id > 0
            && !row_exists(&mut tx, "companies", comp_id).await
        {
            task_row.insert("company_id".to_string(), Value::Null);
            warnings.push(format!(
                "task company {comp_id} has been deleted; company association skipped"
            ));
        }
        for key in ["llm_profile_id", "active_llm_profile_id"] {
            if let Some(pid) = task_row.get(key).and_then(json_i64)
                && pid > 0
                && !row_exists(&mut tx, "llm_profiles", pid).await
            {
                task_row.insert(key.to_string(), Value::Null);
                warnings.push(format!(
                    "LLM profile {pid} has been deleted; removed from the task configuration"
                ));
            }
        }

        restore_exploration_stub(&mut tx, snapshot.tables.get("explorations"), exp_id).await?;
        restore_task_stub(&mut tx, &task_row, task_id, remaining_timeout_seconds).await?;

        let mut remapped = remap_archive_asset_references(&snapshot.tables, &asset_map)?;
        let normalized_findings =
            normalize_archived_finding_versions(remapped.get("findings"))?;
        remapped.insert("findings".to_string(), normalized_findings);

        for table in [
            "exploration_nodes",
            "exploration_edges",
            "exploration_anchors",
            "task_constraints",
            "activity",
        ] {
            insert_archive_rows(&mut tx, table, remapped.get(table)).await?;
        }

        sqlx::query("SELECT repair_legacy_fact_captures($1)")
            .bind(exp_id)
            .execute(&mut *tx)
            .await?;

        warnings.extend(
            restore_task_relations(&mut tx, task_id, remapped.get("task_relations")).await?,
        );
        for table in ["side_question_sessions", "side_question_requests"] {
            insert_archive_rows(&mut tx, table, remapped.get(table)).await?;
        }
        warnings.extend(restore_task_scopes(&mut tx, remapped.get("task_scope")).await?);
        warnings
            .extend(restore_task_llm_profiles(&mut tx, remapped.get("task_llm_profiles")).await?);

        for table in ["task_asset_links", "findings"] {
            insert_archive_rows(&mut tx, table, remapped.get(table)).await?;
        }
        restore_finding_traffic_tx(&mut tx, snapshot).await?;

        if !streamed_llm.is_empty() {
            let reader = llm_records.expect("checked above");
            let count = insert_archive_json_sequence_rows(&mut tx, "llm_records", reader).await?;
            let expected = snapshot
                .data_counts
                .get("llm_records")
                .copied()
                .unwrap_or(0);
            if count != expected {
                return Err(DbError::InvalidArgument(format!(
                    "restore llm_records: row count {count} does not match manifest {expected}"
                )));
            }
        } else {
            insert_archive_rows(&mut tx, "llm_records", remapped.get("llm_records")).await?;
        }

        for table in ["llm_usage", "skill_usage", "tool_usage"] {
            insert_archive_rows(&mut tx, table, remapped.get(table)).await?;
        }
        restore_intercept_rows(&mut tx, remapped.get("intercept_pending")).await?;

        let warnings_raw = serde_json::to_string(&warnings)?;
        sqlx::query(
            "UPDATE task_archives SET warnings=$2::jsonb,phase='database_restored',progress=85,error='' WHERE id=$1",
        )
        .bind(archive_id)
        .bind(&warnings_raw)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(warnings)
    }

    pub async fn complete_task_archive_restore(&self, archive_id: i64) -> Result<()> {
        let res = sqlx::query(
            "DELETE FROM task_archives archive USING tasks task
             WHERE archive.id=$1 AND archive.task_id=task.id AND task.deleted_at IS NULL AND task.archived_at IS NULL",
        )
        .bind(archive_id)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() != 1 {
            return Err(DbError::TaskArchiveState);
        }
        Ok(())
    }

    pub async fn delete_task_archive_stub(&self, archive_id: i64) -> Result<()> {
        self.delete_task_archive_with_cleanup(archive_id, async { Ok(()) }).await
    }

    pub async fn delete_task_archive_with_cleanup(
        &self,
        archive_id: i64,
        cleanup: impl std::future::Future<Output = std::result::Result<(), String>>,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        coordinate_with_schema_migration(&mut tx).await?;

        let row = sqlx::query(
            "SELECT archive.task_id,task.exploration_id,archive.state
             FROM task_archives archive JOIN tasks task ON task.id=archive.task_id
             WHERE archive.id=$1 FOR UPDATE OF archive,task",
        )
        .bind(archive_id)
        .fetch_one(&mut *tx)
        .await?;
        let task_id: i64 = row.try_get(0)?;
        let exp_id: i64 = row.try_get(1)?;
        let state: String = row.try_get(2)?;

        if state != DELETING {
            return Err(DbError::TaskArchiveState);
        }

        let dependent: Option<i64> = sqlx::query_scalar(
            "SELECT task_id FROM task_archives WHERE id<>$1 AND $2=ANY(source_task_ids) LIMIT 1",
        )
        .bind(archive_id)
        .bind(task_id)
        .fetch_optional(&mut *tx)
        .await?;
        if dependent.is_some() {
            return Err(DbError::TaskArchiveDeleteBlocked);
        }

        revoke_task_pins_tx(&mut tx, task_id).await?;
        settle_task_target_requests_tx(&mut tx, task_id).await?;

        let deleted = sqlx::query("DELETE FROM tasks WHERE id=$1 AND archived_at IS NOT NULL")
            .bind(task_id)
            .execute(&mut *tx)
            .await?;
        if deleted.rows_affected() != 1 {
            return Err(DbError::TaskArchiveState);
        }
        sqlx::query("DELETE FROM explorations WHERE id=$1")
            .bind(exp_id)
            .execute(&mut *tx)
            .await?;

        // Finish all dependency checks and SQL before touching the file.
        // A storage error rolls back the stub deletion so it can be retried.
        cleanup.await.map_err(std::io::Error::other)?;
        tx.commit().await?;
        Ok(())
    }

    pub async fn archived_aggregate_stats(&self) -> Result<Vec<Value>> {
        let rows: Vec<Value> = sqlx::query_scalar(
            "SELECT archive.aggregate_stats
             FROM task_archives archive
             JOIN tasks task ON task.id=archive.task_id
             WHERE task.archived_at IS NOT NULL",
        )
        .fetch_all(&self.pool)
        .await?;
        Ok(rows)
    }
}

async fn restore_exploration_stub(
    conn: &mut PgConnection,
    raw: Option<&Value>,
    exp_id: i64,
) -> Result<()> {
    let first = first_archive_row(raw);
    let encoded = serde_json::to_string(&first)?;
    sqlx::query(
        "UPDATE explorations current SET
          description=archived.description,goal=archived.goal,status=archived.status,
          created_at=archived.created_at,updated_at=archived.updated_at
         FROM json_populate_record(NULL::explorations,$2::json) archived
         WHERE current.id=$1 AND archived.id=$1",
    )
    .bind(exp_id)
    .bind(&encoded)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

async fn restore_task_stub(
    conn: &mut PgConnection,
    row: &Map<String, Value>,
    task_id: i64,
    remaining: i64,
) -> Result<()> {
    let raw = serde_json::to_string(row)?;
    sqlx::query(
        "UPDATE tasks current SET
          name=archived.name,category_id=archived.category_id,description=archived.description,goal=archived.goal,
          status=archived.status,paused=archived.paused,queued=false,queued_at=NULL,queue_mode='',
          llm_profile_id=archived.llm_profile_id,active_llm_profile_id=archived.active_llm_profile_id,
          llm_chain_revision=archived.llm_chain_revision,company_id=archived.company_id,parent_ref=archived.parent_ref,
          timeout_seconds=archived.timeout_seconds,plan_heartbeat_seconds=archived.plan_heartbeat_seconds,
          coverage_enabled=archived.coverage_enabled,pinned_at=archived.pinned_at,first_run_at=archived.first_run_at,
          deadline_at=CASE WHEN archived.paused AND $3>0 THEN now()+make_interval(secs=>$3::double precision)
                           ELSE archived.deadline_at END,
          deleted_at=NULL,archived_at=NULL,completed_at=archived.completed_at,
          created_at=archived.created_at,updated_at=archived.updated_at
         FROM json_populate_record(NULL::tasks,$2::json) archived
         WHERE current.id=$1 AND archived.id=$1",
    )
    .bind(task_id)
    .bind(&raw)
    .bind(remaining)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

fn first_archive_row(raw: Option<&Value>) -> Value {
    raw.and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .cloned()
        .unwrap_or_else(|| Value::Object(Map::new()))
}

fn decode_archive_rows(raw: Option<&Value>) -> Result<Vec<Map<String, Value>>> {
    let Some(val) = raw else {
        return Ok(Vec::new());
    };
    if val.is_null() {
        return Ok(Vec::new());
    }
    let Some(arr) = val.as_array() else {
        return Err(DbError::InvalidArgument(
            "expected JSON array for archive table".to_string(),
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let obj = item.as_object().ok_or_else(|| {
            DbError::InvalidArgument("archive row must be a JSON object".to_string())
        })?;
        out.push(obj.clone());
    }
    Ok(out)
}

async fn row_exists(conn: &mut PgConnection, table: &str, id: i64) -> bool {
    if !matches!(
        table,
        "task_categories" | "llm_profiles" | "companies" | "tasks" | "assets"
    ) {
        return false;
    }
    let sql = format!("SELECT EXISTS(SELECT 1 FROM {table} WHERE id=$1)");
    sqlx::query_scalar::<_, bool>(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(id)
        .fetch_one(&mut *conn)
        .await
        .unwrap_or(false)
}

fn fill_archive_defaults(table: &str, raw: Option<&Value>) -> Result<Value> {
    let Some(val) = raw else {
        return Ok(Value::Null);
    };
    let defaults: &[(&str, Value)] = match table {
        "side_question_sessions" => &[("memory", Value::Object(Map::new()))],
        "side_question_requests" => &[("context_info", Value::Object(Map::new()))],
        "findings" => &[("report_state", Value::String("none".to_string()))],
        _ => return Ok(val.clone()),
    };
    let Some(arr) = val.as_array() else {
        return Ok(val.clone());
    };
    let mut rows = arr.clone();
    for row in &mut rows {
        if let Some(obj) = row.as_object_mut() {
            for (field, def) in defaults {
                if obj.get(*field).is_none_or(|v| v.is_null()) {
                    obj.insert((*field).to_string(), def.clone());
                }
            }
        }
    }
    Ok(Value::Array(rows))
}

async fn insert_archive_rows(
    conn: &mut PgConnection,
    table: &str,
    raw: Option<&Value>,
) -> Result<()> {
    let allowed = matches!(
        table,
        "exploration_nodes"
            | "exploration_edges"
            | "exploration_anchors"
            | "task_constraints"
            | "activity"
            | "task_asset_links"
            | "findings"
            | "llm_records"
            | "llm_usage"
            | "skill_usage"
            | "tool_usage"
            | "side_question_sessions"
            | "side_question_requests"
    );
    if !allowed {
        return Err(DbError::InvalidArgument(format!(
            "archive restore table {table:?} is not allowed"
        )));
    }
    let filled = fill_archive_defaults(table, raw)?;
    if raw_row_count(Some(&filled)) == 0 {
        return Ok(());
    }
    let encoded = serde_json::to_string(&filled)?;
    let sql = format!(
        "INSERT INTO {table} SELECT * FROM json_populate_recordset(NULL::{table},$1::json)"
    );
    sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
        .bind(&encoded)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

async fn insert_archive_json_sequence_rows<R: BufRead>(
    conn: &mut PgConnection,
    table: &str,
    reader: R,
) -> Result<i64> {
    if table != "llm_records" {
        return Err(DbError::InvalidArgument(format!(
            "archive streamed restore table {table:?} is not allowed"
        )));
    }
    let mut count = 0i64;
    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if !trimmed.starts_with('{') {
            return Err(DbError::InvalidArgument(
                "streamed archive row must be a JSON object".to_string(),
            ));
        }
        sqlx::query(
            "INSERT INTO llm_records SELECT * FROM json_populate_record(NULL::llm_records,$1::json)",
        )
        .bind(trimmed)
        .execute(&mut *conn)
        .await?;
        count += 1;
    }
    Ok(count)
}

async fn restore_archive_assets(
    conn: &mut PgConnection,
    task_id: i64,
    raw: Option<&Value>,
) -> Result<(HashMap<i64, i64>, Vec<String>)> {
    let rows = decode_archive_rows(raw)?;
    let mut mapping = HashMap::with_capacity(rows.len());
    let mut warnings = Vec::new();

    for mut row in rows {
        let Some(old_id) = row.get("id").and_then(json_i64) else {
            return Err(DbError::InvalidArgument(
                "archived asset has invalid id".to_string(),
            ));
        };
        if old_id <= 0 {
            return Err(DbError::InvalidArgument(
                "archived asset has invalid id".to_string(),
            ));
        }
        if let Some(comp_id) = row.get("company_id").and_then(json_i64)
            && comp_id > 0
            && !row_exists(conn, "companies", comp_id).await
        {
            row.insert("company_id".to_string(), Value::Null);
            row.insert(
                "company_source".to_string(),
                Value::String("explicit".to_string()),
            );
            warnings.push(format!(
                "asset {old_id}'s company {comp_id} has been deleted; restored as unaffiliated"
            ));
        }
        if let Some(t) = row.get("type").and_then(|v| v.as_str())
            && matches!(t, "service" | "endpoint")
            && let Some(raw_url) = row.get("url").and_then(|v| v.as_str())
        {
            row.insert("url".to_string(), Value::String(normalize_url(raw_url)));
        }

        if let Some(existing) = find_archive_asset_natural_id(conn, &row).await? {
            mapping.insert(old_id, existing);
            sqlx::query(
                "UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2",
            )
            .bind(task_id)
            .bind(existing)
            .execute(&mut *conn)
            .await?;
            continue;
        }

        let mut candidate = old_id;
        if row_exists(conn, "assets", old_id).await {
            candidate =
                sqlx::query_scalar("SELECT nextval(pg_get_serial_sequence('assets','id'))")
                    .fetch_one(&mut *conn)
                    .await?;
            row.insert("id".to_string(), Value::from(candidate));
            warnings.push(format!(
                "asset ID {old_id} is already taken; restored as {candidate}"
            ));
        }
        let merged = merge_json_task_id(row.get("task_ids"), task_id);
        row.insert(
            "task_ids".to_string(),
            Value::Array(merged.into_iter().map(Value::from).collect()),
        );
        let asset_raw = serde_json::to_string(&row)?;
        let res = sqlx::query(
            "INSERT INTO assets SELECT * FROM json_populate_record(NULL::assets,$1::json) ON CONFLICT DO NOTHING",
        )
        .bind(&asset_raw)
        .execute(&mut *conn)
        .await?;
        if res.rows_affected() == 0 {
            let Some(existing) = find_archive_asset_natural_id(conn, &row).await? else {
                return Err(DbError::InvalidArgument(format!(
                    "could not restore asset {old_id}"
                )));
            };
            candidate = existing;
            sqlx::query(
                "UPDATE assets SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END WHERE id=$2",
            )
            .bind(task_id)
            .bind(existing)
            .execute(&mut *conn)
            .await?;
        }
        mapping.insert(old_id, candidate);
    }
    Ok((mapping, warnings))
}

fn merge_json_task_id(value: Option<&Value>, task_id: i64) -> Vec<i64> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    if let Some(arr) = value.and_then(|v| v.as_array()) {
        for item in arr {
            if let Some(id) = json_i64(item)
                && id > 0
                && seen.insert(id)
            {
                out.push(id);
            }
        }
    }
    if seen.insert(task_id) {
        out.push(task_id);
    }
    out
}

async fn find_archive_asset_natural_id(
    conn: &mut PgConnection,
    row: &Map<String, Value>,
) -> Result<Option<i64>> {
    let type_name = row.get("type").and_then(|v| v.as_str()).unwrap_or("");
    let str_val = |k: &str| row.get(k).and_then(|v| v.as_str()).unwrap_or("");

    let id: Option<i64> = match type_name {
        "root_domain" => {
            sqlx::query_scalar("SELECT id FROM assets WHERE type='root_domain' AND domain=$1")
                .bind(str_val("domain"))
                .fetch_optional(&mut *conn)
                .await?
        }
        "ip" => {
            sqlx::query_scalar("SELECT id FROM assets WHERE type='ip' AND ip=$1")
                .bind(str_val("ip"))
                .fetch_optional(&mut *conn)
                .await?
        }
        "subdomain" => {
            sqlx::query_scalar(
                "SELECT id FROM assets WHERE type='subdomain' AND domain=$1 AND COALESCE(record_type,'')=$2",
            )
            .bind(str_val("domain"))
            .bind(str_val("record_type"))
            .fetch_optional(&mut *conn)
            .await?
        }
        "app" => {
            let bundle = str_val("bundle_id");
            if !bundle.is_empty() {
                sqlx::query_scalar("SELECT id FROM assets WHERE type='app' AND bundle_id=$1")
                    .bind(bundle)
                    .fetch_optional(&mut *conn)
                    .await?
            } else {
                sqlx::query_scalar(
                    "SELECT id FROM assets WHERE type='app' AND bundle_id IS NULL AND app_name=$1",
                )
                .bind(str_val("app_name"))
                .fetch_optional(&mut *conn)
                .await?
            }
        }
        "service" => {
            if str_val("service_type") == "http" {
                sqlx::query_scalar(
                    "SELECT id FROM assets WHERE type='service' AND service_type='http' AND url=$1",
                )
                .bind(str_val("url"))
                .fetch_optional(&mut *conn)
                .await?
            } else {
                let port = row.get("port").and_then(json_i64).unwrap_or(0);
                sqlx::query_scalar(
                    "SELECT id FROM assets WHERE type='service' AND service_type='other' AND COALESCE(domain,'')=$1 AND COALESCE(ip,'')=$2 AND port=$3 AND service_name=$4",
                )
                .bind(str_val("domain"))
                .bind(str_val("ip"))
                .bind(port)
                .bind(str_val("service_name"))
                .fetch_optional(&mut *conn)
                .await?
            }
        }
        "endpoint" => {
            sqlx::query_scalar("SELECT id FROM assets WHERE type='endpoint' AND url=$1 AND method=$2")
                .bind(str_val("url"))
                .bind(str_val("method"))
                .fetch_optional(&mut *conn)
                .await?
        }
        _ => {
            return Err(DbError::InvalidArgument(format!(
                "unsupported archived asset type {type_name:?}"
            )));
        }
    };
    Ok(id)
}

fn remap_archive_asset_references(
    tables: &HashMap<String, Value>,
    mapping: &HashMap<i64, i64>,
) -> Result<HashMap<String, Value>> {
    let mut out = tables.clone();
    for table in ["exploration_anchors", "task_asset_links"] {
        let mut rows = decode_archive_rows(tables.get(table))?;
        for row in &mut rows {
            if let Some(old) = row.get("asset_id").and_then(json_i64)
                && let Some(&replacement) = mapping.get(&old)
            {
                row.insert("asset_id".to_string(), Value::from(replacement));
            }
        }
        out.insert(
            table.to_string(),
            Value::Array(rows.into_iter().map(Value::Object).collect()),
        );
    }
    for table in ["exploration_nodes", "findings"] {
        let mut rows = decode_archive_rows(tables.get(table))?;
        for row in &mut rows {
            let container = if table == "exploration_nodes" {
                match row.get_mut("payload").and_then(|v| v.as_object_mut()) {
                    Some(p) => p,
                    None => continue,
                }
            } else {
                row
            };
            if let Some(arr) = container.get_mut("asset_ids").and_then(|v| v.as_array_mut()) {
                for val in arr.iter_mut() {
                    if let Some(old) = json_i64(val)
                        && let Some(&replacement) = mapping.get(&old)
                    {
                        *val = Value::from(replacement);
                    }
                }
            }
        }
        out.insert(
            table.to_string(),
            Value::Array(rows.into_iter().map(Value::Object).collect()),
        );
    }
    Ok(out)
}

async fn restore_task_relations(
    conn: &mut PgConnection,
    task_id: i64,
    raw: Option<&Value>,
) -> Result<Vec<String>> {
    let rows = decode_archive_rows(raw)?;
    let mut warnings = Vec::new();
    for row in rows {
        let source_id = row.get("source_task_id").and_then(json_i64).unwrap_or(0);
        if source_id <= 0 || !live_task_exists(conn, source_id).await {
            warnings.push(format!(
                "source task {source_id} is unavailable; inheritance skipped"
            ));
            continue;
        }
        let created = row.get("created_at").and_then(|v| v.as_str()).unwrap_or("");
        sqlx::query(
            "INSERT INTO task_relations(task_id,source_task_id,created_at) VALUES($1,$2,COALESCE($3::timestamptz,now())) ON CONFLICT DO NOTHING",
        )
        .bind(task_id)
        .bind(source_id)
        .bind(nil_if_empty_str(created))
        .execute(&mut *conn)
        .await?;
    }
    Ok(warnings)
}

async fn restore_task_scopes(
    conn: &mut PgConnection,
    raw: Option<&Value>,
) -> Result<Vec<String>> {
    let rows = decode_archive_rows(raw)?;
    let mut warnings = Vec::new();
    let mut kept = Vec::with_capacity(rows.len());
    for mut row in rows {
        if let Some(comp_id) = row.get("company_id").and_then(json_i64)
            && comp_id > 0
            && !row_exists(conn, "companies", comp_id).await
        {
            warnings.push(format!(
                "company {comp_id} has been deleted; associated scope skipped"
            ));
            continue;
        }
        row.entry("approved_by_operator".to_string())
            .or_insert(Value::Bool(false));
        kept.push(Value::Object(row));
    }
    if kept.is_empty() {
        return Ok(warnings);
    }
    let encoded = serde_json::to_string(&kept)?;
    sqlx::query(
        "INSERT INTO task_scope SELECT * FROM json_populate_recordset(NULL::task_scope,$1::json) ON CONFLICT DO NOTHING",
    )
    .bind(&encoded)
    .execute(&mut *conn)
    .await?;
    Ok(warnings)
}

async fn restore_task_llm_profiles(
    conn: &mut PgConnection,
    raw: Option<&Value>,
) -> Result<Vec<String>> {
    let rows = decode_archive_rows(raw)?;
    let mut warnings = Vec::new();
    let mut position = 0i32;
    for row in rows {
        let profile_id = row.get("profile_id").and_then(json_i64).unwrap_or(0);
        if profile_id <= 0 || !row_exists(conn, "llm_profiles", profile_id).await {
            warnings.push(format!(
                "LLM profile {profile_id} has been deleted; chain entry skipped"
            ));
            continue;
        }
        let task_id = row.get("task_id").and_then(json_i64).unwrap_or(0);
        let status = row.get("status").and_then(|v| v.as_str()).unwrap_or("");
        let last_error = row.get("last_error").and_then(|v| v.as_str()).unwrap_or("");
        let exhausted_at = row.get("exhausted_at").and_then(|v| v.as_str()).unwrap_or("");
        let created_at = row.get("created_at").and_then(|v| v.as_str()).unwrap_or("");
        let updated_at = row.get("updated_at").and_then(|v| v.as_str()).unwrap_or("");

        sqlx::query(
            "INSERT INTO task_llm_profiles(task_id,profile_id,position,status,last_error,exhausted_at,created_at,updated_at)
             VALUES($1,$2,$3,$4,NULLIF($5,''),$6::timestamptz,COALESCE($7::timestamptz,now()),COALESCE($8::timestamptz,now()))
             ON CONFLICT DO NOTHING",
        )
        .bind(task_id)
        .bind(profile_id)
        .bind(position)
        .bind(status)
        .bind(last_error)
        .bind(nil_if_empty_str(exhausted_at))
        .bind(nil_if_empty_str(created_at))
        .bind(nil_if_empty_str(updated_at))
        .execute(&mut *conn)
        .await?;
        position += 1;
    }
    Ok(warnings)
}

async fn restore_intercept_rows(conn: &mut PgConnection, raw: Option<&Value>) -> Result<()> {
    let mut rows = decode_archive_rows(raw)?;
    for row in &mut rows {
        let source = row
            .get("decision_source")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if source.is_empty() {
            let reason = row.get("reason").and_then(|v| v.as_str()).unwrap_or("");
            let inferred = if row.get("rule_id").is_some_and(|v| !v.is_null()) {
                "rule"
            } else if is_model_reason(reason) {
                "model"
            } else {
                "unknown"
            };
            row.insert(
                "decision_source".to_string(),
                Value::String(inferred.to_string()),
            );
        }
        if row.get("decided_by").is_none_or(|v| v.is_null()) {
            row.insert("decided_by".to_string(), Value::String(String::new()));
        }
        let status = row.get("status").and_then(|v| v.as_str()).unwrap_or("");
        if status == "pending" {
            row.insert("status".to_string(), Value::String("timeout".to_string()));
            row.insert(
                "decided_by".to_string(),
                Value::String("system".to_string()),
            );
            row.insert(
                "reason".to_string(),
                Value::String("approval timed out while the task was archived".to_string()),
            );
            row.insert(
                "decided_at".to_string(),
                Value::String(Utc::now().to_rfc3339()),
            );
            if let Some(audit) = row.get_mut("audit").and_then(|v| v.as_object_mut()) {
                audit.insert(
                    "effective_action".to_string(),
                    Value::String("deny".to_string()),
                );
                audit.insert(
                    "decision_reason".to_string(),
                    Value::String("approval timed out while the task was archived".to_string()),
                );
                audit.insert(
                    "execution_status".to_string(),
                    Value::String("not_executed".to_string()),
                );
            }
        } else if let Some(audit) = row.get_mut("audit").and_then(|v| v.as_object_mut())
            && audit.get("execution_status").and_then(|v| v.as_str()) == Some("awaiting_result")
        {
            audit.insert(
                "execution_status".to_string(),
                Value::String("unknown".to_string()),
            );
        }
    }
    if rows.is_empty() {
        return Ok(());
    }
    let encoded = serde_json::to_string(&rows)?;
    sqlx::query(
        "INSERT INTO intercept_pending SELECT * FROM json_populate_recordset(NULL::intercept_pending,$1::json)",
    )
    .bind(&encoded)
    .execute(&mut *conn)
    .await?;
    Ok(())
}

async fn live_task_exists(conn: &mut PgConnection, id: i64) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)",
    )
    .bind(id)
    .fetch_one(&mut *conn)
    .await
    .unwrap_or(false)
}

fn nil_if_empty_str(value: &str) -> Option<&str> {
    if value.trim().is_empty() {
        None
    } else {
        Some(value)
    }
}
