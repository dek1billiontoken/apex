//! Ports of Go db/{task_templates,task_categories}_test.go.
//! Need `APEX_TEST_DATABASE_URL`.

use apex_db::error::DbError;
use apex_db::task_categories::MAX_TASK_CATEGORY_BATCH_SIZE;
use apex_db::task_templates::{TaskTemplateInput, TaskTemplatePatch};
use apex_db::tasks::TaskCreateOptions;

#[tokio::test]
async fn task_template_crud_and_normalized_uniqueness() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let name = "Template one";
    let created = d
        .create_task_template(TaskTemplateInput {
            name: format!("  {}  ", name.replace(' ', "   ")),
            description: "  initial description  ".into(),
            goal: "  initial goal  ".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    assert_eq!(
        (
            created.name.as_str(),
            created.description.as_str(),
            created.goal.as_str()
        ),
        (name, "initial description", "initial goal"),
        "template was not normalized"
    );
    let dup = d
        .create_task_template(TaskTemplateInput {
            name: name.to_uppercase(),
            description: "duplicate".into(),
            goal: "duplicate".into(),
            ..Default::default()
        })
        .await;
    assert!(
        matches!(dup, Err(DbError::TaskTemplateNameConflict)),
        "{dup:?}"
    );
    let got = d.get_task_template(created.id).await.unwrap().expect("get");
    assert_eq!(got.name, name);
    assert!(
        d.list_task_templates()
            .await
            .unwrap()
            .iter()
            .any(|x| x.id == created.id)
    );

    let updated_name = format!("{name} updated");
    let updated = d
        .update_task_template(
            created.id,
            TaskTemplateInput {
                name: updated_name.clone(),
                description: "new description".into(),
                goal: "new goal".into(),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        (
            updated.name,
            updated.description.as_str(),
            updated.goal.as_str()
        ),
        (updated_name, "new description", "new goal")
    );
    let empty = d
        .create_task_template(TaskTemplateInput {
            name: "".into(),
            description: "x".into(),
            goal: "y".into(),
            ..Default::default()
        })
        .await;
    assert!(
        matches!(empty, Err(DbError::TaskTemplateInvalid(_))),
        "{empty:?}"
    );
    assert!(d.delete_task_template(created.id).await.unwrap());
    assert!(!d.delete_task_template(created.id).await.unwrap());
}

#[tokio::test]
async fn task_template_disjoint_patches_compose() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let created = d
        .create_task_template(TaskTemplateInput {
            name: "Concurrent template".into(),
            description: "initial description".into(),
            goal: "initial goal".into(),
            ..Default::default()
        })
        .await
        .unwrap();
    let description = "description from concurrent patch".to_string();
    let goal = "goal from concurrent patch".to_string();
    let (a, b) = tokio::join!(
        d.patch_task_template(
            created.id,
            TaskTemplatePatch {
                description: Some(description.clone()),
                ..Default::default()
            }
        ),
        d.patch_task_template(
            created.id,
            TaskTemplatePatch {
                goal: Some(goal.clone()),
                ..Default::default()
            }
        ),
    );
    a.unwrap();
    b.unwrap();
    let got = d.get_task_template(created.id).await.unwrap().unwrap();
    assert_eq!(
        (got.description, got.goal),
        (description, goal),
        "disjoint patches lost an update"
    );
}

#[tokio::test]
async fn task_category_crud_and_task_assignment() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let name = "Category one";
    let category = d
        .create_task_category(&format!("  {}  ", name.replace(' ', "   ")))
        .await
        .unwrap();
    assert_eq!(category.name, name);
    let dup = d.create_task_category(&name.to_uppercase()).await;
    assert!(
        matches!(dup, Err(DbError::TaskCategoryNameConflict)),
        "{dup:?}"
    );

    let task = d
        .create_task_with_options(
            "categorized task",
            "goal",
            TaskCreateOptions {
                category_id: Some(category.id),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let loaded = d.get_task(task.id).await.unwrap().unwrap();
    assert!(
        loaded.category_id == Some(category.id) && loaded.category_name == name,
        "{loaded:?}"
    );

    let renamed = d
        .rename_task_category(category.id, &format!("{name} renamed"))
        .await
        .unwrap();
    assert_eq!(renamed.task_count, 1);
    let loaded = d.get_task(task.id).await.unwrap().unwrap();
    assert_eq!(loaded.category_name, renamed.name);

    d.set_task_category(task.id, None).await.unwrap();
    let loaded = d.get_task(task.id).await.unwrap().unwrap();
    assert!(
        loaded.category_id.is_none() && loaded.category_name.is_empty(),
        "{loaded:?}"
    );

    d.set_task_category(task.id, Some(category.id))
        .await
        .unwrap();
    assert!(d.delete_task_category(category.id).await.unwrap());
    let loaded = d.get_task(task.id).await.unwrap().unwrap();
    assert!(
        loaded.category_id.is_none() && loaded.category_name.is_empty(),
        "category deletion did not clear task: {loaded:?}"
    );
}

#[tokio::test]
async fn create_task_rejects_missing_category_atomically() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let missing = 1i64 << 62;
    let r = d
        .create_task_with_options(
            "missing-category",
            "goal",
            TaskCreateOptions {
                category_id: Some(missing),
                ..Default::default()
            },
        )
        .await;
    assert!(matches!(r, Err(DbError::TaskCategoryNotFound)), "{r:?}");
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM explorations WHERE description='missing-category'",
    )
    .fetch_one(&d.pool)
    .await
    .unwrap();
    assert_eq!(count, 0, "failed create leaked exploration rows");
}

#[tokio::test]
async fn set_tasks_category_batch() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let category = d.create_task_category("Batch").await.unwrap();
    let mut ids = vec![];
    for i in 0..3 {
        ids.push(
            d.create_task_with_options(
                &format!("batch-move-{i}"),
                "goal",
                TaskCreateOptions::default(),
            )
            .await
            .unwrap()
            .id,
        );
    }
    // A deleted id must not abort the move for the surviving tasks; it is simply
    // absent from the returned list.
    let mut with_missing = ids.clone();
    with_missing.push(1i64 << 62);
    let (updated, moved) = d
        .set_tasks_category(&with_missing, Some(category.id))
        .await
        .unwrap();
    assert_eq!(updated.len(), ids.len(), "{updated:?}");
    assert_eq!(moved.expect("category").task_count, ids.len() as i64);
    for id in &ids {
        let loaded = d.get_task(*id).await.unwrap().unwrap();
        assert_eq!(loaded.category_id, Some(category.id), "task {id} not moved");
    }
    let (updated, moved) = d.set_tasks_category(&ids, None).await.unwrap();
    assert!(updated.len() == ids.len() && moved.is_none());
    for id in &ids {
        let loaded = d.get_task(*id).await.unwrap().unwrap();
        assert!(
            loaded.category_id.is_none() && loaded.category_name.is_empty(),
            "task {id} still categorized"
        );
    }
}

#[tokio::test]
async fn set_tasks_category_rejects_bad_input_atomically() {
    let t = apex_db::require_pg!();
    let d = &t.db;
    let task = d
        .create_task_with_options("batch-reject", "goal", TaskCreateOptions::default())
        .await
        .unwrap();
    let r = d.set_tasks_category(&[task.id], Some(1i64 << 62)).await;
    assert!(matches!(r, Err(DbError::TaskCategoryNotFound)), "{r:?}");
    let r = d.set_tasks_category(&[], None).await;
    assert!(matches!(r, Err(DbError::TaskCategoryInvalid(_))), "{r:?}");
    let oversized = vec![task.id; MAX_TASK_CATEGORY_BATCH_SIZE + 1];
    let r = d.set_tasks_category(&oversized, None).await;
    assert!(matches!(r, Err(DbError::TaskCategoryInvalid(_))), "{r:?}");
    assert!(
        d.get_task(task.id)
            .await
            .unwrap()
            .unwrap()
            .category_id
            .is_none(),
        "rejected batch mutated task"
    );
}

// ---- chat_bridges_test.go ----

#[tokio::test]
async fn chat_bridge_save_sealed_and_offset() {
    use apex_db::chat_bridges::ChatBridge;
    use apex_db::secrets::SEALED_JSON_KEY;
    let t = apex_db::require_pg!();
    t.init_secrets().await.unwrap();
    let d = &t.db;
    let kind = "t-bridge";
    assert!(matches!(
        d.chat_bridge_by_kind(kind).await,
        Err(DbError::NotFound(_))
    ));

    let token = "123456789:AAsecret-bot-token-value";
    let b = d
        .save_chat_bridge(
            &ChatBridge {
                kind: kind.into(),
                enabled: true,
                config: serde_json::json!({"bot_token": token}),
                allowed_chats: vec!["100".into(), "-1001".into()],
                ..Default::default()
            },
            false,
        )
        .await
        .unwrap();
    assert!(
        b.enabled
            && b.poll_offset == 0
            && b.config_version == 1
            && b.allowed_chats == ["100", "-1001"],
        "{b:?}"
    );
    assert!(b.config.to_string().contains(token));
    let raw: String = sqlx::query_scalar("SELECT config::text FROM chat_bridges WHERE kind=$1")
        .bind(kind)
        .fetch_one(&d.pool)
        .await
        .unwrap();
    assert!(
        !raw.contains("AAsecret") && raw.contains(SEALED_JSON_KEY),
        "chat_bridges.config is not sealed at rest: {raw}"
    );

    // The cursor only moves forward.
    assert!(
        d.set_chat_bridge_offset(kind, b.config_version, 42)
            .await
            .unwrap()
    );
    assert!(
        !d.set_chat_bridge_offset(kind, b.config_version, 7)
            .await
            .unwrap(),
        "rewind must be a no-op"
    );
    let got = d.chat_bridge_by_kind(kind).await.unwrap();
    assert!(
        got.poll_offset == 42 && got.updated_at == b.updated_at,
        "cursor writes must not touch updated_at: {got:?}"
    );

    // Saving again updates in place, keeps the cursor and bumps the version.
    let b2 = d
        .save_chat_bridge(
            &ChatBridge {
                kind: kind.into(),
                enabled: false,
                config: serde_json::json!({"bot_token": token}),
                ..Default::default()
            },
            false,
        )
        .await
        .unwrap();
    assert!(
        b2.id == b.id
            && !b2.enabled
            && b2.poll_offset == 42
            && b2.config_version == 2
            && b2.allowed_chats.is_empty(),
        "{b2:?}"
    );
    // A poller still holding version 1 cannot move the cursor any more.
    assert!(
        !d.set_chat_bridge_offset(kind, b.config_version, 99)
            .await
            .unwrap()
    );
    // A token change clears the cursor in the same save.
    let b3 = d
        .save_chat_bridge(
            &ChatBridge {
                kind: kind.into(),
                config: serde_json::json!({"bot_token":"987654321:AAother-bot-token-value"}),
                ..Default::default()
            },
            true,
        )
        .await
        .unwrap();
    assert!(b3.poll_offset == 0 && b3.config_version == 3, "{b3:?}");
}

#[tokio::test]
async fn chat_bridge_allowed_users_and_chat_task() {
    use apex_db::chat_bridges::ChatBridge;
    let t = apex_db::require_pg!();
    t.init_secrets().await.unwrap();
    let d = &t.db;
    let kind = "t-bridge-users";
    let b = d
        .save_chat_bridge(
            &ChatBridge {
                kind: kind.into(),
                allowed_chats: vec!["-1001".into()],
                allowed_users: vec!["7".into(), "8".into()],
                ..Default::default()
            },
            false,
        )
        .await
        .unwrap();
    assert_eq!(b.allowed_users, ["7", "8"]);
    let b = d
        .save_chat_bridge(
            &ChatBridge {
                kind: kind.into(),
                allowed_chats: vec!["-1001".into()],
                ..Default::default()
            },
            false,
        )
        .await
        .unwrap();
    assert!(b.allowed_users.is_empty());

    assert_eq!(
        d.chat_bridge_task(kind, "-1001").await.unwrap(),
        "",
        "no selection yet"
    );
    let t1 = d
        .create_task("chat bridge selection one", "", None, 0, 0)
        .await
        .unwrap();
    let t2 = d
        .create_task("chat bridge selection two", "", None, 0, 0)
        .await
        .unwrap();
    d.set_chat_bridge_task(kind, "-1001", "supergroup", t1.id)
        .await
        .unwrap();
    d.set_chat_bridge_task(kind, "-1001", "supergroup", t2.id)
        .await
        .unwrap();
    assert_eq!(
        d.chat_bridge_task(kind, "-1001").await.unwrap(),
        t2.id.to_string()
    );
    assert!(
        d.set_chat_bridge_task(kind, "100", "private", 1 << 60)
            .await
            .is_err(),
        "selecting a missing task must fail"
    );
    d.delete_task(t2.id).await.unwrap();
    assert_eq!(
        d.chat_bridge_task(kind, "-1001").await.unwrap(),
        "",
        "selection must clear with the task"
    );
}
