use std::collections::HashMap;

use sqlx::Row;

use crate::constants::KIND_INTENT;
use crate::error::Result;
use crate::exploration::{Activity, AssetRef, ExplorationStore, Node};
use crate::task_context::TaskSource;

#[derive(Debug, Clone)]
pub struct DirectSourceStore<'a> {
    pub task: TaskSource,
    pub store: ExplorationStore<'a>,
}

fn mark_inherited_node(mut n: Node, task_id: i64) -> Node {
    n.source_task_id = task_id;
    n.inherited = true;
    n
}

fn mark_inherited_activities(mut acts: Vec<Activity>, task_id: i64) -> Vec<Activity> {
    for a in &mut acts {
        a.source_task_id = task_id;
        a.inherited = true;
    }
    acts
}

fn inherited_intent_terminal(state: &str) -> bool {
    matches!(state, "done" | "blocked" | "exhausted" | "stopped")
}

impl<'a> ExplorationStore<'a> {
    pub async fn direct_source_stores(&self) -> Result<Vec<DirectSourceStore<'a>>> {
        let rows = sqlx::query(
            "SELECT source.id, source.exploration_id, source.description, source.goal, source.status
             FROM tasks owner
             JOIN task_relations relation ON relation.task_id=owner.id
             JOIN tasks source ON source.id=relation.source_task_id AND source.deleted_at IS NULL
             WHERE owner.exploration_id=$1 AND owner.deleted_at IS NULL
             ORDER BY relation.created_at, source.id",
        )
        .bind(self.exp_id)
        .fetch_all(&self.db.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let source = TaskSource {
                task_id: r.try_get(0)?,
                exploration_id: r.try_get(1)?,
                description: r.try_get(2)?,
                goal: r.try_get(3)?,
                status: r.try_get(4)?,
            };
            let store = self.db.exploration(source.exploration_id);
            out.push(DirectSourceStore {
                task: source,
                store,
            });
        }
        Ok(out)
    }

    pub async fn task_id(&self) -> Result<i64> {
        let id: Option<i64> = sqlx::query_scalar(
            "SELECT id FROM tasks WHERE exploration_id=$1 AND deleted_at IS NULL",
        )
        .bind(self.exp_id)
        .fetch_optional(&self.db.pool)
        .await?;
        Ok(id.unwrap_or(0))
    }

    pub async fn list_by_kind_with_sources(&self, kind: &str, limit: i64) -> Result<Vec<Node>> {
        let mut out = self.list_by_kind(kind, limit).await?;
        let sources = self.direct_source_stores().await?;
        for source in sources {
            let nodes = source.store.list_by_kind(kind, limit).await?;
            for n in nodes {
                if kind == KIND_INTENT && !inherited_intent_terminal(&n.state) {
                    continue;
                }
                out.push(mark_inherited_node(n, source.task.task_id));
            }
        }
        Ok(out)
    }

    pub async fn list_by_kind_page_with_sources(
        &self,
        kind: &str,
        before: i64,
        mut limit: i64,
        q: &str,
    ) -> Result<(Vec<Node>, bool, i64)> {
        if limit <= 0 {
            limit = 20;
        }
        let mut merged = self
            .list_by_kind_page_filtered(kind, before, limit, q)
            .await?;
        let mut total = self.count_by_kind_filtered(kind, q).await?;

        let sources = self.direct_source_stores().await?;
        for source in sources {
            let page = source
                .store
                .list_by_kind_page_filtered(kind, before, limit, q)
                .await?;
            for n in page {
                merged.push(mark_inherited_node(n, source.task.task_id));
            }
            total += source.store.count_by_kind_filtered(kind, q).await?;
        }

        merged.sort_by(|a, b| b.id.cmp(&a.id));
        let has_more = (merged.len() as i64) > limit;
        if has_more {
            merged.truncate(limit as usize);
        }
        Ok((merged, has_more, total))
    }

    pub async fn get_node_with_sources(&self, id: i64) -> Result<Option<Node>> {
        if let Some(node) = self.get_node(id).await? {
            return Ok(Some(node));
        }
        let sources = self.direct_source_stores().await?;
        for source in sources {
            if let Some(node) = source.store.get_node(id).await? {
                if node.kind == KIND_INTENT && !inherited_intent_terminal(&node.state) {
                    continue;
                }
                return Ok(Some(mark_inherited_node(node, source.task.task_id)));
            }
        }
        Ok(None)
    }

    pub async fn finding_intents_with_sources(&self) -> Result<HashMap<i64, i64>> {
        let mut out = self.finding_intents().await?;
        let sources = self.direct_source_stores().await?;
        for source in sources {
            let items = source.store.finding_intents_terminal().await?;
            out.extend(items);
        }
        Ok(out)
    }

    pub async fn activity_trace_with_sources(
        &self,
        node_id: i64,
        limit: i64,
    ) -> Result<Vec<Activity>> {
        let acts = self.activity_trace(node_id, limit).await?;
        if !acts.is_empty() {
            return Ok(acts);
        }
        let sources = self.direct_source_stores().await?;
        for source in sources {
            let Some(node) = source.store.get_node(node_id).await? else {
                continue;
            };
            if node.kind != KIND_INTENT {
                continue;
            }
            let acts = source
                .store
                .activity_trace_for_terminal_intent(node_id, limit)
                .await?;
            if !acts.is_empty() {
                return Ok(mark_inherited_activities(acts, source.task.task_id));
            }
        }
        Ok(Vec::new())
    }

    pub async fn activity_list_with_sources(
        &self,
        node_id: i64,
        since_id: i64,
        limit: i64,
    ) -> Result<(Vec<Activity>, i64)> {
        if self.get_node(node_id).await?.is_some() {
            return self.activity_list(Some(node_id), since_id, limit).await;
        }
        let sources = self.direct_source_stores().await?;
        for source in sources {
            let Some(node) = source.store.get_node(node_id).await? else {
                continue;
            };
            if node.kind != KIND_INTENT {
                continue;
            }
            let (acts, cursor) = source
                .store
                .activity_list_for_terminal_intent(node_id, since_id, limit)
                .await?;
            return Ok((mark_inherited_activities(acts, source.task.task_id), cursor));
        }
        Ok((Vec::new(), since_id))
    }

    pub async fn activity_detail_with_sources(&self, id: i64) -> Result<String> {
        let detail = self.activity_detail(id).await?;
        if !detail.is_empty() {
            return Ok(detail);
        }
        let acts = self.activity_by_ids_with_sources(&[id]).await?;
        Ok(acts
            .into_iter()
            .next()
            .map(|a| a.detail)
            .unwrap_or_default())
    }

    pub async fn activity_trace_search_with_sources(
        &self,
        node_id: i64,
        q: &str,
        limit: i64,
    ) -> Result<Vec<Activity>> {
        let acts = self.activity_trace_search(Some(node_id), q, limit).await?;
        if !acts.is_empty() {
            return Ok(acts);
        }
        let sources = self.direct_source_stores().await?;
        for source in sources {
            let Some(node) = source.store.get_node(node_id).await? else {
                continue;
            };
            if node.kind != KIND_INTENT {
                continue;
            }
            let acts = source
                .store
                .activity_trace_search_for_terminal_intent(node_id, q, limit)
                .await?;
            if !acts.is_empty() {
                return Ok(mark_inherited_activities(acts, source.task.task_id));
            }
        }
        Ok(Vec::new())
    }

    pub async fn activity_trace_search_all_with_sources(
        &self,
        exclude_node_id: i64,
        q: &str,
        mut limit: i64,
    ) -> Result<Vec<Activity>> {
        if limit <= 0 {
            limit = 100;
        }
        let mut out = self
            .activity_trace_search_excluding(exclude_node_id, q, limit)
            .await?;
        let sources = self.direct_source_stores().await?;
        for source in sources {
            let acts = source
                .store
                .activity_trace_search_terminal_intents(q, limit)
                .await?;
            out.extend(mark_inherited_activities(acts, source.task.task_id));
        }
        out.sort_by_key(|a| a.id);
        if (out.len() as i64) > limit {
            out.truncate(limit as usize);
        }
        Ok(out)
    }

    pub async fn activity_by_ids_with_sources(&self, ids: &[i64]) -> Result<Vec<Activity>> {
        let mut out = self.activity_by_ids(ids).await?;
        let sources = self.direct_source_stores().await?;
        for source in sources {
            let acts = source
                .store
                .activity_by_ids_for_terminal_intents(ids)
                .await?;
            out.extend(mark_inherited_activities(acts, source.task.task_id));
        }
        out.sort_by_key(|a| a.id);
        Ok(out)
    }

    pub async fn asset_refs_with_sources(&self, asset_id: i64) -> Result<Vec<AssetRef>> {
        let mut out = self.asset_refs(asset_id).await?;
        let sources = self.direct_source_stores().await?;
        for source in sources {
            let refs = source.store.asset_refs(asset_id).await?;
            for mut r in refs {
                if r.kind == KIND_INTENT && !inherited_intent_terminal(&r.state) {
                    continue;
                }
                r.source_task_id = source.task.task_id;
                r.inherited = true;
                out.push(r);
            }
        }
        out.sort_by(|a, b| b.id.cmp(&a.id));
        Ok(out)
    }
}
