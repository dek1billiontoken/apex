use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::{DbError, Result};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMention {
    pub kind: String,
    pub id: i64,
    pub label: String,
    pub description: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ChatMentionPage {
    pub items: Vec<ChatMention>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub next_cursor: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ChatMentionCursor {
    id: i64,
    kind: String,
    exact: bool,
    scope: String,
    query: String,
}

pub fn valid_chat_mention_kind(kind: &str) -> bool {
    matches!(
        kind,
        "finding"
            | "company"
            | "asset"
            | "endpoint"
            | "ip"
            | "app"
            | "root_domain"
            | "subdomain"
            | "service"
    )
}

impl DB {
    pub async fn search_chat_mentions(
        &self,
        kind: &str,
        query: &str,
    ) -> Result<Vec<ChatMention>> {
        let page = self.search_chat_mentions_page(kind, query, "").await?;
        Ok(page.items)
    }

    pub async fn search_chat_mentions_page(
        &self,
        kind: &str,
        query: &str,
        cursor: &str,
    ) -> Result<ChatMentionPage> {
        if !kind.is_empty() && !valid_chat_mention_kind(kind) {
            return Err(DbError::InvalidArgument(
                "unsupported mention kind".to_string(),
            ));
        }
        let after = if cursor.is_empty() {
            ChatMentionCursor {
                id: 0,
                kind: String::new(),
                exact: false,
                scope: String::new(),
                query: String::new(),
            }
        } else {
            if cursor.len() > 2048 {
                return Err(DbError::InvalidArgument(
                    "invalid pagination cursor, please search again".to_string(),
                ));
            }
            let blob = URL_SAFE_NO_PAD.decode(cursor).map_err(|_| {
                DbError::InvalidArgument(
                    "invalid pagination cursor, please search again".to_string(),
                )
            })?;
            let parsed: ChatMentionCursor = serde_json::from_slice(&blob).map_err(|_| {
                DbError::InvalidArgument(
                    "invalid pagination cursor, please search again".to_string(),
                )
            })?;
            if parsed.id <= 0
                || !valid_chat_mention_kind(&parsed.kind)
                || parsed.scope != kind
                || parsed.query != query
            {
                return Err(DbError::InvalidArgument(
                    "invalid pagination cursor, please search again".to_string(),
                ));
            }
            parsed
        };

        let escaped = query
            .replace('\\', "\\\\")
            .replace('%', "\\%")
            .replace('_', "\\_");
        let pattern = format!("%{escaped}%");

        let rows = sqlx::query(
            "SELECT kind, id, left(label, 160), left(description, 240) FROM (
              (SELECT 'finding' AS kind, id, COALESCE(NULLIF(name,''), vulnclass) AS label,
                      concat_ws(' · ', severity, status, left(summary, 160)) AS description
               FROM findings WHERE ($1='' OR $1='finding') AND
                 ($2='' OR id::text=$2 OR concat_ws(' ',name,vulnclass,summary) ILIKE $3)
                 AND ($4::bigint=0 OR (id::text=$2)<$6 OR ((id::text=$2)=$6 AND (id<$4 OR (id=$4 AND 'finding'>$5))))
               ORDER BY (id::text=$2) DESC, id DESC LIMIT 21)
              UNION ALL
              (SELECT 'company', id, name, nkey FROM companies
               WHERE ($1='' OR $1='company') AND ($2='' OR id::text=$2 OR name ILIKE $3 OR nkey ILIKE $3)
                 AND ($4::bigint=0 OR (id::text=$2)<$6 OR ((id::text=$2)=$6 AND (id<$4 OR (id=$4 AND 'company'>$5))))
               ORDER BY (id::text=$2) DESC, id DESC LIMIT 21)
              UNION ALL
              (SELECT type, id,
                 CASE WHEN type='endpoint' THEN concat_ws(' ',NULLIF(method,''),url)
                      ELSE COALESCE(NULLIF(app_name,''),NULLIF(url,''),NULLIF(domain,''),NULLIF(ip,''),NULLIF(bundle_id,''),'Asset #'||id::text) END,
                 concat_ws(' · ',type,NULLIF(page_title,''),NULLIF(service_name,''),NULLIF(bundle_id,''),NULLIF(ip,''),port::text)
               FROM assets WHERE ($1='' OR $1='asset' OR type=$1) AND
                 ($2='' OR id::text=$2 OR concat_ws(' ',domain,root_domain,ip,url,app_name,bundle_id,page_title,service_name,method) ILIKE $3)
                 AND ($4::bigint=0 OR (id::text=$2)<$6 OR ((id::text=$2)=$6 AND (id<$4 OR (id=$4 AND type>$5))))
               ORDER BY (id::text=$2) DESC, id DESC LIMIT 21)
             ) matches ORDER BY (id::text=$2) DESC, id DESC, kind LIMIT 21",
        )
        .bind(kind)
        .bind(query)
        .bind(&pattern)
        .bind(after.id)
        .bind(&after.kind)
        .bind(after.exact)
        .fetch_all(&self.pool)
        .await?;

        let mut items = Vec::with_capacity(rows.len().min(20));
        for r in rows {
            items.push(ChatMention {
                kind: r.try_get(0)?,
                id: r.try_get(1)?,
                label: r.try_get(2)?,
                description: r.try_get(3)?,
            });
        }

        let mut next_cursor = String::new();
        if items.len() > 20 {
            items.truncate(20);
            let last = &items[19];
            let c = ChatMentionCursor {
                id: last.id,
                kind: last.kind.clone(),
                exact: last.id.to_string() == query,
                scope: kind.to_string(),
                query: query.to_string(),
            };
            let blob = serde_json::to_vec(&c)?;
            next_cursor = URL_SAFE_NO_PAD.encode(blob);
        }

        Ok(ChatMentionPage { items, next_cursor })
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_chat_mention_kind() {
        assert!(valid_chat_mention_kind("finding"));
        assert!(valid_chat_mention_kind("asset"));
        assert!(valid_chat_mention_kind("endpoint"));
        assert!(!valid_chat_mention_kind("user"));
    }
}
