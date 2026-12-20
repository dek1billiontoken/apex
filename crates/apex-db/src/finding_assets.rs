use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::{Postgres, Row};

use crate::db::DB;
use crate::error::Result;
use crate::findings::FindingFilter;
use crate::task_scope::{
    CoverageGraphNode, asset_key, company_key, coverage_node_label, host_port_of,
};

pub const FINDING_UNASSIGNED_ASSET: &str = "__none__";
pub const FINDING_ASSET_TREE_MAX_NODES: usize = 3000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingAssetNode {
    pub key: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub parent: String,
    pub kind: String,
    pub label: String,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub asset_id: i64,
    #[serde(default, skip_serializing_if = "is_zero_i64")]
    pub company_id: i64,
    pub self_count: i64,
    pub total: i64,
    pub critical: i64,
    pub high: i64,
    pub medium: i64,
    pub low: i64,
    pub last_found_at: DateTime<Utc>,
}

fn is_zero_i64(v: &i64) -> bool {
    *v == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingAssetTree {
    pub nodes: Vec<FindingAssetNode>,
    pub finding_total: i64,
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped_kinds: Vec<String>,
}

#[derive(Debug, Clone, Default)]
struct AssetRow {
    id: i64,
    kind: String,
    company_id: i64,
    domain: String,
    root_domain: String,
    ip: String,
    url: String,
    port: i32,
    service_type: String,
    app_name: String,
}

impl AssetRow {
    fn coverage_node(&self) -> CoverageGraphNode {
        CoverageGraphNode {
            kind: self.kind.clone(),
            domain: self.domain.clone(),
            root_domain: self.root_domain.clone(),
            ip: self.ip.clone(),
            url: self.url.clone(),
            port: self.port,
            service_type: self.service_type.clone(),
            app_name: self.app_name.clone(),
            ..Default::default()
        }
    }

    fn host_port(&self) -> (String, i32) {
        host_port_of(&self.coverage_node())
    }

    fn label(&self) -> String {
        if self.kind == "service" && self.url.is_empty() {
            let (host, port) = self.host_port();
            if !host.is_empty() && port > 0 {
                return if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                };
            }
        }
        let mut n = self.coverage_node();
        n.key = asset_key(self.id);
        coverage_node_label(&n)
    }
}

const FINDING_ASSET_SELECT_COLS: &str = "a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.app_name,'')";

fn scan_asset_rows(rows: &[sqlx::postgres::PgRow]) -> Result<Vec<AssetRow>> {
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(AssetRow {
            id: r.try_get(0)?,
            kind: r.try_get(1)?,
            company_id: r.try_get(2)?,
            domain: r.try_get(3)?,
            root_domain: r.try_get(4)?,
            ip: r.try_get(5)?,
            url: r.try_get(6)?,
            port: r.try_get(7)?,
            service_type: r.try_get(8)?,
            app_name: r.try_get(9)?,
        });
    }
    Ok(out)
}

#[derive(Debug, Clone)]
struct FindingAssetHit {
    severity: String,
    ts: DateTime<Utc>,
    asset_ids: Vec<i64>,
}

#[derive(Default)]
struct MissingHosts {
    services: Vec<String>,
    domains: Vec<String>,
    ips: Vec<String>,
    roots: Vec<String>,
}

impl MissingHosts {
    fn is_empty(&self) -> bool {
        self.services.is_empty()
            && self.domains.is_empty()
            && self.ips.is_empty()
            && self.roots.is_empty()
    }
}

fn count_finding(n: &mut FindingAssetNode, h: &FindingAssetHit) {
    n.total += 1;
    match h.severity.as_str() {
        "critical" => n.critical += 1,
        "high" => n.high += 1,
        "medium" => n.medium += 1,
        "low" => n.low += 1,
        _ => {}
    }
    if h.ts > n.last_found_at {
        n.last_found_at = h.ts;
    }
}

fn is_ip_literal(host: &str) -> bool {
    if host.contains(':') {
        return true;
    }
    if host.is_empty() {
        return false;
    }
    let parts: Vec<&str> = host.split('.').collect();
    parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.parse::<u8>().is_ok())
}

fn missing_parents(by_id: &HashMap<i64, AssetRow>) -> MissingHosts {
    let mut have_service = HashSet::new();
    let mut have_domain = HashSet::new();
    let mut have_ip = HashSet::new();
    let mut have_root = HashSet::new();

    for a in by_id.values() {
        match a.kind.as_str() {
            "service" => {
                let (host, _) = a.host_port();
                if !host.is_empty() {
                    have_service.insert(host);
                }
            }
            "subdomain" => {
                have_domain.insert(a.domain.clone());
            }
            "ip" => {
                have_ip.insert(a.ip.clone());
            }
            "root_domain" => {
                have_root.insert(a.domain.clone());
            }
            _ => {}
        }
    }

    let mut want_service = BTreeSet::new();
    let mut want_domain = BTreeSet::new();
    let mut want_ip = BTreeSet::new();
    let mut want_root = BTreeSet::new();

    for a in by_id.values() {
        match a.kind.as_str() {
            "service" | "endpoint" => {
                let (host, _) = a.host_port();
                if a.kind == "endpoint" && !host.is_empty() && !have_service.contains(&host) {
                    want_service.insert(host.clone());
                }
                if !host.is_empty()
                    && !have_domain.contains(&host)
                    && !have_ip.contains(&host)
                    && !have_root.contains(&host)
                {
                    if is_ip_literal(&host) {
                        want_ip.insert(host.clone());
                    } else {
                        want_domain.insert(host.clone());
                    }
                }
                if !a.ip.is_empty() && !have_ip.contains(&a.ip) {
                    want_ip.insert(a.ip.clone());
                }
            }
            "subdomain" => {
                if !a.root_domain.is_empty() && !have_root.contains(&a.root_domain) {
                    want_root.insert(a.root_domain.clone());
                }
            }
            _ => {}
        }
    }

    MissingHosts {
        services: want_service.into_iter().collect(),
        domains: want_domain.into_iter().collect(),
        ips: want_ip.into_iter().collect(),
        roots: want_root.into_iter().collect(),
    }
}

pub fn asset_id_containments(ids: &[i64]) -> Vec<String> {
    ids.iter().map(|id| format!("[{id}]")).collect()
}

pub fn sort_finding_asset_nodes(nodes: &mut [FindingAssetNode]) {
    nodes.sort_by(|a, b| {
        let a_none = a.kind == "none";
        let b_none = b.kind == "none";
        if a_none != b_none {
            return a_none.cmp(&b_none);
        }
        if a.total != b.total {
            return b.total.cmp(&a.total);
        }
        a.label.cmp(&b.label)
    });
}

pub fn truncate_finding_asset_tree(tree: &mut FindingAssetTree, max_nodes: usize) {
    if max_nodes == 0 || tree.nodes.len() <= max_nodes {
        return;
    }
    for kind in ["endpoint", "service"] {
        tree.nodes.retain(|n| n.kind != kind);
        tree.truncated = true;
        tree.dropped_kinds.push(kind.to_string());
        if tree.nodes.len() <= max_nodes {
            return;
        }
    }
}

impl DB {
    pub async fn build_finding_asset_tree(
        &self,
        f: FindingFilter,
    ) -> Result<FindingAssetTree> {
        let resolved = self.resolve_company(f).await?;
        self.build_finding_asset_tree_inner(resolved, FINDING_ASSET_TREE_MAX_NODES)
            .await
    }

    async fn build_finding_asset_tree_inner(
        &self,
        mut f: FindingFilter,
        max_nodes: usize,
    ) -> Result<FindingAssetTree> {
        f.asset_scope.clear();
        f.asset_ids.clear();
        f.asset_none = false;
        f.asset_miss = false;

        let (where_clause, args) = f.where_clause();
        let sql = format!(
            "SELECT COALESCE(f.severity,''), f.created_at, COALESCE(f.asset_ids::text,'[]')
FROM findings f LEFT JOIN tasks t ON f.task_id = t.id{where_clause}"
        );
        let mut q = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()));
        for arg in &args {
            q = arg.bind_to(q);
        }
        let rows = q.fetch_all(&self.pool).await?;

        let company_assets: HashSet<i64> = f.company_asset_ids.iter().copied().collect();
        let mut hits = Vec::with_capacity(rows.len());
        let mut asset_ids = HashSet::new();

        for r in rows {
            let severity: String = r.try_get(0)?;
            let ts: DateTime<Utc> = r.try_get(1)?;
            let aids_json: String = r.try_get(2)?;
            let mut aids: Vec<i64> = serde_json::from_str(&aids_json).unwrap_or_default();
            if f.company_id > 0 {
                aids.retain(|id| company_assets.contains(id));
            }
            for &id in &aids {
                if id > 0 {
                    asset_ids.insert(id);
                }
            }
            hits.push(FindingAssetHit {
                severity,
                ts,
                asset_ids: aids,
            });
        }

        let mut tree = FindingAssetTree {
            nodes: Vec::new(),
            finding_total: hits.len() as i64,
            truncated: false,
            dropped_kinds: Vec::new(),
        };

        let by_id = self.load_finding_asset_rows(&asset_ids).await?;
        let (mut nodes, mut parent_of) = assemble_finding_asset_nodes(&by_id);
        self.attach_company_nodes(&mut nodes, &mut parent_of).await?;

        let mut unassigned = FindingAssetNode {
            key: FINDING_UNASSIGNED_ASSET.to_string(),
            kind: "none".to_string(),
            label: "Unlinked assets".to_string(),
            ..Default::default()
        };

        for h in &hits {
            let mut touched = HashSet::new();
            let mut direct_keys = Vec::new();
            for &id in &h.asset_ids {
                let k = asset_key(id);
                if !nodes.contains_key(&k) {
                    continue;
                }
                direct_keys.push(k.clone());
                let mut cur = k;
                while !cur.is_empty() {
                    touched.insert(cur.clone());
                    cur = parent_of.get(&cur).cloned().unwrap_or_default();
                }
            }
            if direct_keys.is_empty() {
                count_finding(&mut unassigned, h);
                unassigned.self_count += 1;
                continue;
            }
            for k in direct_keys {
                if let Some(node) = nodes.get_mut(&k) {
                    node.self_count += 1;
                }
            }
            for k in touched {
                if let Some(node) = nodes.get_mut(&k) {
                    count_finding(node, h);
                }
            }
        }

        for node in nodes.into_values() {
            if node.total > 0 {
                tree.nodes.push(node);
            }
        }
        if unassigned.total > 0 {
            tree.nodes.push(unassigned);
        }
        sort_finding_asset_nodes(&mut tree.nodes);
        truncate_finding_asset_tree(&mut tree, max_nodes);
        Ok(tree)
    }

    async fn load_finding_asset_rows(
        &self,
        ids: &HashSet<i64>,
    ) -> Result<HashMap<i64, AssetRow>> {
        let mut by_id = HashMap::new();
        if ids.is_empty() {
            return Ok(by_id);
        }
        let id_list: Vec<i64> = ids.iter().copied().collect();
        let sql = format!(
            "SELECT {FINDING_ASSET_SELECT_COLS} FROM assets a WHERE a.id = ANY($1::bigint[])"
        );
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(&id_list)
            .fetch_all(&self.pool)
            .await?;
        for a in scan_asset_rows(&rows)? {
            by_id.insert(a.id, a);
        }

        for _ in 0..4 {
            let want = missing_parents(&by_id);
            if want.is_empty() {
                break;
            }
            let added = self.load_assets_by_host(&want, &mut by_id).await?;
            if added == 0 {
                break;
            }
        }
        Ok(by_id)
    }

    async fn load_assets_by_host(
        &self,
        want: &MissingHosts,
        by_id: &mut HashMap<i64, AssetRow>,
    ) -> Result<usize> {
        let mut added = 0usize;
        let queries = [
            (
                format!(
                    "SELECT {FINDING_ASSET_SELECT_COLS} FROM assets a WHERE a.type='service' AND (a.domain = ANY($1::text[]) OR a.ip = ANY($1::text[]))"
                ),
                &want.services,
            ),
            (
                format!(
                    "SELECT {FINDING_ASSET_SELECT_COLS} FROM assets a WHERE a.type='subdomain' AND a.domain = ANY($1::text[])"
                ),
                &want.domains,
            ),
            (
                format!(
                    "SELECT {FINDING_ASSET_SELECT_COLS} FROM assets a WHERE a.type='ip' AND a.ip = ANY($1::text[])"
                ),
                &want.ips,
            ),
            (
                format!(
                    "SELECT {FINDING_ASSET_SELECT_COLS} FROM assets a WHERE a.type='root_domain' AND a.domain = ANY($1::text[])"
                ),
                &want.roots,
            ),
        ];

        for (sql, arg) in queries {
            if arg.is_empty() {
                continue;
            }
            let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(arg).fetch_all(&self.pool).await?;
            for a in scan_asset_rows(&rows)? {
                if let std::collections::hash_map::Entry::Vacant(e) = by_id.entry(a.id) {
                    e.insert(a);
                    added += 1;
                }
            }
        }
        Ok(added)
    }

    async fn attach_company_nodes(
        &self,
        nodes: &mut HashMap<String, FindingAssetNode>,
        parent_of: &mut HashMap<String, String>,
    ) -> Result<()> {
        let mut want = BTreeSet::new();
        for n in nodes.values() {
            if n.parent.is_empty()
                && n.company_id > 0
                && matches!(n.kind.as_str(), "root_domain" | "ip" | "app")
            {
                want.insert(n.company_id);
            }
        }
        if want.is_empty() {
            return Ok(());
        }
        let ids: Vec<i64> = want.into_iter().collect();
        let rows =
            sqlx::query("SELECT id, COALESCE(name,'') FROM companies WHERE id = ANY($1::bigint[])")
                .bind(&ids)
                .fetch_all(&self.pool)
                .await?;

        for r in rows {
            let id: i64 = r.try_get(0)?;
            let mut name: String = r.try_get(1)?;
            let key = company_key(id);
            if nodes.contains_key(&key) {
                continue;
            }
            if name.is_empty() {
                name = format!("Company #{id}");
            }
            nodes.insert(
                key.clone(),
                FindingAssetNode {
                    key,
                    kind: "company".to_string(),
                    label: name,
                    company_id: id,
                    ..Default::default()
                },
            );
        }

        let keys: Vec<String> = nodes.keys().cloned().collect();
        for k in keys {
            let (should_attach, cid) = {
                let n = &nodes[&k];
                (
                    n.parent.is_empty()
                        && n.company_id > 0
                        && n.kind != "company"
                        && matches!(n.kind.as_str(), "root_domain" | "ip" | "app"),
                    n.company_id,
                )
            };
            if !should_attach {
                continue;
            }
            let ck = company_key(cid);
            if !nodes.contains_key(&ck) {
                continue;
            }
            if let Some(n) = nodes.get_mut(&k) {
                n.parent = ck.clone();
                parent_of.insert(k, ck);
            }
        }
        Ok(())
    }

    pub(crate) async fn apply_asset_scope(
        &self,
        mut f: FindingFilter,
    ) -> Result<FindingFilter> {
        let scope = f.asset_scope.trim().to_string();
        f.asset_ids.clear();
        f.asset_none = false;
        f.asset_miss = false;

        if !scope.starts_with("c:") {
            f = self.resolve_company(f).await?;
        }
        if scope.is_empty() {
            return Ok(f);
        }
        if scope == FINDING_UNASSIGNED_ASSET {
            f.asset_none = true;
            return Ok(f);
        }
        if let Some(id) = scope.strip_prefix("c:") {
            if f.company.is_empty() {
                f.company = id.to_string();
            } else if f.company.trim() != id {
                f.asset_miss = true;
                return Ok(f);
            }
            return self.resolve_company(f).await;
        }

        let tree = self.build_finding_asset_tree_inner(f.clone(), 0).await?;
        let mut children: HashMap<String, Vec<FindingAssetNode>> = HashMap::new();
        let mut by_key: HashMap<String, FindingAssetNode> = HashMap::new();
        for n in tree.nodes {
            children.entry(n.parent.clone()).or_default().push(n.clone());
            by_key.insert(n.key.clone(), n);
        }
        if !by_key.contains_key(&scope) {
            f.asset_miss = true;
            return Ok(f);
        }
        let mut seen = HashSet::new();
        seen.insert(scope.clone());
        let mut queue = VecDeque::new();
        queue.push_back(scope);

        while let Some(key) = queue.pop_front() {
            if let Some(node) = by_key.get(&key)
                && node.asset_id > 0
            {
                f.asset_ids.push(node.asset_id);
            }
            if let Some(ch_list) = children.get(&key) {
                for ch in ch_list {
                    if seen.insert(ch.key.clone()) {
                        queue.push_back(ch.key.clone());
                    }
                }
            }
        }
        if f.asset_ids.is_empty() {
            f.asset_miss = true;
        }
        Ok(f)
    }

    pub(crate) async fn resolve_company(&self, mut f: FindingFilter) -> Result<FindingFilter> {
        f.company_id = 0;
        f.company_asset_ids.clear();
        f.company_miss = false;

        let raw = f.company.trim();
        if raw.is_empty() {
            return Ok(f);
        }
        let Ok(id) = raw.parse::<i64>() else {
            f.company_miss = true;
            return Ok(f);
        };
        if id <= 0 {
            f.company_miss = true;
            return Ok(f);
        }
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM companies WHERE id = $1)")
                .bind(id)
                .fetch_one(&self.pool)
                .await?;
        if !exists {
            f.company_miss = true;
            return Ok(f);
        }
        let asset_ids: Vec<i64> =
            sqlx::query_scalar("SELECT id FROM assets WHERE company_id = $1")
                .bind(id)
                .fetch_all(&self.pool)
                .await?;
        f.company_id = id;
        f.company_asset_ids = asset_ids;
        Ok(f)
    }
}

fn assemble_finding_asset_nodes(
    by_id: &HashMap<i64, AssetRow>,
) -> (HashMap<String, FindingAssetNode>, HashMap<String, String>) {
    let mut nodes = HashMap::new();
    let mut parent_of = HashMap::new();
    let mut root_by_domain = HashMap::new();
    let mut sub_by_domain = HashMap::new();
    let mut ip_by_addr = HashMap::new();
    let mut svc_by_host = HashMap::new();
    let mut svc_by_host_port = HashMap::new();

    for a in by_id.values() {
        let key = asset_key(a.id);
        nodes.insert(
            key.clone(),
            FindingAssetNode {
                key: key.clone(),
                kind: a.kind.clone(),
                label: a.label(),
                asset_id: a.id,
                company_id: a.company_id,
                ..Default::default()
            },
        );
        match a.kind.as_str() {
            "root_domain" if !a.domain.is_empty() => {
                root_by_domain.insert(a.domain.clone(), key);
            }
            "subdomain" if !a.domain.is_empty() => {
                sub_by_domain.insert(a.domain.clone(), key);
            }
            "ip" if !a.ip.is_empty() => {
                ip_by_addr.insert(a.ip.clone(), key);
            }
            "service" => {
                let (host, port) = a.host_port();
                if !host.is_empty() {
                    svc_by_host.insert(host.clone(), key.clone());
                    svc_by_host_port.insert(format!("{host}|{port}"), key);
                }
            }
            _ => {}
        }
    }

    for a in by_id.values() {
        if a.kind != "subdomain" || a.root_domain.is_empty() {
            continue;
        }
        if root_by_domain.contains_key(&a.root_domain) {
            continue;
        }
        let key = format!("r:{}", a.root_domain);
        nodes.insert(
            key.clone(),
            FindingAssetNode {
                key: key.clone(),
                kind: "root_domain".to_string(),
                label: a.root_domain.clone(),
                ..Default::default()
            },
        );
        root_by_domain.insert(a.root_domain.clone(), key);
    }

    let first_of = |keys: &[Option<&String>], nodes: &HashMap<String, FindingAssetNode>| -> String {
        for k in keys.iter().flatten() {
            if !k.is_empty() && nodes.contains_key(*k) {
                return (*k).clone();
            }
        }
        String::new()
    };

    for a in by_id.values() {
        let key = asset_key(a.id);
        let parent = match a.kind.as_str() {
            "subdomain" => first_of(&[root_by_domain.get(&a.root_domain)], &nodes),
            "service" => {
                let (host, _) = a.host_port();
                first_of(
                    &[
                        sub_by_domain.get(&a.domain),
                        sub_by_domain.get(&host),
                        ip_by_addr.get(&a.ip),
                        ip_by_addr.get(&host),
                        root_by_domain.get(&a.root_domain),
                        root_by_domain.get(&host),
                    ],
                    &nodes,
                )
            }
            "endpoint" => {
                let (host, port) = a.host_port();
                let hp = format!("{host}|{port}");
                first_of(
                    &[
                        svc_by_host_port.get(&hp),
                        svc_by_host.get(&host),
                        sub_by_domain.get(&host),
                        sub_by_domain.get(&a.domain),
                        ip_by_addr.get(&host),
                        ip_by_addr.get(&a.ip),
                        root_by_domain.get(&a.root_domain),
                        root_by_domain.get(&host),
                    ],
                    &nodes,
                )
            }
            _ => String::new(),
        };
        if !parent.is_empty() && parent != key {
            parent_of.insert(key.clone(), parent.clone());
            if let Some(n) = nodes.get_mut(&key) {
                n.parent = parent;
            }
        }
    }

    (nodes, parent_of)
}

pub type SqlBindQuery<'a> = sqlx::query::Query<'a, Postgres, sqlx::postgres::PgArguments>;
