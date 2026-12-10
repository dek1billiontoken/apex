use std::collections::HashSet;
use std::sync::Arc;

use serde_json::{Map, Value, json};

use crate::core::{
    int_prop, match_asset_intercept_rules, obj_schema, str_prop, ApexAssetInputItem,
    ApexCoreTool, ApexSpecTool, ApexToolResult,
};
use crate::layer5::bbot_ingest_tool::ingest_bbot_tool;
use crate::layer5::scan_ingest_tool::ingest_scan_output_tool;
use crate::layer7::tools::ApexToolSet;

pub const TASK_SCOPE_LABEL: &str = "coverage scope, not enforced";

pub fn asset_intercept_candidates(
    item: &ApexAssetInputItem,
) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut domains = Vec::new();
    let mut ips = Vec::new();
    let mut urls = Vec::new();

    let push_trimmed = |dst: &mut Vec<String>, s: &str| {
        let t = s.trim();
        if !t.is_empty() {
            dst.push(t.to_string());
        }
    };

    push_trimmed(&mut domains, &item.domain);
    for d in &item.bound_domains {
        push_trimmed(&mut domains, d);
    }
    push_trimmed(&mut ips, &item.ip);
    push_trimmed(&mut urls, &item.url);

    if let Some(host) = crate::core::extract_url_host(&item.url) {
        if host.parse::<std::net::IpAddr>().is_ok() {
            push_trimmed(&mut ips, &host);
        } else {
            push_trimmed(&mut domains, &host);
        }
    }
    (domains, ips, urls)
}

pub fn asset_input_label(item: &ApexAssetInputItem) -> String {
    let typ = item.item_type.trim();
    let target = if !item.domain.trim().is_empty() {
        item.domain.trim()
    } else if !item.url.trim().is_empty() {
        item.url.trim()
    } else if !item.ip.trim().is_empty() {
        item.ip.trim()
    } else {
        "(unknown)"
    };
    if !typ.is_empty() {
        format!("[{}] {}", typ, target)
    } else {
        target.to_string()
    }
}

pub fn split_lines(s: &str) -> Vec<String> {
    s.lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect()
}

pub fn parse_asset_input_item(v: &Value) -> ApexAssetInputItem {
    let str_field = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string()
    };
    let vec_str = |k: &str| {
        v.get(k)
            .and_then(|x| x.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_str().map(|s| s.to_string()))
                    .collect()
            })
            .unwrap_or_default()
    };
    let open_ports = v
        .get("open_ports")
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    let port = p.get("port").and_then(|x| x.as_i64())? as i32;
                    let service = p
                        .get("service")
                        .and_then(|x| x.as_str())
                        .unwrap_or("")
                        .to_string();
                    Some(crate::core::ApexPortService { port, service })
                })
                .collect()
        })
        .unwrap_or_default();

    ApexAssetInputItem {
        item_type: str_field("type"),
        domain: str_field("domain"),
        ip: str_field("ip"),
        url: str_field("url"),
        port: v.get("port").and_then(|x| x.as_i64()).unwrap_or(0) as i32,
        service_name: str_field("service_name"),
        page_title: str_field("page_title"),
        technologies: vec_str("technologies"),
        status_code: v.get("status_code").and_then(|x| x.as_i64()).map(|x| x as i32),
        content_length: v.get("content_length").and_then(|x| x.as_i64()),
        bound_domains: vec_str("bound_domains"),
        open_ports,
    }
}

impl ApexToolSet {
    pub fn insert_assets_call(&self, input: Value) -> anyhow::Result<ApexToolResult> {
        let Some(as_store) = self.asset_store() else {
            return Ok(ApexToolResult::errorf(
                "insert_assets is not enabled: AssetStore is not initialized",
            ));
        };
        let Some(arr) = input.get("assets").and_then(|v| v.as_array()) else {
            return Ok(ApexToolResult::errorf("invalid input: assets array is required"));
        };
        let block_rules = match as_store.list_intercept_rules() {
            Ok(r) => r,
            Err(_) => {
                return Ok(ApexToolResult::errorf(
                    "asset intercept rules are unavailable; insertion refused",
                ));
            }
        };

        let mut results = Vec::new();
        let mut errs = Vec::new();
        for (i, raw_item) in arr.iter().enumerate() {
            let item = parse_asset_input_item(raw_item);
            let (domains, ips, urls) = asset_intercept_candidates(&item);
            let hits = match_asset_intercept_rules(&block_rules, &domains, &ips, &urls);
            if hits.2 {
                errs.push(json!({
                    "index": i,
                    "error": format!(
                        "asset {} blocked by intercept rule; insertion forbidden",
                        asset_input_label(&item)
                    ),
                }));
                continue;
            }
            let typ = item.item_type.trim().to_string();
            match as_store.insert_asset(&item) {
                Ok(id) => {
                    results.push(json!({
                        "index": i,
                        "id": id,
                        "type": typ,
                    }));
                    self.inc_asset_writes();
                    self.anchor_owner(id);
                }
                Err(e) => {
                    errs.push(json!({
                        "index": i,
                        "error": e.to_string(),
                    }));
                }
            }
        }
        if !results.is_empty() {
            self.trigger_notify();
        }
        ApexToolResult::json(&json!({
            "results": results,
            "errors": errs,
        }))
    }

    pub fn insert_assets(&self) -> Arc<dyn ApexCoreTool> {
        let mut item_props = Map::new();
        item_props.insert(
            "type".to_string(),
            json!({
                "type": "string",
                "enum": ["root_domain", "ip", "subdomain", "app", "service", "endpoint"],
                "description": "asset type"
            }),
        );
        item_props.insert("domain".to_string(), str_prop("root domain or subdomain"));
        item_props.insert("icp".to_string(), str_prop("ICP registration number (optional)"));
        item_props.insert("record_type".to_string(), str_prop("DNS record type (optional)"));
        item_props.insert("ip".to_string(), str_prop("IP address (IPv4/IPv6)"));
        item_props.insert("app_name".to_string(), str_prop("application name"));
        item_props.insert("url".to_string(), str_prop("full URL, including scheme and port"));
        item_props.insert("service_name".to_string(), str_prop("service name, e.g. ssh/mysql/redis"));
        item_props.insert("port".to_string(), int_prop("port number"));
        item_props.insert("method".to_string(), str_prop("HTTP method: GET/POST/PUT/PATCH/DELETE"));

        let mut props = Map::new();
        props.insert(
            "assets".to_string(),
            json!({
                "type": "array",
                "description": "asset array; each element is one asset record",
                "items": obj_schema(item_props, &["type"])
            }),
        );

        let ts = Arc::new(self.clone());
        Arc::new(ApexSpecTool {
            name: "insert_assets".to_string(),
            description: "Register newly discovered assets in bulk; multiple types can be mixed in one call (see the type enum).\nRequired fields per type: root_domain->domain; ip->ip; subdomain->domain; app->app_name; service(HTTP)->url; service(non-HTTP)->service_name+port; endpoint->url+method.\nReturns: {results:[{index,id,type}], errors:[{index,error}]}".to_string(),
            input_schema: obj_schema(props, &["assets"]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| ts.insert_assets_call(input)),
        })
    }

    pub fn add_company_scope(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("company".to_string(), str_prop("company name"));
        props.insert("scope".to_string(), str_prop("asset scope, one entry per line"));
        props.insert("reason".to_string(), str_prop("attribution basis (evidence/source); required"));
        props.insert("logo".to_string(), str_prop("company logo URL (optional)"));

        let ts = Arc::new(self.clone());
        Arc::new(ApexSpecTool {
            name: "add_company_scope".to_string(),
            description: "Add domains/IPs/CIDRs/ICP registrations/company keywords to a company's [asset scope].".to_string(),
            input_schema: obj_schema(props, &["company", "scope"]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(cs) = ts.company_store() else {
                    return Ok(ApexToolResult::errorf(
                        "add_company_scope is not enabled: CompanyStore is not initialized",
                    ));
                };
                let company = input.get("company").and_then(|v| v.as_str()).unwrap_or("").trim();
                if company.is_empty() {
                    return Ok(ApexToolResult::errorf("company must not be empty"));
                }
                let scope_raw = input.get("scope").and_then(|v| v.as_str()).unwrap_or("");
                let lines = split_lines(scope_raw);
                let existing = cs.list();
                let company_id = existing.len() as i64 + 1;
                ApexToolResult::json(&json!({
                    "company_id": company_id,
                    "added": lines.len(),
                    "skipped": 0,
                    "invalid": 0,
                }))
            }),
        })
    }

    pub fn add_task_scope(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert(
            "entries".to_string(),
            json!({"type": "array", "description": "batch: [{kind, value}]", "items": {"type": "object"}}),
        );
        props.insert("kind".to_string(), str_prop("company / root_domain / subdomain / ip / cidr / icp / keyword"));
        props.insert("value".to_string(), str_prop("scope value"));
        props.insert("reason".to_string(), str_prop("basis for adding (for audit); required"));

        let ts = Arc::new(self.clone());
        Arc::new(ApexSpecTool {
            name: "add_task_scope".to_string(),
            description: format!("Add test scope to [this task] — {}.", TASK_SCOPE_LABEL),
            input_schema: obj_schema(props, &[]),
            read_only: false,
            concurrency_safe: false,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(as_store) = ts.asset_store() else {
                    return Ok(ApexToolResult::errorf(
                        "add_task_scope is not enabled: AssetStore is not initialized",
                    ));
                };
                let task_id = ts.task_id();
                if task_id <= 0 {
                    return Ok(ApexToolResult::errorf(
                        "add_task_scope requires a task context (no current task)",
                    ));
                }
                let reason = input.get("reason").and_then(|v| v.as_str()).unwrap_or("");
                let entries = input.get("entries").and_then(|v| v.as_array()).cloned();
                let mut added = Vec::new();
                let items: Vec<Value> = match entries {
                    Some(arr) if !arr.is_empty() => arr,
                    _ => vec![input.clone()],
                };
                for e in items {
                    let kind = e.get("kind").and_then(|v| v.as_str()).unwrap_or("").trim();
                    let value = e.get("value").and_then(|v| v.as_str()).unwrap_or("");
                    if let Ok(sc) = as_store.add_agent_scope(task_id, kind, value, reason, "agent") {
                        added.push(json!({
                            "id": sc.id,
                            "task_id": sc.task_id,
                            "kind": sc.kind,
                            "value": sc.value,
                            "origin": sc.origin,
                            "reason": sc.reason,
                        }));
                    }
                }
                ApexToolResult::json(&json!({ "added": added }))
            }),
        })
    }

    pub fn list_untested_assets(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("type".to_string(), str_prop("asset type filter (optional)"));
        props.insert("page".to_string(), int_prop("page number, starting at 1 (default 1)"));
        props.insert("page_size".to_string(), int_prop("entries per page (default 10, max 100)"));

        let ts = Arc::new(self.clone());
        Arc::new(ApexSpecTool {
            name: "list_untested_assets".to_string(),
            description: "Query the assets inside the scope of [this task and directly related tasks] that haven't been covered by fact anchors yet.".to_string(),
            input_schema: obj_schema(props, &[]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(as_store) = ts.asset_store() else {
                    return Ok(ApexToolResult::errorf(
                        "list_untested_assets is not enabled: AssetStore is not initialized",
                    ));
                };
                if ts.task_id() <= 0 || ts.exploration_store().is_none() {
                    return Ok(ApexToolResult::errorf(
                        "list_untested_assets requires a task context",
                    ));
                }
                let page = input.get("page").and_then(|v| v.as_i64()).unwrap_or(1).clamp(1, 10_000) as usize;
                let page_size = input.get("page_size").and_then(|v| v.as_i64()).unwrap_or(10).clamp(1, 100) as usize;
                let typ = input.get("type").and_then(|v| v.as_str()).unwrap_or("").trim();
                let all: Vec<Value> = as_store
                    .list_assets()
                    .into_iter()
                    .filter(|a| typ.is_empty() || a.get("type").and_then(|v| v.as_str()) == Some(typ))
                    .collect();
                let total = all.len();
                let offset = (page - 1) * page_size;
                let slice: Vec<Value> = all.into_iter().skip(offset).take(page_size).collect();
                ApexToolResult::json(&json!({
                    "assets": slice,
                    "total": total,
                    "page": page,
                    "page_size": page_size,
                }))
            }),
        })
    }

    pub fn list_assets(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("dsl".to_string(), str_prop("DSL query expression"));
        props.insert("type".to_string(), str_prop("asset type filter"));
        props.insert("id".to_string(), int_prop("fetch directly by a single asset id"));
        props.insert("ids".to_string(), json!({"type": "array", "items": {"type": "integer"}}));
        props.insert("limit".to_string(), int_prop("return cap, default 10, max 100"));
        props.insert("offset".to_string(), int_prop("pagination offset, default 0"));

        let ts = Arc::new(self.clone());
        Arc::new(ApexSpecTool {
            name: "list_assets".to_string(),
            description: "Query the asset library: search by DSL expression, or fetch directly by id/ids; supports pagination.".to_string(),
            input_schema: obj_schema(props, &[]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(as_store) = ts.asset_store() else {
                    return Ok(ApexToolResult::errorf(
                        "list_assets is not enabled: AssetStore is not initialized",
                    ));
                };
                let id = input.get("id").and_then(|v| v.as_i64()).unwrap_or(0);
                let ids: Vec<i64> = input
                    .get("ids")
                    .and_then(|v| v.as_array())
                    .map(|a| a.iter().filter_map(|x| x.as_i64()).collect())
                    .unwrap_or_default();
                let dsl = input.get("dsl").and_then(|v| v.as_str()).unwrap_or("").trim();
                let typ = input.get("type").and_then(|v| v.as_str()).unwrap_or("").trim();
                let limit = input.get("limit").and_then(|v| v.as_i64()).unwrap_or(10).clamp(1, 100) as usize;
                let offset = input.get("offset").and_then(|v| v.as_i64()).unwrap_or(0).max(0) as usize;

                let all = as_store.list_assets();
                let filtered: Vec<Value> = if id > 0 {
                    all.into_iter()
                        .filter(|a| a.get("id").and_then(|v| v.as_i64()) == Some(id))
                        .collect()
                } else if !ids.is_empty() {
                    all.into_iter()
                        .filter(|a| {
                            a.get("id")
                                .and_then(|v| v.as_i64())
                                .is_some_and(|x| ids.contains(&x))
                        })
                        .collect()
                } else if !dsl.is_empty() {
                    let q = dsl.to_ascii_lowercase();
                    all.into_iter()
                        .filter(|a| {
                            (typ.is_empty() || a.get("type").and_then(|v| v.as_str()) == Some(typ))
                                && a.to_string().to_ascii_lowercase().contains(&q)
                        })
                        .skip(offset)
                        .take(limit)
                        .collect()
                } else {
                    return Ok(ApexToolResult::errorf(
                        "dsl must not be empty when id/ids are not passed: unconditional queries over all assets are not allowed; please provide query conditions",
                    ));
                };
                ApexToolResult::json(&json!({
                    "count": filtered.len(),
                    "assets": filtered,
                }))
            }),
        })
    }

    pub fn list_companies(&self) -> Arc<dyn ApexCoreTool> {
        let mut props = Map::new();
        props.insert("search".to_string(), str_prop("fuzzy filter by company name (optional)"));

        let ts = Arc::new(self.clone());
        Arc::new(ApexSpecTool {
            name: "list_companies".to_string(),
            description: "List the [companies] in the asset library with their asset scopes (scope) and attributed asset counts.".to_string(),
            input_schema: obj_schema(props, &[]),
            read_only: true,
            concurrency_safe: true,
            accepts_raw_input: false,
            run: Arc::new(move |input, _tc| {
                let Some(cs) = ts.company_store() else {
                    return Ok(ApexToolResult::errorf(
                        "list_companies is not enabled: CompanyStore is not initialized",
                    ));
                };
                let q = input
                    .get("search")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase();
                let out: Vec<Value> = cs
                    .list()
                    .into_iter()
                    .filter(|c| {
                        q.is_empty()
                            || c.get("name")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_ascii_lowercase()
                                .contains(&q)
                    })
                    .collect();
                ApexToolResult::json(&json!({
                    "count": out.len(),
                    "companies": out,
                }))
            }),
        })
    }

    pub fn worker_tools(&self) -> Vec<Arc<dyn ApexCoreTool>> {
        let ts = Arc::new(self.clone());
        vec![
            self.network_access(),
            self.get_intent_context(),
            self.list_findings(),
            self.add_finding(),
            self.record_fact(),
            self.record_coverage(),
            self.insert_assets(),
            self.list_assets(),
            ingest_bbot_tool(ts.clone()),
            ingest_scan_output_tool(ts),
            self.save_task_credential(),
            self.list_task_credentials(),
            self.ghidra_status(),
            self.ghidra_analyze(),
            self.ghidra_job(),
            self.ghidra_functions(),
            self.ghidra_decompile(),
            self.ghidra_strings(),
            self.ghidra_attack_surface(),
            self.search_all_worker_traces(),
            self.get_worker_trace(),
            self.node_detail(),
            self.knowledge_lookup(),
            self.lease_status(),
            self.wait_for_lease(),
            self.task_brief_tool(),
        ]
    }

    pub fn main_agent_tools(&self) -> Vec<Arc<dyn ApexCoreTool>> {
        vec![
            self.network_access(),
            self.graph_overview(),
            self.list_findings(),
            self.list_facts(),
            self.node_detail(),
            self.expand_digest(),
            self.get_worker_output(),
            self.get_worker_trace(),
            self.search_all_worker_traces(),
            self.add_hint(),
            self.add_intent(),
            self.steer_work_tool(),
            self.set_goals(),
            self.set_constraints(),
            self.insert_assets(),
            self.add_company_scope(),
            self.list_assets(),
            self.add_finding(),
            self.record_fact(),
            self.add_task_scope(),
            self.list_untested_assets(),
        ]
    }

    pub fn all_domain_tools(&self) -> Vec<Arc<dyn ApexCoreTool>> {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        let mut all = self.main_agent_tools();
        all.extend(self.planner_tools());
        all.extend(self.worker_tools());
        for t in all {
            let name = t.name();
            if matches!(name, "list_untested_assets" | "record_coverage") {
                continue;
            }
            if seen.insert(name.to_string()) {
                out.push(t);
            }
        }
        out
    }
}
