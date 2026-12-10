use std::collections::HashMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub category: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub status: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceInfo {
    pub source: String,
    pub title: String,
    pub license: String,
    pub license_url: String,
    pub source_url: String,
    pub retrieved_at: String,
    pub entries: usize,
}

#[derive(Deserialize)]
struct SourceFile {
    source: String,
    title: String,
    license: String,
    license_url: String,
    source_url: String,
    retrieved_at: String,
    entries: Vec<Entry>,
}

struct Source {
    info: SourceInfo,
    entries: Vec<Entry>,
    by_id: HashMap<String, usize>,
}

pub struct Pack {
    sources: HashMap<String, Source>,
    names: Vec<String>,
}

pub fn default_pack() -> Result<&'static Pack, &'static str> {
    static PACK: OnceLock<Result<Pack, String>> = OnceLock::new();
    let res = PACK.get_or_init(load);
    match res {
        Ok(p) => Ok(p),
        Err(e) => Err(e.as_str()),
    }
}

pub fn load() -> Result<Pack, String> {
    let raw_files: &[(&str, &str)] = &[
        ("attack", include_str!("../../apex-knowledge/data/attack.json")),
        ("wstg", include_str!("../../apex-knowledge/data/wstg.json")),
        ("cwe", include_str!("../../apex-knowledge/data/cwe.json")),
    ];

    let mut sources = HashMap::new();
    let mut names = Vec::new();

    for &(name, raw) in raw_files {
        let file: SourceFile = serde_json::from_str(raw)
            .map_err(|e| format!("knowledge: parse {}: {}", name, e))?;
        if file.source != name {
            return Err(format!(
                "knowledge: {}.json declares source {:?}",
                name, file.source
            ));
        }
        if file.entries.is_empty() {
            return Err(format!("knowledge: {} has no entries", name));
        }
        let mut by_id = HashMap::with_capacity(file.entries.len());
        for (i, e) in file.entries.iter().enumerate() {
            let id = e.id.trim().to_uppercase();
            if id.is_empty() || e.name.trim().is_empty() {
                return Err(format!(
                    "knowledge: {} has an entry without id or name",
                    name
                ));
            }
            if by_id.contains_key(&id) {
                return Err(format!("knowledge: {} has duplicate id {}", name, id));
            }
            by_id.insert(id, i);
        }
        let info = SourceInfo {
            source: file.source,
            title: file.title,
            license: file.license,
            license_url: file.license_url,
            source_url: file.source_url,
            retrieved_at: file.retrieved_at,
            entries: file.entries.len(),
        };
        sources.insert(
            name.to_string(),
            Source {
                info,
                entries: file.entries,
                by_id,
            },
        );
        names.push(name.to_string());
    }
    names.sort();
    Ok(Pack { sources, names })
}

impl Pack {
    pub fn source_names(&self) -> Vec<String> {
        self.names.clone()
    }

    pub fn source_info(&self, name: &str) -> Option<SourceInfo> {
        self.sources
            .get(&name.trim().to_lowercase())
            .map(|s| s.info.clone())
    }

    pub fn search(&self, source: &str, query: &str, mut limit: usize) -> Result<(Vec<Entry>, usize), String> {
        let s = self
            .sources
            .get(&source.trim().to_lowercase())
            .ok_or_else(|| {
                format!(
                    "unknown knowledge source {:?} (valid: {})",
                    source,
                    self.names.join(", ")
                )
            })?;
        let q = query.trim();
        if q.is_empty() {
            return Err("query is required".to_string());
        }
        if let Some(&i) = s.by_id.get(&q.to_uppercase()) {
            return Ok((vec![s.entries[i].clone()], 1));
        }
        let lower_query = q.to_lowercase();
        let tokens: Vec<&str> = lower_query.split_whitespace().collect();
        if tokens.is_empty() {
            return Err("query is required".to_string());
        }
        struct Hit<'a> {
            entry: &'a Entry,
            score: i32,
        }
        let mut hits = Vec::new();
        for e in &s.entries {
            let hay = format!(
                "{} {} {} {} {}",
                e.id,
                e.name,
                e.category.join(" "),
                e.status,
                e.description
            )
            .to_lowercase();
            if !tokens.iter().all(|tok| hay.contains(tok)) {
                continue;
            }
            let mut score = 1;
            let name = e.name.to_lowercase();
            let id = e.id.to_lowercase();
            if name.starts_with(&lower_query) {
                score += 4;
            } else if name.contains(&lower_query) {
                score += 3;
            }
            if id.starts_with(&lower_query) {
                score += 2;
            }
            hits.push(Hit { entry: e, score });
        }
        hits.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.entry.id.cmp(&b.entry.id)));
        let total = hits.len();
        if limit == 0 {
            limit = 5;
        }
        if limit > 20 {
            limit = 20;
        }
        let out = hits
            .into_iter()
            .take(limit)
            .map(|h| h.entry.clone())
            .collect();
        Ok((out, total))
    }
}
