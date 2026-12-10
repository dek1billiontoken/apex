//! Package knowledge embeds a small, attributed security taxonomy pack used by
//! the planner and worker tools.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::OnceLock;
use thiserror::Error;

const ATTACK_JSON: &[u8] = include_bytes!("../data/attack.json");
const WSTG_JSON: &[u8] = include_bytes!("../data/wstg.json");
const CWE_JSON: &[u8] = include_bytes!("../data/cwe.json");

#[derive(Debug, Error)]
pub enum KnowledgeError {
    #[error("knowledge: parse {name}: {source}")]
    Parse {
        name: String,
        source: serde_json::Error,
    },
    #[error("knowledge: {name}.json declares source {declared:?}")]
    SourceMismatch { name: String, declared: String },
    #[error("knowledge: {name} has no entries")]
    EmptyEntries { name: String },
    #[error("knowledge: {name} has an entry without id or name")]
    MissingIdOrName { name: String },
    #[error("knowledge: {name} has duplicate id {id}")]
    DuplicateId { name: String, id: String },
    #[error("knowledge pack is not loaded")]
    NotLoaded,
    #[error("unknown knowledge source {src_name:?} (valid: {valid})")]
    UnknownSource { src_name: String, valid: String },
    #[error("query is required")]
    EmptyQuery,
}

/// Entry is one taxonomy record. Descriptions are capped by the build script;
/// Truncated marks that the full text is at URL.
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
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub url: String,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// SourceInfo describes one embedded source.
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

#[derive(Debug, Clone)]
struct Source {
    info: SourceInfo,
    entries: Vec<Entry>,
    by_id: HashMap<String, usize>,
}

/// Pack is the loaded knowledge pack.
#[derive(Debug, Clone)]
pub struct Pack {
    sources: HashMap<String, Source>,
    names: Vec<String>,
}

static DEFAULT_PACK: OnceLock<Result<Pack, String>> = OnceLock::new();

/// Default returns the embedded pack, loading it once.
pub fn default_pack() -> Result<&'static Pack, KnowledgeError> {
    let res = DEFAULT_PACK.get_or_init(|| load().map_err(|e| e.to_string()));
    match res {
        Ok(p) => Ok(p),
        Err(msg) => Err(KnowledgeError::UnknownSource {
            src_name: "default".into(),
            valid: msg.clone(),
        }),
    }
}

/// Load parses the embedded sources.
pub fn load() -> Result<Pack, KnowledgeError> {
    let mut sources = HashMap::new();
    let mut names = Vec::new();

    #[derive(Deserialize)]
    struct File {
        source: String,
        title: String,
        license: String,
        license_url: String,
        source_url: String,
        retrieved_at: String,
        entries: Vec<Entry>,
    }

    for (name, raw) in [
        ("attack", ATTACK_JSON),
        ("wstg", WSTG_JSON),
        ("cwe", CWE_JSON),
    ] {
        let file: File =
            serde_json::from_slice(raw).map_err(|source| KnowledgeError::Parse {
                name: name.to_string(),
                source,
            })?;
        if file.source != name {
            return Err(KnowledgeError::SourceMismatch {
                name: name.to_string(),
                declared: file.source,
            });
        }
        if file.entries.is_empty() {
            return Err(KnowledgeError::EmptyEntries {
                name: name.to_string(),
            });
        }
        let mut by_id = HashMap::with_capacity(file.entries.len());
        for (i, e) in file.entries.iter().enumerate() {
            let id = e.id.trim().to_ascii_uppercase();
            if id.is_empty() || e.name.trim().is_empty() {
                return Err(KnowledgeError::MissingIdOrName {
                    name: name.to_string(),
                });
            }
            if by_id.contains_key(&id) {
                return Err(KnowledgeError::DuplicateId {
                    name: name.to_string(),
                    id,
                });
            }
            by_id.insert(id, i);
        }
        let s = Source {
            info: SourceInfo {
                source: file.source,
                title: file.title,
                license: file.license,
                license_url: file.license_url,
                source_url: file.source_url,
                retrieved_at: file.retrieved_at,
                entries: file.entries.len(),
            },
            entries: file.entries,
            by_id,
        };
        sources.insert(name.to_string(), s);
        names.push(name.to_string());
    }
    names.sort();
    Ok(Pack { sources, names })
}

impl Pack {
    /// SourceNames returns the embedded source names in stable order.
    pub fn source_names(&self) -> Vec<String> {
        self.names.clone()
    }

    /// SourceInfo returns the metadata for one source.
    pub fn source_info(&self, name: &str) -> Option<SourceInfo> {
        let key = name.trim().to_lowercase();
        self.sources.get(&key).map(|s| s.info.clone())
    }

    /// Search returns up to limit matches for query in one source and the total
    /// number of matches before the limit. An exact id wins and returns one entry.
    pub fn search(
        &self,
        source: &str,
        query: &str,
        limit: usize,
    ) -> Result<(Vec<Entry>, usize), KnowledgeError> {
        let key = source.trim().to_lowercase();
        let s = self
            .sources
            .get(&key)
            .ok_or_else(|| KnowledgeError::UnknownSource {
                src_name: source.to_string(),
                valid: self.names.join(", "),
            })?;
        let q = query.trim();
        if q.is_empty() {
            return Err(KnowledgeError::EmptyQuery);
        }
        if let Some(&idx) = s.by_id.get(&q.to_uppercase()) {
            return Ok((vec![s.entries[idx].clone()], 1));
        }
        let lower_query = q.to_lowercase();
        let tokens: Vec<&str> = lower_query.split_whitespace().collect();
        if tokens.is_empty() {
            return Err(KnowledgeError::EmptyQuery);
        }

        struct Hit<'a> {
            entry: &'a Entry,
            score: i32,
        }

        let mut hits: Vec<Hit<'_>> = Vec::with_capacity(16);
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
            if !contains_all(&hay, &tokens) {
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

        hits.sort_by(|a, b| {
            b.score
                .cmp(&a.score)
                .then_with(|| a.entry.id.cmp(&b.entry.id))
        });

        let total = hits.len();
        let effective_limit = if limit == 0 {
            5
        } else if limit > 20 {
            20
        } else {
            limit
        };
        let out: Vec<Entry> = hits
            .into_iter()
            .take(effective_limit)
            .map(|h| h.entry.clone())
            .collect();
        Ok((out, total))
    }
}

fn contains_all(hay: &str, tokens: &[&str]) -> bool {
    tokens.iter().all(|t| hay.contains(t))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_load_sources() {
        let p = load().unwrap();
        let names = p.source_names();
        assert_eq!(names, vec!["attack", "cwe", "wstg"]);
        let min_counts = HashMap::from([("attack", 600), ("wstg", 100), ("cwe", 900)]);
        for name in names {
            let info = p.source_info(&name).unwrap();
            assert!(
                info.entries >= min_counts[name.as_str()],
                "{} entries = {}, want >= {}",
                name,
                info.entries,
                min_counts[name.as_str()]
            );
            assert!(!info.license.is_empty());
            assert!(!info.source_url.is_empty());
            assert!(!info.retrieved_at.is_empty());
        }
    }

    #[test]
    fn test_search_exact_id_entries() {
        let p = load().unwrap();
        for (source, id, name) in [
            ("attack", "T1190", "Exploit Public-Facing Application"),
            ("wstg", "WSTG-ATHN-01", "Default Credentials"),
            (
                "cwe",
                "CWE-79",
                "Improper Neutralization of Input During Web Page Generation",
            ),
        ] {
            let (matches, _) = p.search(source, id, 1).unwrap();
            assert_eq!(matches.len(), 1);
            assert_eq!(matches[0].name, name);
            assert!(!matches[0].url.is_empty());
        }
    }

    #[test]
    fn test_search_keyword() {
        let p = load().unwrap();
        let (matches, total) = p.search("wstg", "default credentials", 5).unwrap();
        assert!(total > 0 && !matches.is_empty());
        assert_eq!(matches[0].id, "WSTG-ATHN-01");
    }

    #[test]
    fn test_search_exact_id_wins() {
        let p = load().unwrap();
        let (matches, total) = p.search("cwe", "cwe-79", 5).unwrap();
        assert_eq!(total, 1);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].id, "CWE-79");
    }

    #[test]
    fn test_search_limit() {
        let p = load().unwrap();
        let (matches, total) = p.search("cwe", "data", 2).unwrap();
        assert_eq!(matches.len(), 2);
        assert!(total > 2);
        let (matches, _) = p.search("cwe", "data", 100).unwrap();
        assert!(matches.len() <= 20);
    }

    #[test]
    fn test_search_errors() {
        let p = load().unwrap();
        let err = p.search("nope", "x", 5).unwrap_err();
        assert!(err.to_string().contains("unknown knowledge source"));
        let err = p.search("attack", "  ", 5).unwrap_err();
        assert!(err.to_string().contains("query is required"));
    }

    #[test]
    fn test_every_entry_has_name_and_url() {
        let p = load().unwrap();
        for name in p.source_names() {
            for e in &p.sources[&name].entries {
                assert!(!e.id.trim().is_empty() && !e.name.trim().is_empty());
                assert!(!e.url.trim().is_empty(), "{} {} has no url", name, e.id);
            }
        }
    }

    #[test]
    fn test_search_ranks_id_prefix_higher() {
        let mut by_id = HashMap::new();
        by_id.insert("A000".to_string(), 0);
        by_id.insert("T1059".to_string(), 1);
        let custom = Pack {
            sources: HashMap::from([(
                "attack".to_string(),
                Source {
                    info: SourceInfo::default(),
                    entries: vec![
                        Entry {
                            id: "A000".into(),
                            name: "Unrelated Alpha".into(),
                            description: "mentions t105 in text".into(),
                            ..Default::default()
                        },
                        Entry {
                            id: "T1059".into(),
                            name: "Command and Scripting Interpreter".into(),
                            description: "shell execution".into(),
                            ..Default::default()
                        },
                    ],
                    by_id,
                },
            )]),
            names: vec!["attack".to_string()],
        };
        let (got, total) = custom.search("attack", "T105", 5).unwrap();
        assert_eq!(total, 2);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].id, "T1059");
    }
}
