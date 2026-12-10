use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::db::DB;
use crate::error::Result;
use crate::findings::FindingStats;
use crate::llm_usage::{ProfileDayUsage, ProfileUsage};
use crate::skill_usage::SkillStat;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct TaskArchiveAggregate {
    #[serde(default)]
    pub token_profiles: Vec<ProfileUsage>,
    #[serde(default)]
    pub token_daily: Vec<ProfileDayUsage>,
    #[serde(default)]
    pub skills: HashMap<String, i64>,
    #[serde(default)]
    pub skill_stats: Vec<SkillStat>,
    #[serde(default)]
    pub missing_skill_stats: Vec<SkillStat>,
    #[serde(default)]
    pub tools: HashMap<String, i64>,
    #[serde(default)]
    pub finding_stats: FindingStats,
}

impl DB {
    pub async fn archived_task_aggregates(&self) -> Result<Vec<TaskArchiveAggregate>> {
        let raw_items = self.archived_aggregate_stats().await?;
        let mut out = Vec::with_capacity(raw_items.len());
        for raw in raw_items {
            let item: TaskArchiveAggregate = serde_json::from_value(raw)?;
            out.push(item);
        }
        Ok(out)
    }
}

pub fn merge_agent_keys(current: &[String], incoming: &[String]) -> Vec<String> {
    let mut seen = HashSet::with_capacity(current.len() + incoming.len());
    let mut out = Vec::with_capacity(current.len() + incoming.len());
    for key in current.iter().chain(incoming.iter()) {
        if key.is_empty() || !seen.insert(key.as_str()) {
            continue;
        }
        out.push(key.clone());
    }
    out
}

pub fn merge_archived_skill_stats(
    live: Vec<SkillStat>,
    archived: &[TaskArchiveAggregate],
    missing: bool,
) -> Vec<SkillStat> {
    let mut by_name: HashMap<String, SkillStat> =
        live.into_iter().map(|s| (s.skill.clone(), s)).collect();

    for aggregate in archived {
        let owned_v1;
        let cold_stats: &[SkillStat] = if missing {
            &aggregate.missing_skill_stats
        } else if !aggregate.skill_stats.is_empty() {
            &aggregate.skill_stats
        } else {
            owned_v1 = aggregate
                .skills
                .iter()
                .map(|(skill, &calls)| SkillStat {
                    skill: skill.clone(),
                    calls,
                    tasks: 1,
                    agents: Vec::new(),
                    last_used: None,
                })
                .collect::<Vec<_>>();
            &owned_v1
        };

        for cold in cold_stats {
            let current = by_name
                .entry(cold.skill.clone())
                .or_insert_with(|| SkillStat {
                    skill: cold.skill.clone(),
                    ..Default::default()
                });
            current.calls += cold.calls;
            current.tasks += cold.tasks;
            current.agents = merge_agent_keys(&current.agents, &cold.agents);
            if let Some(cold_ts) = cold.last_used {
                if current.last_used.is_none_or(|cur_ts| cold_ts > cur_ts) {
                    current.last_used = Some(cold_ts);
                }
            }
        }
    }

    let mut out: Vec<SkillStat> = by_name.into_values().collect();
    out.sort_by(|a, b| b.calls.cmp(&a.calls).then_with(|| a.skill.cmp(&b.skill)));
    out
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merge_agent_keys_and_skill_stats() {
        let merged = merge_agent_keys(
            &["a".to_string(), "".to_string(), "b".to_string()],
            &["b".to_string(), "c".to_string()],
        );
        assert_eq!(merged, vec!["a", "b", "c"]);

        let live = vec![SkillStat {
            skill: "sqli".to_string(),
            calls: 3,
            tasks: 1,
            agents: vec!["w1".to_string()],
            last_used: None,
        }];
        let archived = vec![TaskArchiveAggregate {
            skill_stats: vec![
                SkillStat {
                    skill: "sqli".to_string(),
                    calls: 2,
                    tasks: 1,
                    agents: vec!["w2".to_string()],
                    last_used: None,
                },
                SkillStat {
                    skill: "xss".to_string(),
                    calls: 10,
                    tasks: 2,
                    agents: vec![],
                    last_used: None,
                },
            ],
            ..Default::default()
        }];
        let out = merge_archived_skill_stats(live, &archived, false);
        assert_eq!(out[0].skill, "xss");
        assert_eq!(out[0].calls, 10);
        assert_eq!(out[1].skill, "sqli");
        assert_eq!(out[1].calls, 5);
        assert_eq!(out[1].agents, vec!["w1", "w2"]);
    }
}
