use crate::core::{ApexDeferredInfo, ApexLLMMessage};

pub const SKILL_INDEX_MAX: usize = 1200;

pub fn render_deferred_tools_block(global_names: &[String]) -> String {
    if global_names.is_empty() {
        return String::new();
    }
    let mut names = global_names.to_vec();
    names.sort();
    names.dedup();
    format!(
        "<available-deferred-tools>\nPrefer core tools first. Deferred tools available on demand:\n{}\n</available-deferred-tools>",
        names.join("\n")
    )
}

pub fn deferred_system(sys_text: &str, def: &ApexDeferredInfo) -> (Vec<String>, usize) {
    let mut full = crate::promptcatalog::with_engagement_scope(sys_text);
    full.push_str(&def.finding_guidance);
    full.push_str(&def.skill_index);
    let block = render_deferred_tools_block(&def.global_names);
    if block.is_empty() {
        let s = vec![full];
        let b = s.len();
        return (s, b);
    }
    let s = vec![full, block];
    let b = s.len();
    (s, b)
}

pub fn skill_index_block(names: &[String]) -> String {
    if names.is_empty() {
        return String::new();
    }
    let mut sorted = names.to_vec();
    sorted.sort();
    let mut buf = String::new();
    let mut shown = 0usize;
    for n in &sorted {
        let sep = if shown > 0 { 2 } else { 0 };
        if buf.len() + sep + n.len() > SKILL_INDEX_MAX {
            break;
        }
        if shown > 0 {
            buf.push_str(", ");
        }
        buf.push_str(n);
        shown += 1;
    }
    let hidden = sorted.len().saturating_sub(shown);
    let tail = if hidden > 0 {
        format!(" (+{} more, all listed in the Skill tool)", hidden)
    } else {
        String::new()
    };
    format!(
        "\n\n**Skills available to you** — before hunting a class of weakness, invoke the matching skill with the Skill tool (`Skill {{\"name\": \"<skill>\"}}`) and follow its phases; where the skill and your own plan disagree, the skill wins.\n{}{}",
        buf, tail
    )
}

pub fn seed_unlock_from_history(msgs: &[ApexLLMMessage], unlock_skill: Option<&dyn Fn(&str)>) {
    let Some(unlock) = unlock_skill else {
        return;
    };
    for m in msgs {
        for b in &m.tool_uses {
            if b.name != "Skill" {
                continue;
            }
            if let Some(name) = b.input.get("name").and_then(|v| v.as_str()) {
                if !name.is_empty() {
                    unlock(name);
                }
            }
        }
    }
}
