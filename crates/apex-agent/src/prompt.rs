use std::sync::Arc;
use parking_lot::RwLock;

pub type PromptOverrideFn = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

static PROMPT_OVERRIDE: RwLock<Option<PromptOverrideFn>> = RwLock::new(None);

pub fn set_prompt_override(f: Option<PromptOverrideFn>) {
    *PROMPT_OVERRIDE.write() = f;
}

pub fn prompt_override() -> Option<PromptOverrideFn> {
    PROMPT_OVERRIDE.read().clone()
}

pub trait PromptVars {
    fn get_var(&self, key: &str) -> Option<&str>;
}

#[derive(Debug, Clone, Default)]
pub struct PlannerVars {
    pub goal: String,
    pub scope: String,
    pub asset_summary: String,
    pub data_dir: String,
    pub now: String,
}

impl PromptVars for PlannerVars {
    fn get_var(&self, key: &str) -> Option<&str> {
        match key {
            "Goal" => Some(&self.goal),
            "Scope" => Some(&self.scope),
            "AssetSummary" => Some(&self.asset_summary),
            "DataDir" => Some(&self.data_dir),
            "Now" => Some(&self.now),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct WorkerVars {
    pub proxy_addr: String,
    pub worker_name: String,
    pub data_dir: String,
    pub now: String,
}

impl PromptVars for WorkerVars {
    fn get_var(&self, key: &str) -> Option<&str> {
        match key {
            "ProxyAddr" => Some(&self.proxy_addr),
            "WorkerName" => Some(&self.worker_name),
            "DataDir" => Some(&self.data_dir),
            "Now" => Some(&self.now),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct MainVars {
    pub goal: String,
    pub asset_summary: String,
    pub findings_summary: String,
    pub data_dir: String,
    pub now: String,
}

impl PromptVars for MainVars {
    fn get_var(&self, key: &str) -> Option<&str> {
        match key {
            "Goal" => Some(&self.goal),
            "AssetSummary" => Some(&self.asset_summary),
            "FindingsSummary" => Some(&self.findings_summary),
            "DataDir" => Some(&self.data_dir),
            "Now" => Some(&self.now),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct GoalsVars {
    pub engagement_description: String,
    pub data_dir: String,
    pub now: String,
}

impl PromptVars for GoalsVars {
    fn get_var(&self, key: &str) -> Option<&str> {
        match key {
            "EngagementDescription" => Some(&self.engagement_description),
            "DataDir" => Some(&self.data_dir),
            "Now" => Some(&self.now),
            _ => None,
        }
    }
}

pub fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S %Z").to_string()
}

pub fn render_system<V: PromptVars>(agent_key: &str, def: &str, vars: &V) -> String {
    let mut tmpl = def.to_string();
    if let Some(ov) = prompt_override() {
        if let Some(t) = ov(agent_key) {
            if !t.is_empty() {
                tmpl = t;
            }
        }
    }
    if let Ok(out) = render_tmpl(&tmpl, vars) {
        return out;
    }
    if let Ok(out) = render_tmpl(def, vars) {
        return out;
    }
    def.to_string()
}

/// Renders a Go-template subset (`{{.Var}}` and `{{if .Var}}...{{else}}...{{end}}`)
/// with `missingkey=error` semantics.
pub fn render_tmpl<V: PromptVars>(tmpl: &str, vars: &V) -> Result<String, String> {
    let mut out = String::with_capacity(tmpl.len());
    let mut rest = tmpl;

    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let after_open = &rest[start + 2..];
        let Some(end) = after_open.find("}}") else {
            return Err("unclosed template action".to_string());
        };
        let expr = after_open[..end].trim();
        rest = &after_open[end + 2..];

        if let Some(cond_var) = expr.strip_prefix("if .") {
            let cond_var = cond_var.trim();
            let val = vars
                .get_var(cond_var)
                .ok_or_else(|| format!("missing key: {}", cond_var))?;
            let Some(end_idx) = rest.find("{{end}}") else {
                return Err("missing {{end}}".to_string());
            };
            let block = &rest[..end_idx];
            rest = &rest[end_idx + 7..];
            let (then_part, else_part) = match block.split_once("{{else}}") {
                Some((t, e)) => (t, e),
                None => (block, ""),
            };
            let chosen = if !val.is_empty() { then_part } else { else_part };
            out.push_str(&render_tmpl(chosen, vars)?);
        } else if let Some(var_name) = expr.strip_prefix('.') {
            let var_name = var_name.trim();
            let val = vars
                .get_var(var_name)
                .ok_or_else(|| format!("missing key: {}", var_name))?;
            out.push_str(val);
        } else {
            return Err(format!("unsupported template expression: {}", expr));
        }
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_system_override_and_fallback() {
        let prev = prompt_override();
        set_prompt_override(None);

        let v = PlannerVars {
            goal: "g".to_string(),
            ..Default::default()
        };
        assert_eq!(render_system("planner", "DEFAULT", &v), "DEFAULT");

        set_prompt_override(Some(Arc::new(|k| {
            if k == "planner" {
                Some("Goal:{{.Goal}} Scope:{{.Scope}}".to_string())
            } else {
                None
            }
        })));
        let v2 = PlannerVars {
            goal: "capture X".to_string(),
            scope: "*.x.com".to_string(),
            ..Default::default()
        };
        assert_eq!(
            render_system("planner", "DEFAULT", &v2),
            "Goal:capture X Scope:*.x.com"
        );

        set_prompt_override(Some(Arc::new(|_| Some("{{.NotInCatalog}}".to_string()))));
        assert_eq!(render_system("planner", "DEFAULT", &v2), "DEFAULT");

        set_prompt_override(Some(Arc::new(|_| {
            Some("{{if .ProxyAddr}}via proxy {{.ProxyAddr}}{{else}}manual{{end}}".to_string())
        })));
        let w1 = WorkerVars {
            proxy_addr: "127.0.0.1:8080".to_string(),
            ..Default::default()
        };
        assert_eq!(render_system("worker", "DEF", &w1), "via proxy 127.0.0.1:8080");
        let w2 = WorkerVars::default();
        assert_eq!(render_system("worker", "DEF", &w2), "manual");

        set_prompt_override(prev);
    }

    #[test]
    fn now_str_is_non_empty() {
        assert!(!now_str().is_empty());
    }
}
