use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use super::rule::{compile_rule, CompiledRule, Phase, Rule};

#[derive(Debug, Clone, Default)]
pub struct Options {
    pub trace_key: Vec<u8>,
    pub errors: Option<Arc<ErrorLog>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LastError {
    pub class: String,
    pub at: DateTime<Utc>,
    pub count: i64,
}

#[derive(Debug, Default)]
pub struct ErrorLog {
    m: Mutex<HashMap<i64, LastError>>,
}

impl ErrorLog {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn record(&self, id: i64, class: &str) {
        let mut guard = self.m.lock();
        let count = guard.get(&id).map(|e| e.count).unwrap_or(0) + 1;
        guard.insert(
            id,
            LastError {
                class: class.to_string(),
                at: Utc::now(),
                count,
            },
        );
    }

    pub fn get(&self, id: i64) -> Option<LastError> {
        self.m.lock().get(&id).cloned()
    }

    pub fn forget(&self, id: i64) {
        self.m.lock().remove(&id);
    }
}

#[derive(Debug, Clone, Default)]
pub struct Set {
    pub(crate) request: Vec<CompiledRule>,
    pub(crate) response: Vec<CompiledRule>,
    pub(crate) load_errors: HashMap<i64, String>,
    pub(crate) trace_key: Vec<u8>,
    pub(crate) errors: Option<Arc<ErrorLog>>,
}

pub fn compile(rules: &[Rule], opts: Options) -> Set {
    let mut s = Set {
        request: Vec::new(),
        response: Vec::new(),
        load_errors: HashMap::new(),
        trace_key: opts.trace_key,
        errors: opts.errors,
    };
    let mut enabled: Vec<Rule> = rules.iter().filter(|r| r.enabled).cloned().collect();
    enabled.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    for r in enabled {
        match compile_rule(&r) {
            Err(err) => {
                s.load_errors.insert(r.id, err);
            }
            Ok(c) => match r.phase {
                Phase::Request => s.request.push(c),
                Phase::Response => s.response.push(c),
            },
        }
    }
    s
}

impl Set {
    pub fn len(&self, phase: Phase) -> usize {
        self.rules(phase).len()
    }

    pub fn is_empty(&self, phase: Phase) -> bool {
        self.len(phase) == 0
    }

    pub(crate) fn rules(&self, phase: Phase) -> &[CompiledRule] {
        match phase {
            Phase::Request => &self.request,
            Phase::Response => &self.response,
        }
    }

    pub fn load_errors(&self) -> &HashMap<i64, String> {
        &self.load_errors
    }

    pub fn note_error(&self, id: i64, class: &str) {
        if let Some(ref err_log) = self.errors {
            err_log.record(id, class);
        }
    }
}
