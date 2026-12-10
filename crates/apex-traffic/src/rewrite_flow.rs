use std::collections::HashMap;
use std::time::{Duration, Instant};

use parking_lot::Mutex;

use crate::rewrite::{self, Input, Phase, TraceLine};
use crate::store::{is_binary_body, ApexTraffic};

pub const MAX_SNAPSHOTS: usize = 4096;
pub const SNAPSHOT_TTL: Duration = Duration::from_secs(300);

#[derive(Debug, Clone)]
pub struct ReqSnapshot {
    pub orig: rewrite::Request,
    pub sent: rewrite::Request,
    pub lines: Vec<TraceLine>,
    pub tainted: HashMap<String, bool>,
    pub created_at: Instant,
}

#[derive(Default)]
pub struct SnapTable {
    inner: Mutex<HashMap<u64, ReqSnapshot>>,
}

impl SnapTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&self, flow_id: u64, snap: ReqSnapshot) {
        let mut g = self.inner.lock();
        if g.len() >= MAX_SNAPSHOTS {
            let now = Instant::now();
            g.retain(|_, v| now.duration_since(v.created_at) < SNAPSHOT_TTL);
        }
        g.insert(flow_id, snap);
    }

    pub fn take(&self, flow_id: u64) -> Option<ReqSnapshot> {
        self.inner.lock().remove(&flow_id)
    }

    pub fn sweep_expired(&self) -> usize {
        let now = Instant::now();
        let mut g = self.inner.lock();
        let before = g.len();
        g.retain(|_, v| now.duration_since(v.created_at) < SNAPSHOT_TTL);
        before - g.len()
    }
}

impl ApexTraffic {
    pub fn apply_request_pipeline(
        &self,
        req: &mut rewrite::Request,
        stream: bool,
    ) -> (bool, Vec<TraceLine>, HashMap<String, bool>) {
        let mut lines = Vec::new();
        let mut tainted = HashMap::new();
        let mut changed = false;

        if let Some(rules) = self.rewrite_rules() {
            let res = rules.apply(
                Phase::Request,
                Input {
                    request: req.clone(),
                    response: rewrite::Response::default(),
                    stream,
                    is_binary: Some(Box::new(|ct, b| is_binary_body(ct, b))),
                },
            );
            if res.changed {
                *req = res.request;
                changed = true;
            }
            lines.extend(res.lines);
            tainted.extend(res.tainted);
        }

        if let Some(hooks) = self.tamper_hooks() {
            let (hc, hl) = hooks.apply_request(req, stream, &mut tainted);
            if hc {
                changed = true;
            }
            lines.extend(hl);
        }

        (changed, lines, tainted)
    }

    pub fn apply_response_pipeline(
        &self,
        sent_req: &rewrite::Request,
        resp: &mut rewrite::Response,
        stream: bool,
        tainted: &mut HashMap<String, bool>,
    ) -> (bool, Vec<TraceLine>) {
        let mut lines = Vec::new();
        let mut changed = false;

        if let Some(rules) = self.rewrite_rules() {
            let res = rules.apply(
                Phase::Response,
                Input {
                    request: sent_req.clone(),
                    response: resp.clone(),
                    stream,
                    is_binary: Some(Box::new(|ct, b| is_binary_body(ct, b))),
                },
            );
            if res.changed {
                *resp = res.response;
                changed = true;
            }
            lines.extend(res.lines);
            tainted.extend(res.tainted);
        }

        if let Some(hooks) = self.tamper_hooks() {
            let (hc, hl) = hooks.apply_response(sent_req, resp, stream, tainted);
            if hc {
                changed = true;
            }
            lines.extend(hl);
        }

        (changed, lines)
    }
}
