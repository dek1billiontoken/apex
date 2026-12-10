use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};

pub const KIND_INTENT: &str = "intent";
pub const KIND_FACT: &str = "fact";
pub const KIND_FINDING: &str = "finding";
pub const KIND_GOAL: &str = "goal";
pub const KIND_DIGEST: &str = "digest";

pub const REL_COVERS: &str = "covers";
pub const REL_YIELDS: &str = "yields";
pub const REL_DERIVED_FROM: &str = "derived_from";

/// Minimal node view the cold-graph algorithms need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgNode {
    pub id: i64,
    pub kind: String,
    pub state: String,
}

/// One exploration edge (`from` = parent/upstream, `to` = child/downstream).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CgEdge {
    pub from: i64,
    pub rel: String,
    pub to: i64,
}

/// Tunable thresholds for cold-node compression.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ColdParams {
    pub r: i64, // debounce: continuously inactive >= R planner rounds (default 6)
    pub k: usize, // min block size to fold (default 2)
}

pub fn default_cold_params() -> ColdParams {
    ColdParams { r: 6, k: 2 }
}

/// In-memory adjacency view over real exploration edges.
#[derive(Debug, Clone)]
pub struct ColdGraph {
    pub nodes: HashMap<i64, CgNode>,
    pub children: HashMap<i64, Vec<i64>>, // from -> [to]
    pub parents: HashMap<i64, Vec<i64>>,  // to -> [from]
}

impl ColdGraph {
    pub fn new(nodes: Vec<CgNode>, edges: Vec<CgEdge>) -> Self {
        let mut node_map = HashMap::with_capacity(nodes.len());
        for n in nodes {
            node_map.insert(n.id, n);
        }
        let mut children: HashMap<i64, Vec<i64>> = HashMap::new();
        let mut parents: HashMap<i64, Vec<i64>> = HashMap::new();
        for e in edges {
            if e.rel == REL_COVERS {
                continue;
            }
            if !node_map.contains_key(&e.from) || !node_map.contains_key(&e.to) {
                continue;
            }
            children.entry(e.from).or_default().push(e.to);
            parents.entry(e.to).or_default().push(e.from);
        }
        Self {
            nodes: node_map,
            children,
            parents,
        }
    }

    /// Computes the hot nodes: a node is hot iff it can reach a live intent
    /// by going downstream (ancestor of a live intent), OR it is a live intent,
    /// OR it is a direct child of a live intent.
    pub fn hot_set(&self) -> HashSet<i64> {
        let mut hot = HashSet::new();
        let mut stack: Vec<i64> = self
            .nodes
            .values()
            .filter(|n| is_live_intent(n))
            .map(|n| n.id)
            .collect();

        while let Some(id) = stack.pop() {
            if !hot.insert(id) {
                continue;
            }
            if let Some(pars) = self.parents.get(&id) {
                stack.extend(pars.iter().copied());
            }
        }

        for n in self.nodes.values() {
            if is_live_intent(n) {
                if let Some(kids) = self.children.get(&n.id) {
                    for &c in kids {
                        hot.insert(c);
                    }
                }
            }
        }

        hot
    }

    /// Set of foldable nodes that are currently not hot.
    pub fn structural_cold(&self, hot: &HashSet<i64>) -> HashSet<i64> {
        self.nodes
            .iter()
            .filter_map(|(&id, n)| {
                if foldable_kind(&n.kind) && !hot.contains(&id) {
                    Some(id)
                } else {
                    None
                }
            })
            .collect()
    }

    /// Narrows `struct_cold` to nodes that have been continuously cold for >= R rounds.
    pub fn eligible_cold(
        &self,
        struct_cold: &HashSet<i64>,
        cold_since: &HashMap<i64, Option<i64>>,
        round_no: i64,
        p: ColdParams,
    ) -> HashSet<i64> {
        let mut out = HashSet::new();
        for &id in struct_cold {
            if let Some(Some(cs)) = cold_since.get(&id) {
                if round_no - *cs >= p.r {
                    out.insert(id);
                }
            }
        }
        out
    }

    /// Partitions `set` into foldable blocks via two passes of union-find.
    pub fn group(&self, set: &HashSet<i64>, p: ColdParams) -> Vec<Block> {
        let mut uf = UnionFind::new(set);
        // Rule 1: real cold <-> cold edges.
        for &from in set {
            if let Some(kids) = self.children.get(&from) {
                for &to in kids {
                    if set.contains(&to) {
                        uf.union(from, to);
                    }
                }
            }
        }
        // Rule 2: leftover singletons sharing a common direct parent.
        let comps = uf.components();
        let mut by_parent: HashMap<i64, Vec<i64>> = HashMap::new();
        for ids in comps.values() {
            if ids.len() != 1 {
                continue;
            }
            let s = ids[0];
            if let Some(pars) = self.parents.get(&s) {
                for &par in pars {
                    if self
                        .nodes
                        .get(&par)
                        .is_some_and(|n| n.kind == KIND_DIGEST)
                    {
                        continue;
                    }
                    by_parent.entry(par).or_default().push(s);
                }
            }
        }
        for sibs in by_parent.values() {
            if sibs.len() < 2 {
                continue;
            }
            for &sib in &sibs[1..] {
                uf.union(sibs[0], sib);
            }
        }

        let comps = uf.components();
        let mut blocks = Vec::new();
        for (_, mut ids) in comps {
            if ids.len() < p.k {
                continue;
            }
            ids.sort_unstable();
            let member_set: HashSet<i64> = ids.iter().copied().collect();
            let mut anchor_set = HashSet::new();
            for &m in &ids {
                if let Some(pars) = self.parents.get(&m) {
                    for &par in pars {
                        if member_set.contains(&par) {
                            continue;
                        }
                        if let Some(pn) = self.nodes.get(&par) {
                            if pn.kind != KIND_DIGEST {
                                anchor_set.insert(par);
                            }
                        }
                    }
                }
            }
            let mut anchors: Vec<i64> = anchor_set.into_iter().collect();
            anchors.sort_unstable();
            blocks.push(Block {
                members: ids,
                anchors,
            });
        }
        blocks.sort_by_key(|b| b.members[0]);
        blocks
    }
}

pub fn is_live_intent(n: &CgNode) -> bool {
    n.kind == KIND_INTENT && matches!(n.state.as_str(), "open" | "running" | "paused")
}

pub fn foldable_kind(k: &str) -> bool {
    k == KIND_INTENT || k == KIND_FACT
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StampOp {
    pub id: i64,
    pub set: bool,
    pub round: i64,
}

/// Derives `cold_since_round` updates for this round.
pub fn compute_stamp_ops(
    struct_cold: &HashSet<i64>,
    cold_since: &HashMap<i64, Option<i64>>,
    round_no: i64,
) -> Vec<StampOp> {
    let mut ops = Vec::new();
    for &id in struct_cold {
        if !matches!(cold_since.get(&id), Some(Some(_))) {
            ops.push(StampOp {
                id,
                set: true,
                round: round_no,
            });
        }
    }
    for (&id, cs) in cold_since {
        if cs.is_some() && !struct_cold.contains(&id) {
            ops.push(StampOp {
                id,
                set: false,
                round: 0,
            });
        }
    }
    ops.sort_by_key(|o| o.id);
    ops
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub members: Vec<i64>,
    pub anchors: Vec<i64>,
}

/// Change-detection key: hash over sorted member ids + versions and anchor ids + versions.
pub fn block_signature(b: &Block, content_ver: &HashMap<i64, i32>) -> String {
    let mut h = Sha256::new();
    for &m in &b.members {
        let v = content_ver.get(&m).copied().unwrap_or(0);
        h.update(format!("m:{m}:{v};").as_bytes());
    }
    for &a in &b.anchors {
        let v = content_ver.get(&a).copied().unwrap_or(0);
        h.update(format!("a:{a}:{v};").as_bytes());
    }
    hex::encode(h.finalize())
}

struct UnionFind {
    parent: HashMap<i64, i64>,
}

impl UnionFind {
    fn new(set: &HashSet<i64>) -> Self {
        let parent = set.iter().map(|&id| (id, id)).collect();
        Self { parent }
    }

    fn find(&mut self, mut x: i64) -> i64 {
        while self.parent[&x] != x {
            let p = self.parent[&x];
            let gp = self.parent[&p];
            self.parent.insert(x, gp);
            x = gp;
        }
        x
    }

    fn union(&mut self, a: i64, b: i64) {
        let ra = self.find(a);
        let rb = self.find(b);
        if ra != rb {
            self.parent.insert(ra, rb);
        }
    }

    fn components(&mut self) -> HashMap<i64, Vec<i64>> {
        let keys: Vec<i64> = self.parent.keys().copied().collect();
        let mut out: HashMap<i64, Vec<i64>> = HashMap::new();
        for id in keys {
            let r = self.find(id);
            out.entry(r).or_default().push(id);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn intent(id: i64, state: &str) -> CgNode {
        CgNode {
            id,
            kind: KIND_INTENT.into(),
            state: state.into(),
        }
    }
    fn fact(id: i64) -> CgNode {
        CgNode {
            id,
            kind: KIND_FACT.into(),
            state: "confirmed".into(),
        }
    }
    fn yields(from: i64, to: i64) -> CgEdge {
        CgEdge {
            from,
            rel: REL_YIELDS.into(),
            to,
        }
    }
    fn derived(from: i64, to: i64) -> CgEdge {
        CgEdge {
            from,
            rel: REL_DERIVED_FROM.into(),
            to,
        }
    }

    #[test]
    fn test_hot_cold_any_live_branch_keeps_chain_hot() {
        let nodes = vec![intent(1, "done"), intent(2, "done"), fact(3), intent(4, "running")];
        let edges = vec![derived(1, 2), yields(2, 3), derived(2, 4)];
        let g = ColdGraph::new(nodes, edges);
        let hot = g.hot_set();
        for id in [1, 2, 4] {
            assert!(hot.contains(&id), "node {id} should be hot");
        }
        assert!(!hot.contains(&3));
        let sc = g.structural_cold(&hot);
        assert_eq!(sc.len(), 1);
        assert!(sc.contains(&3));
    }

    #[test]
    fn test_hot_cold_whole_chain_folds_when_all_settled() {
        let nodes = vec![intent(1, "done"), intent(2, "done"), fact(3), intent(4, "done")];
        let edges = vec![derived(1, 2), yields(2, 3), derived(2, 4)];
        let g = ColdGraph::new(nodes, edges);
        let hot = g.hot_set();
        assert!(hot.is_empty());
        let sc = g.structural_cold(&hot);
        let stamps: HashMap<i64, Option<i64>> = [(1, Some(1)), (2, Some(1)), (3, Some(1)), (4, Some(1))]
            .into_iter()
            .collect();
        let elig = g.eligible_cold(&sc, &stamps, 100, default_cold_params());
        assert_eq!(elig.len(), 4);
        let blocks = g.group(&elig, default_cold_params());
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].members.len(), 4);
    }

    #[test]
    fn test_debounce_recently_cooled_not_eligible() {
        let nodes = vec![intent(1, "done"), fact(2)];
        let edges = vec![yields(1, 2)];
        let g = ColdGraph::new(nodes, edges);
        let sc = g.structural_cold(&g.hot_set());
        let stamps: HashMap<i64, Option<i64>> = [(1, Some(98)), (2, Some(98))].into_iter().collect();
        let elig = g.eligible_cold(&sc, &stamps, 100, default_cold_params());
        assert!(elig.is_empty());
        let elig = g.eligible_cold(&sc, &stamps, 104, default_cold_params());
        assert_eq!(elig.len(), 2);
    }

    #[test]
    fn test_grouping_shared_parent_rescues_flat_fanout() {
        let mut nodes = vec![intent(50, "exhausted"), intent(77, "running")];
        let mut edges = vec![derived(50, 77)];
        let mut stamps = HashMap::new();
        for id in 51..=54 {
            nodes.push(fact(id));
            edges.push(yields(50, id));
            stamps.insert(id, Some(1));
        }
        let g = ColdGraph::new(nodes, edges);
        let hot = g.hot_set();
        assert!(hot.contains(&50) && hot.contains(&77));
        let sc = g.structural_cold(&hot);
        let elig = g.eligible_cold(&sc, &stamps, 100, default_cold_params());
        let blocks = g.group(&elig, default_cold_params());
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].members, vec![51, 52, 53, 54]);
        assert_eq!(blocks[0].anchors, vec![50]);
    }

    #[test]
    fn test_grouping_lone_cold_child_stays_singleton() {
        let nodes = vec![intent(50, "running"), intent(77, "running"), fact(51)];
        let edges = vec![derived(50, 77), yields(50, 51)];
        let g = ColdGraph::new(nodes, edges);
        let sc = g.structural_cold(&g.hot_set());
        let stamps: HashMap<i64, Option<i64>> = [(51, Some(1))].into_iter().collect();
        let elig = g.eligible_cold(&sc, &stamps, 100, default_cold_params());
        let blocks = g.group(&elig, default_cold_params());
        assert!(blocks.is_empty());
    }

    #[test]
    fn test_signature_stable_and_version_sensitive() {
        let b = Block {
            members: vec![12, 28, 41],
            anchors: vec![50],
        };
        let mut cv: HashMap<i64, i32> = [(12, 0), (28, 0), (41, 0), (50, 0)].into_iter().collect();
        let s1 = block_signature(&b, &cv);
        assert_eq!(s1, block_signature(&b, &cv));
        cv.insert(28, 1);
        assert_ne!(s1, block_signature(&b, &cv));
        cv.insert(28, 0);
        cv.insert(50, 1);
        assert_ne!(s1, block_signature(&b, &cv));
    }

    #[test]
    fn test_stamp_ops() {
        let struct_cold: HashSet<i64> = [1, 2].into_iter().collect();
        let cold_since: HashMap<i64, Option<i64>> =
            [(2, Some(5)), (3, Some(4))].into_iter().collect();
        let ops = compute_stamp_ops(&struct_cold, &cold_since, 10);
        let got: HashMap<i64, StampOp> = ops.into_iter().map(|o| (o.id, o)).collect();
        assert_eq!(
            got[&1],
            StampOp {
                id: 1,
                set: true,
                round: 10
            }
        );
        assert!(!got.contains_key(&2));
        assert_eq!(
            got[&3],
            StampOp {
                id: 3,
                set: false,
                round: 0
            }
        );
    }
}
