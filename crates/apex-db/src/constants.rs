//! Exploration node kinds, states, edge relations, and fact subtypes.

pub const KIND_BEGIN: &str = "begin";
pub const KIND_GOAL: &str = "goal";
pub const KIND_INTENT: &str = "intent";
pub const KIND_FACT: &str = "fact";
pub const KIND_FINDING: &str = "finding";
pub const KIND_HINT: &str = "hint";
pub const KIND_DIGEST: &str = "digest";

pub const STATE_DIGEST_ACTIVE: &str = "active";
pub const STATE_DIGEST_SUPERSEDED: &str = "superseded";

pub const STATE_ORIGIN: &str = "origin";
pub const STATE_INTENT_DELETED: &str = "deleted";

pub const REL_SPAWNS: &str = "spawns";
pub const REL_DERIVED_FROM: &str = "derived_from";
pub const REL_YIELDS: &str = "yields";
pub const REL_PROVES: &str = "proves";
pub const REL_COVERS: &str = "covers";

pub const FACT_SUBTYPE_HYPOTHESIS: &str = "hypothesis";
pub const FACT_SUBTYPE_CAPABILITY: &str = "capability";
pub const FACT_SUBTYPE_GATE_CONSTANT: &str = "gate_constant";
pub const FACT_SUBTYPE_TARGET_FINGERPRINT: &str = "target_fingerprint";
pub const FACT_SUBTYPE_DISCOVERY_COVERAGE: &str = "discovery_coverage";
