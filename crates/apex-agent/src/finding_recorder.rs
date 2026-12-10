use crate::core::{ApexRecordFindingInput, ApexRecordedFinding, ApexTrafficRef};

/// Host-injected finding recorder; agents never synthesize or copy evidence bodies
/// themselves. Its implementation owns the atomic write.
pub trait ApexFindingRecorder: Send + Sync {
    fn record(
        &self,
        input: ApexRecordFindingInput,
        refs: Vec<ApexTrafficRef>,
    ) -> anyhow::Result<ApexRecordedFinding>;
}

/// Implemented by a FindingRecorder that owns the live traffic capture (the host's
/// evidence store). `prove_goal` uses it so a finding's bound `traffic_ref` must
/// still exist in that capture.
pub trait ApexTrafficCaptureChecker: Send + Sync {
    fn traffic_exists(&self, traffic_id: &str) -> anyhow::Result<bool>;
}
