use thiserror::Error;

#[derive(Debug, Error)]
pub enum DbError {
    #[error("database error: {0}")]
    Sqlx(#[from] sqlx::Error),
    #[error("config error: {0}")]
    Config(#[from] apex_config::ConfigError),
    #[error("policy error: {0}")]
    Policy(#[from] apex_llmpolicy::PolicyError),
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("yaml error: {0}")]
    Yaml(#[from] serde_yaml::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("migration error: {0}")]
    Migration(String),
    #[error("the target gate was disabled before the target approval was decided")]
    TargetGateDisabled,
    #[error("the target request lists no resolved address; an approval never pins an empty address list")]
    TargetPinEmpty,
    #[error("invalid task category: {0}")]
    TaskCategoryInvalid(String),
    #[error("task category name already exists")]
    TaskCategoryNameConflict,
    #[error("task category not found")]
    TaskCategoryNotFound,
    #[error("task not found")]
    TaskCategoryTaskNotFound,
    #[error("invalid task template: {0}")]
    TaskTemplateInvalid(String),
    #[error("task template name already exists")]
    TaskTemplateNameConflict,
    #[error("task template not found")]
    TaskTemplateNotFound,
    #[error("credential domain and username are required")]
    TaskCredentialInvalid,
    #[error("task archive not found")]
    TaskArchiveNotFound,
    #[error("task must be paused or terminal before archiving")]
    TaskArchiveIneligible,
    #[error("queued task must be paused before archiving")]
    TaskArchiveQueued,
    #[error("task is inherited by a live task")]
    TaskArchiveDependent,
    #[error("task archive state does not allow this operation")]
    TaskArchiveState,
    #[error("task archive is required by another archive")]
    TaskArchiveDeleteBlocked,
    #[error("task archive format is not supported")]
    TaskArchiveFormatMismatch,
    #[error("finding does not exist")]
    FindingNotFound,
    #[error("traffic evidence has changed, please refresh and retry")]
    EvidenceConflict,
    #[error("traffic evidence does not exist")]
    EvidenceNotFound,
    #[error("finding origin is no longer available")]
    FindingOriginUnavailable,
    #[error("this retest has ended or has not started; please start a new retest from the finding details")]
    RetestNotRunning,
    #[error("intent state changed concurrently: {0}")]
    IntentStateConflict(String),
    #[error("intent claim lost: {0}")]
    IntentClaimLost(String),
    #[error("invalid task_mode: must be goal or coverage")]
    TaskModeInvalid,
    #[error("unknown coverage_profile: {0}")]
    CoverageProfileInvalid(String),
    #[error("waiver reason is required")]
    WaiverReasonRequired,
    #[error("invalid coverage frontier input: {0}")]
    FrontierInvalidInput(String),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, DbError>;
