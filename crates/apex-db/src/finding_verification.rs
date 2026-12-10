use crate::db::DB;
use crate::error::{DbError, Result};

pub const VERIFICATION_VERIFIED: &str = "verified";
pub const VERIFICATION_UNVERIFIED: &str = "unverified";
pub const VERIFICATION_BLOCKED: &str = "blocked";
pub const VERIFICATION_NOT_ASSESSED: &str = "not_assessed";
pub const VERIFICATION_FALSE_POSITIVE: &str = "false_positive";

pub fn valid_verification_status(s: &str) -> bool {
    matches!(
        s,
        VERIFICATION_VERIFIED
            | VERIFICATION_UNVERIFIED
            | VERIFICATION_BLOCKED
            | VERIFICATION_NOT_ASSESSED
            | VERIFICATION_FALSE_POSITIVE
    )
}

impl DB {
    pub async fn set_finding_verification(
        &self,
        finding_id: i64,
        status: &str,
        poe: i32,
        note: &str,
    ) -> Result<()> {
        if !valid_verification_status(status) {
            return Err(DbError::InvalidArgument(format!(
                "invalid verification status {status:?}"
            )));
        }
        if !(0..=4).contains(&poe) {
            return Err(DbError::InvalidArgument(format!(
                "invalid POE level {poe} (want 0-4)"
            )));
        }
        let res = sqlx::query(
            "UPDATE findings SET verification_status=$2, poe_level=$3, verification_note=$4 WHERE id=$1",
        )
        .bind(finding_id)
        .bind(status)
        .bind(poe)
        .bind(note)
        .execute(&self.pool)
        .await?;
        if res.rows_affected() == 0 {
            return Err(DbError::FindingNotFound);
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_valid_verification_status() {
        for s in [
            VERIFICATION_VERIFIED,
            VERIFICATION_UNVERIFIED,
            VERIFICATION_BLOCKED,
            VERIFICATION_NOT_ASSESSED,
            VERIFICATION_FALSE_POSITIVE,
        ] {
            assert!(valid_verification_status(s), "expected {s} to be valid");
        }
        assert!(!valid_verification_status(""));
        assert!(!valid_verification_status("confirmed"));
    }
}
