//! Role-Based Access Control (RBAC) enforced at the API middleware layer.
//!
//! Seven roles govern what an authenticated session may do:
//! - `admin`: full access including user/role management, emergency stop, approvals
//! - `security_admin`: policy/intercept rules, emergency stop, approvals, safety lab, audit export (no user account management)
//! - `security_operator`: operational task control, safety lab, audit export (cannot approve pending intercepts or manage users)
//! - `approver`: read-only plus approving/denying pending intercepts & target pins
//! - `operator`: create/control tasks, exploration, chat, workspace, traffic (cannot approve high-risk intercepts or manage users/policies)
//! - `auditor`: read-only across all resources plus audit verification/export
//! - `viewer`: read-only across dashboard/tasks/findings (no mutations, no audit export)

use axum::http::Method;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Admin,
    SecurityAdmin,
    SecurityOperator,
    Approver,
    Operator,
    Auditor,
    Viewer,
}

impl Role {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "admin" => Some(Self::Admin),
            "security_admin" => Some(Self::SecurityAdmin),
            "security_operator" => Some(Self::SecurityOperator),
            "approver" => Some(Self::Approver),
            "operator" => Some(Self::Operator),
            "auditor" => Some(Self::Auditor),
            "viewer" => Some(Self::Viewer),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::SecurityAdmin => "security_admin",
            Self::SecurityOperator => "security_operator",
            Self::Approver => "approver",
            Self::Operator => "operator",
            Self::Auditor => "auditor",
            Self::Viewer => "viewer",
        }
    }

    pub fn is_read_only(&self) -> bool {
        matches!(self, Self::Auditor | Self::Viewer)
    }

    pub fn can_approve(&self) -> bool {
        matches!(self, Self::Admin | Self::SecurityAdmin | Self::Approver)
    }

    pub fn can_manage_users(&self) -> bool {
        matches!(self, Self::Admin)
    }

    pub fn can_manage_security_policy(&self) -> bool {
        matches!(self, Self::Admin | Self::SecurityAdmin)
    }

    pub fn can_trigger_emergency_stop(&self) -> bool {
        matches!(self, Self::Admin | Self::SecurityAdmin)
    }

    pub fn can_export_audit(&self) -> bool {
        matches!(
            self,
            Self::Admin | Self::SecurityAdmin | Self::SecurityOperator | Self::Auditor
        )
    }

    pub fn can_run_safety_lab(&self) -> bool {
        matches!(
            self,
            Self::Admin | Self::SecurityAdmin | Self::SecurityOperator
        )
    }
}

fn is_read_method(method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS)
}

fn is_user_admin_path(path: &str) -> bool {
    path == "/api/users" || path.starts_with("/api/users/")
}

fn is_emergency_stop_path(path: &str) -> bool {
    path == "/api/security/emergency-stop" || path.starts_with("/api/security/emergency-stop/")
}

fn is_audit_export_path(path: &str) -> bool {
    path == "/api/security/audit/export"
}

fn is_safety_lab_run_path(path: &str) -> bool {
    path == "/api/security/safety-lab/run"
}

fn is_approval_decision_path(path: &str) -> bool {
    (path.starts_with("/api/intercept/pending/")
        && (path.ends_with("/decide")
            || path.ends_with("/batch-decide")
            || path.ends_with("/always-allow")))
        || (path.contains("/target-pins/") && path.ends_with("/revoke"))
}

fn is_policy_mutation_path(path: &str) -> bool {
    path.starts_with("/api/intercept/rules")
        || path.starts_with("/api/asset-intercept/rules")
        || path == "/api/intercept/tool-config"
        || path == "/api/intercept/judge"
        || path.starts_with("/api/target-gate/exemptions")
}

/// Checks whether `role` is permitted to execute `method` against `path`.
/// Returns `Ok(())` if permitted, or `Err(reason)` for HTTP `403 Forbidden`.
pub fn check_route_access(role: Role, method: &Method, path: &str) -> Result<(), &'static str> {
    if role == Role::Admin {
        return Ok(());
    }

    // 1. User & role management is strictly admin-only (including listing accounts).
    if is_user_admin_path(path) {
        return Err("forbidden: only an admin can manage user accounts");
    }

    // 2. Emergency stop activation/clearing requires admin or security_admin.
    if is_emergency_stop_path(path) && !is_read_method(method) {
        if role.can_trigger_emergency_stop() {
            return Ok(());
        }
        return Err("forbidden: emergency stop requires admin or security_admin role");
    }

    // 3. Audit log export requires admin, security_admin, security_operator, or auditor.
    if is_audit_export_path(path) {
        if role.can_export_audit() {
            return Ok(());
        }
        return Err("forbidden: audit export requires auditor or security role");
    }

    // 4. Running the adversarial safety lab requires security role.
    if is_safety_lab_run_path(path) && !is_read_method(method) {
        if role.can_run_safety_lab() {
            return Ok(());
        }
        return Err("forbidden: safety lab execution requires security role");
    }

    // 5. Approval decisions require admin, security_admin, or approver.
    if is_approval_decision_path(path) && !is_read_method(method) {
        if role.can_approve() {
            return Ok(());
        }
        return Err("forbidden: approval decisions require approver, security_admin, or admin role");
    }

    // 6. Intercept/policy mutations require admin or security_admin.
    if is_policy_mutation_path(path) && !is_read_method(method) {
        if role.can_manage_security_policy() {
            return Ok(());
        }
        return Err("forbidden: modifying security policies requires security_admin or admin role");
    }

    // 7. Read-only roles (auditor, viewer) cannot mutate any state.
    if role.is_read_only() {
        if is_read_method(method) {
            return Ok(());
        }
        return Err("forbidden: read-only role cannot perform mutating operations");
    }

    // 8. Approver is read-only outside of approval decisions.
    if role == Role::Approver {
        if is_read_method(method) {
            return Ok(());
        }
        return Err("forbidden: approver role may only read resources and decide pending approvals");
    }

    // 9. security_admin, security_operator, and operator can perform operational actions.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rbac_enforces_seven_roles_at_api_boundary() {
        // Admin can do everything.
        assert!(check_route_access(Role::Admin, &Method::POST, "/api/users").is_ok());
        assert!(check_route_access(Role::Admin, &Method::POST, "/api/security/emergency-stop").is_ok());

        // Security admin cannot manage user accounts, but can trigger emergency stop & approve.
        assert!(check_route_access(Role::SecurityAdmin, &Method::POST, "/api/users").is_err());
        assert!(check_route_access(Role::SecurityAdmin, &Method::GET, "/api/users").is_err());
        assert!(check_route_access(Role::SecurityAdmin, &Method::POST, "/api/security/emergency-stop").is_ok());
        assert!(check_route_access(Role::SecurityAdmin, &Method::POST, "/api/intercept/pending/5/decide").is_ok());
        assert!(check_route_access(Role::SecurityAdmin, &Method::POST, "/api/intercept/rules").is_ok());

        // Security operator cannot approve or mutate policy, but can run tasks & safety lab.
        assert!(check_route_access(Role::SecurityOperator, &Method::POST, "/api/intercept/pending/5/decide").is_err());
        assert!(check_route_access(Role::SecurityOperator, &Method::POST, "/api/intercept/rules").is_err());
        assert!(check_route_access(Role::SecurityOperator, &Method::POST, "/api/security/safety-lab/run").is_ok());
        assert!(check_route_access(Role::SecurityOperator, &Method::POST, "/api/tasks").is_ok());

        // Approver can decide pending approvals & read, but cannot create tasks or change rules.
        assert!(check_route_access(Role::Approver, &Method::POST, "/api/intercept/pending/5/decide").is_ok());
        assert!(check_route_access(Role::Approver, &Method::GET, "/api/tasks").is_ok());
        assert!(check_route_access(Role::Approver, &Method::POST, "/api/tasks").is_err());
        assert!(check_route_access(Role::Approver, &Method::POST, "/api/intercept/rules").is_err());

        // Operator can run tasks, cannot approve or manage users/policies or emergency stop.
        assert!(check_route_access(Role::Operator, &Method::POST, "/api/tasks").is_ok());
        assert!(check_route_access(Role::Operator, &Method::POST, "/api/intercept/pending/5/decide").is_err());
        assert!(check_route_access(Role::Operator, &Method::POST, "/api/security/emergency-stop").is_err());

        // Auditor is strictly read-only, allowed to export audit logs.
        assert!(check_route_access(Role::Auditor, &Method::GET, "/api/security/audit/export").is_ok());
        assert!(check_route_access(Role::Auditor, &Method::GET, "/api/tasks").is_ok());
        assert!(check_route_access(Role::Auditor, &Method::POST, "/api/tasks").is_err());
        assert!(check_route_access(Role::Auditor, &Method::DELETE, "/api/tasks/1").is_err());

        // Viewer is read-only and cannot export audit logs.
        assert!(check_route_access(Role::Viewer, &Method::GET, "/api/tasks").is_ok());
        assert!(check_route_access(Role::Viewer, &Method::GET, "/api/security/audit/export").is_err());
        assert!(check_route_access(Role::Viewer, &Method::POST, "/api/tasks").is_err());
    }
}
