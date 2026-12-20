use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sqlx::Row;

use crate::db::DB;
use crate::error::{DbError, Result};

pub const USER_ROLE_ADMIN: &str = "admin";
pub const USER_ROLE_SECURITY_ADMIN: &str = "security_admin";
pub const USER_ROLE_SECURITY_OPERATOR: &str = "security_operator";
pub const USER_ROLE_APPROVER: &str = "approver";
pub const USER_ROLE_OPERATOR: &str = "operator";
pub const USER_ROLE_AUDITOR: &str = "auditor";
pub const USER_ROLE_VIEWER: &str = "viewer";

pub const ALL_USER_ROLES: &[&str] = &[
    USER_ROLE_ADMIN,
    USER_ROLE_SECURITY_ADMIN,
    USER_ROLE_SECURITY_OPERATOR,
    USER_ROLE_APPROVER,
    USER_ROLE_OPERATOR,
    USER_ROLE_AUDITOR,
    USER_ROLE_VIEWER,
];

pub fn valid_user_role(role: &str) -> bool {
    ALL_USER_ROLES.contains(&role)
}

pub const USER_SOURCE_LOCAL: &str = "local";
pub const USER_SOURCE_OIDC: &str = "oidc";
pub const USER_SOURCE_SAML: &str = "saml";
pub const USER_SOURCE_LDAP: &str = "ldap";
pub const USER_SOURCE_SCIM: &str = "scim";

pub const USERNAME_MAX_CHARS: usize = 128;
pub const SESSION_USER_AGENT_MAX: usize = 512;
pub const SESSION_CLIENT_IP_MAX: usize = 64;

pub fn valid_username(username: &str) -> Result<()> {
    if username.is_empty() {
        return Err(DbError::InvalidArgument(
            "invalid user: username is required".into(),
        ));
    }
    if username.chars().count() > USERNAME_MAX_CHARS {
        return Err(DbError::InvalidArgument(format!(
            "invalid user: username is longer than {USERNAME_MAX_CHARS} characters"
        )));
    }
    if username.chars().any(|c| c.is_control()) {
        return Err(DbError::InvalidArgument(
            "invalid user: username contains a control character".into(),
        ));
    }
    Ok(())
}

pub fn cut_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct User {
    pub id: i64,
    pub username: String,
    pub display_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip)]
    pub password_hash: String,
    pub source: String,
    pub role: String,
    pub is_break_glass: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_login_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default)]
pub struct NewUser {
    pub username: String,
    pub display_name: String,
    pub email: Option<String>,
    pub password_hash: String,
    pub source: String,
    pub role: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserSession {
    pub id: String,
    pub user_id: i64,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<DateTime<Utc>>,
    pub user_agent: String,
    pub client_ip: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub user_disabled: bool,
}

impl UserSession {
    pub fn active(&self, now: DateTime<Utc>) -> bool {
        self.revoked_at.is_none() && !self.user_disabled && now < self.expires_at
    }
}

const USER_COLS: &str = "id, username, display_name, email, COALESCE(password_hash, ''), source, role, is_break_glass, disabled_at, created_at, updated_at, last_login_at";

fn scan_user(row: &sqlx::postgres::PgRow) -> Result<User> {
    Ok(User {
        id: row.try_get(0)?,
        username: row.try_get(1)?,
        display_name: row.try_get(2)?,
        email: row.try_get(3)?,
        password_hash: row.try_get(4)?,
        source: row.try_get(5)?,
        role: row.try_get(6)?,
        is_break_glass: row.try_get(7)?,
        disabled_at: row.try_get(8)?,
        created_at: row.try_get(9)?,
        updated_at: row.try_get(10)?,
        last_login_at: row.try_get(11)?,
    })
}

fn is_pg_constraint(err: &sqlx::Error, code: &str, constraint: &str) -> bool {
    err.as_database_error().is_some_and(|d| {
        d.code().as_deref() == Some(code) && d.constraint() == Some(constraint)
    })
}

impl DB {
    pub async fn create_user(&self, n: NewUser) -> Result<User> {
        let username = n.username.trim().to_string();
        valid_username(&username)?;
        let source = if n.source.is_empty() {
            USER_SOURCE_LOCAL.to_string()
        } else {
            n.source
        };
        let role = if n.role.trim().is_empty() {
            USER_ROLE_OPERATOR.to_string()
        } else {
            n.role.trim().to_ascii_lowercase()
        };
        if !valid_user_role(&role) {
            return Err(DbError::InvalidArgument(format!(
                "invalid user role: {role}"
            )));
        }
        if !n.password_hash.is_empty() && source != USER_SOURCE_LOCAL {
            return Err(DbError::InvalidArgument(
                "invalid user: only a local user can have a password".into(),
            ));
        }
        let sql = format!(
            "INSERT INTO users (username, display_name, email, password_hash, source, role)
             VALUES ($1, $2, $3, NULLIF($4, ''), $5, $6)
             RETURNING {USER_COLS}"
        );
        let res = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(&username)
            .bind(&n.display_name)
            .bind(&n.email)
            .bind(&n.password_hash)
            .bind(&source)
            .bind(&role)
            .fetch_one(&self.pool)
            .await;
        match res {
            Ok(row) => scan_user(&row),
            Err(e) if is_pg_constraint(&e, "23505", "uq_users_username_lower") => Err(
                DbError::Conflict("a user with this username already exists".into()),
            ),
            Err(e) => Err(DbError::Sqlx(e)),
        }
    }

    pub async fn get_user_by_id(&self, id: i64) -> Result<Option<User>> {
        let sql = format!("SELECT {USER_COLS} FROM users WHERE id=$1");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).bind(id).fetch_optional(&self.pool).await?;
        row.as_ref().map(scan_user).transpose()
    }

    pub async fn get_user_by_username(&self, username: &str) -> Result<Option<User>> {
        let sql = format!("SELECT {USER_COLS} FROM users WHERE lower(username)=lower($1)");
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(username.trim())
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(scan_user).transpose()
    }

    pub async fn set_user_password(&self, id: i64, hash: &str) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE users SET password_hash=NULLIF($2, ''), updated_at=now() WHERE id=$1",
        )
        .bind(id)
        .bind(hash)
        .execute(&self.pool)
        .await;
        match res {
            Ok(r) => Ok(r.rows_affected() > 0),
            Err(e) if is_pg_constraint(&e, "23514", "users_password_local_only") => Err(
                DbError::InvalidArgument("invalid user: only a local user can have a password".into()),
            ),
            Err(e) => Err(DbError::Sqlx(e)),
        }
    }

    pub async fn disable_user(&self, id: i64) -> Result<bool> {
        let mut tx = self.pool.begin().await?;
        let enabled_bg: Vec<i64> = sqlx::query_scalar(
            "SELECT id FROM users WHERE is_break_glass AND disabled_at IS NULL ORDER BY id FOR UPDATE",
        )
        .fetch_all(&mut *tx)
        .await?;
        if enabled_bg.len() == 1 && enabled_bg[0] == id {
            return Err(DbError::Conflict(
                "the last enabled break-glass user cannot be disabled".into(),
            ));
        }
        let res = sqlx::query(
            "UPDATE users SET disabled_at=COALESCE(disabled_at, now()), updated_at=now() WHERE id=$1",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        if res.rows_affected() == 0 {
            return Ok(false);
        }
        sqlx::query(
            "UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL",
        )
        .bind(id)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(true)
    }

    pub async fn link_identity(&self, user_id: i64, provider_id: &str, subject: &str) -> Result<()> {
        if provider_id.is_empty() || subject.is_empty() {
            return Err(DbError::InvalidArgument(
                "invalid user: provider and subject are required".into(),
            ));
        }
        let res = sqlx::query(
            "INSERT INTO user_identities (user_id, provider_id, subject) VALUES ($1, $2, $3)",
        )
        .bind(user_id)
        .bind(provider_id)
        .bind(subject)
        .execute(&self.pool)
        .await;
        match res {
            Ok(_) => Ok(()),
            Err(e) if is_pg_constraint(&e, "23505", "uq_user_identities_provider_subject") => {
                Err(DbError::Conflict(
                    "this identity is already linked to a user".into(),
                ))
            }
            Err(e) => Err(DbError::Sqlx(e)),
        }
    }

    pub async fn get_user_by_identity(
        &self,
        provider_id: &str,
        subject: &str,
    ) -> Result<Option<User>> {
        let sql = format!(
            "SELECT {USER_COLS} FROM users
             WHERE id = (SELECT user_id FROM user_identities WHERE provider_id=$1 AND subject=$2)"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(provider_id)
            .bind(subject)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(scan_user).transpose()
    }

    pub async fn create_session(
        &self,
        id: &str,
        user_id: i64,
        expires_at: DateTime<Utc>,
        user_agent: &str,
        client_ip: &str,
    ) -> Result<UserSession> {
        if id.is_empty() {
            return Err(DbError::InvalidArgument("session id is required".into()));
        }
        let ua = cut_utf8(user_agent, SESSION_USER_AGENT_MAX);
        let ip = cut_utf8(client_ip, SESSION_CLIENT_IP_MAX);
        let row = sqlx::query(
            "INSERT INTO user_sessions (id, user_id, expires_at, user_agent, client_ip)
             SELECT $1, id, $3, $4, $5 FROM users WHERE id=$2 AND disabled_at IS NULL
             RETURNING created_at, expires_at, last_seen_at",
        )
        .bind(id)
        .bind(user_id)
        .bind(expires_at)
        .bind(&ua)
        .bind(&ip)
        .fetch_optional(&self.pool)
        .await?;

        let Some(row) = row else {
            return Err(DbError::Conflict(
                "user is disabled or does not exist".into(),
            ));
        };
        Ok(UserSession {
            id: id.to_string(),
            user_id,
            created_at: row.try_get(0)?,
            expires_at: row.try_get(1)?,
            last_seen_at: row.try_get(2)?,
            revoked_at: None,
            user_agent: ua,
            client_ip: ip,
            user_disabled: false,
        })
    }

    pub async fn get_session(&self, id: &str) -> Result<Option<UserSession>> {
        let row = sqlx::query(
            "SELECT s.id, s.user_id, s.created_at, s.expires_at, s.last_seen_at, s.revoked_at,
                    s.user_agent, s.client_ip, u.disabled_at IS NOT NULL
             FROM user_sessions s JOIN users u ON u.id = s.user_id
             WHERE s.id=$1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await?;
        let Some(row) = row else {
            return Ok(None);
        };
        Ok(Some(UserSession {
            id: row.try_get(0)?,
            user_id: row.try_get(1)?,
            created_at: row.try_get(2)?,
            expires_at: row.try_get(3)?,
            last_seen_at: row.try_get(4)?,
            revoked_at: row.try_get(5)?,
            user_agent: row.try_get(6)?,
            client_ip: row.try_get(7)?,
            user_disabled: row.try_get(8)?,
        }))
    }

    pub async fn touch_session(&self, id: &str) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE user_sessions s SET last_seen_at=now()
             FROM users u
             WHERE s.id=$1 AND u.id=s.user_id AND u.disabled_at IS NULL
               AND s.revoked_at IS NULL AND s.expires_at > now()",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn revoke_session(&self, id: &str) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE user_sessions SET revoked_at=now() WHERE id=$1 AND revoked_at IS NULL",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn revoke_user_sessions(&self, user_id: i64) -> Result<u64> {
        let res = sqlx::query(
            "UPDATE user_sessions SET revoked_at=now() WHERE user_id=$1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn delete_expired_sessions(&self) -> Result<u64> {
        let res = sqlx::query("DELETE FROM user_sessions WHERE expires_at <= now()")
            .execute(&self.pool)
            .await?;
        Ok(res.rows_affected())
    }
    pub async fn list_users(&self) -> Result<Vec<User>> {
        let sql = format!("SELECT {USER_COLS} FROM users ORDER BY is_break_glass DESC, id ASC");
        let rows = sqlx::query(sqlx::AssertSqlSafe(sql.as_str())).fetch_all(&self.pool).await?;
        let mut out = Vec::with_capacity(rows.len());
        for r in &rows {
            out.push(scan_user(r)?);
        }
        Ok(out)
    }

    pub async fn update_user_role(&self, id: i64, role: &str) -> Result<Option<User>> {
        let role = role.trim().to_ascii_lowercase();
        if !valid_user_role(&role) {
            return Err(DbError::InvalidArgument(format!("invalid user role: {role}")));
        }
        let mut tx = self.pool.begin().await?;
        if role != USER_ROLE_ADMIN {
            let admins: Vec<i64> = sqlx::query_scalar(
                "SELECT id FROM users WHERE role = 'admin' AND disabled_at IS NULL ORDER BY id FOR UPDATE",
            )
            .fetch_all(&mut *tx)
            .await?;
            if admins.len() == 1 && admins[0] == id {
                return Err(DbError::Conflict(
                    "the last enabled admin cannot be demoted".into(),
                ));
            }
        }
        let sql = format!(
            "UPDATE users SET role = $2, updated_at = now() WHERE id = $1 RETURNING {USER_COLS}"
        );
        let row = sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
            .bind(id)
            .bind(&role)
            .fetch_optional(&mut *tx)
            .await?;
        tx.commit().await?;
        row.as_ref().map(scan_user).transpose()
    }

    pub async fn enable_user(&self, id: i64) -> Result<bool> {
        let res = sqlx::query(
            "UPDATE users SET disabled_at = NULL, updated_at = now() WHERE id = $1 AND disabled_at IS NOT NULL",
        )
        .bind(id)
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn revoke_all_sessions(&self) -> Result<u64> {
        let res = sqlx::query(
            "UPDATE user_sessions SET revoked_at = now() WHERE revoked_at IS NULL",
        )
        .execute(&self.pool)
        .await?;
        Ok(res.rows_affected())
    }

    pub async fn count_active_approvers(&self) -> Result<i64> {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM users
             WHERE disabled_at IS NULL
               AND role IN ('admin', 'security_admin', 'approver')",
        )
        .fetch_one(&self.pool)
        .await?;
        Ok(count)
    }

}
