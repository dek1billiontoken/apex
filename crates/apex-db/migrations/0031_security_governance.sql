-- Security governance & hardening:
--   1. Time-boxed allow exceptions (expires_at on intercept_rules & task_intercept_rules)
--   2. Seven-role RBAC on users (admin, security_admin, security_operator, approver,
--      operator, auditor, viewer)
--   3. Two-person approval tracking on high-risk pending intercepts
--   4. Global emergency stop state + monotonic token_epoch for instant session revocation
--   5. Append-only SHA-256 hash-chained security audit timeline

ALTER TABLE intercept_rules
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

ALTER TABLE task_intercept_rules
    ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'operator'
    CONSTRAINT users_role_valid CHECK (
        role IN (
            'admin',
            'security_admin',
            'security_operator',
            'approver',
            'operator',
            'auditor',
            'viewer'
        )
    );

UPDATE users
   SET role = 'admin'
 WHERE is_break_glass = TRUE
   AND role <> 'admin';

CREATE TABLE IF NOT EXISTS two_person_approvals (
    intercept_pending_id BIGINT PRIMARY KEY REFERENCES intercept_pending(id) ON DELETE CASCADE,
    mode                 TEXT NOT NULL DEFAULT 'two_person'
                         CONSTRAINT two_person_approvals_mode_valid
                         CHECK (mode IN ('single', 'two_person')),
    first_approver       TEXT NOT NULL,
    first_approver_ip    TEXT NOT NULL DEFAULT '',
    first_approved_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    second_approver      TEXT,
    second_approver_ip   TEXT NOT NULL DEFAULT '',
    second_approved_at   TIMESTAMPTZ,
    CONSTRAINT two_person_approvals_distinct_approvers
        CHECK (second_approver IS NULL OR lower(first_approver) <> lower(second_approver))
);

CREATE TABLE IF NOT EXISTS emergency_stop_state (
    id           INTEGER PRIMARY KEY CONSTRAINT emergency_stop_singleton CHECK (id = 1),
    active       BOOLEAN NOT NULL DEFAULT FALSE,
    reason       TEXT NOT NULL DEFAULT '',
    activated_by TEXT NOT NULL DEFAULT '',
    activated_at TIMESTAMPTZ,
    token_epoch  BIGINT NOT NULL DEFAULT 0,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO emergency_stop_state (id, active, reason, activated_by, token_epoch)
VALUES (1, FALSE, '', '', 0)
ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS security_audit_events (
    seq          BIGSERIAL PRIMARY KEY,
    event_id     TEXT NOT NULL UNIQUE,
    trace_id     TEXT NOT NULL DEFAULT '',
    span_id      TEXT NOT NULL DEFAULT '',
    task_id      BIGINT,
    actor        TEXT NOT NULL DEFAULT 'system',
    event_type   TEXT NOT NULL,
    tool_name    TEXT NOT NULL DEFAULT '',
    action       TEXT NOT NULL DEFAULT '',
    risk_level   TEXT NOT NULL DEFAULT 'low',
    summary      TEXT NOT NULL DEFAULT '',
    payload_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash    TEXT NOT NULL,
    event_hash   TEXT NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_security_audit_events_task
    ON security_audit_events (task_id, seq DESC);
CREATE INDEX IF NOT EXISTS idx_security_audit_events_trace
    ON security_audit_events (trace_id, seq ASC);
CREATE INDEX IF NOT EXISTS idx_security_audit_events_type
    ON security_audit_events (event_type, seq DESC);
