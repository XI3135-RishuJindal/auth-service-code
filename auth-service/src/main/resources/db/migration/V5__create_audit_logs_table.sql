-- V5: Create audit_logs table (SOC 2 compliance)

CREATE TABLE audit_logs (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID,
    action      VARCHAR(100) NOT NULL,
    ip_address  INET,
    metadata    JSONB,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_audit_logs_user_created ON audit_logs(user_id, created_at DESC);
CREATE INDEX idx_audit_logs_action ON audit_logs(action);
CREATE INDEX idx_audit_logs_created_at ON audit_logs(created_at DESC);

COMMENT ON TABLE audit_logs IS 'SOC 2 Type II audit trail for all authentication events. Never purged.';
COMMENT ON COLUMN audit_logs.action IS 'Action type: LOGIN_SUCCESS, LOGIN_FAILURE, PASSWORD_CHANGED, etc.';
COMMENT ON COLUMN audit_logs.metadata IS 'Structured JSON metadata (no PII beyond userId)';
