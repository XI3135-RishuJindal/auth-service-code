-- V1: Create users table
-- Auth Service (SVC-001) — PostgreSQL 15+

CREATE EXTENSION IF NOT EXISTS "pgcrypto";

CREATE TYPE user_role AS ENUM ('CUSTOMER', 'ADMIN', 'SUPPORT', 'SERVICE');
CREATE TYPE user_status AS ENUM ('PENDING', 'ACTIVE', 'LOCKED', 'DELETED');

CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email           VARCHAR(255) UNIQUE NOT NULL,
    password_hash   VARCHAR(255),
    first_name      VARCHAR(100) NOT NULL,
    last_name       VARCHAR(100) NOT NULL,
    phone           VARCHAR(20),
    role            user_role NOT NULL DEFAULT 'CUSTOMER',
    status          user_status NOT NULL DEFAULT 'PENDING',
    email_verified  BOOLEAN NOT NULL DEFAULT FALSE,
    failed_login_count SMALLINT NOT NULL DEFAULT 0,
    lockout_until   TIMESTAMPTZ,
    deleted_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_status ON users(status);
CREATE INDEX idx_users_role ON users(role);

COMMENT ON TABLE users IS 'Core user identity and credentials table for Auth Service (SVC-001)';
COMMENT ON COLUMN users.email IS 'Unique email address (PII — encrypted at rest via RDS encryption)';
COMMENT ON COLUMN users.password_hash IS 'BCrypt hash (cost factor 12); NULL for social-only accounts';
COMMENT ON COLUMN users.failed_login_count IS 'Consecutive failed login counter; resets on success';
COMMENT ON COLUMN users.lockout_until IS 'Account locked until this timestamp (NULL = not locked)';
COMMENT ON COLUMN users.deleted_at IS 'Soft-delete timestamp; GDPR 30-day purge window applies';
