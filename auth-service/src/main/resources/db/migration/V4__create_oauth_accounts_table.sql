-- V4: Create oauth_accounts table (social login provider links)

CREATE TABLE oauth_accounts (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id          UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    provider         VARCHAR(50) NOT NULL,
    provider_user_id VARCHAR(255) NOT NULL,
    access_token     TEXT,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (provider, provider_user_id)
);

CREATE INDEX idx_oauth_accounts_user_id ON oauth_accounts(user_id);
CREATE INDEX idx_oauth_accounts_provider ON oauth_accounts(provider, provider_user_id);

COMMENT ON TABLE oauth_accounts IS 'Links users to external OAuth2 providers (Google, Facebook, etc.)';
COMMENT ON COLUMN oauth_accounts.access_token IS 'Provider access token (encrypted at rest via RDS encryption)';
