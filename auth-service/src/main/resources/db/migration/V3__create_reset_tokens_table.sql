-- V3: Create reset_tokens table (password reset + email verification)

CREATE TABLE reset_tokens (
    id          UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  VARCHAR(255) NOT NULL,
    expires_at  TIMESTAMPTZ NOT NULL,
    used_at     TIMESTAMPTZ,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_reset_tokens_hash ON reset_tokens(token_hash);
CREATE INDEX idx_reset_tokens_user_id ON reset_tokens(user_id);

COMMENT ON TABLE reset_tokens IS 'Single-use tokens for password reset and email verification. TTL: 1 hour.';
COMMENT ON COLUMN reset_tokens.used_at IS 'Set when token is consumed; prevents replay attacks.';
