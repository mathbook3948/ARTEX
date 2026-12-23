-- Tables that exist only in this fork, applied on every start after the
-- numbered migrations. Every statement must be idempotent.
--
-- They are not numbered migrations because upstream keeps adding its own:
-- once this fork had applied a number upstream also uses, merging upstream
-- would stop the server at startup.

-- OAuth grants for the /mcp endpoint. One row is one connected MCP client. A
-- grant works while it is not revoked or expired, its user is enabled, and
-- password_version equals the current auth.password_version, so a password
-- change, reset-password.sh and rotate-secrets all end it.
CREATE TABLE IF NOT EXISTS oauth_grants (
    id               TEXT PRIMARY KEY,
    user_id          BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id        TEXT NOT NULL,
    client_name      TEXT NOT NULL,
    resource         TEXT NOT NULL,
    password_version BIGINT NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at       TIMESTAMPTZ NOT NULL,
    revoked_at       TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_oauth_grants_user ON oauth_grants (user_id);

-- Codes and tokens are stored only as HMAC-SHA-256 under a key derived from
-- jwt.key. grant_id is set once a code has been exchanged; a second use revokes
-- that grant.
CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash        BYTEA PRIMARY KEY,
    user_id          BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id        TEXT NOT NULL,
    client_name      TEXT NOT NULL,
    redirect_uri     TEXT NOT NULL,
    code_challenge   TEXT NOT NULL,
    resource         TEXT NOT NULL,
    password_version BIGINT NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    grant_id         TEXT REFERENCES oauth_grants(id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_oauth_codes_expires ON oauth_codes (expires_at);

-- used_at is set when a refresh token has been rotated. The row stays until it
-- expires, so a later use of the old token is recognised as a replay.
CREATE TABLE IF NOT EXISTS oauth_tokens (
    token_hash BYTEA PRIMARY KEY,
    grant_id   TEXT NOT NULL REFERENCES oauth_grants(id) ON DELETE CASCADE,
    kind       TEXT NOT NULL CONSTRAINT oauth_tokens_kind_valid CHECK (kind IN ('access', 'refresh')),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_grant ON oauth_tokens (grant_id);
CREATE INDEX IF NOT EXISTS idx_oauth_tokens_expires ON oauth_tokens (expires_at);
