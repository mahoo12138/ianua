CREATE TABLE IF NOT EXISTS site_settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    id                TEXT PRIMARY KEY,
    email             TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name              TEXT NOT NULL DEFAULT '',
    picture           TEXT NOT NULL DEFAULT '',
    password_hash     TEXT NOT NULL DEFAULT '',
    state             TEXT NOT NULL DEFAULT 'active',
    email_verified_at TEXT,
    created_at        TEXT NOT NULL,
    updated_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id                 TEXT PRIMARY KEY,
    user_id            TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash         TEXT NOT NULL UNIQUE,
    aal                TEXT NOT NULL DEFAULT 'aal1',
    amr_json           TEXT NOT NULL DEFAULT '["pwd"]',
    authenticated_at   TEXT NOT NULL,
    reauthenticated_at TEXT NOT NULL,
    expires_at         TEXT NOT NULL,
    ip                 TEXT NOT NULL DEFAULT '',
    user_agent         TEXT NOT NULL DEFAULT '',
    created_at         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_exp  ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS one_time_codes (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    purpose    TEXT NOT NULL,
    email      TEXT NOT NULL COLLATE NOCASE,
    code_hash  TEXT NOT NULL,
    attempts   INTEGER NOT NULL DEFAULT 0,
    expires_at TEXT NOT NULL,
    used_at    TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_otc_lookup ON one_time_codes(purpose, email, created_at);

CREATE TABLE IF NOT EXISTS mfa_challenges (
    id          TEXT PRIMARY KEY,
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE,
    return_to   TEXT NOT NULL DEFAULT '',
    oidc_req_id TEXT NOT NULL DEFAULT '',
    attempts    INTEGER NOT NULL DEFAULT 0,
    expires_at  TEXT NOT NULL,
    created_at  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mfa_exp ON mfa_challenges(expires_at);

CREATE TABLE IF NOT EXISTS user_totp (
    user_id        TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    secret_enc     BLOB NOT NULL,
    verified       INTEGER NOT NULL DEFAULT 0,
    last_used_step INTEGER NOT NULL DEFAULT 0,
    created_at     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_recovery_codes (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash  TEXT NOT NULL,
    used_at    TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rc_user ON user_recovery_codes(user_id);

CREATE TABLE IF NOT EXISTS webauthn_credentials (
    id              TEXT PRIMARY KEY,
    user_id         TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    kind            TEXT NOT NULL,
    name            TEXT NOT NULL DEFAULT '',
    credential_id   BLOB NOT NULL UNIQUE,
    public_key      BLOB NOT NULL,
    attestation     TEXT NOT NULL DEFAULT '',
    aaguid          BLOB,
    sign_count      INTEGER NOT NULL DEFAULT 0,
    clone_warning   INTEGER NOT NULL DEFAULT 0,
    backup_eligible INTEGER NOT NULL DEFAULT 0,
    backup_state    INTEGER NOT NULL DEFAULT 0,
    transports_json TEXT NOT NULL DEFAULT '[]',
    created_at      TEXT NOT NULL,
    last_used_at    TEXT
);
CREATE INDEX IF NOT EXISTS idx_wa_user ON webauthn_credentials(user_id);

CREATE TABLE IF NOT EXISTS webauthn_challenges (
    id           TEXT PRIMARY KEY,
    purpose      TEXT NOT NULL,
    user_id      TEXT NOT NULL DEFAULT '',
    session_json TEXT NOT NULL,
    expires_at   TEXT NOT NULL,
    created_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wc_exp ON webauthn_challenges(expires_at);

CREATE TABLE IF NOT EXISTS oidc_clients (
    client_id                  TEXT PRIMARY KEY,
    client_name                TEXT NOT NULL,
    client_secret_hash         TEXT NOT NULL DEFAULT '',
    redirect_uris_json         TEXT NOT NULL DEFAULT '[]',
    post_logout_uris_json      TEXT NOT NULL DEFAULT '[]',
    grant_types_json           TEXT NOT NULL DEFAULT '["authorization_code"]',
    response_types_json        TEXT NOT NULL DEFAULT '["code"]',
    scope                      TEXT NOT NULL DEFAULT 'openid profile email',
    token_endpoint_auth_method TEXT NOT NULL DEFAULT 'client_secret_basic',
    skip_consent               INTEGER NOT NULL DEFAULT 0,
    theme                      TEXT NOT NULL DEFAULT '',
    client_uri                 TEXT NOT NULL DEFAULT '',
    logo_uri                   TEXT NOT NULL DEFAULT '',
    created_at                 TEXT NOT NULL,
    updated_at                 TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oidc_keys (
    id              TEXT PRIMARY KEY,
    algorithm       TEXT NOT NULL,
    private_pem_enc BLOB NOT NULL,
    public_jwk_json TEXT NOT NULL,
    status          TEXT NOT NULL,
    created_at      TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS oidc_auth_requests (
    id             TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL REFERENCES oidc_clients(client_id) ON DELETE CASCADE,
    redirect_uri   TEXT NOT NULL,
    state          TEXT NOT NULL DEFAULT '',
    nonce          TEXT NOT NULL DEFAULT '',
    response_type  TEXT NOT NULL,
    response_mode  TEXT NOT NULL DEFAULT '',
    scopes_json    TEXT NOT NULL DEFAULT '[]',
    audience_json  TEXT NOT NULL DEFAULT '[]',
    code_challenge TEXT NOT NULL DEFAULT '',
    code_method    TEXT NOT NULL DEFAULT '',
    prompt_json    TEXT NOT NULL DEFAULT '[]',
    max_age        INTEGER,
    user_id        TEXT NOT NULL DEFAULT '',
    session_id     TEXT NOT NULL DEFAULT '',
    auth_time      TEXT,
    amr_json       TEXT NOT NULL DEFAULT '[]',
    acr            TEXT NOT NULL DEFAULT '',
    done           INTEGER NOT NULL DEFAULT 0,
    consent_done   INTEGER NOT NULL DEFAULT 0,
    code_hash      TEXT UNIQUE,
    code_used      INTEGER NOT NULL DEFAULT 0,
    expires_at     TEXT NOT NULL,
    created_at     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oar_exp ON oidc_auth_requests(expires_at);

CREATE TABLE IF NOT EXISTS oidc_consents (
    user_id     TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    client_id   TEXT NOT NULL REFERENCES oidc_clients(client_id) ON DELETE CASCADE,
    scopes_json TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    PRIMARY KEY (user_id, client_id)
);

CREATE TABLE IF NOT EXISTS oidc_tokens (
    id            TEXT PRIMARY KEY,
    token_hash    TEXT NOT NULL UNIQUE,
    kind          TEXT NOT NULL,
    family_id     TEXT NOT NULL DEFAULT '',
    client_id     TEXT NOT NULL REFERENCES oidc_clients(client_id) ON DELETE CASCADE,
    user_id       TEXT NOT NULL DEFAULT '',
    scopes_json   TEXT NOT NULL DEFAULT '[]',
    audience_json TEXT NOT NULL DEFAULT '[]',
    amr_json      TEXT NOT NULL DEFAULT '[]',
    auth_time     TEXT,
    revoked       INTEGER NOT NULL DEFAULT 0,
    expires_at    TEXT NOT NULL,
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oidc_tokens_user   ON oidc_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_oidc_tokens_family ON oidc_tokens(family_id);
CREATE INDEX IF NOT EXISTS idx_oidc_tokens_exp    ON oidc_tokens(expires_at);

CREATE TABLE IF NOT EXISTS mail_logs (
    id            TEXT PRIMARY KEY,
    recipient     TEXT NOT NULL,
    template_type TEXT NOT NULL,
    subject       TEXT NOT NULL,
    status        TEXT NOT NULL,
    error_msg     TEXT NOT NULL DEFAULT '',
    created_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mail_logs_time ON mail_logs(created_at DESC);
