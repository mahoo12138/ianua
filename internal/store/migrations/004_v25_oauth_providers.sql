-- v2.5: Upstream OAuth2 / OIDC federated login providers, external identities, and short-lived PKCE/state records

CREATE TABLE IF NOT EXISTS oauth_providers (
  id                TEXT PRIMARY KEY,
  slug              TEXT NOT NULL UNIQUE,
  name              TEXT NOT NULL,
  kind              TEXT NOT NULL DEFAULT 'oidc',
  client_id         TEXT NOT NULL DEFAULT '',
  client_secret_enc BLOB,
  issuer_url        TEXT NOT NULL DEFAULT '',
  auth_url          TEXT NOT NULL DEFAULT '',
  token_url         TEXT NOT NULL DEFAULT '',
  userinfo_url      TEXT NOT NULL DEFAULT '',
  scopes            TEXT NOT NULL DEFAULT '',
  icon              TEXT NOT NULL DEFAULT '',
  enabled           INTEGER NOT NULL DEFAULT 0,
  allow_signup      INTEGER NOT NULL DEFAULT 1,
  display_order     INTEGER NOT NULL DEFAULT 0,
  created_at        TEXT NOT NULL,
  updated_at        TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_providers_enabled_order
  ON oauth_providers(enabled, display_order, name);

CREATE TABLE IF NOT EXISTS external_identities (
  id               TEXT PRIMARY KEY,
  user_id          TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  provider_id      TEXT NOT NULL REFERENCES oauth_providers(id) ON DELETE CASCADE,
  provider_subject TEXT NOT NULL,
  provider_email   TEXT NOT NULL DEFAULT '',
  provider_name    TEXT NOT NULL DEFAULT '',
  provider_avatar  TEXT NOT NULL DEFAULT '',
  created_at       TEXT NOT NULL,
  last_used_at     TEXT NOT NULL,
  UNIQUE(provider_id, provider_subject)
);

CREATE INDEX IF NOT EXISTS idx_external_identities_user
  ON external_identities(user_id);

CREATE TABLE IF NOT EXISTS oauth_states (
  state_hash    TEXT PRIMARY KEY,
  provider_id   TEXT NOT NULL REFERENCES oauth_providers(id) ON DELETE CASCADE,
  mode          TEXT NOT NULL,
  user_id       TEXT NOT NULL DEFAULT '',
  code_verifier TEXT NOT NULL,
  nonce         TEXT NOT NULL DEFAULT '',
  auth_req_id   TEXT NOT NULL DEFAULT '',
  return_to     TEXT NOT NULL DEFAULT '',
  invite_token  TEXT NOT NULL DEFAULT '',
  expires_at    TEXT NOT NULL,
  created_at    TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oauth_states_expires
  ON oauth_states(expires_at);
