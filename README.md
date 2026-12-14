# ianua

Latin for *"door"*. **ianua** is a single-binary, self-hosted Identity Provider (IdP) and OpenID Connect (OIDC) server built for homelabs and small teams: **static pure-Go binary (`CGO_ENABLED=0`) + embedded SQLite (`modernc.org/sqlite`) + embedded React SPA**, shipping as a minimal `FROM scratch` container image with zero external CDN dependencies.

> [中文文档 (README_zh.md)](README_zh.md) · [Changelog](CHANGELOG.md) · [Headless Theme SDK](docs/theme-sdk.md) · [App Integration Guides](docs/integrations.md) · [Roadmap](docs/roadmap.md)

---

## Highlights (`v0.2.0`)

- **Single Binary, Single SQLite**: Portal UI, Account Center, Admin Console, OIDC Provider, SQLite storage, and local asset serving compiled into one static executable.
- **Full Authentication Suite**:
  - Password login (Argon2id + anti-enumeration timing), Passkey (WebAuthn Conditional UI), Email Passwordless (6-digit code & single-use confirmation link), and **Upstream OAuth2 / OIDC Federated Login** (GitHub, Google, generic OIDC with PKCE, OIDC Discovery, and `id_token` claims fallback).
  - **Strict Account Takeover Protection**: Upstream OAuth2/OIDC logins **never silently auto-merge** by email — users explicitly bind external accounts in Account Settings (or register a new account when allowed/invited), and admins can inspect and unbind external connections from User Detail with full audit logging.
  - **2FA / MFA**: TOTP authenticator apps with QR setup + 10 one-time recovery codes, FIDO2 hardware security keys, and a 15-minute privileged re-authentication window.
- **Standard OIDC Provider (`zitadel/oidc/v3`)**:
  - `authorization_code` + PKCE (`S256`), rotating `refresh_token` with family replay revocation, `client_credentials`, Discovery, JWKS (`RS256`), Introspection, Revocation, UserInfo, and End Session.
  - **Groups & Per-App ACLs**: Emit standard `groups` claim and restrict individual OIDC applications to specific user groups.
  - **1-Click Self-Hosted Presets**: Quick templates in Admin Console for Gitea/Forgejo, Memos, Beszel, Grafana, and Outline.
- **Modern Bilingual SPA & Account Center**:
  - Built with React 19, Vite, Tailwind CSS v4, and Coss UI (English & Simplified Chinese, light/dark/system themes).
  - Self-service Account Center: profile & avatar upload (local disk or S3), verified email change, active device sessions, authorized OIDC apps, external account connections, and personal security activity log.
- **6 Built-in Portal Themes & Headless Theme SDK v2**:
  - Includes `default`, `material`, `aurora`, `split`, `mono`, and `mc` (pixel art with bundled OFL font), configurable globally or per OIDC application.
  - Build fully custom themes with `theme.json`, `window.IanuaAuth`, and built-in Web Components (`<ianua-captcha>`, `<ianua-passkey-button>`, `<ianua-oauth-buttons>`), importable via ZIP or mounted via `CUSTOM_TEMPLATES_DIR` with zero-downtime `SIGHUP` hot reload.
- **Runtime Config & Operations**:
  - Dynamic Integrations Center for Upstream OAuth2/OIDC, SMTP, S3, and GateCHA (ALTCHA PoW), with AEAD-encrypted secrets in SQLite and live connectivity tests.
  - Online JWKS signing key rotation (`Active` / `Verify Only`), SQLite `VACUUM INTO` hot backup download, 90-day security audit logs, and restricted registration invitations.

---

## Quick Start

### Docker Compose

```sh
./scripts/gen-env.sh          # Generates .env with a random 32-byte MASTER_SECRET (chmod 600)
vi .env                       # Set PUBLIC_BASE_URL (e.g. id.your-domain.tld)
docker compose up -d --build
```

If you have Go installed locally and want fast cross-compilation into the `FROM scratch` image:

```sh
./build.sh
docker compose up -d
```

Open your configured `PUBLIC_BASE_URL` and register the first account — **the first registered account automatically becomes the Site Owner** and can immediately access `/admin` without pre-configuring SMTP or environment allowlists.

### Local Email Testing (Mailpit)

```sh
docker compose --profile mailpit up -d --build
```

Configure Mailpit in `.env` (or dynamically in **Admin → Integrations → SMTP**):

```dotenv
SMTP_URI=smtp://test:test@mailpit:1025/?disable_starttls=true&skip_ssl_verify=true
SMTP_FROM=no-reply@example.com
```

### CLI Commands

```sh
./ianua                                       # Start HTTP server
./ianua -health                               # Built-in healthcheck probe for scratch containers
./ianua -version                              # Print build version
./ianua backup -out /path/to/backup.db        # Online SQLite VACUUM INTO snapshot
./ianua reset-owner -email admin@example.com  # Emergency site owner transfer
./ianua reset-password -email user@example.com # Emergency password reset & revoke all sessions
```

---

## Configuration

All environment variables are documented in [.env.example](.env.example). SMTP, S3, GateCHA, site policies, branding, and upstream OAuth2/OIDC providers can also be managed dynamically at runtime in `/admin`.

| Variable | Required | Default | Description |
|---|---|---|---|
| `PUBLIC_BASE_URL` | Yes | `https://id.example.com` | Public origin for browser access and default OIDC Issuer |
| `MASTER_SECRET` | Yes | — | 64-char hex (32 bytes) used to derive AEAD, session, and OIDC keys via HKDF-SHA256 |
| `OIDC_ISSUER` | | Same as `PUBLIC_BASE_URL` | Optional dedicated OIDC issuer origin |
| `UI_BASE_PATH` | | `/` | Optional subpath mount for UI & Admin (OIDC protocol endpoints stay at root per RFC 8414) |
| `LISTEN_ADDR` | | `:3000` | HTTP listen address |
| `SITE_NAME` | | `Mahoo ID` | Default display name (can be customized in Admin → Appearance) |
| `ADMIN_EMAILS` | | Empty | Comma-separated emergency admin allowlist |
| `TRUST_PROXY` | | `false` | Trust `X-Forwarded-For` / `X-Real-IP` / `X-Forwarded-Proto` from reverse proxy |
| `TRUSTED_PROXY_CIDRS` | | Empty | Comma-separated proxy CIDRs trusted when `TRUST_PROXY=true` |
| `DB_PATH` | | `/data/ianua.db` | SQLite database path |
| `CUSTOM_TEMPLATES_DIR` | | `/data/custom-templates` | External theme/template override directory |
| `ALLOW_THEME_UPLOAD` | | `false` | Enable ZIP theme import from Admin Console |
| `OUTBOUND_ALLOW_CIDRS` | | Empty | Comma-separated private CIDRs allowed for outbound requests (OIDC discovery, SMTP/S3/GateCHA) |
| `ARGON2_MAX_CONCURRENCY` | | `2` | Max concurrent Argon2id hashes to bound memory usage (~64 MiB each) |
| `SMTP_URI` / `SMTP_FROM` | | Empty | Initial SMTP/SMTPS settings (can be overridden in DB) |
| `S3_*` | | Empty | Initial S3-compatible object storage settings (falls back to local disk) |
| `GATECHA_*` | | Empty | Initial GateCHA / ALTCHA PoW human verification settings |

---

## Security Architecture

- **Password Hashing**: Argon2id with per-user salts and dummy verification on unknown emails to mitigate timing-based account enumeration.
- **Encryption at Rest**: All sensitive secrets stored in SQLite (TOTP secrets, SMTP/S3/GateCHA credentials, upstream OAuth2 client secrets, OIDC private signing keys) are encrypted with XChaCha20-Poly1305 using HKDF-derived keys from `MASTER_SECRET`.
- **Session & CSRF Protection**: HttpOnly, SameSite=Lax cookies (`__Host-` prefix under HTTPS), sliding + absolute session lifetimes, double-submit CSRF tokens, strict `Origin` / `Sec-Fetch-Site` validation, and per-route sliding-window rate limits.
- **SSRF Protection (`internal/safenet`)**: Custom `DialContext` validates resolved IPs before connecting, blocking loopback, link-local, and cloud metadata endpoints by default.
- **Federated Login Isolation**: Upstream OAuth2/OIDC providers enforce PKCE (`S256`) + HttpOnly state cookies and never silently link accounts by matching email addresses.

---

## Local Development

```sh
# Backend + live template reload
./scripts/dev.sh

# Frontend SPA (React + Vite)
cd web
pnpm install
pnpm dev
```

Build and test everything:

```sh
cd web && pnpm build && cd ..
go test ./...
```

## License

[MIT](LICENSE)
