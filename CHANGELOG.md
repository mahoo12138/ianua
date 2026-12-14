# Changelog

All notable changes to **ianua** are documented in this file.

## [v0.2.0] - 2026-12-15

### Added
- **Upstream OAuth2 / OIDC Federated Login**:
  - Built-in presets for GitHub, Google, and generic OIDC providers (with OIDC Discovery & PKCE `S256`).
  - Strict anti-account-takeover policy: never auto-merges local accounts by email; supports explicit bind/unbind in Account Center with anti-lockout protection and optional federated registration/invitation signup.
  - Automatic OIDC `id_token` claims fallback (with `nonce` verification) when `userinfo_url` is omitted or unreachable.
  - Admin Integrations Center management for OAuth2/OIDC providers, live discovery/connectivity test, and instant copyable callback URL preview in the configuration modal.
  - Admin User Detail view now lists bound external accounts (`external_identities`), displays the `"oauth"` credential badge, and supports privileged admin unbinding with `admin.user.oauth_unbind` audit logging.
  - Built-in `<ianua-oauth-buttons>` Web Component for Headless Theme SDK v2 themes.
- **Release & Open-Source Engineering**:
  - Added GitHub Actions CI (`ci.yml`) and multi-arch static binary + `ghcr.io` container image release workflow (`release.yml`).
  - Added `-version` CLI flag with build-time `-X main.version` injection in `release.yml`, `Dockerfile`, and `build.sh`.
  - Added bilingual READMEs (`README.md`, `README_zh.md`), `docs/theme-sdk.md`, and `docs/integrations.md`.
- **Frontend Build Optimization**:
  - Configured Vite `manualChunks` (`vendor-react`, `vendor-ui`) to eliminate oversized bundle warnings and added `/oauth` dev proxy.

### Fixed
- Allowed `esbuild` build scripts in `web/pnpm-workspace.yaml` to fix `pnpm install` in clean CI/Docker environments.

## [v0.1.0] - 2026-12-07

### Added
- Single static Go binary (`CGO_ENABLED=0`) + embedded SQLite (`modernc.org/sqlite`) + embedded React 19 SPA (`FROM scratch` container).
- Full authentication flows: Password (Argon2id), Passkey / WebAuthn, Email Passwordless (6-digit code & confirmation link), TOTP MFA + recovery codes, FIDO2 security keys, and 15-minute privileged re-authentication window.
- Standard OIDC Provider (`zitadel/oidc/v3`) with PKCE, rotating refresh tokens, user groups, per-app ACLs, and 1-click self-hosted presets (Gitea/Forgejo, Memos, Beszel, Grafana, Outline).
- Account Center & Admin Console with dynamic SMTP / S3 / GateCHA configuration, online JWKS key rotation, SQLite `VACUUM INTO` hot backups, audit logs, and 6 built-in themes + Headless Theme SDK v2.
- Security hardening: SSRF outbound CIDR filtering (`OUTBOUND_ALLOW_CIDRS`), strict `Origin` & HMAC CSRF protection, `__Host-` HTTPS cookies, bounded LRU rate limiter, SMTP STARTTLS enforcement, and backend-proxied GateCHA challenges.
