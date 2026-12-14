# Headless Theme Runtime SDK (v2)

ianua separates authentication business logic from presentation. Every portal page (`/login`, `/registration`, `/mfa`, `/recovery`, `/verification`, `/consent`, `/logout`) injects a structured JSON context and exposes the `window.IanuaAuth` JavaScript SDK plus built-in Web Components.

---

## 1. Theme Package Structure

Place custom themes under `$CUSTOM_TEMPLATES_DIR/themes/<theme-name>/` or import a `.zip` archive from **Admin → Appearance** (when `ALLOW_THEME_UPLOAD=true`):

```text
my-theme/
├── theme.json          # Theme manifest (required for v2)
├── theme.html          # Go html/template shell defining "head" and "foot" (shell mode)
├── flows/              # Optional custom HTML overrides per flow (headless mode)
│   ├── login.html
│   └── registration.html
└── assets/             # Served at /themes-assets/<theme-name>/<file>
    ├── theme.css
    └── theme.js
```

### `theme.json` Example

```json
{
  "api_version": 2,
  "mode": "shell",
  "label": "My Custom Theme",
  "desc": "Minimal branded login experience",
  "swatch": ["#111827", "#3b82f6", "#f8fafc"],
  "flows": ["login", "registration", "mfa", "recovery", "verification", "consent", "logout"]
}
```

- `mode`: `"shell"` (wraps ianua's built-in accessible forms with your `head`/`foot` layout and CSS) or `"headless"` (full custom markup per flow under `flows/<flow>.html`).
- `swatch`: 2–4 hex colors displayed in the Admin Appearance gallery.

---

## 2. Injected Context (`<script id="ianua-context">`)

Every auth page embeds a JSON script tag readable via `window.IanuaAuth.getContext()`:

```json
{
  "api_version": 2,
  "flow": "login",
  "locale": "zh-CN",
  "base_path": "",
  "csrf_token": "...",
  "theme": "default",
  "branding": {
    "site_name": "ianua",
    "logo_url": "",
    "primary_color": "",
    "footer_text": ""
  },
  "policy": {
    "registration_enabled": true,
    "email_verification_enabled": false,
    "email_login_enabled": true
  },
  "captcha": {
    "enabled": false,
    "challenge_url": ""
  },
  "passkey": {
    "enabled": true
  },
  "oauth_providers": [
    {
      "id": "...",
      "name": "GitHub",
      "kind": "github",
      "icon": "github",
      "url": "/oauth/start/github"
    }
  ],
  "params": {
    "auth_req": "",
    "return_to": "",
    "reauth": false
  },
  "state": {},
  "urls": {}
}
```

---

## 3. Built-in Web Components

Loaded automatically via `/static/portal/ianua-auth.js`:

| Element | Purpose | Attributes |
|---|---|---|
| `<ianua-captcha>` | Renders ALTCHA/GateCHA widget when enabled; hides automatically when disabled | `challenge` (optional override) |
| `<ianua-passkey-button>` | Renders Passkey sign-in button and starts browser Conditional UI mediation | `label`, `button-class`, `button-id`, `auth-req`, `return-to` |
| `<ianua-mfa-webauthn-button>` | Triggers FIDO2 hardware security key 2FA verification | `label`, `button-class`, `button-id` |
| `<ianua-oauth-buttons>` | Renders upstream OAuth2 / OIDC provider buttons from `ctx.oauth_providers` | None (auto-hides if empty) |

---

## 4. `window.IanuaAuth` API Reference

All API calls automatically attach `X-CSRF-Token`, send `credentials: 'same-origin'`, refresh the CSRF token if rotated, and throw normalized `Error` objects with `.code`, `.status`, and `.fields`.

### Context & Helpers
- `IanuaAuth.getContext()` — Returns parsed `ianua-context` object.
- `IanuaAuth.getLocale()` / `IanuaAuth.setLocale('zh-CN' | 'en-US')`
- `IanuaAuth.translateError(err)` — Localized user-facing error message.
- `IanuaAuth.url(path)` — Prepends `base_path` safely.
- `IanuaAuth.navigate(target)` — Navigates to returned `res.redirect`.

### Authentication Flows
- `IanuaAuth.login({ email, password, auth_req, return_to, reauth, altcha })`
- `IanuaAuth.requestEmailLogin({ email, auth_req, return_to, altcha })`
- `IanuaAuth.confirmEmailLogin({ email, code, token, auth_req, return_to })`
- `IanuaAuth.loginWithPasskey({ auth_req, return_to, conditional })`
- `IanuaAuth.abortConditionalPasskey()`
- `IanuaAuth.register({ email, name, password, auth_req, return_to, invite, altcha })`
- `IanuaAuth.verifyMFATOTP({ code })`
- `IanuaAuth.verifyMFARecovery({ recovery_code })`
- `IanuaAuth.verifyMFAWebAuthn()`
- `IanuaAuth.requestRecovery({ email, altcha })`
- `IanuaAuth.confirmRecovery({ email, code, password })`
- `IanuaAuth.resendVerification()` / `IanuaAuth.confirmVerification({ code, auth_req })`
- `IanuaAuth.submitConsent({ auth_req, decision: 'accept' | 'reject' })`
- `IanuaAuth.logout({ oidc_logout })`

---

## 5. CSP & Security Rules

ianua enforces a strict Content Security Policy on portal pages:
- **No inline event handlers** (`onclick="..."`) or `javascript:` URLs.
- Put custom scripts in `assets/theme.js` and load them via `<script src="{{.BasePath}}/themes-assets/{{.Theme}}/theme.js" defer></script>`.
- If an inline `<script>` is necessary inside `theme.html`, attach `nonce="{{.CSPNonce}}"`.
- Preview any theme safely without changing site defaults by appending `?theme=<name>` to `/login`.
