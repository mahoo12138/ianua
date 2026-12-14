# Self-Hosted Application OIDC Integration Guides

In ianua **Admin Console → Applications → Add application**, you can click any of the built-in quick presets (**Gitea / Forgejo**, **Memos**, **Beszel**, **Grafana**, **Outline**) to pre-fill recommended scopes, auth methods, and callback path templates.

Replace `<IANUA_ORIGIN>` with your ianua `OIDC_ISSUER` (e.g. `id.example.com`) and `<APP_ORIGIN>` with your application's public URL.

### Standard OIDC Endpoints

| Endpoint | Path |
|---|---|
| Discovery | `/.well-known/openid-configuration` |
| JWKS | `/.well-known/jwks.json` |
| Authorization | `/oauth2/auth` |
| Token | `/oauth2/token` |
| UserInfo | `/userinfo` |
| End Session | `/oauth2/sessions/logout` |

### Standard Claims Emitted

- `sub`: Stable immutable user UUID
- `email` / `email_verified`: User email and verification boolean
- `name` / `nickname`: Display name
- `preferred_username`: User email
- `picture`: Avatar URL (when configured)
- `groups`: Array of group names (included when `groups` scope is requested)

---

## 1. Gitea / Forgejo

1. In ianua Admin Console, click **Add application → Gitea / Forgejo** preset:
   - **Redirect URI**: `<GITEA_ORIGIN>/user/oauth2/ianua/callback`
   - **Scopes**: `openid profile email groups`
   - **Auth Method**: `client_secret_basic`
2. In Gitea **Site Administration → Authentication Sources → Add Authentication Source**:
   - **Authentication Type**: `OAuth2`
   - **Authentication Name**: `ianua` (must match the callback URL segment)
   - **OAuth2 Provider**: `OpenID Connect`
   - **Client ID / Client Secret**: Paste from ianua
   - **OpenID Connect Auto Discovery URL**: `<IANUA_ORIGIN>/.well-known/openid-configuration`
   - **Additional Scopes**: `groups` (optional, for team/group mapping)
   - **Group Claim Name**: `groups`

---

## 2. Memos

1. In ianua Admin Console, click **Add application → Memos** preset:
   - **Redirect URI**: `<MEMOS_ORIGIN>/auth/callback`
   - **Scopes**: `openid profile email`
   - **Auth Method**: `client_secret_post`
2. In Memos **Settings → SSO → Create OAuth2**:
   - **Name**: `ianua`
   - **Client ID / Client Secret**: Paste from ianua
   - **Authorization Endpoint**: `<IANUA_ORIGIN>/oauth2/auth`
   - **Token Endpoint**: `<IANUA_ORIGIN>/oauth2/token`
   - **User Endpoint**: `<IANUA_ORIGIN>/userinfo`
   - **Scopes**: `openid profile email`
   - **Identifier**: `sub`
   - **Display Name**: `name`
   - **Email**: `email`

---

## 3. Beszel

1. In ianua Admin Console, click **Add application → Beszel** preset:
   - **Redirect URI**: `<BESZEL_ORIGIN>/api/oauth2-redirect`
   - **Scopes**: `openid profile email`
   - **Auth Method**: `client_secret_basic`
2. In Beszel PocketBase Admin (`/_/` → **Collections → users → Options → OAuth2**):
   - Add an **OIDC** provider
   - **Client ID / Client Secret**: Paste from ianua
   - **Auth URL**: `<IANUA_ORIGIN>/oauth2/auth`
   - **Token URL**: `<IANUA_ORIGIN>/oauth2/token`
   - **User info URL**: `<IANUA_ORIGIN>/userinfo`

---

## 4. Grafana

1. In ianua Admin Console, click **Add application → Grafana** preset:
   - **Redirect URI**: `<GRAFANA_ORIGIN>/login/generic_oauth`
   - **Scopes**: `openid profile email groups`
   - **Auth Method**: `client_secret_basic`
2. In `grafana.ini` (or `GF_AUTH_GENERIC_OAUTH_*` environment variables):

```ini
[auth.generic_oauth]
enabled = true
name = ianua
allow_sign_up = true
client_id = <CLIENT_ID>
client_secret = <CLIENT_SECRET>
scopes = openid profile email groups
auth_url = <IANUA_ORIGIN>/oauth2/auth
token_url = <IANUA_ORIGIN>/oauth2/token
api_url = <IANUA_ORIGIN>/userinfo
email_attribute_path = email
name_attribute_path = name
login_attribute_path = preferred_username
groups_attribute_path = groups
role_attribute_path = contains(groups[*], 'admin') && 'Admin' || 'Viewer'
```

---

## 5. Outline

1. In ianua Admin Console, click **Add application → Outline** preset:
   - **Redirect URI**: `<OUTLINE_ORIGIN>/auth/oidc.callback`
   - **Scopes**: `openid profile email`
   - **Auth Method**: `client_secret_post`
2. Configure Outline environment variables:

```dotenv
OIDC_CLIENT_ID=<CLIENT_ID>
OIDC_CLIENT_SECRET=<CLIENT_SECRET>
OIDC_AUTH_URI=<IANUA_ORIGIN>/oauth2/auth
OIDC_TOKEN_URI=<IANUA_ORIGIN>/oauth2/token
OIDC_USERINFO_URI=<IANUA_ORIGIN>/userinfo
OIDC_USERNAME_CLAIM=preferred_username
OIDC_DISPLAY_NAME=ianua
OIDC_SCOPES=openid profile email
```
