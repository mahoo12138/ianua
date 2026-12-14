import { serverUrl } from "./base";

export interface ApiErrorPayload {
  code: string;
  message: string;
  fields?: Record<string, string>;
}

export class ApiError extends Error {
  status: number;
  code: string;
  fields?: Record<string, string>;

  constructor(status: number, code: string, message: string, fields?: Record<string, string>) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.fields = fields;
  }
}

export interface UserDTO {
  id: string;
  email: string;
  name: string;
  picture: string;
  email_verified: boolean;
  role: "user" | "admin";
  is_admin: boolean;
  is_owner: boolean;
  has_password: boolean;
  has_passkey: boolean;
}

export interface SessionDTO {
  id: string;
  aal: string;
  privileged: boolean;
  privileged_until: string;
}

export interface BrandingDTO {
  site_name: string;
  logo_url: string;
  primary_color: string;
  footer_text: string;
  version?: string;
}

export interface BootstrapResponse {
  csrf_token: string;
  site_name: string;
  branding?: BrandingDTO;
  base_path: string;
  public_base_url: string;
  oidc_issuer: string;
  site_uninitialized: boolean;
  registration_enabled: boolean;
  email_verification_enabled: boolean;
  authenticated: boolean;
  user?: UserDTO;
  session?: SessionDTO;
}

export interface WebAuthnCredDTO {
  id: string;
  kind: "passkey" | "webauthn";
  name: string;
  created_at: string;
  last_used_at?: string;
  clone_warning: boolean;
  backup_state: boolean;
}

export interface TOTPInfoDTO {
  enabled: boolean;
  pending: boolean;
  recovery_codes_left: number;
  secret?: string;
  otpauth_url?: string;
  qr_data_uri?: string;
}

export interface MeResponse {
  user: UserDTO;
  session: SessionDTO;
  avatar_upload_enabled: boolean;
  pending_email: string;
  totp: TOTPInfoDTO;
  passkeys: WebAuthnCredDTO[];
  security_keys: WebAuthnCredDTO[];
}

export interface PortalAppDTO {
  client_id: string;
  client_name: string;
  client_uri: string;
  logo_uri: string;
  description: string;
}

export interface MeSessionDTO {
  id: string;
  aal: string;
  amr: string[];
  ip: string;
  user_agent: string;
  issued_at: string;
  last_seen_at: string;
  expires_at: string;
  absolute_expires_at: string;
  current: boolean;
}

export interface MeConsentDTO {
  client_id: string;
  client_name: string;
  client_uri: string;
  logo_uri: string;
  scopes: string[];
  granted_at: string;
  expires_at: string;
}

export interface GroupDTO {
  id: string;
  name: string;
  description: string;
  member_count: number;
  client_count: number;
  created_at: string;
  updated_at: string;
}

export interface InvitationDTO {
  id: string;
  note: string;
  email: string;
  max_uses: number;
  used_count: number;
  group_ids: string[];
  group_names: string[];
  expires_at?: string;
  expired: boolean;
  exhausted: boolean;
  created_by: string;
  created_at: string;
}

export interface AdminUserDTO {
  id: string;
  state: "active" | "inactive";
  role: "user" | "admin";
  email: string;
  name: string;
  picture: string;
  email_verified: boolean;
  credentials: string[];
  is_owner: boolean;
  is_admin: boolean;
  created_at: string;
  updated_at: string;
}

export interface AdminSessionDTO {
  id: string;
  issued_at: string;
  last_seen_at: string;
  expires_at: string;
  absolute_expires_at: string;
  aal: string;
  ip: string;
  user_agent: string;
}

export interface AdminClientDTO {
  client_id: string;
  client_name: string;
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
  grant_types: string[];
  response_types: string[];
  scope: string;
  token_endpoint_auth_method: "client_secret_basic" | "client_secret_post" | "none";
  skip_consent: boolean;
  theme: string;
  client_uri: string;
  logo_uri: string;
  description: string;
  show_in_portal: boolean;
  access_policy: "all" | "groups";
  allowed_group_ids: string[];
  created_at: string;
  updated_at: string;
}

export interface MailLogDTO {
  id: string;
  recipient: string;
  template_type: string;
  subject: string;
  status: "sent" | "failed";
  error_msg: string;
  created_at: string;
}

export interface ThemeInfoDTO {
  name: string;
  api_version?: number;
  mode?: string;
  label: string;
  desc: string;
  swatch: string[];
  flows?: string[];
  custom?: boolean;
  builtin?: boolean;
}

export interface PagedResponse<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface AdminDashboardResponse {
  owner: {
    id: string;
    email: string;
    claim_mode: string;
    claimed_at: string;
  };
  is_owner: boolean;
  counts: {
    users_total: number;
    users_active: number;
    clients_total: number;
    mail_total: number;
    mail_failed: number;
  };
  recent_users: AdminUserDTO[];
  recent_mail: MailLogDTO[];
}

export interface AdminUserDetailResponse {
  user: AdminUserDTO;
  avatar_upload_enabled: boolean;
  has_mfa: boolean;
  admin_via_env: boolean;
  groups: GroupDTO[];
  all_groups: GroupDTO[];
  sessions: AdminSessionDTO[];
  webauthn_credentials: WebAuthnCredDTO[];
  external_identities: ExternalIdentityDTO[];
  owner: {
    id: string;
    email: string;
  };
}

export interface AdminClientsListResponse extends PagedResponse<AdminClientDTO> {
  issuer: string;
  site_base: string;
  all_groups: GroupDTO[];
}

export interface AdminClientDetailResponse {
  client: AdminClientDTO;
  all_groups: GroupDTO[];
  issuer: string;
  site_base: string;
  endpoints: {
    discovery: string;
    jwks: string;
    authorization: string;
    token: string;
    userinfo: string;
    introspection: string;
    revocation: string;
    end_session: string;
  };
  themes: ThemeInfoDTO[];
}

export interface ClientInput {
  client_name: string;
  redirect_uris: string[];
  post_logout_redirect_uris: string[];
  grant_types: string[];
  scope: string;
  token_endpoint_auth_method: "client_secret_basic" | "client_secret_post" | "none";
  skip_consent: boolean;
  theme: string;
  client_uri: string;
  logo_uri?: string;
  description: string;
  show_in_portal: boolean;
  access_policy: "all" | "groups";
  allowed_group_ids: string[];
}

export interface AdminAppearanceResponse {
  default_theme: string;
  branding: BrandingDTO;
  themes: ThemeInfoDTO[];
  clients: AdminClientDTO[];
  theme_upload_enabled?: boolean;
}

export interface AdminSettingsResponse {
  registration_enabled: boolean;
  email_verification_enabled: boolean;
  email_login_enabled: boolean;
  session_idle_hours: number;
  session_max_hours: number;
  custom_templates_dir: string;
  custom_templates_active: boolean;
  templates_loaded_at: string;
}

export interface AuditLogDTO {
  id: string;
  actor_id: string;
  actor_email: string;
  target_id: string;
  target_type: string;
  action: string;
  status: string;
  ip: string;
  user_agent: string;
  detail_json: string;
  created_at: string;
}

export interface AdminConfigResponse {
  smtp: {
    source: "database" | "env" | "none";
    enabled: boolean;
    uri_masked: string;
    has_uri: boolean;
    from: string;
    has_env: boolean;
  };
  s3: {
    source: "database" | "env" | "none";
    enabled: boolean;
    endpoint: string;
    bucket: string;
    region: string;
    access_key: string;
    has_secret_key: boolean;
    public_url: string;
    has_env: boolean;
  };
  gatecha: {
    source: "database" | "env" | "none";
    enabled: boolean;
    public_url: string;
    internal_url: string;
    has_api_key: boolean;
    has_env: boolean;
  };
}

export interface OIDCKeyDTO {
  id: string;
  algorithm: string;
  status: "active" | "verify_only";
  created_at: string;
}

export interface ExternalIdentityDTO {
  id: string;
  provider_id: string;
  provider_slug: string;
  provider_name: string;
  provider_kind: "github" | "google" | "oidc";
  provider_icon: string;
  provider_subject: string;
  provider_email: string;
  account_name: string;
  account_avatar: string;
  created_at: string;
  last_used_at: string;
}

export interface AvailableOAuthProviderDTO {
  id: string;
  slug: string;
  name: string;
  kind: "github" | "google" | "oidc";
  icon: string;
  bind_url: string;
  linked: boolean;
}

export interface AdminOAuthProviderDTO {
  id: string;
  slug: string;
  name: string;
  kind: "github" | "google" | "oidc";
  client_id: string;
  has_client_secret: boolean;
  issuer_url: string;
  auth_url: string;
  token_url: string;
  userinfo_url: string;
  scopes: string;
  icon: string;
  enabled: boolean;
  allow_signup: boolean;
  display_order: number;
  callback_url: string;
  created_at: string;
  updated_at: string;
}

export interface OAuthProviderInput {
  slug: string;
  name: string;
  kind: "github" | "google" | "oidc";
  client_id: string;
  client_secret?: string;
  issuer_url?: string;
  auth_url?: string;
  token_url?: string;
  userinfo_url?: string;
  scopes?: string;
  icon?: string;
  enabled: boolean;
  allow_signup: boolean;
  display_order: number;
}

let csrfToken = "";

export function setCsrfToken(token: string) {
  csrfToken = token;
}

export function getCsrfToken(): string {
  return csrfToken;
}

async function request<T>(
  path: string,
  options: {
    method?: string;
    body?: unknown;
    formData?: FormData;
  } = {}
): Promise<T> {
  const method = options.method ?? "GET";
  const headers: Record<string, string> = {};
  if (method !== "GET" && method !== "HEAD" && csrfToken) {
    headers["X-CSRF-Token"] = csrfToken;
  }

  let bodyInit: BodyInit | undefined;
  if (options.formData) {
    bodyInit = options.formData;
  } else if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    bodyInit = JSON.stringify(options.body);
  }

  const res = await fetch(serverUrl("/api/v1" + path), {
    method,
    credentials: "same-origin",
    headers,
    body: bodyInit,
  });

  let data: unknown = null;
  const ct = res.headers.get("Content-Type") ?? "";
  if (ct.includes("application/json")) {
    try {
      data = await res.json();
    } catch {
      data = null;
    }
  }

  if (!res.ok) {
    const errObj = (data as { error?: ApiErrorPayload } | null)?.error;
    throw new ApiError(
      res.status,
      errObj?.code ?? "internal_error",
      errObj?.message ?? `HTTP ${res.status}`,
      errObj?.fields
    );
  }
  if (
    data &&
    typeof data === "object" &&
    "csrf_token" in data &&
    typeof (data as { csrf_token?: unknown }).csrf_token === "string" &&
    (data as { csrf_token: string }).csrf_token
  ) {
    setCsrfToken((data as { csrf_token: string }).csrf_token);
  }
  return data as T;
}

function buildQuery(params: Record<string, string | number | undefined>): string {
  const qs = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== "") {
      qs.set(k, String(v));
    }
  }
  const s = qs.toString();
  return s ? "?" + s : "";
}

export const api = {
  bootstrap: async () => {
    const data = await request<BootstrapResponse>("/bootstrap");
    if (data.csrf_token) setCsrfToken(data.csrf_token);
    return data;
  },

  // Account Center (/me)
  me: () => request<MeResponse>("/me"),
  meApps: () => request<{ items: PortalAppDTO[] }>("/me/apps"),
  meSessions: () => request<{ items: MeSessionDTO[] }>("/me/sessions"),
  meRevokeSession: (id: string) =>
    request<{ ok: boolean }>(`/me/sessions/${encodeURIComponent(id)}`, { method: "DELETE" }),
  meRevokeOtherSessions: () => request<{ ok: boolean }>("/me/sessions", { method: "DELETE" }),
  meConsents: () => request<{ items: MeConsentDTO[] }>("/me/consents"),
  meRevokeConsent: (clientId: string) =>
    request<{ ok: boolean }>(`/me/consents/${encodeURIComponent(clientId)}`, { method: "DELETE" }),
  meConnections: () =>
    request<{ connections: ExternalIdentityDTO[]; providers: AvailableOAuthProviderDTO[] }>(
      "/me/connections"
    ),
  meDeleteConnection: (id: string) =>
    request<{ ok: boolean }>(`/me/connections/${encodeURIComponent(id)}`, { method: "DELETE" }),
  meActivity: () => request<{ items: AuditLogDTO[] }>("/me/activity"),
  reauth: (password: string) =>
    request<{ privileged: boolean; privileged_until: string }>("/me/reauth", {
      method: "POST",
      body: { password },
    }),
  beginReauthWebAuthn: () =>
    request<{ challenge_id: string; publicKey: Record<string, unknown> }>(
      "/me/reauth/webauthn/begin",
      { method: "POST", body: {} }
    ),
  finishReauthWebAuthn: (payload: { challenge_id: string; credential: unknown }) =>
    request<{ privileged: boolean; privileged_until: string }>("/me/reauth/webauthn/finish", {
      method: "POST",
      body: payload,
    }),
  updateProfile: (email: string, name: string) =>
    request<{ user: UserDTO; email_changed: boolean; needs_verification: boolean }>("/me/profile", {
      method: "PATCH",
      body: { email, name },
    }),
  requestEmailChange: (email: string) =>
    request<{ ok: boolean; pending_email: string }>("/me/email-change/request", {
      method: "POST",
      body: { email },
    }),
  confirmEmailChange: (email: string, code: string) =>
    request<{ ok: boolean; user: UserDTO }>("/me/email-change/confirm", {
      method: "POST",
      body: { email, code },
    }),
  cancelEmailChange: () => request<{ ok: boolean }>("/me/email-change", { method: "DELETE" }),
  uploadAvatar: (file: File) => {
    const formData = new FormData();
    formData.append("file", file);
    return request<{ picture: string }>("/me/avatar", { method: "POST", formData });
  },
  deleteAvatar: () => request<{ picture: string }>("/me/avatar", { method: "DELETE" }),
  changePassword: (current_password: string, new_password: string) =>
    request<{ ok: boolean }>("/me/password", {
      method: "POST",
      body: { current_password, new_password },
    }),
  beginTOTP: () =>
    request<{ secret: string; otpauth_url: string; qr_data_uri: string }>("/me/totp/begin", {
      method: "POST",
      body: {},
    }),
  confirmTOTP: (code: string) =>
    request<{ recovery_codes: string[] }>("/me/totp/confirm", {
      method: "POST",
      body: { code },
    }),
  regenerateRecoveryCodes: () =>
    request<{ recovery_codes: string[] }>("/me/totp/recovery-codes", {
      method: "POST",
      body: {},
    }),
  disableTOTP: () => request<{ ok: boolean }>("/me/totp", { method: "DELETE" }),
  beginWebAuthn: (kind: "passkey" | "webauthn") =>
    request<{ challenge_id: string; publicKey: Record<string, unknown> }>("/me/webauthn/begin", {
      method: "POST",
      body: { kind },
    }),
  finishWebAuthn: (payload: {
    challenge_id: string;
    kind: "passkey" | "webauthn";
    name: string;
    credential: unknown;
  }) =>
    request<{ credential: WebAuthnCredDTO }>("/me/webauthn/finish", {
      method: "POST",
      body: payload,
    }),
  deleteWebAuthn: (id: string) =>
    request<{ ok: boolean }>(`/me/webauthn/${encodeURIComponent(id)}`, { method: "DELETE" }),

  // Admin
  adminDashboard: () => request<AdminDashboardResponse>("/admin/dashboard"),
  adminUsers: (q: string, page: number, page_size = 20) =>
    request<PagedResponse<AdminUserDTO>>("/admin/users" + buildQuery({ q, page, page_size })),
  adminCreateUser: (payload: { email: string; name: string; password: string }) =>
    request<{ user: AdminUserDTO }>("/admin/users", { method: "POST", body: payload }),
  adminUserDetail: (id: string) =>
    request<AdminUserDetailResponse>(`/admin/users/${encodeURIComponent(id)}`),
  adminUpdateUser: (id: string, payload: { email: string; name: string }) =>
    request<{ user: AdminUserDTO }>(`/admin/users/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: payload,
    }),
  adminUploadUserAvatar: (id: string, file: File) => {
    const formData = new FormData();
    formData.append("file", file);
    return request<{ picture: string }>(`/admin/users/${encodeURIComponent(id)}/avatar`, {
      method: "POST",
      formData,
    });
  },
  adminResetUserPassword: (id: string, password: string) =>
    request<{ ok: boolean }>(`/admin/users/${encodeURIComponent(id)}/password`, {
      method: "POST",
      body: { password },
    }),
  adminResetUserMFA: (id: string) =>
    request<{ ok: boolean }>(`/admin/users/${encodeURIComponent(id)}/mfa/reset`, {
      method: "POST",
      body: {},
    }),
  adminDeleteUserWebAuthn: (id: string, credID: string) =>
    request<{ ok: boolean }>(
      `/admin/users/${encodeURIComponent(id)}/webauthn/${encodeURIComponent(credID)}`,
      { method: "DELETE" }
    ),
  adminDeleteUserConnection: (id: string, connID: string) =>
    request<{ ok: boolean }>(
      `/admin/users/${encodeURIComponent(id)}/connections/${encodeURIComponent(connID)}`,
      { method: "DELETE" }
    ),
  adminSetUserState: (id: string, state: "active" | "inactive") =>
    request<{ state: "active" | "inactive" }>(`/admin/users/${encodeURIComponent(id)}/state`, {
      method: "PATCH",
      body: { state },
    }),
  adminDeleteUser: (id: string) =>
    request<{ ok: boolean }>(`/admin/users/${encodeURIComponent(id)}`, { method: "DELETE" }),
  adminRevokeAllSessions: (id: string) =>
    request<{ ok: boolean }>(`/admin/users/${encodeURIComponent(id)}/sessions`, {
      method: "DELETE",
    }),
  adminRevokeSession: (sessionId: string) =>
    request<{ ok: boolean }>(`/admin/sessions/${encodeURIComponent(sessionId)}`, {
      method: "DELETE",
    }),
  adminTransferOwner: (user_id: string) =>
    request<{ ok: boolean }>("/admin/owner", { method: "POST", body: { user_id } }),
  adminSetUserRole: (id: string, role: "user" | "admin") =>
    request<{ user: AdminUserDTO }>(`/admin/users/${encodeURIComponent(id)}/role`, {
      method: "PATCH",
      body: { role },
    }),
  adminSetUserGroups: (id: string, group_ids: string[]) =>
    request<{ groups: GroupDTO[] }>(`/admin/users/${encodeURIComponent(id)}/groups`, {
      method: "PUT",
      body: { group_ids },
    }),

  adminGroups: () => request<{ items: GroupDTO[] }>("/admin/groups"),
  adminCreateGroup: (payload: { name: string; description: string }) =>
    request<{ group: GroupDTO }>("/admin/groups", { method: "POST", body: payload }),
  adminUpdateGroup: (id: string, payload: { name: string; description: string }) =>
    request<{ group: GroupDTO }>(`/admin/groups/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: payload,
    }),
  adminDeleteGroup: (id: string) =>
    request<{ ok: boolean }>(`/admin/groups/${encodeURIComponent(id)}`, { method: "DELETE" }),

  adminInvitations: (page: number, page_size = 20) =>
    request<PagedResponse<InvitationDTO> & { all_groups: GroupDTO[] }>(
      "/admin/invitations" + buildQuery({ page, page_size })
    ),
  adminCreateInvitation: (payload: {
    note: string;
    email: string;
    max_uses: number;
    group_ids: string[];
    expires_in_hours: number;
  }) =>
    request<{ invitation: InvitationDTO; token: string; invite_url: string }>("/admin/invitations", {
      method: "POST",
      body: payload,
    }),
  adminDeleteInvitation: (id: string) =>
    request<{ ok: boolean }>(`/admin/invitations/${encodeURIComponent(id)}`, { method: "DELETE" }),

  adminClients: (q: string, page: number, page_size = 20) =>
    request<AdminClientsListResponse>("/admin/clients" + buildQuery({ q, page, page_size })),
  adminCreateClient: (input: ClientInput) =>
    request<{ client: AdminClientDTO; client_secret: string }>("/admin/clients", {
      method: "POST",
      body: input,
    }),
  adminClientDetail: (id: string) =>
    request<AdminClientDetailResponse>(`/admin/clients/${encodeURIComponent(id)}`),
  adminUpdateClient: (id: string, input: ClientInput) =>
    request<{ client: AdminClientDTO }>(`/admin/clients/${encodeURIComponent(id)}`, {
      method: "PATCH",
      body: input,
    }),
  adminUploadClientLogo: (id: string, file: File) => {
    const formData = new FormData();
    formData.append("file", file);
    return request<{ logo_uri: string }>(`/admin/clients/${encodeURIComponent(id)}/logo`, {
      method: "POST",
      formData,
    });
  },
  adminDeleteClientLogo: (id: string) =>
    request<{ logo_uri: string }>(`/admin/clients/${encodeURIComponent(id)}/logo`, {
      method: "DELETE",
    }),
  adminResetClientSecret: (id: string) =>
    request<{ client: AdminClientDTO; client_secret: string }>(
      `/admin/clients/${encodeURIComponent(id)}/secret/reset`,
      { method: "POST", body: {} }
    ),
  adminSetClientTheme: (id: string, theme: string) =>
    request<{ theme: string }>(`/admin/clients/${encodeURIComponent(id)}/theme`, {
      method: "PATCH",
      body: { theme },
    }),
  adminDeleteClient: (id: string) =>
    request<{ ok: boolean }>(`/admin/clients/${encodeURIComponent(id)}`, { method: "DELETE" }),

  adminAppearance: () => request<AdminAppearanceResponse>("/admin/appearance"),
  adminSetDefaultTheme: (theme: string) =>
    request<{ default_theme: string }>("/admin/appearance/default-theme", {
      method: "PATCH",
      body: { theme },
    }),
  adminUpdateBranding: (payload: {
    site_name: string;
    logo_url: string;
    primary_color: string;
    footer_text: string;
  }) =>
    request<{ branding: BrandingDTO }>("/admin/appearance/branding", {
      method: "PATCH",
      body: payload,
    }),
  adminUploadBrandingLogo: (file: File) => {
    const formData = new FormData();
    formData.append("file", file);
    return request<{ logo_url: string; branding: BrandingDTO }>(
      "/admin/appearance/branding/logo",
      {
        method: "POST",
        formData,
      }
    );
  },
  adminDeleteBrandingLogo: () =>
    request<{ branding: BrandingDTO }>("/admin/appearance/branding/logo", {
      method: "DELETE",
    }),
  adminImportTheme: (file: File, name?: string) => {
    const formData = new FormData();
    formData.append("file", file);
    if (name?.trim()) {
      formData.append("name", name.trim());
    }
    return request<{ theme: ThemeInfoDTO; themes: ThemeInfoDTO[] }>("/admin/themes/import", {
      method: "POST",
      formData,
    });
  },
  adminDeleteTheme: (name: string) =>
    request<{ ok: boolean; default_theme: string; themes: ThemeInfoDTO[] }>(
      `/admin/themes/${encodeURIComponent(name)}`,
      { method: "DELETE" }
    ),
  adminReloadTemplates: () =>
    request<{
      custom_templates_dir: string;
      custom_templates_active: boolean;
      templates_loaded_at: string;
    }>("/admin/templates/reload", { method: "POST", body: {} }),

  adminMailLogs: (q: string, status: string, page: number, page_size = 20) =>
    request<PagedResponse<MailLogDTO>>("/admin/mail" + buildQuery({ q, status, page, page_size })),
  adminAuditLogs: (
    q: string,
    action: string,
    status: string,
    page: number,
    page_size = 30
  ) =>
    request<PagedResponse<AuditLogDTO>>(
      "/admin/audit" + buildQuery({ q, action, status, page, page_size })
    ),
  adminConfig: () => request<AdminConfigResponse>("/admin/config"),
  adminUpdateSMTP: (payload: {
    reset_to_env?: boolean;
    smtp_uri?: string;
    smtp_from?: string;
  }) =>
    request<AdminConfigResponse>("/admin/config/smtp", {
      method: "PATCH",
      body: payload,
    }),
  adminTestSMTP: (recipient?: string) =>
    request<{ ok: boolean; recipient: string }>("/admin/config/smtp/test", {
      method: "POST",
      body: { recipient: recipient ?? "" },
    }),
  adminUpdateS3: (payload: {
    reset_to_env?: boolean;
    endpoint?: string;
    bucket?: string;
    region?: string;
    access_key?: string;
    secret_key?: string;
    public_url?: string;
  }) =>
    request<AdminConfigResponse>("/admin/config/s3", {
      method: "PATCH",
      body: payload,
    }),
  adminTestS3: () =>
    request<{ ok: boolean }>("/admin/config/s3/test", {
      method: "POST",
      body: {},
    }),
  adminUpdateGatecha: (payload: {
    reset_to_env?: boolean;
    api_key?: string;
    public_url?: string;
    internal_url?: string;
  }) =>
    request<AdminConfigResponse>("/admin/config/gatecha", {
      method: "PATCH",
      body: payload,
    }),
  adminTestGatecha: () =>
    request<{ ok: boolean }>("/admin/config/gatecha/test", {
      method: "POST",
      body: {},
    }),
  adminOAuthProviders: () =>
    request<{ items: AdminOAuthProviderDTO[] }>("/admin/oauth-providers"),
  adminCreateOAuthProvider: (payload: OAuthProviderInput) =>
    request<{ provider: AdminOAuthProviderDTO }>("/admin/oauth-providers", {
      method: "POST",
      body: payload,
    }),
  adminUpdateOAuthProvider: (id: string, payload: Partial<OAuthProviderInput>) =>
    request<{ provider: AdminOAuthProviderDTO }>(
      `/admin/oauth-providers/${encodeURIComponent(id)}`,
      {
        method: "PATCH",
        body: payload,
      }
    ),
  adminDeleteOAuthProvider: (id: string) =>
    request<{ ok: boolean }>(`/admin/oauth-providers/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  adminTestOAuthProvider: (id: string) =>
    request<{ ok: boolean; auth_url: string; token_url: string; userinfo_url: string }>(
      `/admin/oauth-providers/${encodeURIComponent(id)}/test`,
      {
        method: "POST",
        body: {},
      }
    ),
  adminOIDCKeys: () => request<{ items: OIDCKeyDTO[] }>("/admin/ops/keys"),
  adminRotateOIDCKey: () =>
    request<{ active_kid: string; items: OIDCKeyDTO[] }>("/admin/ops/keys/rotate", {
      method: "POST",
      body: {},
    }),
  adminDeleteOIDCKey: (id: string) =>
    request<{ items: OIDCKeyDTO[] }>(`/admin/ops/keys/${encodeURIComponent(id)}`, {
      method: "DELETE",
    }),
  adminDownloadBackup: async (): Promise<{ blob: Blob; filename: string }> => {
    const headers: Record<string, string> = {};
    if (csrfToken) headers["X-CSRF-Token"] = csrfToken;
    const res = await fetch(serverUrl("/api/v1/admin/ops/backup"), {
      method: "POST",
      credentials: "same-origin",
      headers,
    });
    if (!res.ok) {
      let data: unknown = null;
      try {
        data = await res.json();
      } catch {
        data = null;
      }
      const errObj = (data as { error?: ApiErrorPayload } | null)?.error;
      throw new ApiError(
        res.status,
        errObj?.code ?? "internal_error",
        errObj?.message ?? `HTTP ${res.status}`,
        errObj?.fields
      );
    }
    const cd = res.headers.get("Content-Disposition") ?? "";
    const match = /filename="([^"]+)"/.exec(cd);
    const filename = match?.[1] ?? "ianua-backup.db";
    return { blob: await res.blob(), filename };
  },
  adminSettings: () => request<AdminSettingsResponse>("/admin/settings"),
  adminUpdateSettings: (payload: {
    registration_enabled: boolean;
    email_verification_enabled: boolean;
    email_login_enabled: boolean;
    session_idle_hours: number;
    session_max_hours: number;
  }) =>
    request<{
      registration_enabled: boolean;
      email_verification_enabled: boolean;
      email_login_enabled: boolean;
      session_idle_hours: number;
      session_max_hours: number;
    }>("/admin/settings", {
      method: "PATCH",
      body: payload,
    }),
};
