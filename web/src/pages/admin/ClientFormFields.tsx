import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectItem,
  SelectPopup,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import type { ClientInput, GroupDTO, ThemeInfoDTO } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

export interface ClientFormDraft {
  client_name: string;
  redirect_uris_text: string;
  post_logout_uris_text: string;
  scope: string;
  grant_refresh_token: boolean;
  grant_client_credentials: boolean;
  token_endpoint_auth_method: "client_secret_basic" | "client_secret_post" | "none";
  skip_consent: boolean;
  theme: string;
  client_uri: string;
  description: string;
  show_in_portal: boolean;
  access_policy: "all" | "groups";
  allowed_group_ids: string[];
}

export function draftToClientInput(d: ClientFormDraft): ClientInput {
  const split = (txt: string) =>
    txt
      .split(/[\n,\s]+/)
      .map((s) => s.trim())
      .filter(Boolean);

  const grant_types = ["authorization_code"];
  if (d.grant_refresh_token) grant_types.push("refresh_token");
  if (d.grant_client_credentials) grant_types.push("client_credentials");

  return {
    client_name: d.client_name.trim(),
    redirect_uris: split(d.redirect_uris_text),
    post_logout_redirect_uris: split(d.post_logout_uris_text),
    grant_types,
    scope: d.scope.trim() || "openid profile email",
    token_endpoint_auth_method: d.token_endpoint_auth_method,
    skip_consent: d.skip_consent,
    theme: d.theme === "__default__" ? "" : d.theme,
    client_uri: d.client_uri.trim(),
    description: d.description.trim(),
    show_in_portal: d.show_in_portal,
    access_policy: d.access_policy,
    allowed_group_ids: d.allowed_group_ids,
  };
}

interface ClientFormFieldsProps {
  draft: ClientFormDraft;
  themes: ThemeInfoDTO[];
  groups?: GroupDTO[];
  onChange: (next: ClientFormDraft) => void;
}

export function ClientFormFields({
  draft,
  themes,
  groups = [],
  onChange,
}: ClientFormFieldsProps) {
  const { t } = useI18n();
  const themeValue = draft.theme || "__default__";

  const authMethodLabel =
    draft.token_endpoint_auth_method === "client_secret_post"
      ? "client_secret_post"
      : draft.token_endpoint_auth_method === "none"
        ? "none (PKCE)"
        : "client_secret_basic";

  const selectedThemeLabel =
    themeValue === "__default__"
      ? t("admin.fieldThemeDefault")
      : themes.find((th) => th.name === themeValue)?.label ?? themeValue;

  const accessPolicyLabel =
    draft.access_policy === "groups"
      ? t("admin.fieldAccessPolicyGroups")
      : t("admin.fieldAccessPolicyAll");

  const toggleGroup = (gid: string, checked: boolean) => {
    const next = checked
      ? draft.allowed_group_ids.includes(gid)
        ? draft.allowed_group_ids
        : [...draft.allowed_group_ids, gid]
      : draft.allowed_group_ids.filter((x) => x !== gid);
    onChange({ ...draft, allowed_group_ids: next });
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-col gap-2">
        <Label htmlFor="cf-name">{t("admin.fieldClientName")}</Label>
        <Input
          id="cf-name"
          onChange={(e) => onChange({ ...draft, client_name: e.target.value })}
          placeholder={t("admin.fieldClientNamePlaceholder")}
          required
          value={draft.client_name}
        />
      </div>

      <div className="flex flex-col gap-2">
        <Label htmlFor="cf-client-uri">{t("admin.fieldClientUri")}</Label>
        <Input
          id="cf-client-uri"
          onChange={(e) => onChange({ ...draft, client_uri: e.target.value })}
          placeholder={t("admin.fieldClientUriPlaceholder")}
          type="url"
          value={draft.client_uri}
        />
      </div>

      <div className="flex flex-col gap-2">
        <Label htmlFor="cf-desc">{t("admin.fieldDescription")}</Label>
        <Input
          id="cf-desc"
          maxLength={200}
          onChange={(e) => onChange({ ...draft, description: e.target.value })}
          value={draft.description}
        />
      </div>

      <div className="flex flex-col gap-2">
        <Label htmlFor="cf-redirects">{t("admin.fieldRedirectUris")}</Label>
        <Textarea
          id="cf-redirects"
          onChange={(e) => onChange({ ...draft, redirect_uris_text: e.target.value })}
          placeholder="https://beszel.example.com/api/oidc/callback"
          required
          rows={3}
          value={draft.redirect_uris_text}
        />
        <p className="text-xs text-muted-foreground">{t("admin.fieldRedirectUrisHelper")}</p>
      </div>

      <div className="flex flex-col gap-2">
        <Label htmlFor="cf-post-logout">{t("admin.fieldPostLogoutUris")}</Label>
        <Textarea
          id="cf-post-logout"
          onChange={(e) => onChange({ ...draft, post_logout_uris_text: e.target.value })}
          placeholder="https://beszel.example.com/"
          rows={2}
          value={draft.post_logout_uris_text}
        />
      </div>

      <div className="flex flex-col gap-2">
        <Label htmlFor="cf-scope">{t("admin.fieldScope")}</Label>
        <Input
          id="cf-scope"
          onChange={(e) => onChange({ ...draft, scope: e.target.value })}
          placeholder="openid profile email groups"
          value={draft.scope}
        />
      </div>

      <div className="space-y-2">
        <Label>{t("admin.fieldGrantTypes")}</Label>
        <div className="flex flex-wrap gap-4 pt-1 text-sm">
          <label className="flex items-center gap-2 text-muted-foreground">
            <Checkbox checked disabled />
            <span>authorization_code</span>
          </label>
          <label className="flex items-center gap-2 cursor-pointer">
            <Checkbox
              checked={draft.grant_refresh_token}
              onCheckedChange={(v) => onChange({ ...draft, grant_refresh_token: Boolean(v) })}
            />
            <span>refresh_token</span>
          </label>
          <label className="flex items-center gap-2 cursor-pointer">
            <Checkbox
              checked={draft.grant_client_credentials}
              onCheckedChange={(v) =>
                onChange({ ...draft, grant_client_credentials: Boolean(v) })
              }
            />
            <span>client_credentials</span>
          </label>
        </div>
      </div>

      <div className="flex flex-col gap-2">
        <Label>{t("admin.fieldAuthMethod")}</Label>
        <Select
          onValueChange={(v) => {
            if (v === "client_secret_basic" || v === "client_secret_post" || v === "none") {
              onChange({ ...draft, token_endpoint_auth_method: v });
            }
          }}
          value={draft.token_endpoint_auth_method}
        >
          <SelectTrigger>
            <SelectValue>{authMethodLabel}</SelectValue>
          </SelectTrigger>
          <SelectPopup>
            <SelectItem value="client_secret_basic">client_secret_basic</SelectItem>
            <SelectItem value="client_secret_post">client_secret_post</SelectItem>
            <SelectItem value="none">none (PKCE)</SelectItem>
          </SelectPopup>
        </Select>
      </div>

      <div className="flex flex-col gap-2">
        <Label>{t("admin.fieldTheme")}</Label>
        <Select
          onValueChange={(v) =>
            onChange({ ...draft, theme: !v || v === "__default__" ? "" : v })
          }
          value={themeValue}
        >
          <SelectTrigger>
            <SelectValue>{selectedThemeLabel}</SelectValue>
          </SelectTrigger>
          <SelectPopup>
            <SelectItem value="__default__">{t("admin.fieldThemeDefault")}</SelectItem>
            {themes.map((th) => (
              <SelectItem key={th.name} value={th.name}>
                {th.label}
              </SelectItem>
            ))}
          </SelectPopup>
        </Select>
      </div>

      <div className="flex flex-col gap-2">
        <Label>{t("admin.fieldAccessPolicy")}</Label>
        <Select
          onValueChange={(v) => {
            if (v === "all" || v === "groups") {
              onChange({ ...draft, access_policy: v });
            }
          }}
          value={draft.access_policy}
        >
          <SelectTrigger>
            <SelectValue>{accessPolicyLabel}</SelectValue>
          </SelectTrigger>
          <SelectPopup>
            <SelectItem value="all">{t("admin.fieldAccessPolicyAll")}</SelectItem>
            <SelectItem value="groups">{t("admin.fieldAccessPolicyGroups")}</SelectItem>
          </SelectPopup>
        </Select>
      </div>

      {draft.access_policy === "groups" && (
        <div className="space-y-2">
          <Label>{t("admin.fieldAllowedGroups")}</Label>
          {groups.length > 0 ? (
            <div className="flex flex-wrap gap-3 rounded-lg border p-3 text-sm">
              {groups.map((g) => (
                <label key={g.id} className="flex cursor-pointer items-center gap-2">
                  <Checkbox
                    checked={draft.allowed_group_ids.includes(g.id)}
                    onCheckedChange={(v) => toggleGroup(g.id, Boolean(v))}
                  />
                  <span>{g.name}</span>
                </label>
              ))}
            </div>
          ) : (
            <p className="text-xs text-muted-foreground">{t("admin.fieldAllowedGroupsEmpty")}</p>
          )}
        </div>
      )}

      <div className="space-y-2 pt-1">
        <label className="flex items-center gap-2 text-sm cursor-pointer">
          <Checkbox
            checked={draft.show_in_portal}
            onCheckedChange={(v) => onChange({ ...draft, show_in_portal: Boolean(v) })}
          />
          <span>{t("admin.fieldShowInPortal")}</span>
        </label>

        <label className="flex items-center gap-2 text-sm cursor-pointer">
          <Checkbox
            checked={draft.skip_consent}
            onCheckedChange={(v) => onChange({ ...draft, skip_consent: Boolean(v) })}
          />
          <span>{t("admin.fieldSkipConsent")}</span>
        </label>
      </div>
    </div>
  );
}
