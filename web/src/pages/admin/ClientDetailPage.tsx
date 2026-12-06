import {
  ArrowLeftIcon,
  EditIcon,
  KeyRoundIcon,
  RefreshCwIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useLocation, useNavigate, useParams } from "react-router-dom";
import { CopyButton } from "@/components/CopyButton";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import {
  AlertDialog,
  AlertDialogClose,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogPopup,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardAction,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Sheet,
  SheetClose,
  SheetFooter,
  SheetHeader,
  SheetPanel,
  SheetPopup,
  SheetTitle,
} from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { toastManager } from "@/components/ui/toast";
import {
  ApiError,
  api,
  type AdminClientDetailResponse,
  type AdminClientDTO,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useI18n } from "@/lib/i18n";
import {
  ClientFormFields,
  draftToClientInput,
  type ClientFormDraft,
} from "./ClientFormFields";

function clientToDraft(c: AdminClientDTO): ClientFormDraft {
  return {
    client_name: c.client_name,
    redirect_uris_text: (c.redirect_uris ?? []).join("\n"),
    post_logout_uris_text: (c.post_logout_redirect_uris ?? []).join("\n"),
    scope: c.scope || "openid profile email",
    grant_refresh_token: (c.grant_types ?? []).includes("refresh_token"),
    grant_client_credentials: (c.grant_types ?? []).includes("client_credentials"),
    token_endpoint_auth_method: c.token_endpoint_auth_method,
    skip_consent: c.skip_consent,
    theme: c.theme || "",
    client_uri: c.client_uri || "",
    description: c.description || "",
    show_in_portal: c.show_in_portal ?? true,
    access_policy: c.access_policy === "groups" ? "groups" : "all",
    allowed_group_ids: c.allowed_group_ids ?? [],
  };
}

export function ClientDetailPage() {
  const { id = "" } = useParams<{ id: string }>();
  const location = useLocation();
  const navigate = useNavigate();
  const { requireReauth } = useAuth();
  const { t, translateError, formatTime } = useI18n();

  const initialSecret =
    (location.state as { secret?: string } | null | undefined)?.secret ?? "";

  const [data, setData] = useState<AdminClientDetailResponse | null>(null);
  const [revealedSecret, setRevealedSecret] = useState(initialSecret);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState("");

  const [editOpen, setEditOpen] = useState(false);
  const [draft, setDraft] = useState<ClientFormDraft | null>(null);
  const [saving, setSaving] = useState(false);

  const [resetting, setResetting] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [uploadingLogo, setUploadingLogo] = useState(false);
  const logoInputRef = useRef<HTMLInputElement>(null);

  const loadDetail = useCallback(async () => {
    if (!id) return;
    setLoading(true);
    try {
      const res = await api.adminClientDetail(id);
      setData(res);
      setDraft(clientToDraft(res.client));
      setErrMsg("");
    } catch (err) {
      setErrMsg(translateError(err));
    } finally {
      setLoading(false);
    }
  }, [id, translateError]);

  useEffect(() => {
    void loadDetail();
  }, [loadDetail]);

  if (loading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-28 w-full rounded-2xl" />
        <Skeleton className="h-64 w-full rounded-2xl" />
      </div>
    );
  }

  if (errMsg || !data) {
    return (
      <div className="space-y-4">
        <Button
          render={<Link to="/admin/clients" />}
          size="sm"
          variant="ghost"
        >
          <ArrowLeftIcon />
          {t("common.back")}
        </Button>
        <Alert variant="error">
          <AlertDescription>{errMsg || t("errors.not_found")}</AlertDescription>
        </Alert>
      </div>
    );
  }

  const { client, all_groups, issuer, site_base, endpoints, themes } = data;
  const isPublic = client.token_endpoint_auth_method === "none";

  const handleLogoSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setUploadingLogo(true);
    try {
      await api.adminUploadClientLogo(client.client_id, file);
      toastManager.add({ title: t("admin.clientLogoUpdatedMsg"), type: "success" });
      await loadDetail();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setUploadingLogo(false);
    }
  };

  const handleLogoDelete = async () => {
    setUploadingLogo(true);
    try {
      await api.adminDeleteClientLogo(client.client_id);
      toastManager.add({ title: t("admin.clientLogoDeletedMsg"), type: "success" });
      await loadDetail();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setUploadingLogo(false);
    }
  };

  const authBadge =
    client.token_endpoint_auth_method === "none"
      ? t("admin.authTypePublic")
      : client.token_endpoint_auth_method === "client_secret_post"
        ? t("admin.authTypePost")
        : t("admin.authTypeBasic");

  const themeLabel = client.theme
    ? themes.find((th) => th.name === client.theme)?.label ?? client.theme
    : t("admin.fieldThemeDefault");

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!draft) return;
    setSaving(true);
    try {
      await api.adminUpdateClient(client.client_id, draftToClientInput(draft));
      setEditOpen(false);
      toastManager.add({ title: t("admin.clientUpdatedMsg"), type: "success" });
      await loadDetail();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSaving(false);
    }
  };

  const handleResetSecret = async () => {
    setResetting(true);
    try {
      const res = await api.adminResetClientSecret(client.client_id);
      setRevealedSecret(res.client_secret);
      setData((prev) => (prev ? { ...prev, client: res.client } : prev));
      toastManager.add({ title: t("admin.clientSecretResetMsg"), type: "success" });
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void handleResetSecret());
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setResetting(false);
    }
  };

  const handleDelete = async () => {
    setDeleting(true);
    try {
      await api.adminDeleteClient(client.client_id);
      toastManager.add({ title: t("admin.clientDeletedMsg"), type: "success" });
      navigate("/admin/clients", { replace: true });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
      setDeleting(false);
    }
  };

  const endpointRows = [
    { label: "Discovery (.well-known)", value: endpoints.discovery },
    { label: "Authorization", value: endpoints.authorization },
    { label: "Token", value: endpoints.token },
    { label: "UserInfo", value: endpoints.userinfo },
    { label: "JWKS", value: endpoints.jwks },
    { label: "End Session (Logout)", value: endpoints.end_session },
    { label: "Introspection", value: endpoints.introspection },
    { label: "Revocation", value: endpoints.revocation },
  ];

  const claimsRows = [
    { claim: "sub", desc: "Immutable user UUID" },
    { claim: "email", desc: "Primary email address" },
    { claim: "email_verified", desc: "Email verification status (boolean)" },
    { claim: "name", desc: "Display name" },
    { claim: "preferred_username", desc: "Primary email alias" },
    { claim: "picture", desc: "Avatar URL (when configured)" },
    { claim: "groups", desc: "Array of assigned group names (requires groups scope)" },
  ];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <Button
            className="-ml-2 mb-1"
            render={<Link to="/admin/clients" />}
            size="sm"
            variant="ghost"
          >
            <ArrowLeftIcon />
            {t("nav.clients")}
          </Button>
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="text-2xl font-semibold tracking-tight">{client.client_name}</h1>
            <Badge variant={isPublic ? "outline" : "secondary"}>{authBadge}</Badge>
            {client.skip_consent && (
              <Badge variant="outline">{t("admin.skipConsentBadge")}</Badge>
            )}
          </div>
          <p className="font-mono text-xs text-muted-foreground">{client.client_id}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Button
            onClick={() => {
              setDraft(clientToDraft(client));
              setEditOpen(true);
            }}
            variant="outline"
          >
            <EditIcon />
            {t("admin.clientEditBtn")}
          </Button>
        </div>
      </div>

      {revealedSecret && (
        <Alert variant="warning">
          <KeyRoundIcon />
          <AlertTitle>{t("admin.clientSecretOnceHint")}</AlertTitle>
          <AlertDescription className="mt-2 flex flex-wrap items-center justify-between gap-2">
            <code className="break-all rounded bg-muted px-2 py-1 font-mono text-xs text-foreground">
              {revealedSecret}
            </code>
            <CopyButton size="sm" value={revealedSecret} variant="outline" />
          </AlertDescription>
        </Alert>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("admin.clientInfoSection")}</CardTitle>
          <CardDescription>
            {t("admin.colCreatedAt")}: {formatTime(client.created_at)}
          </CardDescription>
          {!isPublic && (
            <CardAction>
              <AlertDialog>
                <AlertDialogTrigger
                  render={
                    <Button loading={resetting} size="sm" variant="outline">
                      <RefreshCwIcon />
                      {t("admin.clientResetSecretBtn")}
                    </Button>
                  }
                />
                <AlertDialogPopup>
                  <AlertDialogHeader>
                    <AlertDialogTitle>{t("admin.clientResetSecretTitle")}</AlertDialogTitle>
                    <AlertDialogDescription>
                      {t("admin.clientResetSecretDesc")}
                    </AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogClose render={<Button variant="outline">{t("common.cancel")}</Button>} />
                    <AlertDialogClose
                      render={
                        <Button onClick={handleResetSecret} variant="destructive">
                          {t("common.confirm")}
                        </Button>
                      }
                    />
                  </AlertDialogFooter>
                </AlertDialogPopup>
              </AlertDialog>
            </CardAction>
          )}
        </CardHeader>
        <CardContent className="space-y-4 text-sm">
          <div className="grid gap-4 sm:grid-cols-2">
            <div className="space-y-1">
              <div className="text-xs text-muted-foreground">Client ID</div>
              <div className="flex items-center justify-between gap-2 rounded-lg border bg-muted/40 px-3 py-1.5">
                <code className="truncate font-mono text-xs">{client.client_id}</code>
                <CopyButton value={client.client_id} />
              </div>
            </div>

            <div className="space-y-1">
              <div className="text-xs text-muted-foreground">Client Secret</div>
              <div className="flex h-[38px] items-center justify-between rounded-lg border bg-muted/40 px-3">
                {isPublic ? (
                  <span className="text-xs text-muted-foreground">{t("admin.authTypePublic")}</span>
                ) : (
                  <Badge variant="secondary">{t("admin.clientSecretSavedBadge")}</Badge>
                )}
              </div>
            </div>

            <div className="space-y-1 sm:col-span-2">
              <div className="text-xs text-muted-foreground">Issuer</div>
              <div className="flex items-center justify-between gap-2 rounded-lg border bg-muted/40 px-3 py-1.5">
                <code className="truncate font-mono text-xs">{issuer}</code>
                <CopyButton value={issuer} />
              </div>
              {issuer !== site_base && (
                <p className="text-xs text-muted-foreground">
                  {t("admin.clientIssuerDiffNote", { siteBase: site_base })}
                </p>
              )}
            </div>
          </div>

          <div className="grid gap-4 border-t pt-4 sm:grid-cols-2">
            <div className="space-y-1.5">
              <div className="text-xs text-muted-foreground">{t("admin.fieldRedirectUris")}</div>
              <ul className="space-y-1">
                {(client.redirect_uris ?? []).map((u) => (
                  <li key={u}>
                    <code className="break-all rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                      {u}
                    </code>
                  </li>
                ))}
              </ul>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs text-muted-foreground">{t("admin.fieldPostLogoutUris")}</div>
              {client.post_logout_redirect_uris?.length ? (
                <ul className="space-y-1">
                  {client.post_logout_redirect_uris.map((u) => (
                    <li key={u}>
                      <code className="break-all rounded bg-muted px-1.5 py-0.5 font-mono text-xs">
                        {u}
                      </code>
                    </li>
                  ))}
                </ul>
              ) : (
                <span className="text-xs text-muted-foreground">{t("common.none")}</span>
              )}
            </div>

            <div className="space-y-1">
              <div className="text-xs text-muted-foreground">{t("admin.fieldGrantTypes")}</div>
              <div className="flex flex-wrap gap-1">
                {(client.grant_types ?? []).map((g) => (
                  <Badge key={g} variant="outline">
                    {g}
                  </Badge>
                ))}
              </div>
            </div>

            <div className="space-y-1">
              <div className="text-xs text-muted-foreground">
                {t("admin.fieldScope")} · {t("admin.fieldTheme")}
              </div>
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono">{client.scope}</code>
                <Badge variant="secondary">{themeLabel}</Badge>
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs text-muted-foreground">{t("admin.fieldAccessPolicy")}</div>
              <div className="flex flex-wrap items-center gap-1.5">
                <Badge variant={client.access_policy === "groups" ? "secondary" : "outline"}>
                  {client.access_policy === "groups"
                    ? t("admin.fieldAccessPolicyGroups")
                    : t("admin.fieldAccessPolicyAll")}
                </Badge>
                {client.access_policy === "groups" &&
                  (client.allowed_group_ids ?? []).map((gid) => {
                    const g = (all_groups ?? []).find((x) => x.id === gid);
                    return (
                      <Badge key={gid} size="sm" variant="outline">
                        {g?.name ?? gid}
                      </Badge>
                    );
                  })}
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="text-xs text-muted-foreground">{t("admin.clientLogoSection")}</div>
              <div className="flex flex-wrap items-center gap-3">
                {client.logo_uri ? (
                  <img
                    alt=""
                    className="size-10 rounded-lg border bg-background object-contain p-1"
                    src={client.logo_uri}
                  />
                ) : (
                  <div className="flex size-10 items-center justify-center rounded-lg bg-muted font-semibold text-sm">
                    {(client.client_name || client.client_id).slice(0, 1).toUpperCase()}
                  </div>
                )}
                <input
                  accept="image/jpeg,image/png,image/webp,image/gif"
                  className="hidden"
                  onChange={handleLogoSelected}
                  ref={logoInputRef}
                  type="file"
                />
                <Button
                  loading={uploadingLogo}
                  onClick={() => logoInputRef.current?.click()}
                  size="sm"
                  variant="outline"
                >
                  <UploadIcon />
                  {t("admin.clientLogoUpload")}
                </Button>
                {client.logo_uri && (
                  <Button
                    disabled={uploadingLogo}
                    onClick={handleLogoDelete}
                    size="sm"
                    variant="ghost"
                  >
                    {t("admin.clientLogoDelete")}
                  </Button>
                )}
              </div>
            </div>

            {client.client_uri && (
              <div className="space-y-1 sm:col-span-2">
                <div className="text-xs text-muted-foreground">{t("admin.fieldClientUri")}</div>
                <a
                  className="break-all font-mono text-xs text-primary hover:underline"
                  href={client.client_uri}
                  rel="noopener noreferrer"
                  target="_blank"
                >
                  {client.client_uri}
                </a>
              </div>
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("admin.clientEndpointsSection")}</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableBody>
              {endpointRows.map((row) => (
                <TableRow key={row.label}>
                  <TableCell className="w-48 font-medium text-xs text-muted-foreground">
                    {row.label}
                  </TableCell>
                  <TableCell>
                    <code className="break-all font-mono text-xs">{row.value}</code>
                  </TableCell>
                  <TableCell className="text-right">
                    <CopyButton value={row.value} />
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("admin.clientClaimsGuideTitle")}</CardTitle>
        </CardHeader>
        <CardContent className="p-0">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Claim</TableHead>
                <TableHead>Description</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {claimsRows.map((c) => (
                <TableRow key={c.claim}>
                  <TableCell>
                    <code className="font-mono text-xs">{c.claim}</code>
                  </TableCell>
                  <TableCell className="text-xs text-muted-foreground">{c.desc}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Card className="border-destructive/30">
        <CardHeader>
          <CardTitle className="text-base text-destructive">
            {t("admin.clientDeleteSection")}
          </CardTitle>
          <CardDescription>{t("admin.clientDeleteDesc")}</CardDescription>
          <CardAction>
            <AlertDialog>
              <AlertDialogTrigger
                render={
                  <Button loading={deleting} size="sm" variant="destructive">
                    <Trash2Icon />
                    {t("admin.clientDeleteBtn")}
                  </Button>
                }
              />
              <AlertDialogPopup>
                <AlertDialogHeader>
                  <AlertDialogTitle>{t("admin.clientDeleteTitle")}</AlertDialogTitle>
                  <AlertDialogDescription>{t("admin.clientDeleteDesc")}</AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogClose render={<Button variant="outline">{t("common.cancel")}</Button>} />
                  <AlertDialogClose
                    render={
                      <Button onClick={handleDelete} variant="destructive">
                        {t("common.delete")}
                      </Button>
                    }
                  />
                </AlertDialogFooter>
              </AlertDialogPopup>
            </AlertDialog>
          </CardAction>
        </CardHeader>
      </Card>

      <Sheet onOpenChange={setEditOpen} open={editOpen}>
        <SheetPopup side="right">
          <SheetHeader>
            <SheetTitle>{t("admin.clientEditTitle")}</SheetTitle>
          </SheetHeader>
          <form className="flex min-h-0 flex-1 flex-col" onSubmit={handleSave}>
            <SheetPanel>
              {draft && (
                <ClientFormFields
                  draft={draft}
                  groups={all_groups}
                  onChange={setDraft}
                  themes={themes}
                />
              )}
            </SheetPanel>
            <SheetFooter>
              <SheetClose render={<Button type="button" variant="outline">{t("common.cancel")}</Button>} />
              <Button loading={saving} type="submit">
                {t("common.save")}
              </Button>
            </SheetFooter>
          </form>
        </SheetPopup>
      </Sheet>
    </div>
  );
}
