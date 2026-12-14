import { PlusIcon, SearchIcon } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { PaginationBar } from "@/components/PaginationBar";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import {
  Sheet,
  SheetClose,
  SheetFooter,
  SheetHeader,
  SheetPanel,
  SheetPopup,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { Input } from "@/components/ui/input";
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
import { api, type AdminClientDTO, type GroupDTO, type ThemeInfoDTO } from "@/lib/api";
import { useI18n } from "@/lib/i18n";
import {
  ClientFormFields,
  draftToClientInput,
  type ClientFormDraft,
} from "./ClientFormFields";

const emptyDraft: ClientFormDraft = {
  client_name: "",
  redirect_uris_text: "",
  post_logout_uris_text: "",
  scope: "openid profile email",
  grant_refresh_token: true,
  grant_client_credentials: false,
  token_endpoint_auth_method: "client_secret_basic",
  skip_consent: false,
  theme: "",
  client_uri: "",
  description: "",
  show_in_portal: true,
  access_policy: "all",
  allowed_group_ids: [],
};

interface AppPreset {
  id: string;
  label: string;
  client_name: string;
  callback_path: string;
  scope: string;
  token_endpoint_auth_method: "client_secret_basic" | "client_secret_post" | "none";
  description: string;
}

const selfHostedPresets: AppPreset[] = [
  {
    id: "gitea",
    label: "Gitea / Forgejo",
    client_name: "Gitea",
    callback_path: "/user/oauth2/ianua/callback",
    scope: "openid profile email groups",
    token_endpoint_auth_method: "client_secret_basic",
    description: "Self-hosted Git service",
  },
  {
    id: "memos",
    label: "Memos",
    client_name: "Memos",
    callback_path: "/auth/callback",
    scope: "openid profile email",
    token_endpoint_auth_method: "client_secret_post",
    description: "Privacy-first lightweight note-taking",
  },
  {
    id: "beszel",
    label: "Beszel",
    client_name: "Beszel",
    callback_path: "/api/oauth2-redirect",
    scope: "openid profile email",
    token_endpoint_auth_method: "client_secret_basic",
    description: "Lightweight server resource monitoring",
  },
  {
    id: "grafana",
    label: "Grafana",
    client_name: "Grafana",
    callback_path: "/login/generic_oauth",
    scope: "openid profile email groups",
    token_endpoint_auth_method: "client_secret_basic",
    description: "Observability and metrics dashboards",
  },
  {
    id: "outline",
    label: "Outline",
    client_name: "Outline",
    callback_path: "/auth/oidc.callback",
    scope: "openid profile email",
    token_endpoint_auth_method: "client_secret_post",
    description: "Team knowledge base & wiki",
  },
];

export function ClientsPage() {
  const { t, translateError, formatTime } = useI18n();
  const navigate = useNavigate();

  const [queryInput, setQueryInput] = useState("");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const pageSize = 20;

  const [items, setItems] = useState<AdminClientDTO[]>([]);
  const [total, setTotal] = useState(0);
  const [themes, setThemes] = useState<ThemeInfoDTO[]>([]);
  const [groups, setGroups] = useState<GroupDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState("");

  const [createOpen, setCreateOpen] = useState(false);
  const [draft, setDraft] = useState<ClientFormDraft>(emptyDraft);
  const [creating, setCreating] = useState(false);

  const loadClients = useCallback(async () => {
    setLoading(true);
    try {
      const [res, appRes] = await Promise.all([
        api.adminClients(query, page, pageSize),
        api.adminAppearance(),
      ]);
      setItems(res.items ?? []);
      setTotal(res.total);
      setGroups(res.all_groups ?? []);
      setThemes(appRes.themes ?? []);
      setErrMsg("");
    } catch (err) {
      setErrMsg(translateError(err));
    } finally {
      setLoading(false);
    }
  }, [query, page, translateError]);

  useEffect(() => {
    void loadClients();
  }, [loadClients]);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    setQuery(queryInput.trim());
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      const res = await api.adminCreateClient(draftToClientInput(draft));
      setCreateOpen(false);
      setDraft(emptyDraft);
      toastManager.add({
        title: res.client_secret
          ? t("admin.clientCreatedSecretMsg")
          : t("admin.clientCreatedPublicMsg"),
        type: "success",
      });
      navigate(`/admin/clients/${res.client.client_id}`, {
        state: { secret: res.client_secret },
      });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setCreating(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t("admin.clientsTitle")}</h1>
          <p className="text-sm text-muted-foreground">{t("admin.clientsSubtitle")}</p>
        </div>

        <Sheet onOpenChange={setCreateOpen} open={createOpen}>
          <SheetTrigger render={<Button />}>
            <PlusIcon />
            {t("admin.clientsCreateBtn")}
          </SheetTrigger>
          <SheetPopup side="right">
            <form className="flex h-full min-h-0 flex-col" onSubmit={handleCreate}>
              <SheetHeader>
                <SheetTitle>{t("admin.clientsCreateTitle")}</SheetTitle>
              </SheetHeader>
              <SheetPanel>
                <div className="mb-4 space-y-2 rounded-lg border bg-muted/30 p-3">
                  <div className="text-xs font-medium text-muted-foreground">
                    {t("admin.clientsPresetsLabel")}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {selfHostedPresets.map((preset) => (
                      <Button
                        key={preset.id}
                        onClick={() => {
                          const origin = window.location.origin;
                          setDraft({
                            ...emptyDraft,
                            client_name: preset.client_name,
                            client_uri: origin,
                            redirect_uris_text: origin + preset.callback_path,
                            scope: preset.scope,
                            token_endpoint_auth_method: preset.token_endpoint_auth_method,
                            description: preset.description,
                          });
                          toastManager.add({
                            title: t("admin.clientsPresetApplied", { name: preset.label }),
                            type: "info",
                          });
                        }}
                        size="xs"
                        type="button"
                        variant="outline"
                      >
                        {preset.label}
                      </Button>
                    ))}
                  </div>
                </div>
                <ClientFormFields draft={draft} groups={groups} onChange={setDraft} themes={themes} />
              </SheetPanel>
              <SheetFooter>
                <SheetClose render={<Button variant="outline" />}>{t("common.cancel")}</SheetClose>
                <Button loading={creating} type="submit">
                  {t("common.create")}
                </Button>
              </SheetFooter>
            </form>
          </SheetPopup>
        </Sheet>
      </div>

      {errMsg && (
        <Alert variant="error">
          <AlertDescription>{errMsg}</AlertDescription>
        </Alert>
      )}

      <Card>
        <CardHeader className="border-b">
          <form className="flex flex-wrap items-center gap-2" onSubmit={handleSearch}>
            <Input
              className="max-w-xs"
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder={t("admin.clientsSearchPlaceholder")}
              type="search"
              value={queryInput}
            />
            <Button size="sm" type="submit" variant="outline">
              <SearchIcon />
              {t("common.search")}
            </Button>
            {query && (
              <Button
                onClick={() => {
                  setQueryInput("");
                  setQuery("");
                  setPage(1);
                }}
                size="sm"
                variant="ghost"
              >
                {t("common.clear")}
              </Button>
            )}
          </form>
        </CardHeader>
        <CardContent className="p-0">
          {loading ? (
            <div className="space-y-3 p-6">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : items.length > 0 ? (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("admin.colClient")}</TableHead>
                    <TableHead>{t("admin.colClientId")}</TableHead>
                    <TableHead>{t("admin.colRedirectUris")}</TableHead>
                    <TableHead>{t("admin.colAuthType")}</TableHead>
                    <TableHead>{t("admin.colCreatedAt")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((c) => (
                    <TableRow key={c.client_id}>
                      <TableCell>
                        <div className="space-y-1">
                          <Link
                            className="font-medium hover:underline"
                            to={`/admin/clients/${c.client_id}`}
                          >
                            {c.client_name || c.client_id}
                          </Link>
                          <div className="text-xs text-muted-foreground">{c.scope}</div>
                        </div>
                      </TableCell>
                      <TableCell className="font-mono text-xs">{c.client_id}</TableCell>
                      <TableCell className="max-w-xs truncate font-mono text-xs">
                        {c.redirect_uris.join(", ")}
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          <Badge size="sm" variant={c.token_endpoint_auth_method === "none" ? "default" : "secondary"}>
                            {c.token_endpoint_auth_method === "none"
                              ? t("admin.authTypePublic")
                              : c.token_endpoint_auth_method === "client_secret_post"
                                ? t("admin.authTypePost")
                                : t("admin.authTypeBasic")}
                          </Badge>
                          {c.skip_consent && (
                            <Badge size="sm" variant="outline">
                              {t("admin.skipConsentBadge")}
                            </Badge>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground tabular-nums">
                        {formatTime(c.created_at)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              <PaginationBar onPageChange={setPage} page={page} pageSize={pageSize} total={total} />
            </>
          ) : (
            <p className="p-8 text-center text-sm text-muted-foreground">
              {query ? t("admin.clientsSearchEmpty", { q: query }) : t("admin.clientsEmpty")}
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
