import {
  CheckIcon,
  DownloadIcon,
  EditIcon,
  ExternalLinkIcon,
  ImagePlusIcon,
  RefreshCwIcon,
  Trash2Icon,
  UploadIcon,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { BrandMark } from "@/components/BrandMark";
import { Alert, AlertDescription } from "@/components/ui/alert";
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
  CardFooter,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogClose,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
  DialogTrigger,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectItem,
  SelectPopup,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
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
import { ApiError, api, type AdminAppearanceResponse } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { serverUrl } from "@/lib/base";
import { useI18n } from "@/lib/i18n";

export function AppearancePage() {
  const { bootstrap, refresh, requireReauth } = useAuth();
  const { t, translateError } = useI18n();
  const [data, setData] = useState<AdminAppearanceResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState("");
  const [savingTheme, setSavingTheme] = useState<string | null>(null);
  const [reloading, setReloading] = useState(false);

  // Branding modal state
  const [brandingOpen, setBrandingOpen] = useState(false);
  const [brandSiteName, setBrandSiteName] = useState("");
  const [brandPrimaryColor, setBrandPrimaryColor] = useState("");
  const [brandLogoUrl, setBrandLogoUrl] = useState("");
  const [brandFooterText, setBrandFooterText] = useState("");
  const [savingBranding, setSavingBranding] = useState(false);
  const [uploadingLogo, setUploadingLogo] = useState(false);
  const [deletingLogo, setDeletingLogo] = useState(false);
  const logoInputRef = useRef<HTMLInputElement>(null);

  // Client theme override saving state
  const [savingClientId, setSavingClientId] = useState<string | null>(null);

  // Theme ZIP import/delete state
  const [importOpen, setImportOpen] = useState(false);
  const [importName, setImportName] = useState("");
  const [importFile, setImportFile] = useState<File | null>(null);
  const [importing, setImporting] = useState(false);
  const [deletingTheme, setDeletingTheme] = useState<string | null>(null);

  const applyBrandingFields = useCallback((b?: AdminAppearanceResponse["branding"]) => {
    if (!b) return;
    setBrandSiteName(b.site_name ?? "");
    setBrandPrimaryColor(b.primary_color ?? "");
    setBrandLogoUrl(b.logo_url ?? "");
    setBrandFooterText(b.footer_text ?? "");
  }, []);

  const loadAppearance = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.adminAppearance();
      setData(res);
      applyBrandingFields(res.branding);
      setErrMsg("");
    } catch (err) {
      setErrMsg(translateError(err));
    } finally {
      setLoading(false);
    }
  }, [applyBrandingFields, translateError]);

  useEffect(() => {
    void loadAppearance();
  }, [loadAppearance]);

  const openBrandingModal = () => {
    applyBrandingFields(data?.branding);
    setBrandingOpen(true);
  };

  const handleSaveBranding = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingBranding(true);
    try {
      const res = await api.adminUpdateBranding({
        site_name: brandSiteName,
        logo_url: brandLogoUrl,
        primary_color: brandPrimaryColor,
        footer_text: brandFooterText,
      });
      applyBrandingFields(res.branding);
      setData((prev) => (prev ? { ...prev, branding: res.branding } : prev));
      setBrandingOpen(false);
      await refresh();
      toastManager.add({ title: t("admin.brandingSavedMsg"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingBranding(false);
    }
  };

  const handleLogoFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setUploadingLogo(true);
    try {
      const res = await api.adminUploadBrandingLogo(file);
      applyBrandingFields(res.branding);
      setData((prev) => (prev ? { ...prev, branding: res.branding } : prev));
      await refresh();
      toastManager.add({ title: t("admin.brandingLogoUpdatedMsg"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setUploadingLogo(false);
    }
  };

  const handleDeleteLogo = async () => {
    setDeletingLogo(true);
    try {
      const res = await api.adminDeleteBrandingLogo();
      applyBrandingFields(res.branding);
      setData((prev) => (prev ? { ...prev, branding: res.branding } : prev));
      await refresh();
      toastManager.add({ title: t("admin.brandingLogoDeletedMsg"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setDeletingLogo(false);
    }
  };

  const submitImportTheme = async () => {
    if (!importFile) return;
    setImporting(true);
    try {
      const res = await api.adminImportTheme(importFile, importName);
      setData((prev) => (prev ? { ...prev, themes: res.themes } : prev));
      setImportOpen(false);
      setImportName("");
      setImportFile(null);
      toastManager.add({ title: t("admin.themeImportedMsg"), type: "success" });
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void submitImportTheme());
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setImporting(false);
    }
  };

  const handleImportTheme = async (e: React.FormEvent) => {
    e.preventDefault();
    await submitImportTheme();
  };

  const handleDeleteTheme = async (name: string) => {
    setDeletingTheme(name);
    try {
      const res = await api.adminDeleteTheme(name);
      setData((prev) =>
        prev ? { ...prev, default_theme: res.default_theme, themes: res.themes } : prev
      );
      toastManager.add({ title: t("admin.themeDeletedMsg"), type: "success" });
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void handleDeleteTheme(name));
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setDeletingTheme(null);
    }
  };

  const handleSetDefault = async (theme: string) => {
    setSavingTheme(theme);
    try {
      const res = await api.adminSetDefaultTheme(theme);
      setData((prev) => (prev ? { ...prev, default_theme: res.default_theme } : prev));
      toastManager.add({ title: t("admin.appearanceDefaultUpdated"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingTheme(null);
    }
  };

  const handleClientThemeChange = async (clientId: string, nextValue: string) => {
    const theme = nextValue === "__default__" ? "" : nextValue;
    setSavingClientId(clientId);
    try {
      const res = await api.adminSetClientTheme(clientId, theme);
      setData((prev) =>
        prev
          ? {
              ...prev,
              clients: prev.clients.map((c) =>
                c.client_id === clientId ? { ...c, theme: res.theme } : c
              ),
            }
          : prev
      );
      toastManager.add({ title: t("admin.appearanceClientThemeSaved"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingClientId(null);
    }
  };

  const handleReloadTemplates = async () => {
    setReloading(true);
    try {
      await api.adminReloadTemplates();
      toastManager.add({ title: t("admin.templatesReloadedMsg"), type: "success" });
      await loadAppearance();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setReloading(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-24 w-full rounded-2xl" />
        <Skeleton className="h-40 w-full rounded-2xl" />
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          <Skeleton className="h-44 rounded-2xl" />
          <Skeleton className="h-44 rounded-2xl" />
          <Skeleton className="h-44 rounded-2xl" />
        </div>
      </div>
    );
  }

  if (errMsg || !data) {
    return (
      <Alert variant="error">
        <AlertDescription>{errMsg || t("errors.internal_error")}</AlertDescription>
      </Alert>
    );
  }

  const defaultLabel =
    data.themes.find((th) => th.name === data.default_theme)?.label ?? data.default_theme;

  const clientThemeLabel = (themeName: string) =>
    !themeName
      ? t("admin.fieldThemeDefault")
      : data.themes.find((th) => th.name === themeName)?.label ?? themeName;

  const canManageCustomThemes = Boolean(bootstrap?.user?.is_owner && data.theme_upload_enabled);

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t("admin.appearanceTitle")}</h1>
          <p className="text-sm text-muted-foreground">{t("admin.appearanceSubtitle")}</p>
          <p className="mt-1 text-xs text-muted-foreground">
            {t("admin.appearanceCurrentDefault", { label: defaultLabel })}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {canManageCustomThemes && (
          <Dialog onOpenChange={setImportOpen} open={importOpen}>
            <DialogTrigger
              render={
                <Button variant="outline">
                  <UploadIcon />
                  {t("admin.themeImportBtn")}
                </Button>
              }
            />
            <DialogPopup>
              <form className="contents" onSubmit={handleImportTheme}>
                <DialogHeader>
                  <DialogTitle>{t("admin.themeImportTitle")}</DialogTitle>
                  <DialogDescription>{t("admin.themeImportDesc")}</DialogDescription>
                </DialogHeader>
                <DialogPanel className="space-y-4">
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="theme-import-name">{t("admin.themeImportName")}</Label>
                    <Input
                      id="theme-import-name"
                      onChange={(e) => setImportName(e.target.value)}
                      placeholder={t("admin.themeImportNamePlaceholder")}
                      value={importName}
                    />
                  </div>
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="theme-import-file">{t("admin.themeImportFile")}</Label>
                    <Input
                      accept=".zip,application/zip"
                      id="theme-import-file"
                      onChange={(e) => setImportFile(e.target.files?.[0] ?? null)}
                      required
                      type="file"
                    />
                  </div>
                </DialogPanel>
                <DialogFooter>
                  <DialogClose
                    render={
                      <Button type="button" variant="outline">
                        {t("common.cancel")}
                      </Button>
                    }
                  />
                  <Button disabled={!importFile} loading={importing} type="submit">
                    {t("admin.themeImportBtn")}
                  </Button>
                </DialogFooter>
              </form>
            </DialogPopup>
          </Dialog>
          )}

          <Button loading={reloading} onClick={handleReloadTemplates} variant="outline">
            <RefreshCwIcon />
            {t("admin.templatesReloadBtn")}
          </Button>
        </div>
      </div>

      {/* Site Branding Summary Card */}
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("admin.brandingSection")}</CardTitle>
          <CardDescription>{t("admin.brandingDesc")}</CardDescription>
          <CardAction>
            <Button onClick={openBrandingModal} size="sm" variant="outline">
              <EditIcon />
              {t("common.edit")}
            </Button>
          </CardAction>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col gap-5 sm:flex-row sm:items-start">
            {data.branding?.logo_url ? (
              <img
                alt=""
                className="size-12 shrink-0 rounded-xl border bg-muted object-contain p-1.5"
                src={data.branding.logo_url}
              />
            ) : (
              <span className="flex size-12 shrink-0 items-center justify-center rounded-xl bg-primary text-primary-foreground">
                <BrandMark className="size-7 text-current" />
              </span>
            )}
            <dl className="grid flex-1 gap-x-6 gap-y-3 text-sm sm:grid-cols-2">
              <div className="space-y-0.5">
                <dt className="text-xs text-muted-foreground">{t("admin.brandingSiteName")}</dt>
                <dd className="font-medium">{data.branding?.site_name || "—"}</dd>
              </div>
              <div className="space-y-0.5">
                <dt className="text-xs text-muted-foreground">{t("admin.brandingPrimaryColor")}</dt>
                <dd className="flex items-center gap-2">
                  {data.branding?.primary_color ? (
                    <>
                      <span
                        className="inline-block size-4 rounded border"
                        style={{ backgroundColor: data.branding.primary_color }}
                      />
                      <code className="font-mono text-xs">{data.branding.primary_color}</code>
                    </>
                  ) : (
                    <span className="text-muted-foreground">{t("admin.brandingColorDefault")}</span>
                  )}
                </dd>
              </div>
              <div className="space-y-0.5 sm:col-span-2">
                <dt className="text-xs text-muted-foreground">{t("admin.brandingFooterText")}</dt>
                <dd className="text-muted-foreground">{data.branding?.footer_text || "—"}</dd>
              </div>
            </dl>
          </div>
        </CardContent>
      </Card>

      <section className="space-y-3">
        <div>
          <h2 className="text-lg font-medium">{t("admin.appearanceGalleryTitle")}</h2>
          <p className="text-sm text-muted-foreground">{t("admin.appearanceGalleryDesc")}</p>
        </div>

        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {data.themes.map((th) => {
            const isDefault = th.name === data.default_theme;
            return (
              <Card
                className={isDefault ? "border-primary/60 ring-1 ring-primary/25" : undefined}
                key={th.name}
              >
                <CardHeader>
                  <div className="flex items-center justify-between gap-2">
                    <CardTitle className="text-base">{th.label}</CardTitle>
                    <div className="flex flex-wrap items-center justify-end gap-1">
                      {th.api_version === 2 && (
                        <Badge variant="outline">
                          {t("admin.themeModeV2", { mode: th.mode ?? "template" })}
                        </Badge>
                      )}
                      {th.custom && canManageCustomThemes && (
                        <Badge variant="outline">{t("admin.appearanceCustomBadge")}</Badge>
                      )}
                      {isDefault && <Badge>{t("admin.appearanceDefaultBadge")}</Badge>}
                    </div>
                  </div>
                  <CardDescription className="font-mono text-xs">{th.name}</CardDescription>
                </CardHeader>
                <CardContent className="space-y-3">
                  {th.swatch?.length > 0 && (
                    <div className="flex h-7 overflow-hidden rounded-lg border">
                      {th.swatch.map((color, idx) => (
                        <div
                          className="flex-1"
                          key={`${th.name}-${idx}`}
                          style={{ backgroundColor: color }}
                          title={color}
                        />
                      ))}
                    </div>
                  )}
                  <p className="text-xs text-muted-foreground">{th.desc}</p>
                </CardContent>
                <CardFooter className="flex-wrap justify-between gap-2">
                  <div className="flex items-center gap-1.5">
                    <Button
                      render={
                        <a
                          href={serverUrl(`/login?theme=${encodeURIComponent(th.name)}`)}
                          rel="noreferrer"
                          target="_blank"
                        />
                      }
                      size="sm"
                      variant="outline"
                    >
                      <ExternalLinkIcon />
                      {t("common.preview")}
                    </Button>
                    <Button
                      render={
                        <a
                          download={`${th.name}.zip`}
                          href={serverUrl(`/api/v1/admin/themes/${encodeURIComponent(th.name)}/export`)}
                        />
                      }
                      size="sm"
                      title={t("admin.themeExportBtn")}
                      variant="ghost"
                    >
                      <DownloadIcon />
                    </Button>
                    {th.custom && canManageCustomThemes && (
                      <AlertDialog>
                        <AlertDialogTrigger
                          render={
                            <Button
                              loading={deletingTheme === th.name}
                              size="sm"
                              title={t("admin.themeDeleteBtn")}
                              variant="ghost"
                            >
                              <Trash2Icon className="text-destructive" />
                            </Button>
                          }
                        />
                        <AlertDialogPopup>
                          <AlertDialogHeader>
                            <AlertDialogTitle>
                              {t("admin.themeDeleteTitle", { name: th.name })}
                            </AlertDialogTitle>
                            <AlertDialogDescription>
                              {t("admin.themeDeleteDesc")}
                            </AlertDialogDescription>
                          </AlertDialogHeader>
                          <AlertDialogFooter>
                            <AlertDialogClose
                              render={<Button variant="outline">{t("common.cancel")}</Button>}
                            />
                            <AlertDialogClose
                              render={
                                <Button
                                  onClick={() => handleDeleteTheme(th.name)}
                                  variant="destructive"
                                >
                                  {t("common.delete")}
                                </Button>
                              }
                            />
                          </AlertDialogFooter>
                        </AlertDialogPopup>
                      </AlertDialog>
                    )}
                  </div>
                  <Button
                    disabled={isDefault}
                    loading={savingTheme === th.name}
                    onClick={() => handleSetDefault(th.name)}
                    size="sm"
                    variant={isDefault ? "secondary" : "default"}
                  >
                    {isDefault && <CheckIcon />}
                    {isDefault
                      ? t("admin.appearanceDefaultBadge")
                      : t("admin.appearanceSetDefault")}
                  </Button>
                </CardFooter>
              </Card>
            );
          })}
        </div>
      </section>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("admin.appearanceClientTableTitle")}</CardTitle>
          <CardDescription>{t("admin.appearanceClientTableDesc")}</CardDescription>
        </CardHeader>
        <CardContent className="p-0">
          {!data.clients.length ? (
            <div className="px-6 py-8 text-center text-sm text-muted-foreground">
              {t("admin.clientsEmpty")}
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("admin.colClient")}</TableHead>
                  <TableHead className="w-64">{t("admin.fieldTheme")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.clients.map((c) => {
                  const selected = c.theme || "__default__";
                  return (
                    <TableRow key={c.client_id}>
                      <TableCell>
                        <div className="space-y-1">
                          <Link
                            className="font-medium hover:underline"
                            to={`/admin/clients/${c.client_id}`}
                          >
                            {c.client_name}
                          </Link>
                          <div className="font-mono text-xs text-muted-foreground">
                            {c.client_id}
                          </div>
                        </div>
                      </TableCell>
                      <TableCell className="w-64">
                        <Select
                          disabled={savingClientId === c.client_id}
                          onValueChange={(v) => {
                            const next = v || "__default__";
                            if (next !== selected) {
                              void handleClientThemeChange(c.client_id, next);
                            }
                          }}
                          value={selected}
                        >
                          <SelectTrigger>
                            <SelectValue>{clientThemeLabel(c.theme)}</SelectValue>
                          </SelectTrigger>
                          <SelectPopup>
                            <SelectItem value="__default__">
                              {t("admin.fieldThemeDefault")}
                            </SelectItem>
                            {data.themes.map((th) => (
                              <SelectItem key={th.name} value={th.name}>
                                {th.label}
                              </SelectItem>
                            ))}
                          </SelectPopup>
                        </Select>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>

      {/* Site Branding Edit Modal */}
      <Dialog onOpenChange={setBrandingOpen} open={brandingOpen}>
        <DialogPopup className="max-w-xl">
          <form className="contents" onSubmit={handleSaveBranding}>
            <DialogHeader>
              <DialogTitle>{t("admin.brandingEditTitle")}</DialogTitle>
              <DialogDescription>{t("admin.brandingDesc")}</DialogDescription>
            </DialogHeader>
            <DialogPanel>
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="flex flex-col gap-2">
                  <Label htmlFor="brand-site-name">{t("admin.brandingSiteName")}</Label>
                  <Input
                    autoFocus
                    id="brand-site-name"
                    maxLength={64}
                    onChange={(e) => setBrandSiteName(e.target.value)}
                    value={brandSiteName}
                  />
                </div>

                <div className="flex flex-col gap-2">
                  <Label htmlFor="brand-primary-color">{t("admin.brandingPrimaryColor")}</Label>
                  <div className="flex items-center gap-2">
                    <input
                      aria-label={t("admin.brandingPrimaryColor")}
                      className="h-9 w-11 shrink-0 cursor-pointer rounded-md border bg-background p-1"
                      onChange={(e) => setBrandPrimaryColor(e.target.value)}
                      type="color"
                      value={
                        /^#[0-9a-fA-F]{6}$/.test(brandPrimaryColor) ? brandPrimaryColor : "#3869ad"
                      }
                    />
                    <Input
                      id="brand-primary-color"
                      onChange={(e) => setBrandPrimaryColor(e.target.value)}
                      placeholder="#3869ad"
                      value={brandPrimaryColor}
                    />
                    {brandPrimaryColor && (
                      <Button
                        onClick={() => setBrandPrimaryColor("")}
                        size="sm"
                        type="button"
                        variant="ghost"
                      >
                        {t("admin.brandingColorReset")}
                      </Button>
                    )}
                  </div>
                </div>

                <div className="flex flex-col gap-2 sm:col-span-2">
                  <Label htmlFor="brand-logo-url">{t("admin.brandingLogo")}</Label>
                  <div className="flex flex-wrap items-center gap-3">
                    {brandLogoUrl ? (
                      <img
                        alt=""
                        className="size-10 rounded-lg border bg-muted object-contain p-1"
                        src={brandLogoUrl}
                      />
                    ) : (
                      <span className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary text-primary-foreground">
                        <BrandMark className="size-6 text-current" />
                      </span>
                    )}
                    <Input
                      className="min-w-[180px] flex-1"
                      id="brand-logo-url"
                      onChange={(e) => setBrandLogoUrl(e.target.value)}
                      placeholder="https://example.com/logo.png"
                      value={brandLogoUrl}
                    />
                    <input
                      accept="image/*"
                      hidden
                      onChange={handleLogoFileChange}
                      ref={logoInputRef}
                      type="file"
                    />
                    <Button
                      loading={uploadingLogo}
                      onClick={() => logoInputRef.current?.click()}
                      size="sm"
                      type="button"
                      variant="outline"
                    >
                      <ImagePlusIcon />
                      {t("admin.brandingLogoUpload")}
                    </Button>
                    {brandLogoUrl && (
                      <Button
                        loading={deletingLogo}
                        onClick={handleDeleteLogo}
                        size="sm"
                        type="button"
                        variant="ghost"
                      >
                        {t("admin.brandingLogoDelete")}
                      </Button>
                    )}
                  </div>
                  <p className="text-xs text-muted-foreground">{t("admin.brandingLogoHint")}</p>
                </div>

                <div className="flex flex-col gap-2 sm:col-span-2">
                  <Label htmlFor="brand-footer-text">{t("admin.brandingFooterText")}</Label>
                  <Input
                    id="brand-footer-text"
                    maxLength={200}
                    onChange={(e) => setBrandFooterText(e.target.value)}
                    value={brandFooterText}
                  />
                </div>
              </div>
            </DialogPanel>
            <DialogFooter>
              <DialogClose render={<Button variant="outline" />}>{t("common.cancel")}</DialogClose>
              <Button loading={savingBranding} type="submit">
                {t("common.save")}
              </Button>
            </DialogFooter>
          </form>
        </DialogPopup>
      </Dialog>
    </div>
  );
}
