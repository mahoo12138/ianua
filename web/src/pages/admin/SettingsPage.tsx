import {
  DownloadIcon,
  EditIcon,
  KeyRoundIcon,
  RefreshCwIcon,
  RotateCwIcon,
  Trash2Icon,
} from "lucide-react";
import { useCallback, useEffect, useState } from "react";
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
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import {
  Dialog,
  DialogClose,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { toastManager } from "@/components/ui/toast";
import { ApiError, api, type AdminSettingsResponse, type OIDCKeyDTO } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useI18n } from "@/lib/i18n";

export function SettingsPage() {
  const { bootstrap, requireReauth } = useAuth();
  const { t, translateError, formatTime } = useI18n();

  const [data, setData] = useState<AdminSettingsResponse | null>(null);
  const [savingSwitch, setSavingSwitch] = useState(false);

  // Session lifecycle modal (number inputs)
  const [sessionModalOpen, setSessionModalOpen] = useState(false);
  const [idleHours, setIdleHours] = useState("168");
  const [maxHours, setMaxHours] = useState("720");
  const [savingSession, setSavingSession] = useState(false);

  const [keys, setKeys] = useState<OIDCKeyDTO[]>([]);
  const [rotatingKey, setRotatingKey] = useState(false);
  const [deletingKeyId, setDeletingKeyId] = useState("");
  const [downloadingBackup, setDownloadingBackup] = useState(false);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState("");
  const [reloading, setReloading] = useState(false);

  const loadSettings = useCallback(async () => {
    setLoading(true);
    try {
      const [res, keyRes] = await Promise.all([api.adminSettings(), api.adminOIDCKeys()]);
      setData(res);
      setKeys(keyRes.items ?? []);
      setErrMsg("");
    } catch (err) {
      setErrMsg(translateError(err));
    } finally {
      setLoading(false);
    }
  }, [translateError]);

  useEffect(() => {
    void loadSettings();
  }, [loadSettings]);

  const handleTogglePolicy = async (
    patch: Partial<
      Pick<
        AdminSettingsResponse,
        "registration_enabled" | "email_verification_enabled" | "email_login_enabled"
      >
    >
  ) => {
    if (!data) return;
    setSavingSwitch(true);
    try {
      const res = await api.adminUpdateSettings({
        registration_enabled: patch.registration_enabled ?? data.registration_enabled,
        email_verification_enabled:
          patch.email_verification_enabled ?? data.email_verification_enabled,
        email_login_enabled: patch.email_login_enabled ?? data.email_login_enabled,
        session_idle_hours: data.session_idle_hours ?? 168,
        session_max_hours: data.session_max_hours ?? 720,
      });
      setData((prev) =>
        prev
          ? {
              ...prev,
              registration_enabled: res.registration_enabled,
              email_verification_enabled: res.email_verification_enabled,
              email_login_enabled: res.email_login_enabled,
              session_idle_hours: res.session_idle_hours,
              session_max_hours: res.session_max_hours,
            }
          : prev
      );
      toastManager.add({ title: t("admin.policySavedMsg"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingSwitch(false);
    }
  };

  const openSessionModal = () => {
    if (!data) return;
    setIdleHours(String(data.session_idle_hours ?? 168));
    setMaxHours(String(data.session_max_hours ?? 720));
    setSessionModalOpen(true);
  };

  const handleSaveSessionPolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!data) return;
    setSavingSession(true);
    try {
      const parsedIdle = Number.parseInt(idleHours, 10) || 168;
      const parsedMax = Number.parseInt(maxHours, 10) || 720;
      const res = await api.adminUpdateSettings({
        registration_enabled: data.registration_enabled,
        email_verification_enabled: data.email_verification_enabled,
        email_login_enabled: data.email_login_enabled,
        session_idle_hours: parsedIdle,
        session_max_hours: parsedMax,
      });
      setData((prev) =>
        prev
          ? {
              ...prev,
              session_idle_hours: res.session_idle_hours,
              session_max_hours: res.session_max_hours,
            }
          : prev
      );
      setSessionModalOpen(false);
      toastManager.add({ title: t("admin.policySavedMsg"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingSession(false);
    }
  };

  const handleRotateKey = async () => {
    setRotatingKey(true);
    try {
      const res = await api.adminRotateOIDCKey();
      setKeys(res.items ?? []);
      toastManager.add({
        title: t("admin.keysRotatedMsg", { kid: res.active_kid.slice(0, 8) }),
        type: "success",
      });
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void handleRotateKey());
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setRotatingKey(false);
    }
  };

  const handleDeleteKey = async (id: string) => {
    setDeletingKeyId(id);
    try {
      const res = await api.adminDeleteOIDCKey(id);
      setKeys(res.items ?? []);
      toastManager.add({ title: t("admin.keysDeletedMsg"), type: "success" });
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void handleDeleteKey(id));
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setDeletingKeyId("");
    }
  };

  const handleDownloadBackup = async () => {
    setDownloadingBackup(true);
    try {
      const { blob, filename } = await api.adminDownloadBackup();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      toastManager.add({ title: t("admin.backupDownloadedMsg"), type: "success" });
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void handleDownloadBackup());
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setDownloadingBackup(false);
    }
  };

  const handleReloadTemplates = async () => {
    setReloading(true);
    try {
      const res = await api.adminReloadTemplates();
      setData((prev) =>
        prev
          ? {
              ...prev,
              custom_templates_dir: res.custom_templates_dir,
              custom_templates_active: res.custom_templates_active,
              templates_loaded_at: res.templates_loaded_at,
            }
          : prev
      );
      toastManager.add({ title: t("admin.templatesReloadedMsg"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setReloading(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-44 w-full rounded-2xl" />
        <Skeleton className="h-40 w-full rounded-2xl" />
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

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{t("admin.settingsTitle")}</h1>
        <p className="text-sm text-muted-foreground">{t("admin.settingsSubtitle")}</p>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("admin.policySection")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-5">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1">
              <Label className="text-sm font-medium" htmlFor="policy-reg">
                {t("admin.policyRegLabel")}
              </Label>
              <p className="text-xs text-muted-foreground">{t("admin.policyRegDesc")}</p>
            </div>
            <Switch
              checked={data.registration_enabled}
              disabled={savingSwitch}
              id="policy-reg"
              onCheckedChange={(v) => void handleTogglePolicy({ registration_enabled: Boolean(v) })}
            />
          </div>

          <div className="flex items-start justify-between gap-4 border-t pt-5">
            <div className="space-y-1">
              <Label className="text-sm font-medium" htmlFor="policy-verify">
                {t("admin.policyVerifyLabel")}
              </Label>
              <p className="text-xs text-muted-foreground">{t("admin.policyVerifyDesc")}</p>
            </div>
            <Switch
              checked={data.email_verification_enabled}
              disabled={savingSwitch}
              id="policy-verify"
              onCheckedChange={(v) =>
                void handleTogglePolicy({ email_verification_enabled: Boolean(v) })
              }
            />
          </div>

          <div className="flex items-start justify-between gap-4 border-t pt-5">
            <div className="space-y-1">
              <Label className="text-sm font-medium" htmlFor="policy-email-login">
                {t("admin.policyEmailLoginLabel")}
              </Label>
              <p className="text-xs text-muted-foreground">{t("admin.policyEmailLoginDesc")}</p>
            </div>
            <Switch
              checked={data.email_login_enabled}
              disabled={savingSwitch}
              id="policy-email-login"
              onCheckedChange={(v) => void handleTogglePolicy({ email_login_enabled: Boolean(v) })}
            />
          </div>

          <div className="flex flex-wrap items-center justify-between gap-4 border-t pt-5">
            <div className="space-y-1">
              <div className="text-sm font-medium">{t("admin.sessionPolicyTitle")}</div>
              <p className="text-xs text-muted-foreground tabular-nums">
                {t("admin.sessionPolicySummary", {
                  idle: data.session_idle_hours ?? 168,
                  max: data.session_max_hours ?? 720,
                })}
              </p>
            </div>
            <Button onClick={openSessionModal} size="sm" variant="outline">
              <EditIcon />
              {t("common.edit")}
            </Button>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("admin.templatesSection")}</CardTitle>
          <CardDescription>{t("admin.templatesHint")}</CardDescription>
          <CardAction>
            <Button
              loading={reloading}
              onClick={handleReloadTemplates}
              size="sm"
              variant="outline"
            >
              <RefreshCwIcon />
              {t("admin.templatesReloadBtn")}
            </Button>
          </CardAction>
        </CardHeader>
        <CardContent className="grid gap-4 text-sm sm:grid-cols-3">
          <div className="space-y-1">
            <div className="text-xs text-muted-foreground">{t("admin.templatesDirLabel")}</div>
            <div className="break-all font-mono text-xs">
              {data.custom_templates_dir || t("admin.templatesDirUnset")}
            </div>
          </div>
          <div className="space-y-1">
            <div className="text-xs text-muted-foreground">
              {t("admin.templatesStatusLabel")}
            </div>
            <div>
              <Badge variant={data.custom_templates_active ? "success" : "secondary"}>
                {data.custom_templates_active
                  ? t("admin.templatesActive")
                  : t("admin.templatesInactive")}
              </Badge>
            </div>
          </div>
          <div className="space-y-1">
            <div className="text-xs text-muted-foreground">{t("admin.templatesLoadedAt")}</div>
            <div className="text-xs text-muted-foreground">
              {data.templates_loaded_at ? formatTime(data.templates_loaded_at) : "—"}
            </div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-base">
            <KeyRoundIcon className="size-4" />
            {t("admin.keysSectionTitle")}
          </CardTitle>
          <CardDescription>{t("admin.keysSectionDesc")}</CardDescription>
          <CardAction>
            <AlertDialog>
              <AlertDialogTrigger
                render={<Button loading={rotatingKey} size="sm" variant="outline" />}
              >
                <RotateCwIcon />
                {t("admin.keysRotateBtn")}
              </AlertDialogTrigger>
              <AlertDialogPopup>
                <AlertDialogHeader>
                  <AlertDialogTitle>{t("admin.keysRotateConfirmTitle")}</AlertDialogTitle>
                  <AlertDialogDescription>{t("admin.keysRotateConfirmDesc")}</AlertDialogDescription>
                </AlertDialogHeader>
                <AlertDialogFooter>
                  <AlertDialogClose render={<Button variant="outline" />}>
                    {t("common.cancel")}
                  </AlertDialogClose>
                  <AlertDialogClose
                    render={<Button onClick={() => void handleRotateKey()} />}
                  >
                    {t("common.confirm")}
                  </AlertDialogClose>
                </AlertDialogFooter>
              </AlertDialogPopup>
            </AlertDialog>
          </CardAction>
        </CardHeader>
        <CardContent>
          <div className="divide-y rounded-lg border">
            {keys.map((k) => (
              <div
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm"
                key={k.id}
              >
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono text-xs font-medium">{k.id}</span>
                    <Badge variant={k.status === "active" ? "success" : "secondary"}>
                      {k.status === "active"
                        ? t("admin.keysStatusActive")
                        : t("admin.keysStatusVerifyOnly")}
                    </Badge>
                    <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]">
                      {k.algorithm}
                    </span>
                  </div>
                  <div className="text-xs text-muted-foreground">{formatTime(k.created_at)}</div>
                </div>
                {k.status !== "active" && (
                  <Button
                    loading={deletingKeyId === k.id}
                    onClick={() => void handleDeleteKey(k.id)}
                    size="sm"
                    variant="outline"
                  >
                    <Trash2Icon className="size-3.5" />
                    {t("common.delete")}
                  </Button>
                )}
              </div>
            ))}
          </div>
        </CardContent>
      </Card>

      {bootstrap?.user?.is_owner && (
      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("admin.backupSectionTitle")}</CardTitle>
          <CardDescription>{t("admin.backupSectionDesc")}</CardDescription>
          <CardAction>
            <Button
              loading={downloadingBackup}
              onClick={() => void handleDownloadBackup()}
              size="sm"
              variant="outline"
            >
              <DownloadIcon />
              {t("admin.backupDownloadBtn")}
            </Button>
          </CardAction>
        </CardHeader>
      </Card>
      )}

      {/* Session Lifecycle Modal (numeric inputs) */}
      <Dialog onOpenChange={setSessionModalOpen} open={sessionModalOpen}>
        <DialogPopup>
          <form className="contents" onSubmit={handleSaveSessionPolicy}>
            <DialogHeader>
              <DialogTitle>{t("admin.sessionPolicyEditTitle")}</DialogTitle>
            </DialogHeader>
            <DialogPanel>
              <div className="space-y-4">
                <div className="flex flex-col gap-2">
                  <Label htmlFor="policy-idle">{t("admin.sessionIdleLabel")}</Label>
                  <Input
                    autoFocus
                    id="policy-idle"
                    max={8760}
                    min={1}
                    onChange={(e) => setIdleHours(e.target.value)}
                    required
                    type="number"
                    value={idleHours}
                  />
                  <p className="text-xs text-muted-foreground">{t("admin.sessionIdleDesc")}</p>
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="policy-max">{t("admin.sessionMaxLabel")}</Label>
                  <Input
                    id="policy-max"
                    max={8760}
                    min={1}
                    onChange={(e) => setMaxHours(e.target.value)}
                    required
                    type="number"
                    value={maxHours}
                  />
                  <p className="text-xs text-muted-foreground">{t("admin.sessionMaxDesc")}</p>
                </div>
              </div>
            </DialogPanel>
            <DialogFooter>
              <DialogClose render={<Button variant="outline" />}>{t("common.cancel")}</DialogClose>
              <Button loading={savingSession} type="submit">
                {t("common.save")}
              </Button>
            </DialogFooter>
          </form>
        </DialogPopup>
      </Dialog>
    </div>
  );
}
