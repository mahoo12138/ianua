import {
  HardDriveIcon,
  MailIcon,
  SendIcon,
  Settings2Icon,
  ShieldCheckIcon,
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
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogPanel,
  DialogPopup,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { toastManager } from "@/components/ui/toast";
import { api, type AdminConfigResponse } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

export function IntegrationsPage() {
  const { t, translateError } = useI18n();
  const [cfg, setCfg] = useState<AdminConfigResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState("");

  // SMTP modal state
  const [smtpEditOpen, setSmtpEditOpen] = useState(false);
  const [smtpTestOpen, setSmtpTestOpen] = useState(false);
  const [smtpURI, setSmtpURI] = useState("");
  const [smtpFrom, setSmtpFrom] = useState("");
  const [smtpTestRecipient, setSmtpTestRecipient] = useState("");
  const [savingSMTP, setSavingSMTP] = useState(false);
  const [testingSMTP, setTestingSMTP] = useState(false);

  // S3 modal state
  const [s3EditOpen, setS3EditOpen] = useState(false);
  const [s3Endpoint, setS3Endpoint] = useState("");
  const [s3Bucket, setS3Bucket] = useState("");
  const [s3Region, setS3Region] = useState("us-east-1");
  const [s3AccessKey, setS3AccessKey] = useState("");
  const [s3SecretKey, setS3SecretKey] = useState("");
  const [s3PublicURL, setS3PublicURL] = useState("");
  const [savingS3, setSavingS3] = useState(false);
  const [testingS3, setTestingS3] = useState(false);

  // GateCHA modal state
  const [gatechaEditOpen, setGatechaEditOpen] = useState(false);
  const [gatechaPub, setGatechaPub] = useState("");
  const [gatechaInt, setGatechaInt] = useState("");
  const [gatechaKey, setGatechaKey] = useState("");
  const [savingGatecha, setSavingGatecha] = useState(false);
  const [testingGatecha, setTestingGatecha] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.adminConfig();
      setCfg(res);
      setErrMsg("");
    } catch (err) {
      setErrMsg(translateError(err));
    } finally {
      setLoading(false);
    }
  }, [translateError]);

  useEffect(() => {
    void load();
  }, [load]);

  const sourceBadge = (source: "database" | "env" | "none") => {
    if (source === "database") {
      return <Badge variant="success">{t("admin.sourceDatabase")}</Badge>;
    }
    if (source === "env") {
      return <Badge variant="secondary">{t("admin.sourceEnv")}</Badge>;
    }
    return <Badge variant="outline">{t("admin.sourceNone")}</Badge>;
  };

  const openSmtpEdit = () => {
    if (!cfg) return;
    setSmtpURI("");
    setSmtpFrom(cfg.smtp.from);
    setSmtpEditOpen(true);
  };

  const openS3Edit = () => {
    if (!cfg) return;
    setS3Endpoint(cfg.s3.endpoint);
    setS3Bucket(cfg.s3.bucket);
    setS3Region(cfg.s3.region || "us-east-1");
    setS3AccessKey(cfg.s3.access_key);
    setS3SecretKey("");
    setS3PublicURL(cfg.s3.public_url);
    setS3EditOpen(true);
  };

  const openGatechaEdit = () => {
    if (!cfg) return;
    setGatechaPub(cfg.gatecha.public_url);
    setGatechaInt(cfg.gatecha.internal_url);
    setGatechaKey("");
    setGatechaEditOpen(true);
  };

  const handleSaveSMTP = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingSMTP(true);
    try {
      const res = await api.adminUpdateSMTP({
        smtp_uri: smtpURI.trim(),
        smtp_from: smtpFrom.trim(),
      });
      setCfg(res);
      setSmtpEditOpen(false);
      toastManager.add({ title: t("admin.smtpSavedMsg"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingSMTP(false);
    }
  };

  const handleResetSMTP = async () => {
    setSavingSMTP(true);
    try {
      const res = await api.adminUpdateSMTP({ reset_to_env: true });
      setCfg(res);
      toastManager.add({ title: t("admin.resetToEnvDone"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingSMTP(false);
    }
  };

  const handleTestSMTP = async (e: React.FormEvent) => {
    e.preventDefault();
    setTestingSMTP(true);
    try {
      const res = await api.adminTestSMTP(smtpTestRecipient.trim());
      setSmtpTestOpen(false);
      setSmtpTestRecipient("");
      toastManager.add({
        title: t("admin.smtpTestOk", { email: res.recipient }),
        type: "success",
      });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setTestingSMTP(false);
    }
  };

  const handleSaveS3 = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingS3(true);
    try {
      const res = await api.adminUpdateS3({
        endpoint: s3Endpoint.trim(),
        bucket: s3Bucket.trim(),
        region: s3Region.trim(),
        access_key: s3AccessKey.trim(),
        secret_key: s3SecretKey.trim(),
        public_url: s3PublicURL.trim(),
      });
      setCfg(res);
      setS3EditOpen(false);
      toastManager.add({ title: t("admin.s3SavedMsg"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingS3(false);
    }
  };

  const handleResetS3 = async () => {
    setSavingS3(true);
    try {
      const res = await api.adminUpdateS3({ reset_to_env: true });
      setCfg(res);
      toastManager.add({ title: t("admin.resetToEnvDone"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingS3(false);
    }
  };

  const handleTestS3 = async () => {
    setTestingS3(true);
    try {
      await api.adminTestS3();
      toastManager.add({ title: t("admin.s3TestOk"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setTestingS3(false);
    }
  };

  const handleSaveGatecha = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingGatecha(true);
    try {
      const res = await api.adminUpdateGatecha({
        public_url: gatechaPub.trim(),
        internal_url: gatechaInt.trim(),
        api_key: gatechaKey.trim(),
      });
      setCfg(res);
      setGatechaEditOpen(false);
      toastManager.add({ title: t("admin.gatechaSavedMsg"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingGatecha(false);
    }
  };

  const handleResetGatecha = async () => {
    setSavingGatecha(true);
    try {
      const res = await api.adminUpdateGatecha({ reset_to_env: true });
      setCfg(res);
      toastManager.add({ title: t("admin.resetToEnvDone"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingGatecha(false);
    }
  };

  const handleTestGatecha = async () => {
    setTestingGatecha(true);
    try {
      await api.adminTestGatecha();
      toastManager.add({ title: t("admin.gatechaTestOk"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setTestingGatecha(false);
    }
  };

  if (loading) {
    return (
      <div className="space-y-4">
        <Skeleton className="h-36 w-full rounded-2xl" />
        <Skeleton className="h-36 w-full rounded-2xl" />
        <Skeleton className="h-36 w-full rounded-2xl" />
      </div>
    );
  }

  if (errMsg || !cfg) {
    return (
      <Alert variant="error">
        <AlertDescription>{errMsg || t("errors.internal_error")}</AlertDescription>
      </Alert>
    );
  }

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{t("admin.integrationsTitle")}</h1>
        <p className="text-sm text-muted-foreground">{t("admin.integrationsSubtitle")}</p>
      </div>

      {/* SMTP */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center gap-2">
            <MailIcon className="size-4 text-muted-foreground" />
            <CardTitle className="text-base">{t("admin.smtpSectionTitle")}</CardTitle>
            {sourceBadge(cfg.smtp.source)}
          </div>
          <CardDescription>{t("admin.smtpSectionDesc")}</CardDescription>
          <CardAction className="flex flex-wrap items-center gap-2">
            {cfg.smtp.source === "database" && (
              <AlertDialog>
                <AlertDialogTrigger render={<Button size="sm" variant="ghost" />}>
                  {t("admin.resetToEnvBtn")}
                </AlertDialogTrigger>
                <AlertDialogPopup>
                  <AlertDialogHeader>
                    <AlertDialogTitle>{t("admin.resetToEnvConfirmTitle")}</AlertDialogTitle>
                    <AlertDialogDescription>{t("admin.resetToEnvConfirmDesc")}</AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogClose render={<Button variant="outline" />}>
                      {t("common.cancel")}
                    </AlertDialogClose>
                    <AlertDialogClose
                      render={<Button onClick={() => void handleResetSMTP()} variant="destructive" />}
                    >
                      {t("common.confirm")}
                    </AlertDialogClose>
                  </AlertDialogFooter>
                </AlertDialogPopup>
              </AlertDialog>
            )}
            {cfg.smtp.source !== "none" && (
              <Button
                onClick={() => setSmtpTestOpen(true)}
                size="sm"
                variant="outline"
              >
                <SendIcon />
                {t("admin.smtpTestBtn")}
              </Button>
            )}
            <Button onClick={openSmtpEdit} size="sm" variant="outline">
              <Settings2Icon />
              {t("common.configure")}
            </Button>
          </CardAction>
        </CardHeader>
        {cfg.smtp.source !== "none" && (
          <CardContent>
            <dl className="grid gap-x-6 gap-y-2.5 text-sm sm:grid-cols-[140px_1fr]">
              <dt className="text-muted-foreground">{t("admin.smtpURILabel")}</dt>
              <dd className="min-w-0">
                <code className="break-all font-mono text-xs">{cfg.smtp.uri_masked || "—"}</code>
              </dd>
              <dt className="text-muted-foreground">{t("admin.smtpFromLabel")}</dt>
              <dd>{cfg.smtp.from || "—"}</dd>
            </dl>
          </CardContent>
        )}
      </Card>

      {/* S3 */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center gap-2">
            <HardDriveIcon className="size-4 text-muted-foreground" />
            <CardTitle className="text-base">{t("admin.s3SectionTitle")}</CardTitle>
            {sourceBadge(cfg.s3.source)}
          </div>
          <CardDescription>{t("admin.s3SectionDesc")}</CardDescription>
          <CardAction className="flex flex-wrap items-center gap-2">
            {cfg.s3.source === "database" && (
              <AlertDialog>
                <AlertDialogTrigger render={<Button size="sm" variant="ghost" />}>
                  {t("admin.resetToEnvBtn")}
                </AlertDialogTrigger>
                <AlertDialogPopup>
                  <AlertDialogHeader>
                    <AlertDialogTitle>{t("admin.resetToEnvConfirmTitle")}</AlertDialogTitle>
                    <AlertDialogDescription>{t("admin.resetToEnvConfirmDesc")}</AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogClose render={<Button variant="outline" />}>
                      {t("common.cancel")}
                    </AlertDialogClose>
                    <AlertDialogClose
                      render={<Button onClick={() => void handleResetS3()} variant="destructive" />}
                    >
                      {t("common.confirm")}
                    </AlertDialogClose>
                  </AlertDialogFooter>
                </AlertDialogPopup>
              </AlertDialog>
            )}
            {cfg.s3.source !== "none" && (
              <Button
                loading={testingS3}
                onClick={() => void handleTestS3()}
                size="sm"
                variant="outline"
              >
                {t("admin.s3TestBtn")}
              </Button>
            )}
            <Button onClick={openS3Edit} size="sm" variant="outline">
              <Settings2Icon />
              {t("common.configure")}
            </Button>
          </CardAction>
        </CardHeader>
        {cfg.s3.source !== "none" && (
          <CardContent>
            <dl className="grid gap-x-6 gap-y-2.5 text-sm sm:grid-cols-[140px_1fr]">
              <dt className="text-muted-foreground">{t("admin.s3EndpointLabel")}</dt>
              <dd className="min-w-0">
                <code className="break-all font-mono text-xs">{cfg.s3.endpoint || "—"}</code>
              </dd>
              <dt className="text-muted-foreground">
                {t("admin.s3BucketLabel")} / {t("admin.s3RegionLabel")}
              </dt>
              <dd className="font-mono text-xs">
                {cfg.s3.bucket || "—"} · {cfg.s3.region || "us-east-1"}
              </dd>
              <dt className="text-muted-foreground">{t("admin.s3PublicURLLabel")}</dt>
              <dd className="min-w-0">
                <code className="break-all font-mono text-xs">{cfg.s3.public_url || "—"}</code>
              </dd>
              <dt className="text-muted-foreground">{t("admin.s3AccessKeyLabel")}</dt>
              <dd className="flex flex-wrap items-center gap-2">
                <code className="font-mono text-xs">{cfg.s3.access_key || "—"}</code>
                <Badge size="sm" variant={cfg.s3.has_secret_key ? "secondary" : "outline"}>
                  Secret: {cfg.s3.has_secret_key ? t("common.configured") : t("common.notSet")}
                </Badge>
              </dd>
            </dl>
          </CardContent>
        )}
      </Card>

      {/* GateCHA */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center gap-2">
            <ShieldCheckIcon className="size-4 text-muted-foreground" />
            <CardTitle className="text-base">{t("admin.gatechaSectionTitle")}</CardTitle>
            {sourceBadge(cfg.gatecha.source)}
          </div>
          <CardDescription>{t("admin.gatechaSectionDesc")}</CardDescription>
          <CardAction className="flex flex-wrap items-center gap-2">
            {cfg.gatecha.source === "database" && (
              <AlertDialog>
                <AlertDialogTrigger render={<Button size="sm" variant="ghost" />}>
                  {t("admin.resetToEnvBtn")}
                </AlertDialogTrigger>
                <AlertDialogPopup>
                  <AlertDialogHeader>
                    <AlertDialogTitle>{t("admin.resetToEnvConfirmTitle")}</AlertDialogTitle>
                    <AlertDialogDescription>{t("admin.resetToEnvConfirmDesc")}</AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogClose render={<Button variant="outline" />}>
                      {t("common.cancel")}
                    </AlertDialogClose>
                    <AlertDialogClose
                      render={
                        <Button onClick={() => void handleResetGatecha()} variant="destructive" />
                      }
                    >
                      {t("common.confirm")}
                    </AlertDialogClose>
                  </AlertDialogFooter>
                </AlertDialogPopup>
              </AlertDialog>
            )}
            {cfg.gatecha.source !== "none" && (
              <Button
                loading={testingGatecha}
                onClick={() => void handleTestGatecha()}
                size="sm"
                variant="outline"
              >
                {t("admin.gatechaTestBtn")}
              </Button>
            )}
            <Button onClick={openGatechaEdit} size="sm" variant="outline">
              <Settings2Icon />
              {t("common.configure")}
            </Button>
          </CardAction>
        </CardHeader>
        {cfg.gatecha.source !== "none" && (
          <CardContent>
            <dl className="grid gap-x-6 gap-y-2.5 text-sm sm:grid-cols-[140px_1fr]">
              <dt className="text-muted-foreground">{t("admin.gatechaPublicURLLabel")}</dt>
              <dd className="min-w-0">
                <code className="break-all font-mono text-xs">{cfg.gatecha.public_url || "—"}</code>
              </dd>
              <dt className="text-muted-foreground">{t("admin.gatechaInternalURLLabel")}</dt>
              <dd className="min-w-0">
                <code className="break-all font-mono text-xs">
                  {cfg.gatecha.internal_url || "—"}
                </code>
              </dd>
              <dt className="text-muted-foreground">{t("admin.gatechaAPIKeyLabel")}</dt>
              <dd>
                <Badge size="sm" variant={cfg.gatecha.has_api_key ? "secondary" : "outline"}>
                  {cfg.gatecha.has_api_key ? t("common.configured") : t("common.notSet")}
                </Badge>
              </dd>
            </dl>
          </CardContent>
        )}
      </Card>

      {/* SMTP Config Modal */}
      <Dialog onOpenChange={setSmtpEditOpen} open={smtpEditOpen}>
        <DialogPopup>
          <form className="contents" onSubmit={handleSaveSMTP}>
            <DialogHeader>
              <DialogTitle>{t("admin.smtpEditTitle")}</DialogTitle>
              <DialogDescription>{t("admin.smtpSectionDesc")}</DialogDescription>
            </DialogHeader>
            <DialogPanel>
              <div className="space-y-4">
                {cfg.smtp.uri_masked && (
                  <p className="break-all rounded-lg border bg-muted/40 px-3 py-2 font-mono text-xs text-muted-foreground">
                    {t("admin.smtpCurrentMasked", { uri: cfg.smtp.uri_masked })}
                  </p>
                )}
                <div className="flex flex-col gap-2">
                  <Label htmlFor="smtp-uri">{t("admin.smtpURILabel")}</Label>
                  <Input
                    autoComplete="off"
                    autoFocus
                    id="smtp-uri"
                    onChange={(e) => setSmtpURI(e.target.value)}
                    placeholder={t("admin.smtpURIPlaceholder")}
                    value={smtpURI}
                  />
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="smtp-from">{t("admin.smtpFromLabel")}</Label>
                  <Input
                    id="smtp-from"
                    onChange={(e) => setSmtpFrom(e.target.value)}
                    placeholder={t("admin.smtpFromPlaceholder")}
                    value={smtpFrom}
                  />
                </div>
              </div>
            </DialogPanel>
            <DialogFooter>
              <DialogClose render={<Button variant="outline" />}>{t("common.cancel")}</DialogClose>
              <Button loading={savingSMTP} type="submit">
                {t("common.save")}
              </Button>
            </DialogFooter>
          </form>
        </DialogPopup>
      </Dialog>

      {/* SMTP Test Modal */}
      <Dialog onOpenChange={setSmtpTestOpen} open={smtpTestOpen}>
        <DialogPopup>
          <form className="contents" onSubmit={handleTestSMTP}>
            <DialogHeader>
              <DialogTitle>{t("admin.smtpTestTitle")}</DialogTitle>
            </DialogHeader>
            <DialogPanel>
              <div className="flex flex-col gap-2">
                <Label htmlFor="smtp-test-recipient">{t("admin.smtpTestRecipientLabel")}</Label>
                <Input
                  autoFocus
                  id="smtp-test-recipient"
                  onChange={(e) => setSmtpTestRecipient(e.target.value)}
                  placeholder={t("admin.smtpTestRecipientPlaceholder")}
                  type="email"
                  value={smtpTestRecipient}
                />
              </div>
            </DialogPanel>
            <DialogFooter>
              <DialogClose render={<Button variant="outline" />}>{t("common.cancel")}</DialogClose>
              <Button loading={testingSMTP} type="submit">
                <SendIcon />
                {t("admin.smtpTestBtn")}
              </Button>
            </DialogFooter>
          </form>
        </DialogPopup>
      </Dialog>

      {/* S3 Config Modal */}
      <Dialog onOpenChange={setS3EditOpen} open={s3EditOpen}>
        <DialogPopup className="max-w-xl">
          <form className="contents" onSubmit={handleSaveS3}>
            <DialogHeader>
              <DialogTitle>{t("admin.s3EditTitle")}</DialogTitle>
              <DialogDescription>{t("admin.s3SectionDesc")}</DialogDescription>
            </DialogHeader>
            <DialogPanel>
              <div className="grid gap-4 sm:grid-cols-2">
                <div className="flex flex-col gap-2">
                  <Label htmlFor="s3-endpoint">{t("admin.s3EndpointLabel")}</Label>
                  <Input
                    autoFocus
                    id="s3-endpoint"
                    onChange={(e) => setS3Endpoint(e.target.value)}
                    placeholder="https://s3.example.com"
                    value={s3Endpoint}
                  />
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="s3-bucket">{t("admin.s3BucketLabel")}</Label>
                  <Input
                    id="s3-bucket"
                    onChange={(e) => setS3Bucket(e.target.value)}
                    value={s3Bucket}
                  />
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="s3-region">{t("admin.s3RegionLabel")}</Label>
                  <Input
                    id="s3-region"
                    onChange={(e) => setS3Region(e.target.value)}
                    value={s3Region}
                  />
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="s3-pub">{t("admin.s3PublicURLLabel")}</Label>
                  <Input
                    id="s3-pub"
                    onChange={(e) => setS3PublicURL(e.target.value)}
                    placeholder="https://cdn.example.com"
                    value={s3PublicURL}
                  />
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="s3-ak">{t("admin.s3AccessKeyLabel")}</Label>
                  <Input
                    id="s3-ak"
                    onChange={(e) => setS3AccessKey(e.target.value)}
                    value={s3AccessKey}
                  />
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="s3-sk">{t("admin.s3SecretKeyLabel")}</Label>
                  <Input
                    autoComplete="new-password"
                    id="s3-sk"
                    onChange={(e) => setS3SecretKey(e.target.value)}
                    placeholder={t("admin.s3SecretPlaceholder")}
                    type="password"
                    value={s3SecretKey}
                  />
                </div>
              </div>
            </DialogPanel>
            <DialogFooter>
              <DialogClose render={<Button variant="outline" />}>{t("common.cancel")}</DialogClose>
              <Button loading={savingS3} type="submit">
                {t("common.save")}
              </Button>
            </DialogFooter>
          </form>
        </DialogPopup>
      </Dialog>

      {/* GateCHA Config Modal */}
      <Dialog onOpenChange={setGatechaEditOpen} open={gatechaEditOpen}>
        <DialogPopup>
          <form className="contents" onSubmit={handleSaveGatecha}>
            <DialogHeader>
              <DialogTitle>{t("admin.gatechaEditTitle")}</DialogTitle>
              <DialogDescription>{t("admin.gatechaSectionDesc")}</DialogDescription>
            </DialogHeader>
            <DialogPanel>
              <div className="space-y-4">
                <div className="flex flex-col gap-2">
                  <Label htmlFor="gc-pub">{t("admin.gatechaPublicURLLabel")}</Label>
                  <Input
                    autoFocus
                    id="gc-pub"
                    onChange={(e) => setGatechaPub(e.target.value)}
                    placeholder="https://gatecha.example.com"
                    value={gatechaPub}
                  />
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="gc-int">{t("admin.gatechaInternalURLLabel")}</Label>
                  <Input
                    id="gc-int"
                    onChange={(e) => setGatechaInt(e.target.value)}
                    placeholder="http://gatecha:8080"
                    value={gatechaInt}
                  />
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="gc-key">{t("admin.gatechaAPIKeyLabel")}</Label>
                  <Input
                    autoComplete="new-password"
                    id="gc-key"
                    onChange={(e) => setGatechaKey(e.target.value)}
                    placeholder={t("admin.gatechaAPIKeyPlaceholder")}
                    type="password"
                    value={gatechaKey}
                  />
                </div>
              </div>
            </DialogPanel>
            <DialogFooter>
              <DialogClose render={<Button variant="outline" />}>{t("common.cancel")}</DialogClose>
              <Button loading={savingGatecha} type="submit">
                {t("common.save")}
              </Button>
            </DialogFooter>
          </form>
        </DialogPopup>
      </Dialog>
    </div>
  );
}
