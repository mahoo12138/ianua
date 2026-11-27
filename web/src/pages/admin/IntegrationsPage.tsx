import { SendIcon } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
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

  // SMTP
  const [smtpURI, setSmtpURI] = useState("");
  const [smtpFrom, setSmtpFrom] = useState("");
  const [smtpTestRecipient, setSmtpTestRecipient] = useState("");
  const [savingSMTP, setSavingSMTP] = useState(false);
  const [testingSMTP, setTestingSMTP] = useState(false);

  // S3
  const [s3Endpoint, setS3Endpoint] = useState("");
  const [s3Bucket, setS3Bucket] = useState("");
  const [s3Region, setS3Region] = useState("us-east-1");
  const [s3AccessKey, setS3AccessKey] = useState("");
  const [s3SecretKey, setS3SecretKey] = useState("");
  const [s3PublicURL, setS3PublicURL] = useState("");
  const [savingS3, setSavingS3] = useState(false);
  const [testingS3, setTestingS3] = useState(false);

  // GateCHA
  const [gatechaPub, setGatechaPub] = useState("");
  const [gatechaInt, setGatechaInt] = useState("");
  const [gatechaKey, setGatechaKey] = useState("");
  const [savingGatecha, setSavingGatecha] = useState(false);
  const [testingGatecha, setTestingGatecha] = useState(false);

  const syncFromResponse = (res: AdminConfigResponse) => {
    setCfg(res);
    setSmtpURI("");
    setSmtpFrom(res.smtp.from);
    setS3Endpoint(res.s3.endpoint);
    setS3Bucket(res.s3.bucket);
    setS3Region(res.s3.region || "us-east-1");
    setS3AccessKey(res.s3.access_key);
    setS3SecretKey("");
    setS3PublicURL(res.s3.public_url);
    setGatechaPub(res.gatecha.public_url);
    setGatechaInt(res.gatecha.internal_url);
    setGatechaKey("");
  };

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.adminConfig();
      syncFromResponse(res);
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

  const handleSaveSMTP = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingSMTP(true);
    try {
      const res = await api.adminUpdateSMTP({
        smtp_uri: smtpURI.trim(),
        smtp_from: smtpFrom.trim(),
      });
      syncFromResponse(res);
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
      syncFromResponse(res);
      toastManager.add({ title: t("admin.resetToEnvDone"), type: "success" });
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingSMTP(false);
    }
  };

  const handleTestSMTP = async () => {
    setTestingSMTP(true);
    try {
      const res = await api.adminTestSMTP(smtpTestRecipient.trim());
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
      syncFromResponse(res);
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
      syncFromResponse(res);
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
      syncFromResponse(res);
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
      syncFromResponse(res);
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
        <Skeleton className="h-52 w-full rounded-2xl" />
        <Skeleton className="h-52 w-full rounded-2xl" />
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
            <CardTitle className="text-base">{t("admin.smtpSectionTitle")}</CardTitle>
            {sourceBadge(cfg.smtp.source)}
          </div>
          <CardDescription>{t("admin.smtpSectionDesc")}</CardDescription>
          {cfg.smtp.source === "database" && (
            <CardAction>
              <Button onClick={() => void handleResetSMTP()} size="sm" variant="outline">
                {t("admin.resetToEnvBtn")}
              </Button>
            </CardAction>
          )}
        </CardHeader>
        <form onSubmit={handleSaveSMTP}>
          <CardContent className="space-y-4">
            {cfg.smtp.uri_masked && (
              <p className="font-mono text-xs text-muted-foreground">
                {t("admin.smtpCurrentMasked", { uri: cfg.smtp.uri_masked })}
              </p>
            )}
            <div className="grid gap-4 sm:grid-cols-2">
              <div className="flex flex-col gap-2">
                <Label htmlFor="smtp-uri">{t("admin.smtpURILabel")}</Label>
                <Input
                  autoComplete="off"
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
          </CardContent>
          <CardFooter className="flex flex-wrap items-center justify-between gap-3">
            <Button loading={savingSMTP} type="submit">
              {t("common.save")}
            </Button>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                className="w-56"
                onChange={(e) => setSmtpTestRecipient(e.target.value)}
                placeholder={t("admin.smtpTestRecipientPlaceholder")}
                type="email"
                value={smtpTestRecipient}
              />
              <Button
                loading={testingSMTP}
                onClick={() => void handleTestSMTP()}
                type="button"
                variant="outline"
              >
                <SendIcon className="size-3.5" />
                {t("admin.smtpTestBtn")}
              </Button>
            </div>
          </CardFooter>
        </form>
      </Card>

      {/* S3 */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle className="text-base">{t("admin.s3SectionTitle")}</CardTitle>
            {sourceBadge(cfg.s3.source)}
          </div>
          <CardDescription>{t("admin.s3SectionDesc")}</CardDescription>
          {cfg.s3.source === "database" && (
            <CardAction>
              <Button onClick={() => void handleResetS3()} size="sm" variant="outline">
                {t("admin.resetToEnvBtn")}
              </Button>
            </CardAction>
          )}
        </CardHeader>
        <form onSubmit={handleSaveS3}>
          <CardContent className="grid gap-4 sm:grid-cols-2">
            <div className="flex flex-col gap-2">
              <Label htmlFor="s3-endpoint">{t("admin.s3EndpointLabel")}</Label>
              <Input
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
          </CardContent>
          <CardFooter className="flex flex-wrap items-center justify-between gap-3">
            <Button loading={savingS3} type="submit">
              {t("common.save")}
            </Button>
            <Button
              loading={testingS3}
              onClick={() => void handleTestS3()}
              type="button"
              variant="outline"
            >
              {t("admin.s3TestBtn")}
            </Button>
          </CardFooter>
        </form>
      </Card>

      {/* GateCHA */}
      <Card>
        <CardHeader>
          <div className="flex flex-wrap items-center gap-2">
            <CardTitle className="text-base">{t("admin.gatechaSectionTitle")}</CardTitle>
            {sourceBadge(cfg.gatecha.source)}
          </div>
          <CardDescription>{t("admin.gatechaSectionDesc")}</CardDescription>
          {cfg.gatecha.source === "database" && (
            <CardAction>
              <Button onClick={() => void handleResetGatecha()} size="sm" variant="outline">
                {t("admin.resetToEnvBtn")}
              </Button>
            </CardAction>
          )}
        </CardHeader>
        <form onSubmit={handleSaveGatecha}>
          <CardContent className="grid gap-4 sm:grid-cols-2">
            <div className="flex flex-col gap-2">
              <Label htmlFor="gc-pub">{t("admin.gatechaPublicURLLabel")}</Label>
              <Input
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
            <div className="flex flex-col gap-2 sm:col-span-2">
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
          </CardContent>
          <CardFooter className="flex flex-wrap items-center justify-between gap-3">
            <Button loading={savingGatecha} type="submit">
              {t("common.save")}
            </Button>
            <Button
              loading={testingGatecha}
              onClick={() => void handleTestGatecha()}
              type="button"
              variant="outline"
            >
              {t("admin.gatechaTestBtn")}
            </Button>
          </CardFooter>
        </form>
      </Card>
    </div>
  );
}
