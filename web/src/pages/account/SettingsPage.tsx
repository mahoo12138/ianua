import {
  ActivityIcon,
  AppWindowIcon,
  EditIcon,
  FingerprintIcon,
  KeyRoundIcon,
  LaptopIcon,
  Link2Icon,
  RefreshCwIcon,
  ShieldCheckIcon,
  Trash2Icon,
  UploadIcon,
  UserIcon,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { CopyButton } from "@/components/CopyButton";
import { UserAvatar } from "@/components/UserAvatar";
import { Alert, AlertAction, AlertDescription, AlertTitle } from "@/components/ui/alert";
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
import { Tabs, TabsList, TabsPanel, TabsTab } from "@/components/ui/tabs";
import { toastManager } from "@/components/ui/toast";
import {
  ApiError,
  api,
  type AuditLogDTO,
  type AvailableOAuthProviderDTO,
  type ExternalIdentityDTO,
  type MeConsentDTO,
  type MeResponse,
  type MeSessionDTO,
  type WebAuthnCredDTO,
} from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { serverUrl } from "@/lib/base";
import { useI18n } from "@/lib/i18n";
import {
  isWebAuthnSupported,
  prepCreationOptions,
  serializeAttestation,
} from "@/lib/webauthn";

type SettingsTab =
  | "profile"
  | "password"
  | "mfa"
  | "webauthn"
  | "connections"
  | "sessions"
  | "apps"
  | "activity";

function normalizeTab(raw: string | null): SettingsTab {
  if (
    raw === "password" ||
    raw === "mfa" ||
    raw === "webauthn" ||
    raw === "connections" ||
    raw === "sessions" ||
    raw === "apps" ||
    raw === "activity"
  ) {
    return raw;
  }
  return "profile";
}

function summarizeUA(ua: string): string {
  const s = ua.trim();
  if (!s) return "Unknown device";
  let browser = "Browser";
  if (s.includes("Edg/")) browser = "Edge";
  else if (s.includes("Chrome/")) browser = "Chrome";
  else if (s.includes("Firefox/")) browser = "Firefox";
  else if (s.includes("Safari/")) browser = "Safari";
  else if (s.includes("curl/")) browser = "curl";

  let os = "";
  if (s.includes("Macintosh") || s.includes("Mac OS")) os = "macOS";
  else if (s.includes("Windows")) os = "Windows";
  else if (s.includes("iPhone") || s.includes("iPad")) os = "iOS";
  else if (s.includes("Android")) os = "Android";
  else if (s.includes("Linux")) os = "Linux";
  return os ? `${browser} · ${os}` : browser;
}

export function SettingsPage() {
  const { bootstrap, refresh, requireReauth } = useAuth();
  const { t, translateError, formatTime } = useI18n();
  const [searchParams, setSearchParams] = useSearchParams();
  const tab = normalizeTab(searchParams.get("tab"));

  const [me, setMe] = useState<MeResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [loadErr, setLoadErr] = useState("");

  // Profile modal state
  const [profileOpen, setProfileOpen] = useState(false);
  const [email, setEmail] = useState("");
  const [name, setName] = useState("");
  const [savingProfile, setSavingProfile] = useState(false);
  const [uploadingAvatar, setUploadingAvatar] = useState(false);
  const avatarInputRef = useRef<HTMLInputElement>(null);

  // Verified email change modal state
  const [emailChangeOpen, setEmailChangeOpen] = useState(false);
  const [newEmailInput, setNewEmailInput] = useState("");
  const [emailChangeCode, setEmailChangeCode] = useState("");
  const [emailChangeBusy, setEmailChangeBusy] = useState(false);

  // Password modal state
  const [passwordOpen, setPasswordOpen] = useState(false);
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [savingPassword, setSavingPassword] = useState(false);

  // MFA modal state
  const [totpModalOpen, setTotpModalOpen] = useState(false);
  const [totpCode, setTotpCode] = useState("");
  const [mfaBusy, setMfaBusy] = useState(false);
  const [newRecoveryCodes, setNewRecoveryCodes] = useState<string[] | null>(null);

  // WebAuthn dialog state
  const [waDialogOpen, setWaDialogOpen] = useState(false);
  const [waKind, setWaKind] = useState<"passkey" | "webauthn">("passkey");
  const [waName, setWaName] = useState("");
  const [waErr, setWaErr] = useState("");
  const [waBusy, setWaBusy] = useState(false);

  // External Connections, Sessions, Consents & Security Activity state
  const [connections, setConnections] = useState<ExternalIdentityDTO[]>([]);
  const [availableProviders, setAvailableProviders] = useState<AvailableOAuthProviderDTO[]>([]);
  const [connectionsLoading, setConnectionsLoading] = useState(false);
  const [sessions, setSessions] = useState<MeSessionDTO[]>([]);
  const [sessionsLoading, setSessionsLoading] = useState(false);
  const [consents, setConsents] = useState<MeConsentDTO[]>([]);
  const [consentsLoading, setConsentsLoading] = useState(false);
  const [activity, setActivity] = useState<AuditLogDTO[]>([]);
  const [activityLoading, setActivityLoading] = useState(false);

  const loadMe = useCallback(async () => {
    try {
      const data = await api.me();
      setMe(data);
      setEmail(data.user.email);
      setName(data.user.name);
      setLoadErr("");
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        window.location.assign(serverUrl("/login?return_to=" + encodeURIComponent(serverUrl("/settings"))));
        return;
      }
      setLoadErr(translateError(err));
    } finally {
      setLoading(false);
    }
  }, [translateError]);

  const loadSessions = useCallback(async () => {
    setSessionsLoading(true);
    try {
      const res = await api.meSessions();
      setSessions(res.items ?? []);
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSessionsLoading(false);
    }
  }, [translateError]);

  const loadConsents = useCallback(async () => {
    setConsentsLoading(true);
    try {
      const res = await api.meConsents();
      setConsents(res.items ?? []);
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setConsentsLoading(false);
    }
  }, [translateError]);

  const loadConnections = useCallback(async () => {
    setConnectionsLoading(true);
    try {
      const res = await api.meConnections();
      setConnections(res.connections ?? []);
      setAvailableProviders(res.providers ?? []);
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setConnectionsLoading(false);
    }
  }, [translateError]);

  const loadActivity = useCallback(async () => {
    setActivityLoading(true);
    try {
      const res = await api.meActivity();
      setActivity(res.items ?? []);
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setActivityLoading(false);
    }
  }, [translateError]);

  useEffect(() => {
    void loadMe();
  }, [loadMe]);

  useEffect(() => {
    const msg = searchParams.get("msg");
    const err = searchParams.get("err");
    if (msg || err) {
      if (msg) toastManager.add({ title: msg, type: "success" });
      if (err) toastManager.add({ title: err, type: "error" });
      const next = new URLSearchParams(searchParams);
      next.delete("msg");
      next.delete("err");
      setSearchParams(next, { replace: true });
    }
  }, [searchParams, setSearchParams]);

  useEffect(() => {
    if (tab === "connections") {
      void loadConnections();
    } else if (tab === "sessions") {
      void loadSessions();
    } else if (tab === "apps") {
      void loadConsents();
    } else if (tab === "activity") {
      void loadActivity();
    }
  }, [tab, loadConnections, loadSessions, loadConsents, loadActivity]);

  const handleTabChange = (next: string) => {
    const valid = normalizeTab(next);
    setSearchParams({ tab: valid }, { replace: true });
  };

  const withReauthGuard = useCallback(
    (action: () => Promise<void> | void) => {
      if (!me?.session.privileged) {
        requireReauth(() => {
          void loadMe().then(() => action());
        });
        return;
      }
      void action();
    },
    [me?.session.privileged, requireReauth, loadMe]
  );

  const verifyRequired = bootstrap?.email_verification_enabled ?? false;

  const openProfileModal = () => {
    if (!me) return;
    setEmail(me.user.email);
    setName(me.user.name);
    setProfileOpen(true);
  };

  const openEmailChangeModal = () => {
    setNewEmailInput("");
    setEmailChangeCode("");
    setEmailChangeOpen(true);
  };

  const openPasswordModal = () => {
    setCurrentPassword("");
    setNewPassword("");
    setPasswordOpen(true);
  };

  const submitProfileSave = async () => {
    setSavingProfile(true);
    try {
      const targetEmail = verifyRequired && me ? me.user.email : email;
      const res = await api.updateProfile(targetEmail, name);
      setProfileOpen(false);
      toastManager.add({
        title: res.needs_verification ? t("settings.profileUpdatedVerify") : t("settings.profileUpdated"),
        type: "success",
      });
      await Promise.all([loadMe(), refresh()]);
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void submitProfileSave());
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingProfile(false);
    }
  };

  const handleProfileSave = async (e: React.FormEvent) => {
    e.preventDefault();
    await submitProfileSave();
  };

  const submitRequestEmailChange = async () => {
    setEmailChangeBusy(true);
    try {
      await api.requestEmailChange(newEmailInput);
      setNewEmailInput("");
      setEmailChangeCode("");
      toastManager.add({ title: t("settings.emailChangeSentMsg"), type: "success" });
      await loadMe();
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void submitRequestEmailChange());
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setEmailChangeBusy(false);
    }
  };

  const handleRequestEmailChange = async (e: React.FormEvent) => {
    e.preventDefault();
    await submitRequestEmailChange();
  };

  const handleResendEmailChange = async () => {
    if (!me?.pending_email) return;
    setEmailChangeBusy(true);
    try {
      await api.requestEmailChange(me.pending_email);
      toastManager.add({ title: t("settings.emailChangeSentMsg"), type: "success" });
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void handleResendEmailChange());
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setEmailChangeBusy(false);
    }
  };

  const submitConfirmEmailChange = async () => {
    if (!me?.pending_email) return;
    setEmailChangeBusy(true);
    try {
      await api.confirmEmailChange(me.pending_email, emailChangeCode);
      setEmailChangeCode("");
      setEmailChangeOpen(false);
      toastManager.add({ title: t("settings.emailChangeSuccessMsg"), type: "success" });
      await Promise.all([loadMe(), refresh()]);
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void submitConfirmEmailChange());
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setEmailChangeBusy(false);
    }
  };

  const handleConfirmEmailChange = async (e: React.FormEvent) => {
    e.preventDefault();
    await submitConfirmEmailChange();
  };

  const handleCancelEmailChange = async () => {
    setEmailChangeBusy(true);
    try {
      await api.cancelEmailChange();
      setEmailChangeCode("");
      setEmailChangeOpen(false);
      toastManager.add({ title: t("settings.emailChangeCanceledMsg"), type: "success" });
      await loadMe();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setEmailChangeBusy(false);
    }
  };

  const handleAvatarSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setUploadingAvatar(true);
    try {
      await api.uploadAvatar(file);
      toastManager.add({ title: t("settings.avatarUpdated"), type: "success" });
      await Promise.all([loadMe(), refresh()]);
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setUploadingAvatar(false);
    }
  };

  const handleAvatarRemove = async () => {
    setUploadingAvatar(true);
    try {
      await api.deleteAvatar();
      toastManager.add({ title: t("settings.avatarRemoved"), type: "success" });
      await Promise.all([loadMe(), refresh()]);
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setUploadingAvatar(false);
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavingPassword(true);
    try {
      await api.changePassword(currentPassword, newPassword);
      setCurrentPassword("");
      setNewPassword("");
      setPasswordOpen(false);
      toastManager.add({ title: t("settings.passwordUpdated"), type: "success" });
      await Promise.all([loadMe(), refresh()]);
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        setPasswordOpen(false);
        requireReauth(() => {
          void loadMe().then(() => setPasswordOpen(true));
        });
      } else {
        toastManager.add({ title: translateError(err), type: "error" });
      }
    } finally {
      setSavingPassword(false);
    }
  };

  const handleBeginTOTP = () => {
    withReauthGuard(async () => {
      setMfaBusy(true);
      try {
        await api.beginTOTP();
        await loadMe();
        setTotpCode("");
        setTotpModalOpen(true);
      } catch (err) {
        if (err instanceof ApiError && err.code === "reauth_required") {
          requireReauth(() => void handleBeginTOTP());
        } else {
          toastManager.add({ title: translateError(err), type: "error" });
        }
      } finally {
        setMfaBusy(false);
      }
    });
  };

  const handleConfirmTOTP = async (e: React.FormEvent) => {
    e.preventDefault();
    withReauthGuard(async () => {
      setMfaBusy(true);
      try {
        const res = await api.confirmTOTP(totpCode);
        setTotpCode("");
        setTotpModalOpen(false);
        setNewRecoveryCodes(res.recovery_codes);
        toastManager.add({ title: t("settings.totpEnabledMsg"), type: "success" });
        await loadMe();
      } catch (err) {
        if (err instanceof ApiError && err.code === "reauth_required") {
          setTotpModalOpen(false);
          requireReauth(() => void loadMe().then(() => setTotpModalOpen(true)));
        } else {
          toastManager.add({ title: translateError(err), type: "error" });
        }
      } finally {
        setMfaBusy(false);
      }
    });
  };

  const handleRegenCodes = () => {
    withReauthGuard(async () => {
      setMfaBusy(true);
      try {
        const res = await api.regenerateRecoveryCodes();
        setNewRecoveryCodes(res.recovery_codes);
        toastManager.add({ title: t("settings.recoveryCodesRegenMsg"), type: "success" });
        await loadMe();
      } catch (err) {
        if (err instanceof ApiError && err.code === "reauth_required") {
          requireReauth(() => void handleRegenCodes());
        } else {
          toastManager.add({ title: translateError(err), type: "error" });
        }
      } finally {
        setMfaBusy(false);
      }
    });
  };

  const handleDisableTOTP = () => {
    withReauthGuard(async () => {
      setMfaBusy(true);
      try {
        await api.disableTOTP();
        setNewRecoveryCodes(null);
        toastManager.add({ title: t("settings.totpDisabledMsg"), type: "success" });
        await loadMe();
      } catch (err) {
        if (err instanceof ApiError && err.code === "reauth_required") {
          requireReauth(() => void handleDisableTOTP());
        } else {
          toastManager.add({ title: translateError(err), type: "error" });
        }
      } finally {
        setMfaBusy(false);
      }
    });
  };

  const openWebAuthnModal = (kind: "passkey" | "webauthn") => {
    if (!isWebAuthnSupported()) {
      toastManager.add({ title: t("settings.waUnsupported"), type: "error" });
      return;
    }
    withReauthGuard(() => {
      setWaKind(kind);
      setWaName("");
      setWaErr("");
      setWaDialogOpen(true);
    });
  };

  const handleWebAuthnRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setWaBusy(true);
    setWaErr("");
    try {
      const begin = await api.beginWebAuthn(waKind);
      const cred = (await navigator.credentials.create({
        publicKey: prepCreationOptions(begin.publicKey),
      })) as PublicKeyCredential | null;
      if (!cred) {
        setWaBusy(false);
        return;
      }
      const fin = await api.finishWebAuthn({
        challenge_id: begin.challenge_id,
        kind: waKind,
        name: waName,
        credential: serializeAttestation(cred),
      });
      setWaDialogOpen(false);
      toastManager.add({
        title: t("settings.credAddedMsg", { name: fin.credential.name }),
        type: "success",
      });
      await Promise.all([loadMe(), refresh()]);
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        setWaDialogOpen(false);
        requireReauth(() => openWebAuthnModal(waKind));
      } else if (err instanceof ApiError) {
        setWaErr(translateError(err));
      } else if (
        err instanceof DOMException &&
        (err.name === "AbortError" || err.name === "NotAllowedError")
      ) {
        // User canceled WebAuthn prompt cleanly
      } else {
        setWaErr(t("settings.waBrowserError"));
      }
    } finally {
      setWaBusy(false);
    }
  };

  const handleDeleteWebAuthn = (credId: string) => {
    withReauthGuard(async () => {
      try {
        await api.deleteWebAuthn(credId);
        toastManager.add({ title: t("settings.credDeletedMsg"), type: "success" });
        await Promise.all([loadMe(), refresh()]);
      } catch (err) {
        if (err instanceof ApiError && err.code === "reauth_required") {
          requireReauth(() => void handleDeleteWebAuthn(credId));
        } else {
          toastManager.add({ title: translateError(err), type: "error" });
        }
      }
    });
  };

  const handleRevokeSession = async (sessionId: string) => {
    try {
      await api.meRevokeSession(sessionId);
      toastManager.add({ title: t("settings.sessionsRevokedMsg"), type: "success" });
      await loadSessions();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    }
  };

  const handleRevokeOtherSessions = async () => {
    try {
      await api.meRevokeOtherSessions();
      toastManager.add({ title: t("settings.sessionsOthersRevokedMsg"), type: "success" });
      await loadSessions();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    }
  };

  const handleRevokeConsent = async (clientId: string) => {
    try {
      await api.meRevokeConsent(clientId);
      toastManager.add({ title: t("settings.consentsRevokedMsg"), type: "success" });
      await loadConsents();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    }
  };

  const handleUnbindConnection = (connectionId: string) => {
    withReauthGuard(async () => {
      try {
        await api.meDeleteConnection(connectionId);
        toastManager.add({ title: t("settings.connectionsUnboundMsg"), type: "success" });
        await loadConnections();
      } catch (err) {
        if (err instanceof ApiError && err.code === "reauth_required") {
          requireReauth(() => void handleUnbindConnection(connectionId));
        } else {
          toastManager.add({ title: translateError(err), type: "error" });
        }
      }
    });
  };

  if (loading) {
    return (
      <div className="mx-auto max-w-3xl space-y-4">
        <Skeleton className="h-10 w-48" />
        <Skeleton className="h-72 w-full rounded-2xl" />
      </div>
    );
  }

  if (loadErr || !me) {
    return (
      <Alert variant="error">
        <AlertDescription>{loadErr || t("errors.internal_error")}</AlertDescription>
      </Alert>
    );
  }

  const renderCredRow = (cred: WebAuthnCredDTO) => (
    <div
      key={cred.id}
      className="flex items-center justify-between gap-4 border-b py-3 last:border-b-0"
    >
      <div className="min-w-0 space-y-1">
        <div className="flex items-center gap-2">
          <span className="truncate font-medium text-sm">{cred.name}</span>
          {cred.clone_warning && (
            <Badge variant="error">{t("settings.credCloneWarning")}</Badge>
          )}
        </div>
        <p className="text-xs text-muted-foreground">
          {t("settings.credAddedAt", { time: formatTime(cred.created_at) })}
          {cred.last_used_at
            ? ` · ${t("settings.credLastUsedAt", { time: formatTime(cred.last_used_at) })}`
            : ""}
        </p>
      </div>
      <AlertDialog>
        <AlertDialogTrigger render={<Button size="sm" variant="outline" />}>
          <Trash2Icon />
          {t("common.delete")}
        </AlertDialogTrigger>
        <AlertDialogPopup>
          <AlertDialogHeader>
            <AlertDialogTitle>{t("settings.credDeleteTitle")}</AlertDialogTitle>
            <AlertDialogDescription>{t("settings.credDeleteDesc")}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogClose render={<Button variant="outline" />}>
              {t("common.cancel")}
            </AlertDialogClose>
            <AlertDialogClose
              render={<Button onClick={() => handleDeleteWebAuthn(cred.id)} variant="destructive" />}
            >
              {t("common.delete")}
            </AlertDialogClose>
          </AlertDialogFooter>
        </AlertDialogPopup>
      </AlertDialog>
    </div>
  );

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">{t("settings.title")}</h1>
        <p className="text-sm text-muted-foreground">{t("settings.subtitle")}</p>
      </div>

      <Tabs onValueChange={handleTabChange} value={tab}>
        <TabsList className="flex-wrap">
          <TabsTab value="profile">
            <UserIcon className="size-4" />
            {t("settings.tabProfile")}
          </TabsTab>
          <TabsTab value="password">
            <KeyRoundIcon className="size-4" />
            {t("settings.tabPassword")}
          </TabsTab>
          <TabsTab value="mfa">
            <ShieldCheckIcon className="size-4" />
            {t("settings.tabMfa")}
          </TabsTab>
          <TabsTab value="webauthn">
            <FingerprintIcon className="size-4" />
            {t("settings.tabWebauthn")}
          </TabsTab>
          <TabsTab value="connections">
            <Link2Icon className="size-4" />
            {t("settings.tabConnections")}
          </TabsTab>
          <TabsTab value="sessions">
            <LaptopIcon className="size-4" />
            {t("settings.tabSessions")}
          </TabsTab>
          <TabsTab value="apps">
            <AppWindowIcon className="size-4" />
            {t("settings.tabApps")}
          </TabsTab>
          <TabsTab value="activity">
            <ActivityIcon className="size-4" />
            {t("settings.tabActivity")}
          </TabsTab>
        </TabsList>

        <TabsPanel className="space-y-4 pt-4" value="profile">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("settings.tabProfile")}</CardTitle>
              <CardAction>
                <Button onClick={openProfileModal} size="sm" variant="outline">
                  <EditIcon />
                  {t("settings.editProfileBtn")}
                </Button>
              </CardAction>
            </CardHeader>
            <CardContent className="space-y-6">
              {me.avatar_upload_enabled && (
                <div className="flex flex-wrap items-center gap-4 border-b pb-6">
                  <UserAvatar
                    className="size-16 text-xl"
                    email={me.user.email}
                    name={me.user.name}
                    picture={me.user.picture}
                  />
                  <div className="space-y-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <input
                        accept="image/jpeg,image/png,image/webp,image/gif"
                        className="hidden"
                        onChange={handleAvatarSelected}
                        ref={avatarInputRef}
                        type="file"
                      />
                      <Button
                        loading={uploadingAvatar}
                        onClick={() => avatarInputRef.current?.click()}
                        size="sm"
                        variant="outline"
                      >
                        <UploadIcon />
                        {me.user.picture ? t("settings.avatarUpload") : t("settings.avatarAdd")}
                      </Button>
                      {me.user.picture && (
                        <Button
                          disabled={uploadingAvatar}
                          onClick={handleAvatarRemove}
                          size="sm"
                          variant="ghost"
                        >
                          {t("settings.avatarRemove")}
                        </Button>
                      )}
                    </div>
                    <p className="text-xs text-muted-foreground">{t("settings.avatarHint")}</p>
                  </div>
                </div>
              )}

              <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-[120px_1fr]">
                <dt className="text-muted-foreground">{t("settings.emailLabel")}</dt>
                <dd className="flex flex-wrap items-center gap-2">
                  <span>{me.user.email}</span>
                  <Badge variant={me.user.email_verified ? "success" : "warning"}>
                    {me.user.email_verified ? t("common.verified") : t("common.unverified")}
                  </Badge>
                </dd>
                <dt className="text-muted-foreground">{t("settings.nameLabel")}</dt>
                <dd>{me.user.name || "—"}</dd>
              </dl>
            </CardContent>
          </Card>

          {verifyRequired && (
            <Card>
              <CardHeader>
                <CardTitle className="text-base">{t("settings.emailChangeTitle")}</CardTitle>
                <CardDescription>{t("settings.emailChangeDesc")}</CardDescription>
                <CardAction>
                  {me.pending_email ? (
                    <Button onClick={() => setEmailChangeOpen(true)} size="sm">
                      {t("settings.emailChangeVerifyBtn")}
                    </Button>
                  ) : (
                    <Button onClick={openEmailChangeModal} size="sm" variant="outline">
                      {t("settings.emailChangeBtn")}
                    </Button>
                  )}
                </CardAction>
              </CardHeader>
              {me.pending_email && (
                <CardContent className="space-y-3">
                  <Alert variant="info">
                    <AlertDescription>
                      {t("settings.emailChangePendingNotice", { email: me.pending_email })}
                    </AlertDescription>
                  </Alert>
                  <div className="flex flex-wrap gap-2">
                    <Button
                      disabled={emailChangeBusy}
                      onClick={handleResendEmailChange}
                      size="sm"
                      variant="outline"
                    >
                      <RefreshCwIcon className="size-4" />
                      {t("settings.emailChangeSendBtn")}
                    </Button>
                    <Button
                      disabled={emailChangeBusy}
                      onClick={handleCancelEmailChange}
                      size="sm"
                      variant="ghost"
                    >
                      {t("settings.emailChangeCancelBtn")}
                    </Button>
                  </div>
                </CardContent>
              )}
            </Card>
          )}
        </TabsPanel>

        <TabsPanel className="pt-4" value="password">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("settings.passwordTitle")}</CardTitle>
              <CardDescription>{t("settings.passwordHint")}</CardDescription>
              <CardAction>
                <Button onClick={openPasswordModal} size="sm" variant="outline">
                  <EditIcon />
                  {me.user.has_password
                    ? t("settings.passwordChangeBtn")
                    : t("settings.passwordSetBtn")}
                </Button>
              </CardAction>
            </CardHeader>
            <CardContent>
              <dl className="grid gap-x-6 gap-y-3 text-sm sm:grid-cols-[120px_1fr]">
                <dt className="text-muted-foreground">{t("settings.passwordStatusLabel")}</dt>
                <dd>
                  <Badge variant={me.user.has_password ? "success" : "secondary"}>
                    {me.user.has_password
                      ? t("settings.passwordSetBadge")
                      : t("settings.passwordUnsetBadge")}
                  </Badge>
                </dd>
              </dl>
            </CardContent>
          </Card>
        </TabsPanel>

        <TabsPanel className="space-y-4 pt-4" value="mfa">
          {!me.session.privileged && (
            <Alert variant="info">
              <AlertDescription>{t("settings.reauthNotice")}</AlertDescription>
              <AlertAction>
                <Button
                  onClick={() => requireReauth(() => void loadMe())}
                  size="sm"
                  variant="outline"
                >
                  {t("settings.reauthVerifyBtn")}
                </Button>
              </AlertAction>
            </Alert>
          )}

          {newRecoveryCodes && (
            <Alert variant="warning">
              <AlertTitle>{t("settings.recoveryCodesTitle")}</AlertTitle>
              <AlertDescription>
                <div className="mt-2 grid grid-cols-2 gap-2 font-mono text-sm font-semibold text-foreground">
                  {newRecoveryCodes.map((c) => (
                    <code key={c} className="rounded border bg-background px-2 py-1 text-center">
                      {c}
                    </code>
                  ))}
                </div>
                <div className="pt-2">
                  <CopyButton
                    label={t("settings.copyAllCodes")}
                    size="sm"
                    value={newRecoveryCodes.join("\n")}
                    variant="outline"
                  />
                </div>
              </AlertDescription>
            </Alert>
          )}

          <Card>
            <CardHeader>
              <CardTitle className="flex items-center justify-between gap-2 text-base">
                <span>{t("settings.totpTitle")}</span>
                {me.totp.enabled ? (
                  <Badge variant="success">
                    {t("settings.totpEnabledBadge", { count: me.totp.recovery_codes_left })}
                  </Badge>
                ) : me.totp.pending ? (
                  <Badge variant="warning">{t("settings.totpPendingBadge")}</Badge>
                ) : null}
              </CardTitle>
              {!me.totp.enabled && (
                <CardDescription>{t("settings.totpDisabledDesc")}</CardDescription>
              )}
            </CardHeader>
            <CardContent className="space-y-4">
              {me.totp.enabled ? (
                <div className="flex flex-wrap gap-2">
                  <Button loading={mfaBusy} onClick={handleRegenCodes} variant="outline">
                    {t("settings.totpRegenCodes")}
                  </Button>
                  <AlertDialog>
                    <AlertDialogTrigger
                      render={<Button disabled={mfaBusy} variant="destructive-outline" />}
                    >
                      {t("settings.totpDisableBtn")}
                    </AlertDialogTrigger>
                    <AlertDialogPopup>
                      <AlertDialogHeader>
                        <AlertDialogTitle>{t("settings.totpDisableTitle")}</AlertDialogTitle>
                        <AlertDialogDescription>{t("settings.totpDisableDesc")}</AlertDialogDescription>
                      </AlertDialogHeader>
                      <AlertDialogFooter>
                        <AlertDialogClose render={<Button variant="outline" />}>
                          {t("common.cancel")}
                        </AlertDialogClose>
                        <AlertDialogClose
                          render={<Button onClick={handleDisableTOTP} variant="destructive" />}
                        >
                          {t("common.confirm")}
                        </AlertDialogClose>
                      </AlertDialogFooter>
                    </AlertDialogPopup>
                  </AlertDialog>
                </div>
              ) : me.totp.pending ? (
                <div className="flex flex-wrap gap-2">
                  <Button onClick={() => setTotpModalOpen(true)}>
                    {t("settings.totpContinueBtn")}
                  </Button>
                  <Button
                    loading={mfaBusy}
                    onClick={handleBeginTOTP}
                    variant="outline"
                  >
                    <RefreshCwIcon />
                    {t("settings.totpRefreshQR")}
                  </Button>
                </div>
              ) : (
                <Button loading={mfaBusy} onClick={handleBeginTOTP}>
                  {t("settings.totpEnableBtn")}
                </Button>
              )}
            </CardContent>
          </Card>
        </TabsPanel>

        <TabsPanel className="space-y-4 pt-4" value="webauthn">
          {!me.session.privileged && (
            <Alert variant="info">
              <AlertDescription>{t("settings.reauthNotice")}</AlertDescription>
              <AlertAction>
                <Button
                  onClick={() => requireReauth(() => void loadMe())}
                  size="sm"
                  variant="outline"
                >
                  {t("settings.reauthVerifyBtn")}
                </Button>
              </AlertAction>
            </Alert>
          )}

          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("settings.passkeyTitle")}</CardTitle>
              <CardDescription>{t("settings.passkeyDesc")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {me.passkeys.length > 0 ? (
                <div className="divide-y">{me.passkeys.map(renderCredRow)}</div>
              ) : (
                <p className="text-sm text-muted-foreground">{t("settings.passkeyEmpty")}</p>
              )}
              <Button onClick={() => openWebAuthnModal("passkey")}>
                {t("settings.passkeyAdd")}
              </Button>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("settings.securityKeyTitle")}</CardTitle>
              <CardDescription>{t("settings.securityKeyDesc")}</CardDescription>
            </CardHeader>
            <CardContent className="space-y-4">
              {me.security_keys.length > 0 ? (
                <div className="divide-y">{me.security_keys.map(renderCredRow)}</div>
              ) : (
                <p className="text-sm text-muted-foreground">{t("settings.securityKeyEmpty")}</p>
              )}
              <Button onClick={() => openWebAuthnModal("webauthn")} variant="outline">
                {t("settings.securityKeyAdd")}
              </Button>
            </CardContent>
          </Card>
        </TabsPanel>

        <TabsPanel className="space-y-4 pt-4" value="connections">
          {!me.session.privileged && (
            <Alert variant="info">
              <AlertDescription>{t("settings.reauthNotice")}</AlertDescription>
              <AlertAction>
                <Button
                  onClick={() => requireReauth(() => void loadMe())}
                  size="sm"
                  variant="outline"
                >
                  {t("settings.reauthVerifyBtn")}
                </Button>
              </AlertAction>
            </Alert>
          )}

          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("settings.connectionsLinkedTitle")}</CardTitle>
              <CardDescription>{t("settings.connectionsDesc")}</CardDescription>
            </CardHeader>
            <CardContent className="divide-y">
              {connectionsLoading ? (
                <div className="space-y-3 py-2">
                  <Skeleton className="h-12 w-full" />
                </div>
              ) : connections.length > 0 ? (
                connections.map((conn) => (
                  <div
                    key={conn.id}
                    className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-sm">{conn.provider_name}</span>
                        <Badge size="sm" variant="outline">
                          {conn.provider_kind.toUpperCase()}
                        </Badge>
                      </div>
                      <p className="text-xs text-muted-foreground">
                        {conn.account_name || conn.provider_email || conn.provider_subject}
                        {conn.provider_email && conn.account_name && conn.provider_email !== conn.account_name
                          ? ` · ${conn.provider_email}`
                          : ""}
                        {conn.last_used_at
                          ? ` · ${t("settings.connectionsLastUsed", { time: formatTime(conn.last_used_at) })}`
                          : ""}
                      </p>
                    </div>
                    <AlertDialog>
                      <AlertDialogTrigger render={<Button size="sm" variant="outline" />}>
                        <Trash2Icon />
                        {t("settings.connectionsUnbindBtn")}
                      </AlertDialogTrigger>
                      <AlertDialogPopup>
                        <AlertDialogHeader>
                          <AlertDialogTitle>
                            {t("settings.connectionsUnbindTitle", { name: conn.provider_name })}
                          </AlertDialogTitle>
                          <AlertDialogDescription>
                            {t("settings.connectionsUnbindDesc")}
                          </AlertDialogDescription>
                        </AlertDialogHeader>
                        <AlertDialogFooter>
                          <AlertDialogClose render={<Button variant="outline" />}>
                            {t("common.cancel")}
                          </AlertDialogClose>
                          <AlertDialogClose
                            render={
                              <Button
                                onClick={() => handleUnbindConnection(conn.id)}
                                variant="destructive"
                              />
                            }
                          >
                            {t("settings.connectionsUnbindBtn")}
                          </AlertDialogClose>
                        </AlertDialogFooter>
                      </AlertDialogPopup>
                    </AlertDialog>
                  </div>
                ))
              ) : (
                <p className="text-sm text-muted-foreground">{t("settings.connectionsLinkedEmpty")}</p>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("settings.connectionsAvailableTitle")}</CardTitle>
            </CardHeader>
            <CardContent className="divide-y">
              {connectionsLoading ? (
                <div className="space-y-3 py-2">
                  <Skeleton className="h-12 w-full" />
                </div>
              ) : availableProviders.length > 0 ? (
                availableProviders.map((prov) => (
                  <div
                    key={prov.id}
                    className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0"
                  >
                    <div className="flex items-center gap-2">
                      <span className="font-medium text-sm">{prov.name}</span>
                      <Badge size="sm" variant="outline">
                        {prov.kind.toUpperCase()}
                      </Badge>
                    </div>
                    {prov.linked ? (
                      <Badge variant="success">{t("settings.connectionsBoundBadge")}</Badge>
                    ) : (
                      <Button
                        render={<a href={prov.bind_url} />}
                        size="sm"
                        variant="outline"
                      >
                        <Link2Icon />
                        {t("settings.connectionsBindBtn")}
                      </Button>
                    )}
                  </div>
                ))
              ) : (
                <p className="text-sm text-muted-foreground">
                  {t("settings.connectionsAvailableEmpty")}
                </p>
              )}
            </CardContent>
          </Card>
        </TabsPanel>

        <TabsPanel className="space-y-4 pt-4" value="sessions">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("settings.sessionsTitle")}</CardTitle>
              <CardDescription>{t("settings.sessionsDesc")}</CardDescription>
              {sessions.some((s) => !s.current) && (
                <CardAction>
                  <AlertDialog>
                    <AlertDialogTrigger render={<Button size="sm" variant="outline" />}>
                      {t("settings.sessionsRevokeOthers")}
                    </AlertDialogTrigger>
                    <AlertDialogPopup>
                      <AlertDialogHeader>
                        <AlertDialogTitle>{t("settings.sessionsRevokeOthersTitle")}</AlertDialogTitle>
                        <AlertDialogDescription>
                          {t("settings.sessionsRevokeOthersDesc")}
                        </AlertDialogDescription>
                      </AlertDialogHeader>
                      <AlertDialogFooter>
                        <AlertDialogClose render={<Button variant="outline" />}>
                          {t("common.cancel")}
                        </AlertDialogClose>
                        <AlertDialogClose
                          render={
                            <Button onClick={handleRevokeOtherSessions} variant="destructive" />
                          }
                        >
                          {t("common.confirm")}
                        </AlertDialogClose>
                      </AlertDialogFooter>
                    </AlertDialogPopup>
                  </AlertDialog>
                </CardAction>
              )}
            </CardHeader>
            <CardContent className="divide-y">
              {sessionsLoading ? (
                <div className="space-y-3 py-2">
                  <Skeleton className="h-12 w-full" />
                  <Skeleton className="h-12 w-full" />
                </div>
              ) : sessions.length > 0 ? (
                sessions.map((s) => (
                  <div
                    key={s.id}
                    className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-sm">{summarizeUA(s.user_agent)}</span>
                        {s.current && (
                          <Badge size="sm" variant="success">
                            {t("settings.sessionsCurrentBadge")}
                          </Badge>
                        )}
                        <Badge size="sm" variant="outline">
                          {s.aal}
                        </Badge>
                      </div>
                      <p className="text-xs text-muted-foreground">
                        {s.ip || "—"} ·{" "}
                        {t("settings.sessionsLastSeen", { time: formatTime(s.last_seen_at) })} ·{" "}
                        {t("settings.sessionsExpires", { time: formatTime(s.expires_at) })}
                      </p>
                    </div>
                    {!s.current && (
                      <Button
                        onClick={() => handleRevokeSession(s.id)}
                        size="sm"
                        variant="ghost"
                      >
                        {t("settings.sessionsRevoke")}
                      </Button>
                    )}
                  </div>
                ))
              ) : (
                <p className="text-sm text-muted-foreground">{t("admin.userSessionsEmpty")}</p>
              )}
            </CardContent>
          </Card>
        </TabsPanel>

        <TabsPanel className="space-y-4 pt-4" value="apps">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("settings.consentsTitle")}</CardTitle>
              <CardDescription>{t("settings.consentsDesc")}</CardDescription>
            </CardHeader>
            <CardContent className="divide-y">
              {consentsLoading ? (
                <div className="space-y-3 py-2">
                  <Skeleton className="h-12 w-full" />
                  <Skeleton className="h-12 w-full" />
                </div>
              ) : consents.length > 0 ? (
                consents.map((c) => {
                  const initial = (c.client_name || c.client_id).slice(0, 1).toUpperCase();
                  return (
                    <div
                      key={c.client_id}
                      className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0"
                    >
                      <div className="flex min-w-0 items-start gap-3">
                        {c.logo_uri ? (
                          <img
                            alt=""
                            className="size-9 shrink-0 rounded-lg border object-contain p-1"
                            src={c.logo_uri}
                          />
                        ) : (
                          <div className="flex size-9 shrink-0 items-center justify-center rounded-lg bg-muted font-semibold text-sm">
                            {initial}
                          </div>
                        )}
                        <div className="min-w-0 space-y-1">
                          <div className="font-medium text-sm">{c.client_name}</div>
                          <div className="flex flex-wrap gap-1">
                            {c.scopes.map((sc) => (
                              <Badge key={sc} size="sm" variant="outline">
                                {sc}
                              </Badge>
                            ))}
                          </div>
                          <p className="text-xs text-muted-foreground">
                            {t("settings.consentsGrantedAt", { time: formatTime(c.granted_at) })}
                          </p>
                        </div>
                      </div>
                      <AlertDialog>
                        <AlertDialogTrigger render={<Button size="sm" variant="outline" />}>
                          {t("settings.consentsRevoke")}
                        </AlertDialogTrigger>
                        <AlertDialogPopup>
                          <AlertDialogHeader>
                            <AlertDialogTitle>
                              {t("settings.consentsRevokeTitle", { name: c.client_name })}
                            </AlertDialogTitle>
                            <AlertDialogDescription>
                              {t("settings.consentsRevokeDesc")}
                            </AlertDialogDescription>
                          </AlertDialogHeader>
                          <AlertDialogFooter>
                            <AlertDialogClose render={<Button variant="outline" />}>
                              {t("common.cancel")}
                            </AlertDialogClose>
                            <AlertDialogClose
                              render={
                                <Button
                                  onClick={() => handleRevokeConsent(c.client_id)}
                                  variant="destructive"
                                />
                              }
                            >
                              {t("settings.consentsRevoke")}
                            </AlertDialogClose>
                          </AlertDialogFooter>
                        </AlertDialogPopup>
                      </AlertDialog>
                    </div>
                  );
                })
              ) : (
                <p className="text-sm text-muted-foreground">{t("settings.consentsEmpty")}</p>
              )}
            </CardContent>
          </Card>
        </TabsPanel>

        <TabsPanel className="space-y-4 pt-4" value="activity">
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("settings.activityTitle")}</CardTitle>
              <CardDescription>{t("settings.activityDesc")}</CardDescription>
              <CardAction>
                <Button
                  loading={activityLoading}
                  onClick={() => void loadActivity()}
                  size="sm"
                  variant="outline"
                >
                  <RefreshCwIcon />
                  {t("common.reload")}
                </Button>
              </CardAction>
            </CardHeader>
            <CardContent>
              {activityLoading ? (
                <div className="space-y-2">
                  <Skeleton className="h-12 w-full rounded-lg" />
                  <Skeleton className="h-12 w-full rounded-lg" />
                </div>
              ) : activity.length > 0 ? (
                <div className="divide-y rounded-lg border">
                  {activity.map((ev) => {
                    const key = "auditActions." + ev.action.replaceAll(".", "_");
                    const localized = t(key);
                    const label = localized === key ? ev.action : localized;
                    return (
                      <div
                        className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm"
                        key={ev.id}
                      >
                        <div className="min-w-0 space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-medium">{label}</span>
                            <Badge variant={ev.status === "success" ? "success" : "error"}>
                              {ev.status === "success"
                                ? t("admin.auditStatusSuccess")
                                : t("admin.auditStatusFailure")}
                            </Badge>
                          </div>
                          <div className="text-xs text-muted-foreground">
                            {ev.ip || "—"} · {summarizeUA(ev.user_agent)}
                          </div>
                        </div>
                        <div className="text-xs text-muted-foreground">
                          {formatTime(ev.created_at)}
                        </div>
                      </div>
                    );
                  })}
                </div>
              ) : (
                <p className="text-sm text-muted-foreground">{t("settings.activityEmpty")}</p>
              )}
            </CardContent>
          </Card>
        </TabsPanel>
      </Tabs>

      {/* Edit Profile Modal */}
      <Dialog onOpenChange={setProfileOpen} open={profileOpen}>
        <DialogPopup>
          <form className="contents" onSubmit={handleProfileSave}>
            <DialogHeader>
              <DialogTitle>{t("settings.editProfileTitle")}</DialogTitle>
            </DialogHeader>
            <DialogPanel>
              <div className="space-y-4">
                <div className="flex flex-col gap-2">
                  <Label htmlFor="me-email">{t("settings.emailLabel")}</Label>
                  <Input
                    autoComplete="email"
                    disabled={verifyRequired}
                    id="me-email"
                    onChange={(e) => setEmail(e.target.value)}
                    required
                    type="email"
                    value={email}
                  />
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="me-name">{t("settings.nameLabel")}</Label>
                  <Input
                    autoFocus={verifyRequired}
                    id="me-name"
                    maxLength={64}
                    onChange={(e) => setName(e.target.value)}
                    placeholder={t("settings.namePlaceholder")}
                    type="text"
                    value={name}
                  />
                </div>
              </div>
            </DialogPanel>
            <DialogFooter>
              <DialogClose render={<Button variant="outline" />}>{t("common.cancel")}</DialogClose>
              <Button loading={savingProfile} type="submit">
                {savingProfile ? t("common.saving") : t("settings.saveProfile")}
              </Button>
            </DialogFooter>
          </form>
        </DialogPopup>
      </Dialog>

      {/* Change Email Modal */}
      {verifyRequired && (
        <Dialog onOpenChange={setEmailChangeOpen} open={emailChangeOpen}>
          <DialogPopup>
            {me.pending_email ? (
              <form className="contents" onSubmit={handleConfirmEmailChange}>
                <DialogHeader>
                  <DialogTitle>{t("settings.emailChangeTitle")}</DialogTitle>
                  <DialogDescription>
                    {t("settings.emailChangePendingNotice", { email: me.pending_email })}
                  </DialogDescription>
                </DialogHeader>
                <DialogPanel>
                  <div className="space-y-4">
                    <div className="flex flex-col gap-2">
                      <Label htmlFor="ec-code">{t("settings.emailChangeCodeLabel")}</Label>
                      <Input
                        autoComplete="one-time-code"
                        autoFocus
                        id="ec-code"
                        inputMode="numeric"
                        onChange={(e) => setEmailChangeCode(e.target.value)}
                        placeholder={t("settings.totpCodePlaceholder")}
                        required
                        value={emailChangeCode}
                      />
                    </div>
                    <div className="flex flex-wrap gap-2">
                      <Button
                        disabled={emailChangeBusy}
                        onClick={handleResendEmailChange}
                        size="sm"
                        type="button"
                        variant="outline"
                      >
                        <RefreshCwIcon className="size-4" />
                        {t("settings.emailChangeSendBtn")}
                      </Button>
                      <Button
                        disabled={emailChangeBusy}
                        onClick={handleCancelEmailChange}
                        size="sm"
                        type="button"
                        variant="ghost"
                      >
                        {t("settings.emailChangeCancelBtn")}
                      </Button>
                    </div>
                  </div>
                </DialogPanel>
                <DialogFooter>
                  <DialogClose render={<Button variant="outline" />}>
                    {t("common.cancel")}
                  </DialogClose>
                  <Button loading={emailChangeBusy} type="submit">
                    {t("settings.emailChangeConfirmBtn")}
                  </Button>
                </DialogFooter>
              </form>
            ) : (
              <form className="contents" onSubmit={handleRequestEmailChange}>
                <DialogHeader>
                  <DialogTitle>{t("settings.emailChangeTitle")}</DialogTitle>
                  <DialogDescription>{t("settings.emailChangeDesc")}</DialogDescription>
                </DialogHeader>
                <DialogPanel>
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="ec-new">{t("settings.emailChangeNewLabel")}</Label>
                    <Input
                      autoComplete="email"
                      autoFocus
                      id="ec-new"
                      onChange={(e) => setNewEmailInput(e.target.value)}
                      placeholder="new@example.com"
                      required
                      type="email"
                      value={newEmailInput}
                    />
                  </div>
                </DialogPanel>
                <DialogFooter>
                  <DialogClose render={<Button variant="outline" />}>
                    {t("common.cancel")}
                  </DialogClose>
                  <Button loading={emailChangeBusy} type="submit">
                    {t("settings.emailChangeSendBtn")}
                  </Button>
                </DialogFooter>
              </form>
            )}
          </DialogPopup>
        </Dialog>
      )}

      {/* Change Password Modal */}
      <Dialog onOpenChange={setPasswordOpen} open={passwordOpen}>
        <DialogPopup>
          <form className="contents" onSubmit={handlePasswordChange}>
            <DialogHeader>
              <DialogTitle>
                {me.user.has_password
                  ? t("settings.passwordDialogTitle")
                  : t("settings.passwordSetDialogTitle")}
              </DialogTitle>
            </DialogHeader>
            <DialogPanel>
              <div className="space-y-4">
                {me.user.has_password && (
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="cur-pw">{t("settings.currentPassword")}</Label>
                    <Input
                      autoComplete="current-password"
                      autoFocus
                      id="cur-pw"
                      onChange={(e) => setCurrentPassword(e.target.value)}
                      required
                      type="password"
                      value={currentPassword}
                    />
                  </div>
                )}
                <div className="flex flex-col gap-2">
                  <Label htmlFor="new-pw">{t("settings.newPassword")}</Label>
                  <Input
                    autoComplete="new-password"
                    autoFocus={!me.user.has_password}
                    id="new-pw"
                    minLength={8}
                    onChange={(e) => setNewPassword(e.target.value)}
                    required
                    type="password"
                    value={newPassword}
                  />
                  <p className="text-xs text-muted-foreground">{t("settings.passwordHint")}</p>
                </div>
              </div>
            </DialogPanel>
            <DialogFooter>
              <DialogClose render={<Button variant="outline" />}>{t("common.cancel")}</DialogClose>
              <Button loading={savingPassword} type="submit">
                {savingPassword ? t("common.saving") : t("settings.updatePassword")}
              </Button>
            </DialogFooter>
          </form>
        </DialogPopup>
      </Dialog>

      {/* TOTP Setup Modal */}
      <Dialog onOpenChange={setTotpModalOpen} open={totpModalOpen}>
        <DialogPopup>
          <form className="contents" onSubmit={handleConfirmTOTP}>
            <DialogHeader>
              <DialogTitle>{t("settings.totpSetupTitle")}</DialogTitle>
              <DialogDescription>{t("settings.totpSetupDesc")}</DialogDescription>
            </DialogHeader>
            <DialogPanel>
              <div className="space-y-5">
                <div className="flex flex-col items-center gap-3 sm:flex-row sm:items-start">
                  {me.totp.qr_data_uri && (
                    <img
                      alt="TOTP QR"
                      className="size-36 rounded-lg border bg-white p-1.5"
                      src={me.totp.qr_data_uri}
                    />
                  )}
                  <div className="space-y-2">
                    {me.totp.secret && (
                      <div className="flex flex-wrap items-center gap-2">
                        <code className="break-all rounded bg-muted px-2 py-1 font-mono text-xs">
                          {me.totp.secret}
                        </code>
                        <CopyButton label={t("settings.totpCopySecret")} value={me.totp.secret} />
                      </div>
                    )}
                    <Button
                      loading={mfaBusy}
                      onClick={handleBeginTOTP}
                      size="sm"
                      type="button"
                      variant="ghost"
                    >
                      <RefreshCwIcon />
                      {t("settings.totpRefreshQR")}
                    </Button>
                  </div>
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="totp-confirm-code">{t("settings.totpCodeLabel")}</Label>
                  <Input
                    autoComplete="one-time-code"
                    autoFocus
                    id="totp-confirm-code"
                    inputMode="numeric"
                    onChange={(e) => setTotpCode(e.target.value)}
                    placeholder={t("settings.totpCodePlaceholder")}
                    required
                    value={totpCode}
                  />
                </div>
              </div>
            </DialogPanel>
            <DialogFooter>
              <DialogClose render={<Button variant="outline" />}>{t("common.cancel")}</DialogClose>
              <Button loading={mfaBusy} type="submit">
                {t("settings.totpConfirmBtn")}
              </Button>
            </DialogFooter>
          </form>
        </DialogPopup>
      </Dialog>

      <Dialog onOpenChange={setWaDialogOpen} open={waDialogOpen}>
        <DialogPopup>
          <form className="contents" onSubmit={handleWebAuthnRegister}>
            <DialogHeader>
              <DialogTitle>
                {waKind === "webauthn"
                  ? t("settings.waDialogSkTitle")
                  : t("settings.waDialogPasskeyTitle")}
              </DialogTitle>
              <DialogDescription>
                {waKind === "webauthn"
                  ? t("settings.waDialogSkDesc")
                  : t("settings.waDialogPasskeyDesc")}
              </DialogDescription>
            </DialogHeader>
            <DialogPanel>
              <div className="space-y-4">
                {waErr && (
                  <Alert variant="error">
                    <AlertDescription>{waErr}</AlertDescription>
                  </Alert>
                )}
                <div className="flex flex-col gap-2">
                  <Label htmlFor="wa-cred-name">
                    {waKind === "webauthn"
                      ? t("settings.waDialogSkLabel")
                      : t("settings.waDialogPasskeyLabel")}
                  </Label>
                  <Input
                    autoComplete="off"
                    autoFocus
                    id="wa-cred-name"
                    maxLength={64}
                    onChange={(e) => setWaName(e.target.value)}
                    placeholder={
                      waKind === "webauthn"
                        ? t("settings.waDialogSkPlaceholder")
                        : t("settings.waDialogPasskeyPlaceholder")
                    }
                    value={waName}
                  />
                </div>
              </div>
            </DialogPanel>
            <DialogFooter>
              <DialogClose render={<Button variant="outline" />}>{t("common.cancel")}</DialogClose>
              <Button loading={waBusy} type="submit">
                {waBusy ? t("settings.waDialogWaiting") : t("settings.waDialogSubmit")}
              </Button>
            </DialogFooter>
          </form>
        </DialogPopup>
      </Dialog>
    </div>
  );
}
