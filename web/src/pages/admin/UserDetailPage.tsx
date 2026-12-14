import { ArrowLeftIcon, UploadIcon } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { UserAvatar } from "@/components/UserAvatar";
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
import { Card, CardAction, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogClose,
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
import { ApiError, api, type AdminUserDetailResponse } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { useI18n } from "@/lib/i18n";

export function UserDetailPage() {
  const { id = "" } = useParams();
  const navigate = useNavigate();
  const { bootstrap, refresh, requireReauth } = useAuth();
  const { t, translateError, formatTime } = useI18n();

  const [detail, setDetail] = useState<AdminUserDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState("");

  // Edit profile dialog
  const [editOpen, setEditOpen] = useState(false);
  const [editEmail, setEditEmail] = useState("");
  const [editName, setEditName] = useState("");
  const [savingProfile, setSavingProfile] = useState(false);

  // Reset password dialog
  const [pwOpen, setPwOpen] = useState(false);
  const [newPassword, setNewPassword] = useState("");
  const [savingPw, setSavingPw] = useState(false);

  // Avatar upload
  const [uploadingAvatar, setUploadingAvatar] = useState(false);
  const avatarRef = useRef<HTMLInputElement>(null);

  // Role & Groups state
  const [selectedGroupIDs, setSelectedGroupIDs] = useState<string[]>([]);
  const [savingRole, setSavingRole] = useState(false);
  const [savingGroups, setSavingGroups] = useState(false);

  const loadDetail = useCallback(async () => {
    try {
      const res = await api.adminUserDetail(id);
      setDetail(res);
      setEditEmail(res.user.email);
      setEditName(res.user.name);
      setSelectedGroupIDs((res.groups ?? []).map((g) => g.id));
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

  const submitProfile = async () => {
    setSavingProfile(true);
    try {
      await api.adminUpdateUser(id, { email: editEmail, name: editName });
      setEditOpen(false);
      toastManager.add({ title: t("settings.profileUpdated"), type: "success" });
      await loadDetail();
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void submitProfile());
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingProfile(false);
    }
  };

  const handleSaveProfile = async (e: React.FormEvent) => {
    e.preventDefault();
    await submitProfile();
  };

  const handleAvatarSelected = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;
    setUploadingAvatar(true);
    try {
      await api.adminUploadUserAvatar(id, file);
      toastManager.add({ title: t("settings.avatarUpdated"), type: "success" });
      await loadDetail();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setUploadingAvatar(false);
    }
  };

  const handleToggleState = async (next: "active" | "inactive") => {
    try {
      await api.adminSetUserState(id, next);
      toastManager.add({
        title: next === "active" ? t("admin.userStateMsgActive") : t("admin.userStateMsgInactive"),
        type: "success",
      });
      await loadDetail();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    }
  };

  const submitResetPassword = async () => {
    setSavingPw(true);
    try {
      await api.adminResetUserPassword(id, newPassword);
      setPwOpen(false);
      setNewPassword("");
      toastManager.add({ title: t("admin.userResetPasswordMsg"), type: "success" });
      await loadDetail();
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void submitResetPassword());
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingPw(false);
    }
  };

  const handleResetPassword = async (e: React.FormEvent) => {
    e.preventDefault();
    await submitResetPassword();
  };

  const handleResetMFA = async () => {
    try {
      await api.adminResetUserMFA(id);
      toastManager.add({ title: t("admin.userResetMfaMsg"), type: "success" });
      await loadDetail();
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void handleResetMFA());
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    try {
      await api.adminRevokeSession(sessionId);
      toastManager.add({ title: t("admin.userSessionRevokedMsg"), type: "success" });
      await loadDetail();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    }
  };

  const handleRevokeAllSessions = async () => {
    try {
      await api.adminRevokeAllSessions(id);
      toastManager.add({ title: t("admin.userSessionsRevokeAllMsg"), type: "success" });
      await loadDetail();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    }
  };

  const handleDeleteWebAuthn = async (credID: string) => {
    try {
      await api.adminDeleteUserWebAuthn(id, credID);
      toastManager.add({ title: t("admin.credDeletedAdminMsg"), type: "success" });
      await loadDetail();
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void handleDeleteWebAuthn(credID));
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    }
  };

  const handleDeleteConnection = async (connID: string) => {
    try {
      await api.adminDeleteUserConnection(id, connID);
      toastManager.add({ title: t("admin.userOAuthUnboundMsg"), type: "success" });
      await loadDetail();
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void handleDeleteConnection(connID));
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    }
  };

  const handleTransferOwner = async () => {
    if (!detail) return;
    try {
      await api.adminTransferOwner(detail.user.id);
      toastManager.add({
        title: t("admin.ownerTransferredMsg", { email: detail.user.email }),
        type: "success",
      });
      await Promise.all([loadDetail(), refresh()]);
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void handleTransferOwner());
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    }
  };

  const handleDeleteUser = async () => {
    try {
      await api.adminDeleteUser(id);
      toastManager.add({ title: t("admin.userDeletedMsg"), type: "success" });
      navigate("/admin/identities");
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void handleDeleteUser());
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    }
  };

  const handleRoleChange = async (role: "user" | "admin") => {
    setSavingRole(true);
    try {
      await api.adminSetUserRole(id, role);
      toastManager.add({ title: t("admin.userRoleSavedMsg"), type: "success" });
      await Promise.all([loadDetail(), refresh()]);
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") {
        requireReauth(() => void handleRoleChange(role));
        return;
      }
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSavingRole(false);
    }
  };

  const handleToggleGroup = async (groupId: string, on: boolean) => {
    const next = on
      ? selectedGroupIDs.includes(groupId)
        ? selectedGroupIDs
        : [...selectedGroupIDs, groupId]
      : selectedGroupIDs.filter((x) => x !== groupId);
    setSelectedGroupIDs(next);
    setSavingGroups(true);
    try {
      await api.adminSetUserGroups(id, next);
      toastManager.add({ title: t("admin.userGroupsSavedMsg"), type: "success" });
      await loadDetail();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
      await loadDetail();
    } finally {
      setSavingGroups(false);
    }
  };

  if (loading) {
    return <Skeleton className="h-64 w-full rounded-2xl" />;
  }

  if (errMsg || !detail) {
    return (
      <div className="space-y-4">
        <Alert variant="error">
          <AlertDescription>{errMsg || t("errors.not_found")}</AlertDescription>
        </Alert>
        <Button render={<Link to="/admin/identities" />} variant="outline">
          <ArrowLeftIcon />
          {t("common.back")}
        </Button>
      </div>
    );
  }

  const u = detail.user;
  const isSelf = bootstrap?.user?.id === u.id;
  const actorIsOwner = Boolean(bootstrap?.user?.is_owner);
  const canManageTarget = actorIsOwner || (!u.is_owner && (isSelf || !u.is_admin));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div className="flex flex-wrap items-center gap-2">
          <h1 className="text-2xl font-semibold tracking-tight">{u.email}</h1>
          {u.is_owner ? (
            <Badge>{t("admin.userRoleOwner")}</Badge>
          ) : u.is_admin ? (
            <Badge variant="secondary">{t("admin.userRoleAdmin")}</Badge>
          ) : (
            <Badge variant="outline">{t("admin.userRoleMember")}</Badge>
          )}
          <Badge variant={u.state === "active" ? "success" : "error"}>
            {u.state === "active" ? t("common.enabled") : t("common.disabled")}
          </Badge>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Dialog onOpenChange={setEditOpen} open={editOpen}>
            <DialogTrigger render={<Button disabled={!canManageTarget} variant="outline" />}>
              {t("admin.userEditProfile")}
            </DialogTrigger>
            <DialogPopup>
              <form className="contents" onSubmit={handleSaveProfile}>
                <DialogHeader>
                  <DialogTitle>{t("admin.userEditProfile")}</DialogTitle>
                </DialogHeader>
                <DialogPanel>
                  <div className="space-y-4">
                    <div className="flex flex-col gap-2">
                      <Label htmlFor="au-email">{t("settings.emailLabel")}</Label>
                      <Input
                        id="au-email"
                        onChange={(e) => setEditEmail(e.target.value)}
                        required
                        type="email"
                        value={editEmail}
                      />
                    </div>
                    <div className="flex flex-col gap-2">
                      <Label htmlFor="au-name">{t("settings.nameLabel")}</Label>
                      <Input
                        id="au-name"
                        onChange={(e) => setEditName(e.target.value)}
                        placeholder={t("settings.namePlaceholder")}
                        value={editName}
                      />
                    </div>
                  </div>
                </DialogPanel>
                <DialogFooter>
                  <DialogClose render={<Button variant="outline" />}>
                    {t("common.cancel")}
                  </DialogClose>
                  <Button loading={savingProfile} type="submit">
                    {t("common.save")}
                  </Button>
                </DialogFooter>
              </form>
            </DialogPopup>
          </Dialog>

          {u.state === "active"
            ? !u.is_owner && canManageTarget && (
                <AlertDialog>
                  <AlertDialogTrigger render={<Button variant="outline" />}>
                    {t("admin.userDisable")}
                  </AlertDialogTrigger>
                  <AlertDialogPopup>
                    <AlertDialogHeader>
                      <AlertDialogTitle>{t("admin.userDisableTitle")}</AlertDialogTitle>
                      <AlertDialogDescription>{t("admin.userDisableDesc")}</AlertDialogDescription>
                    </AlertDialogHeader>
                    <AlertDialogFooter>
                      <AlertDialogClose render={<Button variant="outline" />}>
                        {t("common.cancel")}
                      </AlertDialogClose>
                      <AlertDialogClose
                        render={
                          <Button
                            onClick={() => handleToggleState("inactive")}
                            variant="destructive"
                          />
                        }
                      >
                        {t("admin.userDisable")}
                      </AlertDialogClose>
                    </AlertDialogFooter>
                  </AlertDialogPopup>
                </AlertDialog>
              )
            : canManageTarget && (
                <Button onClick={() => handleToggleState("active")}>
                  {t("admin.userEnable")}
                </Button>
              )}

          <Button render={<Link to="/admin/identities" />} variant="ghost">
            <ArrowLeftIcon />
            {t("common.back")}
          </Button>
        </div>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("admin.userProfileSection")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <dl className="grid gap-x-4 gap-y-3 text-sm sm:grid-cols-[110px_1fr]">
              <dt className="text-muted-foreground">{t("settings.emailLabel")}</dt>
              <dd>{u.email}</dd>
              <dt className="text-muted-foreground">{t("settings.nameLabel")}</dt>
              <dd>{u.name || "—"}</dd>
              <dt className="text-muted-foreground">{t("settings.avatarLabel")}</dt>
              <dd className="flex items-center gap-3">
                <UserAvatar className="size-11" email={u.email} name={u.name} picture={u.picture} />
                {detail.avatar_upload_enabled && (
                  <>
                    <input
                      accept="image/jpeg,image/png,image/webp,image/gif"
                      className="hidden"
                      onChange={handleAvatarSelected}
                      ref={avatarRef}
                      type="file"
                    />
                    <Button
                      loading={uploadingAvatar}
                      onClick={() => avatarRef.current?.click()}
                      size="sm"
                      variant="outline"
                    >
                      <UploadIcon />
                      {t("settings.avatarAdd")}
                    </Button>
                  </>
                )}
              </dd>
            </dl>
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("admin.userAccountSection")}</CardTitle>
            <CardAction className="flex items-center gap-1">
              {canManageTarget && detail.has_mfa && (
                <AlertDialog>
                  <AlertDialogTrigger render={<Button size="sm" variant="ghost" />}>
                    {t("admin.userResetMfa")}
                  </AlertDialogTrigger>
                  <AlertDialogPopup>
                    <AlertDialogHeader>
                      <AlertDialogTitle>{t("admin.userResetMfaTitle")}</AlertDialogTitle>
                      <AlertDialogDescription>{t("admin.userResetMfaDesc")}</AlertDialogDescription>
                    </AlertDialogHeader>
                    <AlertDialogFooter>
                      <AlertDialogClose render={<Button variant="outline" />}>
                        {t("common.cancel")}
                      </AlertDialogClose>
                      <AlertDialogClose
                        render={<Button onClick={handleResetMFA} variant="destructive" />}
                      >
                        {t("common.confirm")}
                      </AlertDialogClose>
                    </AlertDialogFooter>
                  </AlertDialogPopup>
                </AlertDialog>
              )}

              {canManageTarget && (
              <Dialog onOpenChange={setPwOpen} open={pwOpen}>
                <DialogTrigger render={<Button size="sm" variant="ghost" />}>
                  {t("admin.userResetPassword")}
                </DialogTrigger>
                <DialogPopup>
                  <form className="contents" onSubmit={handleResetPassword}>
                    <DialogHeader>
                      <DialogTitle>{t("admin.userResetPassword")}</DialogTitle>
                    </DialogHeader>
                    <DialogPanel>
                      <div className="space-y-2">
                        <Label htmlFor="adm-reset-pw">{t("settings.newPassword")}</Label>
                        <Input
                          autoComplete="new-password"
                          autoFocus
                          id="adm-reset-pw"
                          minLength={8}
                          onChange={(e) => setNewPassword(e.target.value)}
                          required
                          type="password"
                          value={newPassword}
                        />
                        <p className="text-xs text-muted-foreground">
                          {t("admin.userResetPasswordHint")}
                        </p>
                      </div>
                    </DialogPanel>
                    <DialogFooter>
                      <DialogClose render={<Button variant="outline" />}>
                        {t("common.cancel")}
                      </DialogClose>
                      <Button loading={savingPw} type="submit">
                        {t("common.save")}
                      </Button>
                    </DialogFooter>
                  </form>
                </DialogPopup>
              </Dialog>
              )}
            </CardAction>
          </CardHeader>
          <CardContent>
            <dl className="grid gap-x-4 gap-y-3 text-sm sm:grid-cols-[110px_1fr]">
              <dt className="text-muted-foreground">{t("welcome.identityId")}</dt>
              <dd>
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs">{u.id}</code>
              </dd>
              <dt className="text-muted-foreground">{t("admin.colCreatedAt")}</dt>
              <dd className="tabular-nums">{formatTime(u.created_at)}</dd>
              <dt className="text-muted-foreground">{t("admin.colCredentials")}</dt>
              <dd className="flex flex-wrap gap-1">
                {u.credentials.length > 0 ? (
                  u.credentials.map((c) => (
                    <Badge key={c} size="sm" variant="outline">
                      {c}
                    </Badge>
                  ))
                ) : (
                  <span className="text-muted-foreground">{t("common.none")}</span>
                )}
              </dd>
              <dt className="text-muted-foreground">{t("settings.emailLabel")}</dt>
              <dd className="flex items-center gap-2">
                <span>{u.email}</span>
                <Badge variant={u.email_verified ? "success" : "warning"}>
                  {u.email_verified ? t("common.verified") : t("common.unverified")}
                </Badge>
              </dd>
            </dl>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("admin.userRoleSection")}</CardTitle>
        </CardHeader>
        <CardContent className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div className="space-y-1">
              <Label>{t("admin.userRoleLabel")}</Label>
              {detail.admin_via_env && (
                <div>
                  <Badge size="sm" variant="outline">
                    {t("admin.userRoleEnvBadge")}
                  </Badge>
                </div>
              )}
            </div>
            <Select
              disabled={!actorIsOwner || u.is_owner || isSelf || savingRole}
              onValueChange={(v) => {
                if (v === "user" || v === "admin") {
                  void handleRoleChange(v);
                }
              }}
              value={u.role}
            >
              <SelectTrigger className="w-44">
                <SelectValue>
                  {u.role === "admin" ? t("admin.userRoleAdminOpt") : t("admin.userRoleUserOpt")}
                </SelectValue>
              </SelectTrigger>
              <SelectPopup>
                <SelectItem value="user">{t("admin.userRoleUserOpt")}</SelectItem>
                <SelectItem value="admin">{t("admin.userRoleAdminOpt")}</SelectItem>
              </SelectPopup>
            </Select>
          </div>

          <div className="space-y-3 border-t pt-4">
            <Label>{t("admin.userGroupsLabel")}</Label>
            {detail.all_groups.length > 0 ? (
              <div className="flex flex-wrap gap-3">
                {detail.all_groups.map((g) => {
                  const checked = selectedGroupIDs.includes(g.id);
                  return (
                    <label
                      key={g.id}
                      className="flex cursor-pointer items-center gap-2 rounded-lg border px-3 py-1.5 text-sm"
                    >
                      <Checkbox
                        checked={checked}
                        disabled={savingGroups || !canManageTarget}
                        onCheckedChange={(v) => void handleToggleGroup(g.id, Boolean(v))}
                      />
                      <span>{g.name}</span>
                    </label>
                  );
                })}
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">{t("admin.userGroupsEmpty")}</p>
            )}
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader>
          <CardTitle className="text-base">{t("admin.userSessionsSection")}</CardTitle>
          {detail.sessions.length > 0 && (
            <CardAction>
              <AlertDialog>
                <AlertDialogTrigger render={<Button size="sm" variant="ghost" />}>
                  {t("admin.userSessionsRevokeAll")}
                </AlertDialogTrigger>
                <AlertDialogPopup>
                  <AlertDialogHeader>
                    <AlertDialogTitle>{t("admin.userSessionsRevokeAllTitle")}</AlertDialogTitle>
                    <AlertDialogDescription>
                      {t("admin.userSessionsRevokeAllDesc")}
                    </AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogClose render={<Button variant="outline" />}>
                      {t("common.cancel")}
                    </AlertDialogClose>
                    <AlertDialogClose
                      render={<Button onClick={handleRevokeAllSessions} variant="destructive" />}
                    >
                      {t("admin.userSessionsRevokeAll")}
                    </AlertDialogClose>
                  </AlertDialogFooter>
                </AlertDialogPopup>
              </AlertDialog>
            </CardAction>
          )}
        </CardHeader>
        <CardContent className="p-0">
          {detail.sessions.length > 0 ? (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("admin.colSession")}</TableHead>
                  <TableHead>{t("admin.colIssuedAt")}</TableHead>
                  <TableHead>{t("admin.colExpiresAt")}</TableHead>
                  <TableHead>{t("admin.colAal")}</TableHead>
                  <TableHead className="text-right">{t("admin.colAction")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {detail.sessions.map((s) => (
                  <TableRow key={s.id}>
                    <TableCell className="font-mono text-xs">{s.id.slice(0, 8)}</TableCell>
                    <TableCell className="text-xs tabular-nums">{formatTime(s.issued_at)}</TableCell>
                    <TableCell className="text-xs tabular-nums">{formatTime(s.expires_at)}</TableCell>
                    <TableCell>
                      <Badge size="sm" variant="outline">
                        {s.aal}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-right">
                      <Button
                        onClick={() => handleRevokeSession(s.id)}
                        size="sm"
                        variant="ghost"
                      >
                        {t("admin.revoke")}
                      </Button>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <p className="p-6 text-sm text-muted-foreground">{t("admin.userSessionsEmpty")}</p>
          )}
        </CardContent>
      </Card>

      {detail.webauthn_credentials.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("admin.userWaSection")}</CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("admin.colCredName")}</TableHead>
                  <TableHead>{t("admin.colCredKind")}</TableHead>
                  <TableHead>{t("admin.colCreatedAt")}</TableHead>
                  <TableHead>{t("admin.colLastUsed")}</TableHead>
                  <TableHead>{t("admin.colStatus")}</TableHead>
                  <TableHead className="text-right">{t("admin.colAction")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {detail.webauthn_credentials.map((c) => (
                  <TableRow key={c.id}>
                    <TableCell className="font-medium">{c.name}</TableCell>
                    <TableCell>
                      <Badge size="sm" variant="outline">
                        {c.kind}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">{formatTime(c.created_at)}</TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {c.last_used_at ? formatTime(c.last_used_at) : "—"}
                    </TableCell>
                    <TableCell>
                      <Badge variant={c.clone_warning ? "error" : "success"}>
                        {c.clone_warning ? t("settings.credCloneWarning") : t("admin.credNormal")}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-right">
                      <AlertDialog>
                        <AlertDialogTrigger render={<Button size="sm" variant="ghost" />}>
                          {t("common.delete")}
                        </AlertDialogTrigger>
                        <AlertDialogPopup>
                          <AlertDialogHeader>
                            <AlertDialogTitle>{t("admin.credDeleteTitle")}</AlertDialogTitle>
                            <AlertDialogDescription>{t("admin.credDeleteDesc")}</AlertDialogDescription>
                          </AlertDialogHeader>
                          <AlertDialogFooter>
                            <AlertDialogClose render={<Button variant="outline" />}>
                              {t("common.cancel")}
                            </AlertDialogClose>
                            <AlertDialogClose
                              render={
                                <Button
                                  onClick={() => handleDeleteWebAuthn(c.id)}
                                  variant="destructive"
                                />
                              }
                            >
                              {t("common.delete")}
                            </AlertDialogClose>
                          </AlertDialogFooter>
                        </AlertDialogPopup>
                      </AlertDialog>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {detail.external_identities.length > 0 && (
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("admin.userOAuthSection")}</CardTitle>
          </CardHeader>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("admin.colProvider")}</TableHead>
                  <TableHead>{t("admin.colExternalAccount")}</TableHead>
                  <TableHead>{t("admin.colCreatedAt")}</TableHead>
                  <TableHead>{t("admin.colLastUsed")}</TableHead>
                  <TableHead className="text-right">{t("admin.colAction")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {detail.external_identities.map((ext) => (
                  <TableRow key={ext.id}>
                    <TableCell className="font-medium">
                      <div className="flex items-center gap-2">
                        <span>{ext.provider_name || ext.provider_slug}</span>
                        <Badge size="sm" variant="outline">
                          {ext.provider_kind.toUpperCase()}
                        </Badge>
                      </div>
                    </TableCell>
                    <TableCell className="text-xs">
                      <div className="flex flex-col">
                        <span>{ext.account_name || ext.provider_email || ext.provider_subject}</span>
                        {ext.provider_email && ext.account_name && (
                          <span className="text-muted-foreground">{ext.provider_email}</span>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="text-xs tabular-nums">{formatTime(ext.created_at)}</TableCell>
                    <TableCell className="text-xs tabular-nums">
                      {ext.last_used_at ? formatTime(ext.last_used_at) : "—"}
                    </TableCell>
                    <TableCell className="text-right">
                      {canManageTarget && (
                        <AlertDialog>
                          <AlertDialogTrigger render={<Button size="sm" variant="ghost" />}>
                            {t("common.delete")}
                          </AlertDialogTrigger>
                          <AlertDialogPopup>
                            <AlertDialogHeader>
                              <AlertDialogTitle>{t("admin.userOAuthUnbindTitle")}</AlertDialogTitle>
                              <AlertDialogDescription>
                                {t("admin.userOAuthUnbindDesc")}
                              </AlertDialogDescription>
                            </AlertDialogHeader>
                            <AlertDialogFooter>
                              <AlertDialogClose render={<Button variant="outline" />}>
                                {t("common.cancel")}
                              </AlertDialogClose>
                              <AlertDialogClose
                                render={
                                  <Button
                                    onClick={() => void handleDeleteConnection(ext.id)}
                                    variant="destructive"
                                  />
                                }
                              >
                                {t("common.confirm")}
                              </AlertDialogClose>
                            </AlertDialogFooter>
                          </AlertDialogPopup>
                        </AlertDialog>
                      )}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <Card className={u.is_owner ? "lg:col-span-2" : undefined}>
          <CardHeader>
            <CardTitle className="text-base">{t("admin.ownerSectionTitle")}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            {u.is_owner ? (
              <p className="text-sm text-muted-foreground">{t("admin.ownerProtectedHint")}</p>
            ) : (
              <>
                <p className="text-sm text-muted-foreground">
                  {t("admin.ownerCurrentLabel", { email: detail.owner.email })}
                </p>
                {actorIsOwner && (
                <AlertDialog>
                  <AlertDialogTrigger render={<Button variant="outline" />}>
                    {t("admin.ownerTransferBtn")}
                  </AlertDialogTrigger>
                  <AlertDialogPopup>
                    <AlertDialogHeader>
                      <AlertDialogTitle>{t("admin.ownerTransferTitle")}</AlertDialogTitle>
                      <AlertDialogDescription>{t("admin.ownerTransferDesc")}</AlertDialogDescription>
                    </AlertDialogHeader>
                    <AlertDialogFooter>
                      <AlertDialogClose render={<Button variant="outline" />}>
                        {t("common.cancel")}
                      </AlertDialogClose>
                      <AlertDialogClose
                        render={<Button onClick={handleTransferOwner} />}
                      >
                        {t("common.confirm")}
                      </AlertDialogClose>
                    </AlertDialogFooter>
                  </AlertDialogPopup>
                </AlertDialog>
                )}
              </>
            )}
          </CardContent>
        </Card>

        {!u.is_owner && !isSelf && canManageTarget && (
          <Card>
            <CardHeader>
              <CardTitle className="text-base">{t("admin.userDeleteSection")}</CardTitle>
            </CardHeader>
            <CardContent>
              <AlertDialog>
                <AlertDialogTrigger render={<Button variant="destructive-outline" />}>
                  {t("admin.userDeleteBtn")}
                </AlertDialogTrigger>
                <AlertDialogPopup>
                  <AlertDialogHeader>
                    <AlertDialogTitle>
                      {t("admin.userDeleteTitle", { email: u.email })}
                    </AlertDialogTitle>
                    <AlertDialogDescription>{t("admin.userDeleteDesc")}</AlertDialogDescription>
                  </AlertDialogHeader>
                  <AlertDialogFooter>
                    <AlertDialogClose render={<Button variant="outline" />}>
                      {t("common.cancel")}
                    </AlertDialogClose>
                    <AlertDialogClose
                      render={<Button onClick={handleDeleteUser} variant="destructive" />}
                    >
                      {t("common.delete")}
                    </AlertDialogClose>
                  </AlertDialogFooter>
                </AlertDialogPopup>
              </AlertDialog>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}
