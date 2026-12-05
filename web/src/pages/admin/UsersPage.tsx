import { PlusIcon, SearchIcon } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { PaginationBar } from "@/components/PaginationBar";
import { UserAvatar } from "@/components/UserAvatar";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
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
import { api, type AdminUserDTO } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

export function UsersPage() {
  const { t, translateError, formatTime } = useI18n();
  const navigate = useNavigate();

  const [queryInput, setQueryInput] = useState("");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const pageSize = 20;

  const [items, setItems] = useState<AdminUserDTO[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState("");

  // Create modal
  const [createOpen, setCreateOpen] = useState(false);
  const [newEmail, setNewEmail] = useState("");
  const [newName, setNewName] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [creating, setCreating] = useState(false);

  const loadUsers = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.adminUsers(query, page, pageSize);
      setItems(res.items ?? []);
      setTotal(res.total);
      setErrMsg("");
    } catch (err) {
      setErrMsg(translateError(err));
    } finally {
      setLoading(false);
    }
  }, [query, page, translateError]);

  useEffect(() => {
    void loadUsers();
  }, [loadUsers]);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    setQuery(queryInput.trim());
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      const res = await api.adminCreateUser({
        email: newEmail,
        name: newName,
        password: newPassword,
      });
      setCreateOpen(false);
      setNewEmail("");
      setNewName("");
      setNewPassword("");
      toastManager.add({ title: t("admin.userCreatedMsg"), type: "success" });
      navigate(`/admin/identities/${res.user.id}`);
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
          <h1 className="text-2xl font-semibold tracking-tight">{t("admin.usersTitle")}</h1>
          <p className="text-sm text-muted-foreground">{t("admin.usersSubtitle")}</p>
        </div>

        <Dialog onOpenChange={setCreateOpen} open={createOpen}>
          <DialogTrigger render={<Button />}>
            <PlusIcon />
            {t("admin.usersCreateBtn")}
          </DialogTrigger>
          <DialogPopup>
            <form className="contents" onSubmit={handleCreate}>
              <DialogHeader>
                <DialogTitle>{t("admin.usersCreateTitle")}</DialogTitle>
              </DialogHeader>
              <DialogPanel>
                <div className="space-y-4">
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="cu-email">{t("settings.emailLabel")}</Label>
                    <Input
                      autoFocus
                      id="cu-email"
                      onChange={(e) => setNewEmail(e.target.value)}
                      placeholder="name@example.com"
                      required
                      type="email"
                      value={newEmail}
                    />
                  </div>
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="cu-name">{t("settings.nameLabel")}</Label>
                    <Input
                      id="cu-name"
                      onChange={(e) => setNewName(e.target.value)}
                      placeholder={t("settings.namePlaceholder")}
                      value={newName}
                    />
                  </div>
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="cu-pw">{t("admin.passwordInitialLabel")}</Label>
                    <Input
                      autoComplete="new-password"
                      id="cu-pw"
                      minLength={8}
                      onChange={(e) => setNewPassword(e.target.value)}
                      placeholder={t("admin.passwordInitialPlaceholder")}
                      type="password"
                      value={newPassword}
                    />
                  </div>
                </div>
              </DialogPanel>
              <DialogFooter>
                <DialogClose render={<Button variant="outline" />}>{t("common.cancel")}</DialogClose>
                <Button loading={creating} type="submit">
                  {t("common.create")}
                </Button>
              </DialogFooter>
            </form>
          </DialogPopup>
        </Dialog>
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
              placeholder={t("admin.usersSearchPlaceholder")}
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
              <Skeleton className="h-10 w-full" />
            </div>
          ) : items.length > 0 ? (
            <>
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("admin.colUser")}</TableHead>
                    <TableHead>{t("admin.colStatus")}</TableHead>
                    <TableHead>{t("admin.colCredentials")}</TableHead>
                    <TableHead>{t("admin.colCreatedAt")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((u) => (
                    <TableRow key={u.id}>
                      <TableCell>
                        <div className="flex items-center gap-3">
                          <UserAvatar
                            className="size-8"
                            email={u.email}
                            name={u.name}
                            picture={u.picture}
                          />
                          <div className="space-y-1">
                            <Link
                              className="font-medium hover:underline"
                              to={`/admin/identities/${u.id}`}
                            >
                              {u.email}
                            </Link>
                            <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
                              {u.name && <span>{u.name}</span>}
                              {u.is_owner && <Badge size="sm">{t("admin.userRoleOwner")}</Badge>}
                              {!u.is_owner && u.is_admin && (
                                <Badge size="sm" variant="secondary">
                                  {t("admin.userRoleAdmin")}
                                </Badge>
                              )}
                            </div>
                          </div>
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant={u.state === "active" ? "success" : "error"}>
                          {u.state === "active" ? t("common.enabled") : t("common.disabled")}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap gap-1">
                          {u.credentials.length > 0 ? (
                            u.credentials.map((c) => (
                              <Badge key={c} size="sm" variant="outline">
                                {c}
                              </Badge>
                            ))
                          ) : (
                            <span className="text-xs text-muted-foreground">{t("common.none")}</span>
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground tabular-nums">
                        {formatTime(u.created_at)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
              <PaginationBar onPageChange={setPage} page={page} pageSize={pageSize} total={total} />
            </>
          ) : (
            <p className="p-8 text-center text-sm text-muted-foreground">
              {query ? t("admin.usersSearchEmpty", { q: query }) : t("admin.usersEmpty")}
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
