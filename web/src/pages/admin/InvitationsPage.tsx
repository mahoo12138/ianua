import { LinkIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { CopyButton } from "@/components/CopyButton";
import { PaginationBar } from "@/components/PaginationBar";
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
import { Card, CardContent } from "@/components/ui/card";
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
import { api, type GroupDTO, type InvitationDTO } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

export function InvitationsPage() {
  const { t, translateError, formatTime } = useI18n();
  const [page, setPage] = useState(1);
  const pageSize = 20;

  const [items, setItems] = useState<InvitationDTO[]>([]);
  const [total, setTotal] = useState(0);
  const [allGroups, setAllGroups] = useState<GroupDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState("");

  const [createdUrl, setCreatedUrl] = useState("");
  const [createOpen, setCreateOpen] = useState(false);
  const [note, setNote] = useState("");
  const [email, setEmail] = useState("");
  const [maxUses, setMaxUses] = useState("1");
  const [expiresHours, setExpiresHours] = useState("168");
  const [selectedGroups, setSelectedGroups] = useState<string[]>([]);
  const [creating, setCreating] = useState(false);

  const loadInvitations = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.adminInvitations(page, pageSize);
      setItems(res.items ?? []);
      setTotal(res.total);
      setAllGroups(res.all_groups ?? []);
      setErrMsg("");
    } catch (err) {
      setErrMsg(translateError(err));
    } finally {
      setLoading(false);
    }
  }, [page, translateError]);

  useEffect(() => {
    void loadInvitations();
  }, [loadInvitations]);

  const toggleGroup = (gid: string, checked: boolean) => {
    setSelectedGroups((prev) =>
      checked ? (prev.includes(gid) ? prev : [...prev, gid]) : prev.filter((x) => x !== gid)
    );
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      const res = await api.adminCreateInvitation({
        note,
        email,
        max_uses: Number.parseInt(maxUses, 10) || 1,
        expires_in_hours: Number.parseInt(expiresHours, 10) || 0,
        group_ids: selectedGroups,
      });
      setCreatedUrl(res.invite_url);
      setCreateOpen(false);
      setNote("");
      setEmail("");
      setMaxUses("1");
      setExpiresHours("168");
      setSelectedGroups([]);
      await loadInvitations();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setCreating(false);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.adminDeleteInvitation(id);
      toastManager.add({ title: t("admin.invDeletedMsg"), type: "success" });
      await loadInvitations();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    }
  };

  const expiryLabel =
    expiresHours === "24"
      ? t("admin.invExpires24h")
      : expiresHours === "168"
        ? t("admin.invExpires7d")
        : expiresHours === "720"
          ? t("admin.invExpires30d")
          : t("admin.invExpiresNever");

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t("admin.invitationsTitle")}</h1>
          <p className="text-sm text-muted-foreground">{t("admin.invitationsSubtitle")}</p>
        </div>

        <Dialog onOpenChange={setCreateOpen} open={createOpen}>
          <DialogTrigger render={<Button />}>
            <PlusIcon />
            {t("admin.invitationsCreateBtn")}
          </DialogTrigger>
          <DialogPopup>
            <form className="contents" onSubmit={handleCreate}>
              <DialogHeader>
                <DialogTitle>{t("admin.invitationsCreateTitle")}</DialogTitle>
              </DialogHeader>
              <DialogPanel>
                <div className="space-y-4">
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="inv-note">{t("admin.invNoteLabel")}</Label>
                    <Input
                      autoFocus
                      id="inv-note"
                      maxLength={120}
                      onChange={(e) => setNote(e.target.value)}
                      placeholder={t("admin.invNotePlaceholder")}
                      value={note}
                    />
                  </div>
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="inv-email">{t("admin.invEmailLabel")}</Label>
                    <Input
                      id="inv-email"
                      onChange={(e) => setEmail(e.target.value)}
                      placeholder={t("admin.invEmailPlaceholder")}
                      type="email"
                      value={email}
                    />
                  </div>
                  <div className="grid gap-4 sm:grid-cols-2">
                    <div className="flex flex-col gap-2">
                      <Label htmlFor="inv-uses">{t("admin.invMaxUsesLabel")}</Label>
                      <Input
                        id="inv-uses"
                        max={10000}
                        min={1}
                        onChange={(e) => setMaxUses(e.target.value)}
                        required
                        type="number"
                        value={maxUses}
                      />
                    </div>
                    <div className="flex flex-col gap-2">
                      <Label>{t("admin.invExpiresLabel")}</Label>
                      <Select
                        onValueChange={(v) => v && setExpiresHours(v)}
                        value={expiresHours}
                      >
                        <SelectTrigger>
                          <SelectValue>{expiryLabel}</SelectValue>
                        </SelectTrigger>
                        <SelectPopup>
                          <SelectItem value="24">{t("admin.invExpires24h")}</SelectItem>
                          <SelectItem value="168">{t("admin.invExpires7d")}</SelectItem>
                          <SelectItem value="720">{t("admin.invExpires30d")}</SelectItem>
                          <SelectItem value="0">{t("admin.invExpiresNever")}</SelectItem>
                        </SelectPopup>
                      </Select>
                    </div>
                  </div>
                  {allGroups.length > 0 && (
                    <div className="space-y-2">
                      <Label>{t("admin.invGroupsLabel")}</Label>
                      <div className="flex flex-wrap gap-3 rounded-lg border p-3 text-sm">
                        {allGroups.map((g) => (
                          <label key={g.id} className="flex cursor-pointer items-center gap-2">
                            <Checkbox
                              checked={selectedGroups.includes(g.id)}
                              onCheckedChange={(v) => toggleGroup(g.id, Boolean(v))}
                            />
                            <span>{g.name}</span>
                          </label>
                        ))}
                      </div>
                    </div>
                  )}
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

      {createdUrl && (
        <Alert variant="warning">
          <LinkIcon />
          <AlertTitle>{t("admin.invCreatedUrlTitle")}</AlertTitle>
          <AlertDescription className="mt-2 flex flex-wrap items-center justify-between gap-2">
            <code className="break-all rounded bg-muted px-2 py-1 font-mono text-xs text-foreground">
              {createdUrl}
            </code>
            <CopyButton size="sm" value={createdUrl} variant="outline" />
          </AlertDescription>
        </Alert>
      )}

      {errMsg && (
        <Alert variant="error">
          <AlertDescription>{errMsg}</AlertDescription>
        </Alert>
      )}

      <Card>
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
                    <TableHead>{t("admin.invColNote")}</TableHead>
                    <TableHead>{t("admin.colStatus")}</TableHead>
                    <TableHead>{t("admin.invColUsage")}</TableHead>
                    <TableHead>{t("admin.invColGroups")}</TableHead>
                    <TableHead>{t("admin.invColExpires")}</TableHead>
                    <TableHead className="text-right">{t("admin.colAction")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {items.map((inv) => {
                    const statusBadge = inv.exhausted
                      ? { label: t("admin.invStatusExhausted"), variant: "secondary" as const }
                      : inv.expired
                        ? { label: t("admin.invStatusExpired"), variant: "error" as const }
                        : { label: t("admin.invStatusActive"), variant: "success" as const };
                    return (
                      <TableRow key={inv.id}>
                        <TableCell>
                          <div className="space-y-1">
                            <div className="font-medium text-sm">{inv.note || "—"}</div>
                            {inv.email && (
                              <div className="font-mono text-xs text-muted-foreground">
                                {inv.email}
                              </div>
                            )}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge size="sm" variant={statusBadge.variant}>
                            {statusBadge.label}
                          </Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs tabular-nums">
                          {inv.used_count} / {inv.max_uses}
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            {inv.group_names.length > 0 ? (
                              inv.group_names.map((gn) => (
                                <Badge key={gn} size="sm" variant="outline">
                                  {gn}
                                </Badge>
                              ))
                            ) : (
                              <span className="text-xs text-muted-foreground">
                                {t("common.none")}
                              </span>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="text-xs text-muted-foreground tabular-nums">
                          {inv.expires_at ? formatTime(inv.expires_at) : t("admin.invExpiresNever")}
                        </TableCell>
                        <TableCell className="text-right">
                          <AlertDialog>
                            <AlertDialogTrigger render={<Button size="sm" variant="ghost" />}>
                              <Trash2Icon className="size-4" />
                              {t("common.delete")}
                            </AlertDialogTrigger>
                            <AlertDialogPopup>
                              <AlertDialogHeader>
                                <AlertDialogTitle>{t("admin.invDeleteTitle")}</AlertDialogTitle>
                                <AlertDialogDescription>
                                  {t("admin.invDeleteDesc")}
                                </AlertDialogDescription>
                              </AlertDialogHeader>
                              <AlertDialogFooter>
                                <AlertDialogClose render={<Button variant="outline" />}>
                                  {t("common.cancel")}
                                </AlertDialogClose>
                                <AlertDialogClose
                                  render={
                                    <Button
                                      onClick={() => handleDelete(inv.id)}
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
                    );
                  })}
                </TableBody>
              </Table>
              <PaginationBar onPageChange={setPage} page={page} pageSize={pageSize} total={total} />
            </>
          ) : (
            <p className="p-8 text-center text-sm text-muted-foreground">
              {t("admin.invitationsEmpty")}
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
