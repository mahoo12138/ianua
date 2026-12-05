import { EditIcon, PlusIcon, Trash2Icon } from "lucide-react";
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
import { Card, CardContent } from "@/components/ui/card";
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
import { api, type GroupDTO } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

export function GroupsPage() {
  const { t, translateError, formatTime } = useI18n();
  const [items, setItems] = useState<GroupDTO[]>([]);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState("");

  const [createOpen, setCreateOpen] = useState(false);
  const [createName, setCreateName] = useState("");
  const [createDesc, setCreateDesc] = useState("");
  const [creating, setCreating] = useState(false);

  const [editGroup, setEditGroup] = useState<GroupDTO | null>(null);
  const [editName, setEditName] = useState("");
  const [editDesc, setEditDesc] = useState("");
  const [saving, setSaving] = useState(false);

  const loadGroups = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.adminGroups();
      setItems(res.items ?? []);
      setErrMsg("");
    } catch (err) {
      setErrMsg(translateError(err));
    } finally {
      setLoading(false);
    }
  }, [translateError]);

  useEffect(() => {
    void loadGroups();
  }, [loadGroups]);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setCreating(true);
    try {
      await api.adminCreateGroup({ name: createName, description: createDesc });
      setCreateOpen(false);
      setCreateName("");
      setCreateDesc("");
      toastManager.add({ title: t("admin.groupCreatedMsg"), type: "success" });
      await loadGroups();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setCreating(false);
    }
  };

  const handleEdit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editGroup) return;
    setSaving(true);
    try {
      await api.adminUpdateGroup(editGroup.id, { name: editName, description: editDesc });
      setEditGroup(null);
      toastManager.add({ title: t("admin.groupUpdatedMsg"), type: "success" });
      await loadGroups();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    } finally {
      setSaving(false);
    }
  };

  const handleDelete = async (id: string) => {
    try {
      await api.adminDeleteGroup(id);
      toastManager.add({ title: t("admin.groupDeletedMsg"), type: "success" });
      await loadGroups();
    } catch (err) {
      toastManager.add({ title: translateError(err), type: "error" });
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight">{t("admin.groupsTitle")}</h1>
          <p className="text-sm text-muted-foreground">{t("admin.groupsSubtitle")}</p>
        </div>

        <Dialog onOpenChange={setCreateOpen} open={createOpen}>
          <DialogTrigger render={<Button />}>
            <PlusIcon />
            {t("admin.groupsCreateBtn")}
          </DialogTrigger>
          <DialogPopup>
            <form className="contents" onSubmit={handleCreate}>
              <DialogHeader>
                <DialogTitle>{t("admin.groupsCreateTitle")}</DialogTitle>
              </DialogHeader>
              <DialogPanel>
                <div className="space-y-4">
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="cg-name">{t("admin.groupNameLabel")}</Label>
                    <Input
                      autoFocus
                      id="cg-name"
                      maxLength={64}
                      onChange={(e) => setCreateName(e.target.value)}
                      placeholder={t("admin.groupNamePlaceholder")}
                      required
                      value={createName}
                    />
                  </div>
                  <div className="flex flex-col gap-2">
                    <Label htmlFor="cg-desc">{t("admin.groupDescLabel")}</Label>
                    <Input
                      id="cg-desc"
                      maxLength={200}
                      onChange={(e) => setCreateDesc(e.target.value)}
                      value={createDesc}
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
        <CardContent className="p-0">
          {loading ? (
            <div className="space-y-3 p-6">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : items.length > 0 ? (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("admin.groupNameLabel")}</TableHead>
                  <TableHead>{t("admin.groupMembersCol")}</TableHead>
                  <TableHead>{t("admin.groupClientsCol")}</TableHead>
                  <TableHead>{t("admin.colCreatedAt")}</TableHead>
                  <TableHead className="text-right">{t("admin.colAction")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((g) => (
                  <TableRow key={g.id}>
                    <TableCell>
                      <div className="space-y-1">
                        <div className="font-medium">{g.name}</div>
                        {g.description && (
                          <div className="text-xs text-muted-foreground">{g.description}</div>
                        )}
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge size="sm" variant="secondary">
                        {g.member_count}
                      </Badge>
                    </TableCell>
                    <TableCell>
                      <Badge size="sm" variant="outline">
                        {g.client_count}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs text-muted-foreground tabular-nums">
                      {formatTime(g.created_at)}
                    </TableCell>
                    <TableCell className="text-right">
                      <div className="inline-flex items-center gap-1">
                        <Button
                          onClick={() => {
                            setEditGroup(g);
                            setEditName(g.name);
                            setEditDesc(g.description);
                          }}
                          size="sm"
                          variant="ghost"
                        >
                          <EditIcon className="size-4" />
                          {t("common.edit")}
                        </Button>
                        <AlertDialog>
                          <AlertDialogTrigger render={<Button size="sm" variant="ghost" />}>
                            <Trash2Icon className="size-4" />
                            {t("common.delete")}
                          </AlertDialogTrigger>
                          <AlertDialogPopup>
                            <AlertDialogHeader>
                              <AlertDialogTitle>
                                {t("admin.groupDeleteTitle", { name: g.name })}
                              </AlertDialogTitle>
                              <AlertDialogDescription>{t("admin.groupDeleteDesc")}</AlertDialogDescription>
                            </AlertDialogHeader>
                            <AlertDialogFooter>
                              <AlertDialogClose render={<Button variant="outline" />}>
                                {t("common.cancel")}
                              </AlertDialogClose>
                              <AlertDialogClose
                                render={
                                  <Button
                                    onClick={() => handleDelete(g.id)}
                                    variant="destructive"
                                  />
                                }
                              >
                                {t("common.delete")}
                              </AlertDialogClose>
                            </AlertDialogFooter>
                          </AlertDialogPopup>
                        </AlertDialog>
                      </div>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          ) : (
            <p className="p-8 text-center text-sm text-muted-foreground">{t("admin.groupsEmpty")}</p>
          )}
        </CardContent>
      </Card>

      <Dialog onOpenChange={(open) => !open && setEditGroup(null)} open={Boolean(editGroup)}>
        <DialogPopup>
          <form className="contents" onSubmit={handleEdit}>
            <DialogHeader>
              <DialogTitle>{t("admin.groupsEditTitle")}</DialogTitle>
            </DialogHeader>
            <DialogPanel>
              <div className="space-y-4">
                <div className="flex flex-col gap-2">
                  <Label htmlFor="eg-name">{t("admin.groupNameLabel")}</Label>
                  <Input
                    autoFocus
                    id="eg-name"
                    maxLength={64}
                    onChange={(e) => setEditName(e.target.value)}
                    required
                    value={editName}
                  />
                </div>
                <div className="flex flex-col gap-2">
                  <Label htmlFor="eg-desc">{t("admin.groupDescLabel")}</Label>
                  <Input
                    id="eg-desc"
                    maxLength={200}
                    onChange={(e) => setEditDesc(e.target.value)}
                    value={editDesc}
                  />
                </div>
              </div>
            </DialogPanel>
            <DialogFooter>
              <DialogClose render={<Button variant="outline" />}>{t("common.cancel")}</DialogClose>
              <Button loading={saving} type="submit">
                {t("common.save")}
              </Button>
            </DialogFooter>
          </form>
        </DialogPopup>
      </Dialog>
    </div>
  );
}
