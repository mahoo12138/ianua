import { ChevronLeftIcon, ChevronRightIcon, SearchIcon } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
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
import { api, type AuditLogDTO } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

export function AuditPage() {
  const { t, translateError, formatTime } = useI18n();
  const [items, setItems] = useState<AuditLogDTO[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const pageSize = 30;
  const [q, setQ] = useState("");
  const [appliedQ, setAppliedQ] = useState("");
  const [actionFilter, setActionFilter] = useState("");
  const [appliedAction, setAppliedAction] = useState("");
  const [status, setStatus] = useState("");
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState("");

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.adminAuditLogs(appliedQ, appliedAction, status, page, pageSize);
      setItems(res.items ?? []);
      setTotal(res.total);
      setErrMsg("");
    } catch (err) {
      setErrMsg(translateError(err));
    } finally {
      setLoading(false);
    }
  }, [appliedQ, appliedAction, status, page, translateError]);

  useEffect(() => {
    void load();
  }, [load]);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    setAppliedQ(q.trim());
    setAppliedAction(actionFilter.trim());
  };

  const actionLabel = (action: string) => {
    const key = "auditActions." + action.replaceAll(".", "_");
    const translated = t(key);
    return translated === key ? action : translated;
  };

  const totalPages = Math.max(1, Math.ceil(total / pageSize));

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{t("admin.auditTitle")}</h1>
        <p className="text-sm text-muted-foreground">{t("admin.auditSubtitle")}</p>
      </div>

      <form className="flex flex-wrap items-center gap-2" onSubmit={handleSearch}>
        <div className="relative min-w-52 flex-1">
          <SearchIcon className="pointer-events-none absolute left-3 top-1/2 z-10 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="pl-6"
            onChange={(e) => setQ(e.target.value)}
            placeholder={t("admin.auditSearchPlaceholder")}
            value={q}
          />
        </div>
        <Input
          className="w-48 font-mono text-xs"
          onChange={(e) => setActionFilter(e.target.value)}
          placeholder={t("admin.auditActionPlaceholder")}
          value={actionFilter}
        />
        <select
          className="h-9 rounded-lg border border-input bg-background px-3 text-sm"
          onChange={(e) => {
            setStatus(e.target.value);
            setPage(1);
          }}
          value={status}
        >
          <option value="">{t("admin.auditFilterAll")}</option>
          <option value="success">{t("admin.auditFilterSuccess")}</option>
          <option value="failure">{t("admin.auditFilterFailure")}</option>
        </select>
        <Button type="submit" variant="outline">
          {t("common.search")}
        </Button>
      </form>

      {errMsg ? (
        <Alert variant="error">
          <AlertDescription>{errMsg}</AlertDescription>
        </Alert>
      ) : loading ? (
        <Skeleton className="h-64 w-full rounded-2xl" />
      ) : items.length === 0 ? (
        <Card>
          <CardContent className="py-10 text-center text-sm text-muted-foreground">
            {t("admin.auditEmpty")}
          </CardContent>
        </Card>
      ) : (
        <Card>
          <CardContent className="p-0">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("admin.auditColAction")}</TableHead>
                  <TableHead>{t("admin.auditColStatus")}</TableHead>
                  <TableHead>{t("admin.auditColActor")}</TableHead>
                  <TableHead>{t("admin.auditColTarget")}</TableHead>
                  <TableHead>{t("admin.auditColIP")}</TableHead>
                  <TableHead>{t("admin.auditColTime")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((item) => (
                  <TableRow key={item.id}>
                    <TableCell>
                      <div className="space-y-1">
                        <div className="font-medium">{actionLabel(item.action)}</div>
                        <div className="font-mono text-xs text-muted-foreground">
                          {item.action}
                        </div>
                      </div>
                    </TableCell>
                    <TableCell>
                      <Badge variant={item.status === "success" ? "success" : "error"}>
                        {item.status === "success"
                          ? t("admin.auditStatusSuccess")
                          : t("admin.auditStatusFailure")}
                      </Badge>
                    </TableCell>
                    <TableCell className="text-xs">
                      {item.actor_email || item.actor_id || "—"}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {item.target_type
                        ? `${item.target_type}${item.target_id ? ":" + item.target_id.slice(0, 12) : ""}`
                        : "—"}
                    </TableCell>
                    <TableCell className="font-mono text-xs text-muted-foreground">
                      {item.ip || "—"}
                    </TableCell>
                    <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                      {formatTime(item.created_at)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </CardContent>
        </Card>
      )}

      {totalPages > 1 && (
        <div className="flex items-center justify-between text-xs text-muted-foreground">
          <span>{t("common.pageInfo", { page, totalPages, total })}</span>
          <div className="flex items-center gap-2">
            <Button
              disabled={page <= 1}
              onClick={() => setPage((p) => Math.max(1, p - 1))}
              size="sm"
              variant="outline"
            >
              <ChevronLeftIcon className="size-4" />
              {t("common.prevPage")}
            </Button>
            <Button
              disabled={page >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages, p + 1))}
              size="sm"
              variant="outline"
            >
              {t("common.nextPage")}
              <ChevronRightIcon className="size-4" />
            </Button>
          </div>
        </div>
      )}
    </div>
  );
}
