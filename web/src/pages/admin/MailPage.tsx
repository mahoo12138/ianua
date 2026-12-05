import { SearchIcon } from "lucide-react";
import { useCallback, useEffect, useState } from "react";
import { PaginationBar } from "@/components/PaginationBar";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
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
import { api, type MailLogDTO } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

export function MailPage() {
  const { t, translateError, formatTime } = useI18n();

  const [queryInput, setQueryInput] = useState("");
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState<"all" | "sent" | "failed">("all");
  const [page, setPage] = useState(1);
  const pageSize = 20;

  const [items, setItems] = useState<MailLogDTO[]>([]);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState("");

  const loadMail = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.adminMailLogs(
        query,
        status === "all" ? "" : status,
        page,
        pageSize
      );
      setItems(res.items ?? []);
      setTotal(res.total);
      setErrMsg("");
    } catch (err) {
      setErrMsg(translateError(err));
    } finally {
      setLoading(false);
    }
  }, [query, status, page, translateError]);

  useEffect(() => {
    void loadMail();
  }, [loadMail]);

  const handleSearch = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    setQuery(queryInput.trim());
  };

  const statusLabel =
    status === "sent"
      ? t("admin.mailFilterSent")
      : status === "failed"
        ? t("admin.mailFilterFailed")
        : t("admin.mailFilterAll");

  const purposeLabel = (type: string) => {
    if (type === "recovery") return t("admin.mailTypeRecovery");
    if (type === "verification") return t("admin.mailTypeVerification");
    if (type === "login_code") return t("admin.mailTypeLoginCode");
    if (type === "test") return t("admin.mailTypeTest");
    return type;
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">{t("admin.mailTitle")}</h1>
        <p className="text-sm text-muted-foreground">{t("admin.mailSubtitle")}</p>
      </div>

      <form className="flex flex-wrap items-center gap-2" onSubmit={handleSearch}>
        <div className="relative min-w-[220px] flex-1">
          <SearchIcon className="pointer-events-none absolute top-1/2 left-3 z-10 size-4 -translate-y-1/2 text-muted-foreground" />
          <Input
            className="pl-6"
            onChange={(e) => setQueryInput(e.target.value)}
            placeholder={t("admin.mailSearchPlaceholder")}
            value={queryInput}
          />
        </div>
        <div className="w-40">
          <Select
            onValueChange={(v) => {
              if (v === "all" || v === "sent" || v === "failed") {
                setPage(1);
                setStatus(v);
              }
            }}
            value={status}
          >
            <SelectTrigger>
              <SelectValue>{statusLabel}</SelectValue>
            </SelectTrigger>
            <SelectPopup>
              <SelectItem value="all">{t("admin.mailFilterAll")}</SelectItem>
              <SelectItem value="sent">{t("admin.mailFilterSent")}</SelectItem>
              <SelectItem value="failed">{t("admin.mailFilterFailed")}</SelectItem>
            </SelectPopup>
          </Select>
        </div>
        <Button type="submit" variant="outline">
          {t("common.search")}
        </Button>
        {(query || status !== "all") && (
          <Button
            onClick={() => {
              setQueryInput("");
              setQuery("");
              setStatus("all");
              setPage(1);
            }}
            type="button"
            variant="ghost"
          >
            {t("common.clear")}
          </Button>
        )}
      </form>

      {errMsg && (
        <Alert variant="error">
          <AlertDescription>{errMsg}</AlertDescription>
        </Alert>
      )}

      <Card>
        <CardContent className="p-0">
          {loading ? (
            <div className="space-y-3 p-4">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-10 w-full" />
            </div>
          ) : !items.length ? (
            <div className="px-6 py-12 text-center text-sm text-muted-foreground">
              {t("admin.mailEmpty")}
            </div>
          ) : (
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>{t("admin.colRecipient")}</TableHead>
                  <TableHead>{t("admin.colPurpose")}</TableHead>
                  <TableHead>{t("admin.colStatus")}</TableHead>
                  <TableHead className="text-right">{t("admin.colTime")}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {items.map((m) => (
                  <TableRow key={m.id}>
                    <TableCell className="font-medium">{m.recipient}</TableCell>
                    <TableCell>
                      <div className="space-y-1">
                        <div>{m.subject}</div>
                        <div className="text-xs text-muted-foreground">
                          {purposeLabel(m.template_type)}
                        </div>
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="space-y-1">
                        <Badge variant={m.status === "sent" ? "success" : "error"}>
                          {m.status === "sent"
                            ? t("admin.mailStatusSent")
                            : t("admin.mailStatusFailed")}
                        </Badge>
                        {m.error_msg && (
                          <div className="max-w-xs break-words text-xs text-destructive">
                            {m.error_msg}
                          </div>
                        )}
                      </div>
                    </TableCell>
                    <TableCell className="text-right text-xs text-muted-foreground">
                      {formatTime(m.created_at)}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
          <PaginationBar
            onPageChange={setPage}
            page={page}
            pageSize={pageSize}
            total={total}
          />
        </CardContent>
      </Card>
    </div>
  );
}
