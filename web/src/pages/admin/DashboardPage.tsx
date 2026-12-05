import { ArrowRightIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Alert, AlertDescription } from "@/components/ui/alert";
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
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { api, type AdminDashboardResponse } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

export function DashboardPage() {
  const { t, translateError, formatTime } = useI18n();
  const [data, setData] = useState<AdminDashboardResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [errMsg, setErrMsg] = useState("");

  useEffect(() => {
    let active = true;
    api
      .adminDashboard()
      .then((res) => {
        if (active) setData(res);
      })
      .catch((err) => {
        if (active) setErrMsg(translateError(err));
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [translateError]);

  if (loading) {
    return (
      <div className="space-y-6">
        <Skeleton className="h-8 w-28 rounded-lg" />
        <div className="grid gap-4 sm:grid-cols-3">
          <Skeleton className="h-28 rounded-2xl" />
          <Skeleton className="h-28 rounded-2xl" />
          <Skeleton className="h-28 rounded-2xl" />
        </div>
        <div className="grid gap-6 lg:grid-cols-2">
          <Skeleton className="h-48 rounded-2xl" />
          <Skeleton className="h-48 rounded-2xl" />
        </div>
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
      <h1 className="text-2xl font-semibold tracking-tight">{t("admin.dashboardTitle")}</h1>

      <div className="grid gap-4 sm:grid-cols-3">
        <Card>
          <CardHeader>
            <CardDescription>{t("admin.statUsers")}</CardDescription>
            <CardTitle className="text-3xl tabular-nums">{data.counts.users_total}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {t("admin.statUsersSub", { active: data.counts.users_active })}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardDescription>{t("admin.statClients")}</CardDescription>
            <CardTitle className="text-3xl tabular-nums">{data.counts.clients_total}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {t("admin.statClientsSub")}
          </CardContent>
        </Card>
        <Card>
          <CardHeader>
            <CardDescription>{t("admin.statMail")}</CardDescription>
            <CardTitle className="text-3xl tabular-nums">{data.counts.mail_total}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {t("admin.statMailSub", {
              total: data.counts.mail_total,
              failed: data.counts.mail_failed,
            })}
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("admin.recentUsers")}</CardTitle>
            <CardAction>
              <Button render={<Link to="/admin/identities" />} size="sm" variant="ghost">
                {t("admin.viewAll")}
                <ArrowRightIcon />
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent className="p-0">
            {data.recent_users.length > 0 ? (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("admin.colUser")}</TableHead>
                    <TableHead>{t("admin.colStatus")}</TableHead>
                    <TableHead>{t("admin.colCreatedAt")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.recent_users.map((u) => (
                    <TableRow key={u.id}>
                      <TableCell>
                        <div className="space-y-1">
                          <Link
                            className="font-medium hover:underline"
                            to={`/admin/identities/${u.id}`}
                          >
                            {u.email}
                          </Link>
                          {u.name && (
                            <div className="text-xs text-muted-foreground">{u.name}</div>
                          )}
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant={u.state === "active" ? "success" : "error"}>
                          {u.state === "active" ? t("common.enabled") : t("common.disabled")}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground tabular-nums">
                        {formatTime(u.created_at)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            ) : (
              <p className="p-6 text-sm text-muted-foreground">{t("admin.usersEmpty")}</p>
            )}
          </CardContent>
        </Card>

        <Card>
          <CardHeader>
            <CardTitle className="text-base">{t("admin.recentMail")}</CardTitle>
            <CardAction>
              <Button render={<Link to="/admin/mail" />} size="sm" variant="ghost">
                {t("admin.viewAll")}
                <ArrowRightIcon />
              </Button>
            </CardAction>
          </CardHeader>
          <CardContent className="p-0">
            {data.recent_mail.length > 0 ? (
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>{t("admin.colRecipient")}</TableHead>
                    <TableHead>{t("admin.colStatus")}</TableHead>
                    <TableHead>{t("admin.colTime")}</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {data.recent_mail.map((m) => (
                    <TableRow key={m.id}>
                      <TableCell>
                        <div className="space-y-1">
                          <div className="font-medium">{m.recipient}</div>
                          <div className="text-xs text-muted-foreground">
                            {m.subject || m.template_type}
                          </div>
                        </div>
                      </TableCell>
                      <TableCell>
                        <Badge variant={m.status === "sent" ? "success" : "error"}>
                          {m.status === "sent"
                            ? t("admin.mailStatusSent")
                            : t("admin.mailStatusFailed")}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-xs text-muted-foreground tabular-nums">
                        {formatTime(m.created_at)}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            ) : (
              <p className="p-6 text-sm text-muted-foreground">{t("admin.mailEmpty")}</p>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
