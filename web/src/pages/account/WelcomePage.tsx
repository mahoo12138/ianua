import {
  ArrowRightIcon,
  CheckCircle2Icon,
  ExternalLinkIcon,
  MailWarningIcon,
  SettingsIcon,
  ShieldIcon,
} from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { CopyButton } from "@/components/CopyButton";
import { UserAvatar } from "@/components/UserAvatar";
import { Alert, AlertAction, AlertTitle } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Skeleton } from "@/components/ui/skeleton";
import { api, type PortalAppDTO } from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { serverUrl } from "@/lib/base";
import { useI18n } from "@/lib/i18n";

export function WelcomePage() {
  const { bootstrap, loading } = useAuth();
  const { t } = useI18n();
  const [apps, setApps] = useState<PortalAppDTO[]>([]);

  useEffect(() => {
    if (!bootstrap?.authenticated) {
      setApps([]);
      return;
    }
    let cancelled = false;
    api
      .meApps()
      .then((res) => {
        if (!cancelled) setApps(res.items ?? []);
      })
      .catch(() => {
        if (!cancelled) setApps([]);
      });
    return () => {
      cancelled = true;
    };
  }, [bootstrap?.authenticated]);

  if (loading) {
    return (
      <div className="mx-auto max-w-2xl space-y-4">
        <Skeleton className="h-32 w-full rounded-2xl" />
        <Skeleton className="h-40 w-full rounded-2xl" />
      </div>
    );
  }

  if (!bootstrap?.authenticated || !bootstrap.user) {
    const uninit = bootstrap?.site_uninitialized ?? false;
    return (
      <div className="mx-auto max-w-md py-8">
        <Card>
          <CardHeader>
            <CardTitle>{uninit ? t("welcome.uninitTitle") : t("welcome.guestTitle")}</CardTitle>
            <CardDescription>
              {uninit ? t("welcome.uninitSub") : t("welcome.guestSub")}
            </CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <p className="text-sm text-muted-foreground leading-relaxed">
              {uninit ? t("welcome.uninitHint") : t("welcome.guestHint")}
            </p>
            {uninit ? (
              <div className="space-y-2">
                <Button className="w-full" render={<a href={serverUrl("/registration")} />}>
                  {t("common.register")}
                </Button>
                <div className="flex flex-wrap gap-4 pt-2 text-sm">
                  <a className="text-primary hover:underline" href={serverUrl("/login")}>
                    {t("welcome.uninitLoginLink")}
                  </a>
                  <a className="text-muted-foreground hover:underline" href={serverUrl("/recovery")}>
                    {t("common.recovery")}
                  </a>
                </div>
              </div>
            ) : (
              <div className="space-y-2">
                <Button className="w-full" render={<a href={serverUrl("/login")} />}>
                  {t("common.login")}
                </Button>
                <div className="flex flex-wrap gap-4 pt-2 text-sm">
                  {bootstrap?.registration_enabled && (
                    <a className="text-primary hover:underline" href={serverUrl("/registration")}>
                      {t("common.register")}
                    </a>
                  )}
                  <a className="text-muted-foreground hover:underline" href={serverUrl("/recovery")}>
                    {t("common.recovery")}
                  </a>
                </div>
              </div>
            )}
          </CardContent>
        </Card>
      </div>
    );
  }

  const user = bootstrap.user;
  const displayName = user.name?.trim() || user.email;
  const roleLabel = user.is_owner
    ? t("welcome.roleOwner")
    : user.is_admin
      ? t("welcome.roleAdmin")
      : t("welcome.roleUser");

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight">
          {t("welcome.greeting", { name: displayName })}
        </h1>
        <p className="text-sm text-muted-foreground">
          {t("welcome.loggedSub", { site: bootstrap.site_name })}
        </p>
      </div>

      {bootstrap.email_verification_enabled && !user.email_verified && (
        <Alert variant="warning">
          <MailWarningIcon />
          <AlertTitle>{t("welcome.verifyNotice")}</AlertTitle>
          <AlertAction>
            <Button render={<a href={serverUrl("/verification")} />} size="sm" variant="outline">
              {t("welcome.verifyAction")}
            </Button>
          </AlertAction>
        </Alert>
      )}

      <Card>
        <CardContent className="flex flex-col gap-4 pt-6 sm:flex-row sm:items-center sm:justify-between">
          <div className="flex items-center gap-4 min-w-0">
            <UserAvatar
              className="size-14 text-lg"
              email={user.email}
              name={user.name}
              picture={user.picture}
            />
            <div className="min-w-0 space-y-1">
              <div className="flex flex-wrap items-center gap-2">
                <span className="truncate font-semibold">{displayName}</span>
                <Badge variant={user.is_owner ? "default" : "secondary"}>{roleLabel}</Badge>
                {user.email_verified ? (
                  <Badge variant="success">
                    <CheckCircle2Icon />
                    {t("common.verified")}
                  </Badge>
                ) : (
                  <Badge variant="warning">{t("common.unverified")}</Badge>
                )}
              </div>
              <p className="truncate text-sm text-muted-foreground">{user.email}</p>
              <div className="flex items-center gap-2 text-xs text-muted-foreground">
                <span>{t("welcome.identityId")}:</span>
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono">{user.id}</code>
                <CopyButton label="" size="icon-xs" value={user.id} />
              </div>
            </div>
          </div>
        </CardContent>
      </Card>

      {apps.length > 0 && (
        <div className="space-y-3">
          <div>
            <h2 className="text-base font-semibold tracking-tight">{t("welcome.appsTitle")}</h2>
            <p className="text-xs text-muted-foreground">{t("welcome.appsDesc")}</p>
          </div>
          <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
            {apps.map((app) => {
              const initial = (app.client_name || app.client_id).slice(0, 1).toUpperCase();
              return (
                <a
                  key={app.client_id}
                  className="group flex items-start gap-3 rounded-xl border bg-card p-4 transition-colors hover:border-foreground/30 hover:bg-accent/40"
                  href={app.client_uri}
                  rel="noopener noreferrer"
                  target="_blank"
                >
                  {app.logo_uri ? (
                    <img
                      alt=""
                      className="size-10 shrink-0 rounded-lg border bg-background object-contain p-1"
                      src={app.logo_uri}
                    />
                  ) : (
                    <div className="flex size-10 shrink-0 items-center justify-center rounded-lg bg-primary/10 font-semibold text-primary">
                      {initial}
                    </div>
                  )}
                  <div className="min-w-0 flex-1 space-y-0.5">
                    <div className="flex items-center justify-between gap-1">
                      <span className="truncate font-medium text-sm group-hover:underline">
                        {app.client_name}
                      </span>
                      <ExternalLinkIcon className="size-3.5 shrink-0 text-muted-foreground opacity-60 group-hover:opacity-100" />
                    </div>
                    {app.description ? (
                      <p className="line-clamp-2 text-xs text-muted-foreground">{app.description}</p>
                    ) : (
                      <p className="truncate text-xs text-muted-foreground">{app.client_uri}</p>
                    )}
                  </div>
                </a>
              );
            })}
          </div>
        </div>
      )}

      <div className="grid gap-4 sm:grid-cols-2">
        <Card>
          <CardHeader>
            <CardTitle className="flex items-center gap-2 text-base">
              <SettingsIcon className="size-4 text-muted-foreground" />
              {t("welcome.cardSettingsTitle")}
            </CardTitle>
            <CardDescription>{t("welcome.cardSettingsDesc")}</CardDescription>
          </CardHeader>
          <CardContent>
            <Button render={<Link to="/settings" />} size="sm" variant="outline">
              {t("nav.accountSettings")}
              <ArrowRightIcon />
            </Button>
          </CardContent>
        </Card>

        {user.is_admin && (
          <Card>
            <CardHeader>
              <CardTitle className="flex items-center gap-2 text-base">
                <ShieldIcon className="size-4 text-muted-foreground" />
                {t("welcome.cardAdminTitle")}
              </CardTitle>
              <CardDescription>{t("welcome.cardAdminDesc")}</CardDescription>
            </CardHeader>
            <CardContent>
              <Button render={<Link to="/admin" />} size="sm" variant="outline">
                {t("nav.adminPanel")}
                <ArrowRightIcon />
              </Button>
            </CardContent>
          </Card>
        )}
      </div>
    </div>
  );
}
