import {
  AppWindowIcon,
  ArrowLeftIcon,
  FolderKeyIcon,
  LayoutDashboardIcon,
  MailIcon,
  MenuIcon,
  PaletteIcon,
  PlugIcon,
  ScrollTextIcon,
  SettingsIcon,
  ShieldAlertIcon,
  TicketIcon,
  UsersIcon,
} from "lucide-react";
import { useState } from "react";
import { Link, Outlet, useLocation } from "react-router-dom";
import { BrandMark } from "@/components/BrandMark";
import { LocaleThemeToggle } from "@/components/LocaleThemeToggle";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Sheet, SheetPopup } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { useAuth } from "@/lib/auth";
import { serverUrl } from "@/lib/base";
import { useI18n } from "@/lib/i18n";
import { cn } from "@/lib/utils";

export function AdminLayout() {
  const { bootstrap, loading } = useAuth();
  const { t } = useI18n();
  const location = useLocation();
  const [mobileOpen, setMobileOpen] = useState(false);

  if (loading) {
    return (
      <div className="flex min-h-dvh items-center justify-center p-6">
        <Skeleton className="h-48 w-full max-w-lg rounded-2xl" />
      </div>
    );
  }

  if (!bootstrap?.authenticated || !bootstrap.user) {
    window.location.assign(
      serverUrl("/login?return_to=" + encodeURIComponent(window.location.pathname + window.location.search))
    );
    return null;
  }

  if (!bootstrap.user.is_admin) {
    return (
      <div className="flex min-h-dvh items-center justify-center p-6">
        <div className="w-full max-w-md space-y-4">
          <Alert variant="error">
            <ShieldAlertIcon />
            <AlertTitle>{t("admin.forbiddenTitle")}</AlertTitle>
            <AlertDescription>{t("admin.forbiddenDesc")}</AlertDescription>
          </Alert>
          <Button render={<Link to="/" />} variant="outline">
            <ArrowLeftIcon />
            {t("nav.backToAccount")}
          </Button>
        </div>
      </div>
    );
  }

  const navItems = [
    { to: "/admin", label: t("nav.dashboard"), icon: LayoutDashboardIcon, exact: true },
    { to: "/admin/identities", label: t("nav.users"), icon: UsersIcon, exact: false },
    { to: "/admin/groups", label: t("nav.groups"), icon: FolderKeyIcon, exact: false },
    { to: "/admin/invitations", label: t("nav.invitations"), icon: TicketIcon, exact: false },
    { to: "/admin/clients", label: t("nav.clients"), icon: AppWindowIcon, exact: false },
    { to: "/admin/appearance", label: t("nav.appearance"), icon: PaletteIcon, exact: false },
    { to: "/admin/mail", label: t("nav.mail"), icon: MailIcon, exact: false },
    { to: "/admin/integrations", label: t("nav.integrations"), icon: PlugIcon, exact: false },
    { to: "/admin/audit", label: t("nav.audit"), icon: ScrollTextIcon, exact: false },
    { to: "/admin/settings", label: t("nav.settings"), icon: SettingsIcon, exact: false },
  ];

  const isActive = (to: string, exact: boolean) =>
    exact ? location.pathname === to || location.pathname === to + "/" : location.pathname.startsWith(to);

  const siteName = bootstrap.branding?.site_name || bootstrap.site_name || "Mahoo ID";
  const logoUrl = bootstrap.branding?.logo_url || "";

  const sidebarContent = (
    <div className="flex h-full flex-col p-4">
      <div className="flex min-h-0 flex-1 flex-col gap-6 overflow-y-auto">
        <Link
          className="flex items-center gap-3 rounded-xl px-2 py-1.5 transition-colors hover:bg-accent/50"
          onClick={() => setMobileOpen(false)}
          title={`${siteName} · ianua · Self-hosted Identity Provider`}
          to="/admin"
        >
          {logoUrl ? (
            <img
              alt=""
              className="size-8 shrink-0 rounded-lg border bg-background object-contain p-0.5"
              src={logoUrl}
            />
          ) : (
            <span className="flex size-8 shrink-0 items-center justify-center rounded-lg bg-primary text-primary-foreground">
              <BrandMark className="size-5 text-current" />
            </span>
          )}
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-1.5">
              <span className="truncate font-semibold text-sm leading-tight tracking-tight text-foreground">
                {siteName}
              </span>
              <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none text-muted-foreground">
                ADMIN
              </span>
            </div>
            <div className="mt-0.5 truncate text-[11px] leading-tight text-muted-foreground">
              ianua
            </div>
          </div>
        </Link>

        <nav className="space-y-1">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = isActive(item.to, item.exact);
            return (
              <Link
                key={item.to}
                className={cn(
                  "flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium transition-colors",
                  active
                    ? "bg-accent text-accent-foreground"
                    : "text-muted-foreground hover:bg-accent/60 hover:text-foreground"
                )}
                onClick={() => setMobileOpen(false)}
                to={item.to}
              >
                <Icon className="size-4 shrink-0" />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>
      </div>

      <div className="mt-4 space-y-2 border-t pt-3">
        <Link
          className="flex items-center gap-2.5 rounded-lg px-3 py-2 text-sm font-medium text-muted-foreground transition-colors hover:bg-accent/60 hover:text-foreground"
          onClick={() => setMobileOpen(false)}
          to="/"
        >
          <ArrowLeftIcon className="size-4 shrink-0" />
          <span>{t("nav.backToAccount")}</span>
        </Link>
        <div className="flex items-center justify-between gap-2 px-3 py-1">
          <span
            className="truncate text-xs text-muted-foreground"
            title={bootstrap.user.email}
          >
            {bootstrap.user.email}
          </span>
          <LocaleThemeToggle compact />
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-dvh bg-background text-foreground md:grid md:grid-cols-[240px_1fr]">
      <aside className="hidden border-r bg-sidebar md:sticky md:top-0 md:block md:h-dvh">
        {sidebarContent}
      </aside>

      <div className="flex min-w-0 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between border-b bg-background/90 px-4 backdrop-blur-md md:hidden">
          <div className="flex items-center gap-2">
            <Button onClick={() => setMobileOpen(true)} size="icon-sm" variant="ghost">
              <MenuIcon />
            </Button>
            {logoUrl ? (
              <img alt="" className="size-6 rounded object-contain" src={logoUrl} />
            ) : (
              <span className="flex size-6 shrink-0 items-center justify-center rounded-md bg-primary text-primary-foreground">
                <BrandMark className="size-3.5 text-current" />
              </span>
            )}
            <span className="font-semibold text-sm tracking-tight">{siteName}</span>
            <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] font-semibold leading-none text-muted-foreground">
              ADMIN
            </span>
          </div>
          <LocaleThemeToggle />
        </header>

        <Sheet onOpenChange={setMobileOpen} open={mobileOpen}>
          <SheetPopup className="p-0" showCloseButton={false} side="left">
            {sidebarContent}
          </SheetPopup>
        </Sheet>

        <main className="mx-auto w-full max-w-6xl flex-1 px-4 py-6 sm:px-8 sm:py-8">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
