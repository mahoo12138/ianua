import { LogOutIcon, SettingsIcon, ShieldIcon, UserIcon } from "lucide-react";
import { Link, Outlet, useLocation } from "react-router-dom";
import { BrandMark } from "@/components/BrandMark";
import { LocaleThemeToggle } from "@/components/LocaleThemeToggle";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/lib/auth";
import { serverUrl } from "@/lib/base";
import { useI18n } from "@/lib/i18n";

export { BrandMark };

export function AccountLayout() {
  const { bootstrap } = useAuth();
  const { t } = useI18n();
  const location = useLocation();
  const user = bootstrap?.user;
  const siteName = bootstrap?.branding?.site_name || bootstrap?.site_name || "Mahoo ID";
  const logoUrl = bootstrap?.branding?.logo_url || "";
  const isSettings = location.pathname.startsWith("/settings");

  return (
    <div className="min-h-dvh bg-background text-foreground">
      <header className="sticky top-0 z-30 border-b bg-background/85 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between gap-4 px-4 sm:px-6">
          <div className="flex items-center gap-6">
            <Link
              className="flex items-center gap-2.5"
              title={`${siteName} · ianua · Self-hosted Identity Provider`}
              to="/"
            >
              {logoUrl ? (
                <img alt="" className="size-7 rounded-lg object-contain" src={logoUrl} />
              ) : (
                <span className="flex size-7 shrink-0 items-center justify-center rounded-lg bg-primary text-primary-foreground">
                  <BrandMark className="size-4.5 text-current" />
                </span>
              )}
              <span className="flex flex-col leading-none">
                <span className="font-semibold text-sm tracking-tight">{siteName}</span>
                <span className="mt-0.5 hidden text-[11px] font-medium text-muted-foreground sm:block">
                  ianua
                </span>
              </span>
            </Link>
            {user && (
              <nav className="hidden items-center gap-1 sm:flex">
                <Button
                  render={<Link to="/" />}
                  size="sm"
                  variant={!isSettings ? "secondary" : "ghost"}
                >
                  <UserIcon />
                  {t("nav.accountCenter")}
                </Button>
                <Button
                  render={<Link to="/settings" />}
                  size="sm"
                  variant={isSettings ? "secondary" : "ghost"}
                >
                  <SettingsIcon />
                  {t("nav.accountSettings")}
                </Button>
                {user.is_admin && (
                  <Button render={<Link to="/admin" />} size="sm" variant="ghost">
                    <ShieldIcon />
                    {t("nav.adminPanel")}
                  </Button>
                )}
              </nav>
            )}
          </div>

          <div className="flex items-center gap-2">
            <LocaleThemeToggle />
            {user ? (
              <Button
                render={<a href={serverUrl("/logout")} />}
                size="sm"
                variant="outline"
              >
                <LogOutIcon />
                <span className="hidden sm:inline">{t("common.logout")}</span>
              </Button>
            ) : (
              <Button render={<a href={serverUrl("/login")} />} size="sm">
                {t("common.login")}
              </Button>
            )}
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-5xl px-4 py-8 sm:px-6">
        <Outlet />
      </main>
    </div>
  );
}
