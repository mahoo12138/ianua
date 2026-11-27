import { LogOutIcon, SettingsIcon, ShieldIcon, UserIcon } from "lucide-react";
import { Link, Outlet, useLocation } from "react-router-dom";
import { LocaleThemeToggle } from "@/components/LocaleThemeToggle";
import { Button } from "@/components/ui/button";
import { useAuth } from "@/lib/auth";
import { serverUrl } from "@/lib/base";
import { useI18n } from "@/lib/i18n";

export function BrandMark() {
  return (
    <svg aria-hidden="true" className="size-6 text-primary" viewBox="0 0 32 32">
      <circle cx="16" cy="16" fill="currentColor" r="4.1" />
      <ellipse
        cx="16"
        cy="16"
        fill="none"
        opacity=".5"
        rx="13"
        ry="5.6"
        stroke="currentColor"
        strokeWidth="1.3"
        transform="rotate(-26 16 16)"
      />
      <circle cx="27.4" cy="8.8" fill="currentColor" opacity=".85" r="1.9" />
    </svg>
  );
}

export function AccountLayout() {
  const { bootstrap } = useAuth();
  const { t } = useI18n();
  const location = useLocation();
  const user = bootstrap?.user;
  const siteName = bootstrap?.branding?.site_name || bootstrap?.site_name || "ianua";
  const logoUrl = bootstrap?.branding?.logo_url || "";
  const isSettings = location.pathname.startsWith("/settings");

  return (
    <div className="min-h-dvh bg-background text-foreground">
      <header className="sticky top-0 z-30 border-b bg-background/85 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-5xl items-center justify-between gap-4 px-4 sm:px-6">
          <div className="flex items-center gap-6">
            <Link className="flex items-center gap-2.5 font-semibold tracking-tight" to="/">
              {logoUrl ? (
                <img alt="" className="size-6 rounded object-contain" src={logoUrl} />
              ) : (
                <BrandMark />
              )}
              <span>{siteName}</span>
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
