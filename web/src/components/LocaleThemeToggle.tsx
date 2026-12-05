import { LanguagesIcon, MonitorIcon, MoonIcon, SunIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/lib/i18n";
import { useTheme } from "@/lib/theme";

export function LocaleThemeToggle({ compact = false }: { compact?: boolean }) {
  const { locale, toggleLocale, t } = useI18n();
  const { mode, cycleMode } = useTheme();

  const ThemeIcon = mode === "dark" ? MoonIcon : mode === "light" ? SunIcon : MonitorIcon;
  const themeTitle =
    mode === "dark"
      ? t("common.themeDark")
      : mode === "light"
        ? t("common.themeLight")
        : t("common.themeSystem");
  const langLabel = locale === "zh-CN" ? t("common.langEn") : t("common.langZh");

  return (
    <div className="flex shrink-0 items-center gap-0.5">
      <Button
        aria-label="Toggle language"
        className={compact ? "px-1.5 text-muted-foreground hover:text-foreground" : undefined}
        onClick={toggleLocale}
        size={compact ? "xs" : "sm"}
        title={langLabel}
        variant="ghost"
      >
        {!compact && <LanguagesIcon />}
        <span>{langLabel}</span>
      </Button>
      <Button
        aria-label={themeTitle}
        className={compact ? "text-muted-foreground hover:text-foreground" : undefined}
        onClick={cycleMode}
        size={compact ? "icon-xs" : "icon-sm"}
        title={themeTitle}
        variant="ghost"
      >
        <ThemeIcon />
      </Button>
    </div>
  );
}
