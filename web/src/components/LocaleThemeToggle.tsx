import { LanguagesIcon, MonitorIcon, MoonIcon, SunIcon } from "lucide-react";
import { Button } from "@/components/ui/button";
import { useI18n } from "@/lib/i18n";
import { useTheme } from "@/lib/theme";

export function LocaleThemeToggle() {
  const { locale, toggleLocale, t } = useI18n();
  const { mode, cycleMode } = useTheme();

  const ThemeIcon = mode === "dark" ? MoonIcon : mode === "light" ? SunIcon : MonitorIcon;
  const themeTitle =
    mode === "dark"
      ? t("common.themeDark")
      : mode === "light"
        ? t("common.themeLight")
        : t("common.themeSystem");

  return (
    <div className="flex items-center gap-1">
      <Button
        aria-label="Toggle language"
        onClick={toggleLocale}
        size="sm"
        variant="ghost"
      >
        <LanguagesIcon />
        <span>{locale === "zh-CN" ? t("common.langEn") : t("common.langZh")}</span>
      </Button>
      <Button
        aria-label={themeTitle}
        onClick={cycleMode}
        size="icon-sm"
        title={themeTitle}
        variant="ghost"
      >
        <ThemeIcon />
      </Button>
    </div>
  );
}
