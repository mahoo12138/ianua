import React, { createContext, useCallback, useContext, useEffect, useState } from "react";
import { ApiError } from "./api";
import { enUS } from "../locales/en-US";
import { zhCN } from "../locales/zh-CN";

export type Locale = "zh-CN" | "en-US";

const STORAGE_KEY = "ianua_locale";

type Dict = Record<string, Record<string, string>>;

const dictionaries: Record<Locale, Dict> = {
  "zh-CN": zhCN as unknown as Dict,
  "en-US": enUS as unknown as Dict,
};

function detectInitialLocale(): Locale {
  if (typeof window === "undefined") return "zh-CN";
  const saved = window.localStorage.getItem(STORAGE_KEY);
  if (saved === "zh-CN" || saved === "en-US") return saved;
  const nav = (window.navigator.language || "zh-CN").toLowerCase();
  return nav.startsWith("zh") ? "zh-CN" : "en-US";
}

interface I18nContextValue {
  locale: Locale;
  setLocale: (l: Locale) => void;
  toggleLocale: () => void;
  t: (key: string, vars?: Record<string, string | number>) => string;
  translateError: (err: unknown) => string;
  formatTime: (iso?: string | null) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function I18nProvider({ children }: { children: React.ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(detectInitialLocale);

  useEffect(() => {
    document.documentElement.lang = locale;
    window.localStorage.setItem(STORAGE_KEY, locale);
  }, [locale]);

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
  }, []);

  const toggleLocale = useCallback(() => {
    setLocaleState((prev) => (prev === "zh-CN" ? "en-US" : "zh-CN"));
  }, []);

  const t = useCallback(
    (key: string, vars?: Record<string, string | number>) => {
      const [ns, field] = key.split(".");
      const dict = dictionaries[locale];
      let text = (ns && field && dict[ns]?.[field]) || key;
      if (vars) {
        for (const [k, v] of Object.entries(vars)) {
          text = text.replaceAll(`{${k}}`, String(v));
        }
      }
      return text;
    },
    [locale]
  );

  const translateError = useCallback(
    (err: unknown) => {
      if (err instanceof ApiError) {
        const mapped = dictionaries[locale].errors?.[err.code];
        if (mapped) return mapped;
        return err.message || dictionaries[locale].errors.internal_error;
      }
      if (err instanceof Error) return err.message;
      return dictionaries[locale].errors.internal_error;
    },
    [locale]
  );

  const formatTime = useCallback(
    (iso?: string | null) => {
      if (!iso) return "—";
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return iso;
      return new Intl.DateTimeFormat(locale, {
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
      }).format(d);
    },
    [locale]
  );

  return (
    <I18nContext.Provider value={{ locale, setLocale, toggleLocale, t, translateError, formatTime }}>
      {children}
    </I18nContext.Provider>
  );
}

export function useI18n() {
  const ctx = useContext(I18nContext);
  if (!ctx) throw new Error("useI18n must be used inside I18nProvider");
  return ctx;
}
