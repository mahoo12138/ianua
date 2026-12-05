import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from "react";
import { api, type BootstrapResponse } from "./api";

interface AuthContextValue {
  bootstrap: BootstrapResponse | null;
  loading: boolean;
  error: unknown;
  refresh: () => Promise<BootstrapResponse | null>;
  reauthOpen: boolean;
  setReauthOpen: (open: boolean) => void;
  requireReauth: (onVerified?: () => void) => void;
  completeReauth: (privilegedUntil: string) => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [bootstrap, setBootstrap] = useState<BootstrapResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);
  const [reauthOpen, setReauthOpenState] = useState(false);
  const pendingRef = useRef<(() => void) | null>(null);

  const refresh = useCallback(async () => {
    try {
      const data = await api.bootstrap();
      setBootstrap(data);
      setError(null);
      return data;
    } catch (err) {
      setError(err);
      return null;
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  useEffect(() => {
    const siteName = bootstrap?.branding?.site_name || bootstrap?.site_name;
    if (!siteName) return;
    document.title = siteName.toLowerCase() === "ianua" ? "ianua" : `${siteName} · ianua`;
  }, [bootstrap?.branding?.site_name, bootstrap?.site_name]);

  const setReauthOpen = useCallback((open: boolean) => {
    if (!open) {
      pendingRef.current = null;
    }
    setReauthOpenState(open);
  }, []);

  const requireReauth = useCallback((onVerified?: () => void) => {
    pendingRef.current = onVerified ?? null;
    setReauthOpenState(true);
  }, []);

  const completeReauth = useCallback((privilegedUntil: string) => {
    setBootstrap((prev) =>
      prev && prev.session
        ? {
            ...prev,
            session: {
              ...prev.session,
              privileged: true,
              privileged_until: privilegedUntil,
            },
          }
        : prev
    );
    const cb = pendingRef.current;
    pendingRef.current = null;
    setReauthOpenState(false);
    if (cb) cb();
  }, []);

  return (
    <AuthContext.Provider
      value={{
        bootstrap,
        loading,
        error,
        refresh,
        reauthOpen,
        setReauthOpen,
        requireReauth,
        completeReauth,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error("useAuth must be used inside AuthProvider");
  return ctx;
}
