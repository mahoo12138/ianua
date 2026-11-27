function normalizeBase(raw: string | null | undefined): string {
  const v = (raw ?? "").trim();
  if (!v || v === "/") return "";
  return "/" + v.replace(/^\/+|\/+$/g, "");
}

let cachedBase: string | null = null;

export function getBasePath(): string {
  if (cachedBase !== null) return cachedBase;
  if (typeof document === "undefined") return "";
  const meta = document.querySelector('meta[name="ianua-base"]');
  cachedBase = normalizeBase(meta?.getAttribute("content"));
  return cachedBase;
}

export function serverUrl(path: string): string {
  const clean = path.startsWith("/") ? path : "/" + path;
  return getBasePath() + clean;
}
