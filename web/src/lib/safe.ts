/** Small helpers for handling untrusted values. */

/**
 * A post-login redirect target. Only same-origin absolute PATHS are accepted:
 * "/", "/o/1/projects". Everything else ("//evil.com", "/\\evil.com", "https://x",
 * "javascript:...", control characters, encoded slashes tricks) becomes "/".
 */
export function safeNext(raw: string | null | undefined): string {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 512) return "/";
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.startsWith("/\\")) return "/";
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f\\]/.test(raw)) return "/";
  if (!/^\/[A-Za-z0-9\-._~!$&'()*+,;=:@/%?#]*$/.test(raw)) return "/";
  try {
    const parsed = new URL(raw, "http://dashboard.invalid");
    if (parsed.origin !== "http://dashboard.invalid") return "/";
    if (parsed.pathname.startsWith("//")) return "/";
    // Encoded control characters, backslashes or a leading double slash are refused too.
    const decoded = decodeURIComponent(parsed.pathname);
    // eslint-disable-next-line no-control-regex
    if (/[\x00-\x1f\x7f\\]/.test(decoded) || decoded.startsWith("//")) return "/";
  } catch {
    return "/";
  }
  return raw;
}

/**
 * Reads a one-time token that an email link put in the URL (?token= or #token=) and
 * removes it from the address bar at once, so it does not stay in the history entry
 * or reach a screenshot, a copied link or a Referer (the page also sends no Referer).
 */
let lastTaken: { path: string; token: string } | null = null;
export const resetTakenToken = (): void => {
  lastTaken = null;
};

export function takeTokenFromUrl(): string {
  const url = new URL(window.location.href);
  const fromQuery = url.searchParams.get("token");
  const fromHash = new URLSearchParams(url.hash.replace(/^#/, "")).get("token");
  const token = fromQuery ?? fromHash;
  if (token !== null) {
    url.searchParams.delete("token");
    url.hash = "";
    window.history.replaceState(window.history.state, "", url.pathname + url.search);
    // React may run a state initializer twice (StrictMode): the second call must see it too.
    lastTaken = { path: url.pathname, token: token.slice(0, 256) };
    return lastTaken.token;
  }
  return lastTaken !== null && lastTaken.path === url.pathname ? lastTaken.token : "";
}

export function formatTime(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? String(iso) : d.toISOString().replace("T", " ").replace(/\.\d+Z$/, "Z");
}

export function formatBytes(n: number): string {
  if (!Number.isFinite(n)) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let value = n;
  let i = 0;
  while (value >= 1024 && i < units.length - 1) {
    value /= 1024;
    i += 1;
  }
  return `${i === 0 ? value : value.toFixed(1)} ${units[i]}`;
}

/** Any value to display text. Objects become JSON; nothing is ever HTML. */
export function displayValue(value: unknown): string {
  if (value === null || value === undefined) return "";
  if (typeof value === "string") return value;
  try {
    return JSON.stringify(value) ?? String(value);
  } catch {
    return String(value);
  }
}

export const ATTRIBUTE_PATH = /^[A-Za-z0-9_-]{1,64}(\.[A-Za-z0-9_-]{1,64}){0,7}$/;
export const TOP_LEVEL_FIELDS = [
  "level",
  "service",
  "environment",
  "message",
  "trace_id",
  "span_id",
  "request_id",
  "event_id",
];

/** Maps a user-typed or discovered field name to an allowed filter field, or null. */
export function toFilterField(name: string): string | null {
  const trimmed = name.trim();
  if (TOP_LEVEL_FIELDS.includes(trimmed)) return trimmed;
  const path = trimmed.startsWith("attributes.") ? trimmed.slice("attributes.".length) : trimmed;
  return ATTRIBUTE_PATH.test(path) ? "attributes." + path : null;
}
