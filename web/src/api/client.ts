/**
 * The single HTTP client of the dashboard.
 *
 * - One error type (ApiError) built from the common error shape
 *   {error:{code,message,retryable,details?},request_id}.
 * - Every request has a timeout; a caller's AbortSignal cancels it.
 * - 401: refresh the session ONCE (shared by all concurrent requests, because the
 *   server revokes a session whose refresh token is presented twice), replay the
 *   request once, and otherwise end the session.
 * - 429/503: Retry-After is parsed into ApiError.retryAfterMs. Idempotent GET
 *   requests wait and retry once when the wait is short.
 * - The access AND refresh token live only in this object's memory. They are never
 *   put in a URL, in storage, in an error message or in a log.
 */

export type Service = "control" | "query" | "alerts";

export const SERVICE_PREFIX: Record<Service, string> = {
  control: "/control",
  query: "/query",
  alerts: "/alerts",
};

export const DEFAULT_TIMEOUT_MS = 15_000;
export const MAX_AUTO_RETRY_MS = 5_000;
const MAX_RETRY_AFTER_MS = 3_600_000;

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryable: boolean;
  readonly requestId: string | undefined;
  readonly retryAfterMs: number | undefined;
  readonly details: unknown;

  constructor(init: {
    status: number;
    code: string;
    message: string;
    retryable?: boolean;
    requestId?: string | undefined;
    retryAfterMs?: number | undefined;
    details?: unknown;
  }) {
    super(init.message);
    this.name = "ApiError";
    this.status = init.status;
    this.code = init.code;
    this.retryable = init.retryable ?? false;
    this.requestId = init.requestId;
    this.retryAfterMs = init.retryAfterMs;
    this.details = init.details;
  }
}

export function isAbortError(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    (error as { name?: unknown }).name === "AbortError"
  );
}

/** Retry-After is either delta-seconds or an HTTP date. Returns milliseconds. */
export function parseRetryAfter(value: string | null, now: number = Date.now()): number | undefined {
  if (value === null) return undefined;
  const text = value.trim();
  if (/^\d{1,12}$/.test(text)) return Math.min(Number(text) * 1000, MAX_RETRY_AFTER_MS);
  const when = Date.parse(text);
  if (Number.isNaN(when)) return undefined;
  return Math.min(Math.max(0, when - now), MAX_RETRY_AFTER_MS);
}

export interface RequestOptions {
  body?: unknown;
  query?: Record<string, string | number | boolean | null | undefined>;
  signal?: AbortSignal | undefined;
  /** false for login, register, refresh and other calls without a bearer token. */
  auth?: boolean;
  timeoutMs?: number;
}

export interface ClientOptions {
  timeoutMs?: number;
  maxAutoRetryMs?: number;
  sleep?: (ms: number, signal?: AbortSignal) => Promise<void>;
}

export interface TokenPair {
  access_token: string;
  refresh_token: string;
}

function abortableSleep(ms: number, signal?: AbortSignal): Promise<void> {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(new DOMException("Aborted", "AbortError"));
    const onAbort = () => {
      clearTimeout(timer);
      reject(new DOMException("Aborted", "AbortError"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

const sessionEnded = () =>
  new ApiError({
    status: 401,
    code: "SESSION_ENDED",
    message: "Your session has ended. Please sign in again.",
  });

type Sent<T> = { ok: true; data: T } | { ok: false; error: ApiError };

export class ApiClient {
  private access: string | null = null;
  private refreshToken: string | null = null;
  private refreshing: Promise<void> | null = null;
  private readonly listeners = new Set<() => void>();
  private readonly timeoutMs: number;
  private readonly maxAutoRetryMs: number;
  private readonly sleep: (ms: number, signal?: AbortSignal) => Promise<void>;

  constructor(options: ClientOptions = {}) {
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.maxAutoRetryMs = options.maxAutoRetryMs ?? MAX_AUTO_RETRY_MS;
    this.sleep = options.sleep ?? abortableSleep;
  }

  // ---- session (memory only) -------------------------------------------------

  hasSession(): boolean {
    return this.refreshToken !== null || this.access !== null;
  }

  setTokens(tokens: TokenPair): void {
    this.access = tokens.access_token;
    this.refreshToken = tokens.refresh_token;
  }

  /** Drops the tokens. When `notify` is set, tells the app that the session is gone. */
  endSession(notify = true): void {
    const had = this.hasSession();
    this.access = null;
    this.refreshToken = null;
    if (had && notify) this.listeners.forEach((listener) => listener());
  }

  /** Called when the session ended without the user asking (refresh failed). */
  onSessionLost(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  /** The refresh token, only for the logout call. */
  refreshTokenForLogout(): string | null {
    return this.refreshToken;
  }

  // ---- requests --------------------------------------------------------------

  get<T>(service: Service, path: string, options?: RequestOptions): Promise<T> {
    return this.request<T>(service, "GET", path, options);
  }
  post<T>(service: Service, path: string, body?: unknown, options?: RequestOptions): Promise<T> {
    return this.request<T>(service, "POST", path, { ...options, body });
  }
  put<T>(service: Service, path: string, body?: unknown, options?: RequestOptions): Promise<T> {
    return this.request<T>(service, "PUT", path, { ...options, body });
  }
  patch<T>(service: Service, path: string, body?: unknown, options?: RequestOptions): Promise<T> {
    return this.request<T>(service, "PATCH", path, { ...options, body });
  }
  delete<T>(service: Service, path: string, options?: RequestOptions): Promise<T> {
    return this.request<T>(service, "DELETE", path, options);
  }

  async request<T>(
    service: Service,
    method: string,
    path: string,
    options: RequestOptions = {},
  ): Promise<T> {
    const auth = options.auth !== false;
    let replayedAfter401 = false;
    let waitedOnce = false;
    for (;;) {
      const used = this.access;
      if (auth && used === null) {
        if (this.refreshToken === null) {
          this.endSession();
          throw sessionEnded();
        }
        await this.refreshOnce(null);
        continue;
      }
      const result = await this.send<T>(service, method, path, options, auth ? used : null);
      if (result.ok) return result.data;
      const error = result.error;
      if (error.status === 401 && auth) {
        if (replayedAfter401) {
          this.endSession();
          throw sessionEnded();
        }
        replayedAfter401 = true;
        await this.refreshOnce(used);
        continue;
      }
      if (
        method === "GET" &&
        !waitedOnce &&
        (error.status === 429 || error.status === 503) &&
        error.retryAfterMs !== undefined &&
        error.retryAfterMs <= this.maxAutoRetryMs
      ) {
        waitedOnce = true;
        await this.sleep(error.retryAfterMs, options.signal);
        continue;
      }
      throw error;
    }
  }

  /**
   * Exchanges the refresh token for a new pair. Concurrent callers share ONE call.
   * `usedAccess` is the access token the failing request carried: if another request
   * has already replaced it, nothing more is needed.
   */
  private async refreshOnce(usedAccess: string | null): Promise<void> {
    if (this.access !== null && usedAccess !== null && this.access !== usedAccess) return;
    if (this.refreshing === null) {
      const token = this.refreshToken;
      if (token === null) {
        this.endSession();
        throw sessionEnded();
      }
      this.refreshing = (async () => {
        try {
          const result = await this.send<TokenPair>(
            "control",
            "POST",
            "/v1/auth/refresh",
            { body: { refresh_token: token } },
            null,
          );
          if (!result.ok) {
            // A rejected token ends the session; a network or server failure does not.
            if (result.error.status === 400 || result.error.status === 401) {
              this.endSession();
              throw sessionEnded();
            }
            throw result.error;
          }
          this.setTokens(result.data);
        } finally {
          this.refreshing = null;
        }
      })();
    }
    await this.refreshing;
  }

  private buildUrl(service: Service, path: string, query: RequestOptions["query"]): string {
    let url = SERVICE_PREFIX[service] + path;
    if (query) {
      const params = new URLSearchParams();
      for (const [key, value] of Object.entries(query)) {
        if (value !== undefined && value !== null && value !== "") params.set(key, String(value));
      }
      const text = params.toString();
      if (text) url += "?" + text;
    }
    return url;
  }

  private async send<T>(
    service: Service,
    method: string,
    path: string,
    options: RequestOptions,
    accessToken: string | null,
  ): Promise<Sent<T>> {
    const caller = options.signal;
    if (caller?.aborted) throw new DOMException("Aborted", "AbortError");
    const controller = new AbortController();
    let timedOut = false;
    const onCallerAbort = () => controller.abort();
    caller?.addEventListener("abort", onCallerAbort, { once: true });
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, options.timeoutMs ?? this.timeoutMs);
    try {
      const headers: Record<string, string> = { Accept: "application/json" };
      if (accessToken !== null) headers["Authorization"] = "Bearer " + accessToken;
      let body: string | undefined;
      if (options.body !== undefined) {
        headers["Content-Type"] = "application/json";
        body = JSON.stringify(options.body);
      }
      let response: Response;
      try {
        response = await globalThis.fetch(this.buildUrl(service, path, options.query), {
          method,
          headers,
          body,
          signal: controller.signal,
          credentials: "omit",
          cache: "no-store",
          redirect: "error",
        });
      } catch (error) {
        throw this.transportError(error, timedOut, caller);
      }
      const requestId = response.headers.get("x-request-id") ?? undefined;
      let text: string;
      try {
        text = response.status === 204 ? "" : await response.text();
      } catch (error) {
        throw this.transportError(error, timedOut, caller);
      }
      let parsed: unknown;
      if (text !== "") {
        try {
          parsed = JSON.parse(text);
        } catch {
          parsed = undefined;
        }
      }
      if (response.ok) {
        if (text !== "" && parsed === undefined) {
          return {
            ok: false,
            error: new ApiError({
              status: response.status,
              code: "INVALID_RESPONSE",
              message: "The server sent a response that could not be read.",
              requestId,
            }),
          };
        }
        return { ok: true, data: parsed as T };
      }
      return { ok: false, error: this.errorFrom(response, parsed, requestId) };
    } finally {
      clearTimeout(timer);
      caller?.removeEventListener("abort", onCallerAbort);
    }
  }

  private transportError(error: unknown, timedOut: boolean, caller?: AbortSignal): unknown {
    if (timedOut) {
      return new ApiError({
        status: 0,
        code: "TIMEOUT",
        message: "The request took too long. Please try again.",
        retryable: true,
      });
    }
    if (caller?.aborted || isAbortError(error)) return new DOMException("Aborted", "AbortError");
    return new ApiError({
      status: 0,
      code: "NETWORK",
      message: "Could not reach the server. Check your connection and try again.",
      retryable: true,
    });
  }

  private errorFrom(response: Response, parsed: unknown, headerRequestId?: string): ApiError {
    const body = (typeof parsed === "object" && parsed !== null ? parsed : {}) as Record<string, unknown>;
    const raw = body["error"];
    const err = (typeof raw === "object" && raw !== null ? raw : {}) as Record<string, unknown>;
    const requestId = typeof body["request_id"] === "string" ? body["request_id"] : headerRequestId;
    const retryAfterMs = parseRetryAfter(response.headers.get("retry-after"));
    return new ApiError({
      status: response.status,
      code: typeof err["code"] === "string" ? err["code"] : "HTTP_ERROR",
      message:
        typeof err["message"] === "string" && err["message"] !== ""
          ? err["message"]
          : `The request failed (HTTP ${response.status}).`,
      retryable:
        typeof err["retryable"] === "boolean"
          ? err["retryable"]
          : response.status === 429 || response.status === 503,
      requestId,
      retryAfterMs,
      details: err["details"],
    });
  }
}

/** The one shared instance. */
export const api = new ApiClient();

/** Text for the UI (rendered as text by React). Never throws. */
export function errorText(error: unknown): string {
  if (error instanceof ApiError) {
    let text = error.message;
    if (error.retryAfterMs !== undefined && (error.status === 429 || error.status === 503)) {
      text += ` Try again in ${Math.max(1, Math.ceil(error.retryAfterMs / 1000))} s.`;
    }
    if (Array.isArray(error.details)) {
      const lines = error.details
        .slice(0, 5)
        .map((d: unknown) => {
          const o = d as { location?: unknown; message?: unknown } | null;
          return typeof o?.message === "string"
            ? `${typeof o.location === "string" ? o.location + ": " : ""}${o.message}`
            : "";
        })
        .filter(Boolean);
      if (lines.length) text += " (" + lines.join("; ") + ")";
    }
    if (error.requestId) text += ` [request ${error.requestId}]`;
    return text;
  }
  return "Something went wrong.";
}
