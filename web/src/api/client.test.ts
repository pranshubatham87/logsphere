/* eslint-disable @typescript-eslint/no-explicit-any */
import { describe, expect, it, vi } from "vitest";
import { ApiClient, ApiError, errorText, parseRetryAfter } from "./client";
import { json, mockFetch } from "../test/helpers";

const err = (code: string, message: string, extra: Record<string, unknown> = {}) => ({
  error: { code, message, retryable: false, ...extra },
  request_id: "req_1",
});

function client(opts = {}) {
  const c = new ApiClient({ sleep: async () => {}, ...opts });
  c.setTokens({ access_token: "old", refresh_token: "r1" });
  return c;
}

describe("error handling", () => {
  it("maps the common error shape", async () => {
    mockFetch(() => json(404, err("NOT_FOUND", "Project not found")));
    const e: any = await client().get("control", "/v1/x").catch((x: any) => x);
    expect(e).toBeInstanceOf(ApiError);
    expect(e).toMatchObject({ status: 404, code: "NOT_FOUND", message: "Project not found", requestId: "req_1" });
    expect(errorText(e)).toContain("req_1");
  });

  it("survives non-JSON error bodies and invalid success bodies", async () => {
    mockFetch(() => new Response("<html>bad gateway</html>", { status: 502 }));
    const e: any = await client().get("control", "/v1/x").catch((x: any) => x);
    expect(e).toMatchObject({ status: 502, code: "HTTP_ERROR" });
    expect(e.message).not.toContain("html");
    mockFetch(() => new Response("not json", { status: 200 }));
    const e2 = await client().get("control", "/v1/x").catch((x: any) => x);
    expect(e2).toMatchObject({ code: "INVALID_RESPONSE" });
  });

  it("reports a network failure as retryable", async () => {
    mockFetch(() => {
      throw new TypeError("failed");
    });
    const e: any = await client().get("control", "/v1/x").catch((x: any) => x);
    expect(e).toMatchObject({ code: "NETWORK", retryable: true });
  });

  it("times out", async () => {
    vi.stubGlobal(
      "fetch",
      (_u: string, init: RequestInit) =>
        new Promise((_r, reject) => init.signal!.addEventListener("abort", () => reject(new DOMException("x", "AbortError")))),
    );
    const e = await client({ timeoutMs: 20 }).get("control", "/v1/x").catch((x: any) => x);
    expect(e).toMatchObject({ code: "TIMEOUT", retryable: true });
  });

  it("a caller abort surfaces as AbortError, not as an ApiError", async () => {
    vi.stubGlobal(
      "fetch",
      (_u: string, init: RequestInit) =>
        new Promise((_r, reject) => init.signal!.addEventListener("abort", () => reject(new DOMException("x", "AbortError")))),
    );
    const ctl = new AbortController();
    const p = client().get("control", "/v1/x", { signal: ctl.signal });
    ctl.abort();
    await expect(p).rejects.toMatchObject({ name: "AbortError" });
  });
});

describe("401 handling", () => {
  it("refreshes once, replays with the new token, and stores the rotated pair", async () => {
    let n = 0;
    const m = mockFetch((c) => {
      if (c.url === "/control/v1/auth/refresh") return json(200, { access_token: "new", refresh_token: "r2" });
      if (c.headers["Authorization"] === "Bearer old") return json(401, err("UNAUTHORIZED", "expired"));
      n += 1;
      return json(200, { ok: true });
    });
    const c = client();
    expect(await c.get("control", "/v1/y")).toEqual({ ok: true });
    expect(n).toBe(1);
    expect(m.calls.filter((x) => x.url.endsWith("/refresh"))).toHaveLength(1);
    expect(m.calls.find((x) => x.url.endsWith("/refresh"))!.body).toEqual({ refresh_token: "r1" });
    expect(c.refreshTokenForLogout()).toBe("r2");
  });

  it("concurrent 401s share ONE refresh (a second use would revoke the session)", async () => {
    const m = mockFetch(async (c) => {
      if (c.url === "/control/v1/auth/refresh") {
        await new Promise((r) => setTimeout(r, 10));
        return json(200, { access_token: "new", refresh_token: "r2" });
      }
      if (c.headers["Authorization"] === "Bearer old") return json(401, err("UNAUTHORIZED", "expired"));
      return json(200, { ok: true });
    });
    const c = client();
    const all = await Promise.all([1, 2, 3, 4, 5].map((i) => c.get("control", `/v1/z${i}`)));
    expect(all).toHaveLength(5);
    expect(m.calls.filter((x) => x.url.endsWith("/refresh"))).toHaveLength(1);
  });

  it("ends the session and notifies when the refresh is rejected", async () => {
    mockFetch((c) =>
      c.url.endsWith("/refresh") ? json(401, err("UNAUTHORIZED", "Invalid or expired refresh token")) : json(401, err("UNAUTHORIZED", "x")),
    );
    const c = client();
    const lost = vi.fn();
    c.onSessionLost(lost);
    await expect(c.get("control", "/v1/y")).rejects.toMatchObject({ code: "SESSION_ENDED" });
    expect(lost).toHaveBeenCalledTimes(1);
    expect(c.hasSession()).toBe(false);
  });

  it("does not loop when the replay is also 401", async () => {
    const m = mockFetch((c) =>
      c.url.endsWith("/refresh") ? json(200, { access_token: "new", refresh_token: "r2" }) : json(401, err("UNAUTHORIZED", "x")),
    );
    const c = client();
    await expect(c.get("control", "/v1/y")).rejects.toMatchObject({ code: "SESSION_ENDED" });
    expect(m.calls.filter((x) => x.url.endsWith("/refresh"))).toHaveLength(1);
  });

  it("a transient refresh failure keeps the session", async () => {
    mockFetch((c) => (c.url.endsWith("/refresh") ? json(503, err("UNAVAILABLE", "busy")) : json(401, err("U", "x"))));
    const c = client();
    await expect(c.get("control", "/v1/y")).rejects.toMatchObject({ status: 503 });
    expect(c.hasSession()).toBe(true);
  });

  it("a 401 on login (auth:false) is an ordinary error and does not refresh", async () => {
    const m = mockFetch(() => json(401, err("UNAUTHORIZED", "Invalid email or password")));
    const c = client();
    await expect(c.post("control", "/v1/auth/login", {}, { auth: false })).rejects.toMatchObject({ status: 401 });
    expect(m.calls).toHaveLength(1);
    expect(c.hasSession()).toBe(true);
  });
});

describe("Retry-After", () => {
  it("parses seconds and dates and caps the value", () => {
    expect(parseRetryAfter("3")).toBe(3000);
    expect(parseRetryAfter("99999999")).toBeLessThanOrEqual(3_600_000);
    expect(parseRetryAfter("Wed, 21 Oct 2015 07:28:05 GMT", Date.parse("2015-10-21T07:28:00Z"))).toBe(5000);
    expect(parseRetryAfter("soon")).toBeUndefined();
    expect(parseRetryAfter(null)).toBeUndefined();
  });

  it("GET waits and retries once on 503 with a short Retry-After", async () => {
    const sleep = vi.fn(async () => {});
    let n = 0;
    mockFetch(() => (++n === 1 ? json(503, err("UNAVAILABLE", "busy"), { "Retry-After": "2" }) : json(200, { ok: 1 })));
    expect(await client({ sleep }).get("query", "/v1/a")).toEqual({ ok: 1 });
    expect(sleep).toHaveBeenCalledWith(2000, undefined);
  });

  it("does not retry non-idempotent requests, and surfaces a long wait", async () => {
    const m = mockFetch(() => json(429, err("RATE_LIMITED", "slow down"), { "Retry-After": "30" }));
    const e: any = await client().post("control", "/v1/a", {}).catch((x: any) => x);
    expect(m.calls).toHaveLength(1);
    expect(e.retryAfterMs).toBe(30_000);
    expect(errorText(e)).toContain("Try again in 30 s");
    const m2 = mockFetch(() => json(429, err("RATE_LIMITED", "slow down"), { "Retry-After": "30" }));
    await client().get("control", "/v1/a").catch(() => {});
    expect(m2.calls).toHaveLength(1);
  });
});

describe("secrets", () => {
  it("never puts tokens in URLs, storage or error text", async () => {
    const m = mockFetch(() => json(500, err("INTERNAL", "boom")));
    const c = client();
    const e = await c.get("control", "/v1/a", { query: { limit: 5 } }).catch((x: any) => x);
    expect(m.calls[0]!.url).toBe("/control/v1/a?limit=5");
    expect(m.calls[0]!.url).not.toMatch(/old|r1/);
    expect(JSON.stringify(localStorage) + JSON.stringify(sessionStorage)).not.toMatch(/old|r1/);
    expect(errorText(e)).not.toMatch(/Bearer|old/);
  });
});
