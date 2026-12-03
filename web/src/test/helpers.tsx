import { render } from "@testing-library/react";
import { vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import { App } from "../App";
import { api } from "../api/client";
import { AuthProvider } from "../auth";

export interface Call {
  url: string;
  method: string;
  body: unknown;
  headers: Record<string, string>;
  signal?: AbortSignal | null;
}

export const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
  new Response(status === 204 ? null : JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", ...headers },
  });

export type Handler = (call: Call) => Response | undefined | Promise<Response | undefined>;

/** Installs a mocked global fetch. The first handler returning a response wins. */
export function mockFetch(...handlers: Handler[]) {
  const calls: Call[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const call: Call = {
      url: String(input),
      method: init?.method ?? "GET",
      body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined,
      headers: (init?.headers ?? {}) as Record<string, string>,
      signal: init?.signal,
    };
    calls.push(call);
    for (const h of handlers) {
      const r = await h(call);
      if (r) return r;
    }
    return json(404, { error: { code: "NOT_FOUND", message: "no route " + call.url, retryable: false }, request_id: "r" });
  });
  vi.stubGlobal("fetch", fn);
  return { calls, fn };
}

export const ORG = "11111111-1111-1111-1111-111111111111";
export const PROJECT = "22222222-2222-2222-2222-222222222222";

export const baseHandler: Handler = (c) => {
  const path = c.url.split("?")[0]!;
  if (path === "/control/v1/auth/login") return json(200, { token_type: "Bearer", access_token: "acc1", refresh_token: "ref1", expires_in: 900 });
  if (path === "/control/v1/users/me")
    return json(200, { id: "u1", email: "a@example.com", created_at: "2026-01-01T00:00:00Z", email_verified: true, mfa_enabled: false, organizations: [{ id: ORG, name: "Acme", role: "owner" }] });
  if (path === "/control/v1/organizations") return json(200, { data: [] });
  if (path === `/control/v1/projects/${PROJECT}`)
    return json(200, { id: PROJECT, organization_id: ORG, name: "Shop", status: "active", retention_days: 30, created_at: "2026-01-01T00:00:00Z", deletion_requested_at: null });
  return undefined;
};

export function signedIn() {
  api.setTokens({ access_token: "acc1", refresh_token: "ref1" });
}

export const ME = {
  id: "u1",
  email: "a@example.com",
  created_at: "2026-01-01T00:00:00Z",
  email_verified: true,
  mfa_enabled: false,
  organizations: [{ id: ORG, name: "Acme", role: "owner" as const }],
};

export function renderApp(path: string, signed = true) {
  if (signed) signedIn();
  return render(
    <MemoryRouter initialEntries={[path]}>
      <AuthProvider initialMe={signed ? ME : null}>
        <App />
      </AuthProvider>
    </MemoryRouter>,
  );
}
