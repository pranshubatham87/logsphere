import { screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { ORG, PROJECT, baseHandler, json, mockFetch, renderApp, type Handler } from "./helpers";

const P = `/o/${ORG}/p/${PROJECT}`;
const ev = (over: Record<string, unknown> = {}) => ({
  event_id: "e1", batch_id: "b", environment: "production", timestamp: "2026-01-01T10:00:00Z",
  received_at: "2026-01-01T10:00:01Z", ingested_at: "2026-01-01T10:00:02Z", level: "INFO", level_original: "info",
  service: "api", message: "hello", trace_id: null, span_id: null, request_id: null, attributes: {}, ...over,
});
const empty = (c: { url: string }) => {
  const p = c.url.split("?")[0]!;
  if (p === "/query/v1/logs/aggregate") return json(200, { data: [], interval_seconds: 60 });
  if (p === "/query/v1/logs/fields") return json(200, { data: [] });
  return undefined;
};
const searchOk = (events: unknown[], extra = {}): Handler => (c) =>
  c.url === "/query/v1/logs/search" ? json(200, { data: events, pagination: { next_cursor: null, has_more: false }, query: { duration_ms: 3, time_range: { from: "", to: "" } }, ...extra }) : undefined;

describe("login", () => {
  it("signs in, and an open-redirect next= is ignored", async () => {
    const m = mockFetch(baseHandler, (c) => (c.url.startsWith("/control/v1/projects?") ? json(200, { data: [] }) : undefined));
    renderApp("/login?next=//evil.example", false);
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Email"), "a@example.com");
    await user.type(screen.getByLabelText("Password"), "correct horse");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    expect(await screen.findByRole("heading", { name: /Projects in Acme/ })).toBeInTheDocument();
    expect(m.calls.find((c) => c.url.endsWith("/auth/login"))!.body).toEqual({ email: "a@example.com", password: "correct horse" });
    expect(JSON.stringify(localStorage) + JSON.stringify(sessionStorage)).not.toMatch(/acc1|ref1/);
  });

  it("shows the server error and sends one request for a double click", async () => {
    const m = mockFetch(async (c) => {
      if (c.url.endsWith("/auth/login")) {
        await new Promise((r) => setTimeout(r, 30));
        return json(401, { error: { code: "UNAUTHORIZED", message: "Invalid email or password", retryable: false }, request_id: "r9" });
      }
      return undefined;
    });
    renderApp("/login", false);
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Email"), "a@example.com");
    await user.type(screen.getByLabelText("Password"), "x");
    const b = screen.getByRole("button", { name: "Sign in" });
    await user.dblClick(b);
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid email or password");
    expect(m.calls.filter((c) => c.url.endsWith("/auth/login"))).toHaveLength(1);
  });

  it("redirects unauthenticated visitors to login", async () => {
    mockFetch();
    renderApp(`/o/${ORG}/projects`, false);
    expect(await screen.findByRole("heading", { name: "Sign in to LogSphere" })).toBeInTheDocument();
  });
});

describe("reset password", () => {
  it("removes the token from the URL and submits it", async () => {
    window.history.replaceState(null, "", "/reset-password?token=SECRETTOKEN");
    const m = mockFetch((c) => (c.url.endsWith("/auth/reset-password") ? json(204, null) : undefined));
    renderApp("/reset-password?token=SECRETTOKEN", false);
    expect(window.location.href).not.toContain("SECRETTOKEN");
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("New password"), "a-long-new-password");
    await user.click(screen.getByRole("button", { name: "Set new password" }));
    await screen.findByText(/password was changed/);
    expect(m.calls[0]!.body).toEqual({ token: "SECRETTOKEN", password: "a-long-new-password" });
  });
});

describe("log explorer security and races", () => {
  const payloads = {
    message: "<script>window.__pwned=1</script><img src=x onerror=window.__pwned=1>",
    service: "<b>svc</b>",
    attributes: { "<img src=x onerror=alert(1)>": "javascript:alert(1)", link: "javascript:alert(2)" },
  };

  it("renders hostile log content as text only", async () => {
    mockFetch(
      baseHandler,
      (c) => (c.url === "/query/v1/logs/fields" ? json(200, { data: [{ name: "<script>f</script>", types: ["string"], count: 1 }] }) : undefined),
      empty,
      searchOk([ev(payloads)]),
      (c) => (c.url.startsWith("/query/v1/logs/e1") ? json(200, { data: ev({ ...payloads, raw_event: { m: "<script>x</script>" } }) }) : undefined),
    );
    const { container } = renderApp(`${P}/explorer`);
    const open = await screen.findByRole("button", { name: /<script>window\.__pwned=1/ });
    expect(screen.getByText("<b>svc</b>")).toBeInTheDocument();
    await userEvent.setup().click(open);
    const drawer = await screen.findByRole("dialog");
    await within(drawer).findByLabelText("Raw event");
    expect(drawer.textContent).toContain("javascript:alert(2)");
    expect(drawer.textContent).toContain("<img src=x onerror=alert(1)>");
    expect(container.querySelector("script, img, b")).toBeNull();
    expect(document.body.querySelector("script:not([type])")).toBeNull();
    expect(container.querySelector("a[href^='javascript']")).toBeNull();
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined();
    // a field name that is not a valid attribute path cannot be turned into a filter
    expect(screen.getByRole("button", { name: /Filter on <script>f/ })).toBeDisabled();
  });

  it("an older, slower search never overwrites a newer one", async () => {
    let n = 0;
    mockFetch(baseHandler, empty, async (c) => {
      if (c.url !== "/query/v1/logs/search") return undefined;
      const mine = ++n;
      if (mine === 1) await new Promise((r) => setTimeout(r, 150));
      return json(200, {
        data: [ev({ event_id: "x" + mine, message: mine === 1 ? "OLD RESULT" : "NEW RESULT" })],
        pagination: { next_cursor: null, has_more: false }, query: { duration_ms: 1, time_range: { from: "", to: "" } },
      });
    });
    renderApp(`${P}/explorer`);
    const user = userEvent.setup();
    await waitFor(() => expect(n).toBe(1));
    await user.click(screen.getByRole("button", { name: /Search/ }));
    expect(await screen.findByRole("button", { name: "NEW RESULT" })).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 250));
    expect(screen.queryByText("OLD RESULT")).toBeNull();
    expect(screen.getByRole("button", { name: "NEW RESULT" })).toBeInTheDocument();
  });

  it("aborts the stale request", async () => {
    const signals: (AbortSignal | null | undefined)[] = [];
    mockFetch(baseHandler, empty, (c) => {
      if (c.url !== "/query/v1/logs/search") return undefined;
      signals.push(c.signal);
      return new Promise<Response>(() => {});
    });
    renderApp(`${P}/explorer`);
    await waitFor(() => expect(signals).toHaveLength(1));
    await userEvent.setup().click(screen.getByRole("button", { name: /Search/ }));
    await waitFor(() => expect(signals).toHaveLength(2));
    expect(signals[0]!.aborted).toBe(true);
  });

  it("paginates with the cursor, keeping the same query", async () => {
    const bodies: unknown[] = [];
    mockFetch(baseHandler, empty, (c) => {
      if (c.url !== "/query/v1/logs/search") return undefined;
      bodies.push(c.body);
      const first = (c.body as { cursor: string | null }).cursor === null;
      return json(200, {
        data: [ev({ event_id: first ? "a" : "b", message: first ? "page one" : "page two" })],
        pagination: { next_cursor: first ? "CUR1" : null, has_more: first }, query: { duration_ms: 1, time_range: { from: "", to: "" } },
      });
    });
    renderApp(`${P}/explorer`);
    await userEvent.setup().click(await screen.findByRole("button", { name: "Load more" }));
    expect(await screen.findByRole("button", { name: "page two" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "page one" })).toBeInTheDocument();
    const [first, second] = bodies as { cursor: string | null; time_range: unknown }[];
    expect(second!.cursor).toBe("CUR1");
    expect(second!.time_range).toEqual(first!.time_range);
    expect(screen.getByText("End of results.")).toBeInTheDocument();
  });

  it("shows empty and error states", async () => {
    mockFetch(baseHandler, empty, searchOk([]));
    renderApp(`${P}/explorer`);
    expect(await screen.findByText("No events match this search.")).toBeInTheDocument();
  });

  it("shows the API error", async () => {
    mockFetch(baseHandler, empty, (c) =>
      c.url === "/query/v1/logs/search"
        ? json(400, { error: { code: "QUERY_RANGE_TOO_LARGE", message: "Time range exceeds the plan limit", retryable: false }, request_id: "r" })
        : undefined,
    );
    renderApp(`${P}/explorer`);
    expect(await screen.findByText(/Time range exceeds the plan limit/)).toBeInTheDocument();
  });
});

describe("api keys", () => {
  const KEY = "ls_ingest_abcd1234_SUPERSECRETVALUE";
  it("shows the secret once, with copy buttons and snippets, and never stores it", async () => {
    let listed = 0;
    const m = mockFetch(baseHandler, (c) => {
      const p = c.url.split("?")[0]!;
      if (p === `/control/v1/projects/${PROJECT}/api-keys` && c.method === "POST")
        return json(201, { id: "k1", project_id: PROJECT, name: "prod", prefix: "abcd1234", scopes: ["logs:ingest"], created_by: "u1", created_at: "2026-01-01T00:00:00Z", revoked_at: null, key: KEY });
      if (p === `/control/v1/projects/${PROJECT}/api-keys`) {
        listed += 1;
        return json(200, { data: listed > 1 ? [{ id: "k1", project_id: PROJECT, name: "prod", prefix: "abcd1234", scopes: [], created_by: null, created_at: "2026-01-01T00:00:00Z", revoked_at: null }] : [] });
      }
      return undefined;
    });
    renderApp(`${P}/keys`);
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Key name"), "prod");
    await user.click(screen.getByRole("button", { name: "Create API key" }));
    const field = (await screen.findByLabelText("API key")) as HTMLInputElement;
    expect(field.value).toBe(KEY);
    expect(screen.getByLabelText("python snippet").textContent).toContain(KEY);
    expect(screen.getByLabelText("node snippet").textContent).toContain("LogSphereClient");
    expect(screen.getByLabelText("curl snippet").textContent).toContain("Authorization: Bearer " + KEY);
    expect(screen.getByLabelText("node snippet").textContent).toContain("npm install @logsphere/sdk");
    const otlp = screen.getByLabelText("otlp snippet").textContent!;
    expect(otlp).toContain("/v1/ingest/otlp/v1/logs");
    expect(otlp).toContain("Authorization=Bearer%20" + KEY);
    expect(otlp).toContain("X-LogSphere-Environment=production");
    await user.click(screen.getByRole("button", { name: "Copy key" }));
    expect(await navigator.clipboard.readText()).toBe(KEY);
    expect(m.calls.filter((c) => c.method === "POST")[0]!.body).toEqual({ name: "prod", scopes: ["logs:ingest"] });
    expect(JSON.stringify(localStorage) + JSON.stringify(sessionStorage)).not.toContain("SUPERSECRET");
    // the list (reloaded) shows only the prefix
    expect(await screen.findByText("abcd1234")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "I have saved the key" }));
    expect(document.body.textContent).not.toContain("SUPERSECRET");
  });

  it("does not keep the secret after navigating away and back", async () => {
    mockFetch(baseHandler, (c) => {
      const p = c.url.split("?")[0]!;
      if (p.endsWith("/api-keys") && c.method === "POST")
        return json(201, { id: "k1", project_id: PROJECT, name: "n", prefix: "p", scopes: [], created_by: null, created_at: "2026-01-01T00:00:00Z", revoked_at: null, key: KEY });
      if (p.endsWith("/api-keys")) return json(200, { data: [] });
      if (p.endsWith("/environments")) return json(200, { data: [] });
      return undefined;
    });
    renderApp(`${P}/keys`);
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Key name"), "n");
    await user.click(screen.getByRole("button", { name: "Create API key" }));
    await screen.findByLabelText("API key");
    await user.click(screen.getByRole("link", { name: "Settings" }));
    await screen.findByRole("heading", { name: "Environments" });
    await user.click(screen.getByRole("link", { name: "API keys" }));
    await screen.findByRole("heading", { name: "API keys" });
    expect(document.body.textContent).not.toContain("SUPERSECRET");
  });
});

describe("project deletion", () => {
  it("needs the typed name and sends exactly one DELETE on a double submit", async () => {
    const m = mockFetch(baseHandler, async (c) => {
      const p = c.url.split("?")[0]!;
      if (p.endsWith("/environments")) return json(200, { data: [] });
      if (c.method === "DELETE" && p === `/control/v1/projects/${PROJECT}`) {
        await new Promise((r) => setTimeout(r, 400));
        return json(202, { id: PROJECT, organization_id: ORG, name: "Shop", status: "pending_deletion", retention_days: 30, created_at: "", deletion_requested_at: "x" });
      }
      if (p === "/control/v1/projects") return json(200, { data: [] });
      return undefined;
    });
    renderApp(`${P}/settings`);
    const user = userEvent.setup();
    const button = await screen.findByRole("button", { name: "Delete this project" });
    expect(button).toBeDisabled();
    const input = screen.getByLabelText(/Type "Shop" to confirm/);
    await user.type(input, "shop");
    expect(button).toBeDisabled();
    await user.clear(input);
    await user.type(input, "Shop");
    expect(button).toBeEnabled();
    await user.dblClick(button);
    await screen.findByRole("heading", { name: /Projects in Acme/ });
    expect(m.calls.filter((c) => c.method === "DELETE")).toHaveLength(1);
  });

  it("revoking a key needs a second confirmation click and is sent once", async () => {
    const m = mockFetch(baseHandler, async (c) => {
      const p = c.url.split("?")[0]!;
      if (p.endsWith("/api-keys")) return json(200, { data: [{ id: "k1", project_id: PROJECT, name: "n", prefix: "pre", scopes: [], created_by: null, created_at: "2026-01-01T00:00:00Z", revoked_at: null }] });
      if (c.method === "DELETE") {
        await new Promise((r) => setTimeout(r, 40));
        return json(204, null);
      }
      return undefined;
    });
    renderApp(`${P}/keys`);
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Revoke" }));
    expect(m.calls.some((c) => c.method === "DELETE")).toBe(false);
    await user.dblClick(screen.getByRole("button", { name: "Confirm" }));
    await waitFor(() => expect(m.calls.filter((c) => c.method === "DELETE")).toHaveLength(1));
  });
});

describe("session", () => {
  it("sign out calls logout with the refresh token and drops the session", async () => {
    const m = mockFetch(baseHandler, (c) => (c.url.endsWith("/auth/logout") ? json(204, null) : undefined), (c) => (c.url.startsWith("/control/v1/projects?") ? json(200, { data: [] }) : undefined));
    renderApp(`/o/${ORG}/projects`);
    await userEvent.setup().click(await screen.findByRole("button", { name: "Sign out" }));
    expect(await screen.findByRole("heading", { name: "Sign in to LogSphere" })).toBeInTheDocument();
    expect(m.calls.find((c) => c.url.endsWith("/auth/logout"))!.body).toEqual({ refresh_token: "ref1" });
  });
});
