import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { ORG, PROJECT, baseHandler, json, mockFetch, renderApp } from "./helpers";
import { validateMappingDraft } from "../pages/ProjectPages";

const P = `/o/${ORG}/p/${PROJECT}`;
const XSS = "<img src=x onerror=alert(1)>";

describe("other pages render untrusted strings as text", () => {
  it("members, audit, alerts, history, usage", async () => {
    mockFetch(baseHandler, (c) => {
      const p = c.url.split("?")[0]!;
      if (p.endsWith("/members")) return json(200, { data: [{ user_id: "u1", email: XSS, role: "owner", joined_at: "2026-01-01T00:00:00Z" }] });
      if (p.endsWith("/invitations")) return json(200, { data: [] });
      if (p.endsWith("/audit-events")) return json(200, { data: [{ id: 5, action: XSS, actor_id: null, project_id: null, target_type: "t", target_id: "x", details: { a: "javascript:1" }, request_id: "r", created_at: "2026-01-01T00:00:00Z" }], next_before: 5 });
      if (p.endsWith("/alerts")) return json(200, { data: [{ id: "a1", name: XSS, enabled: true, kind: "threshold", severity: "warning", state: { state: "FIRING", since: "2026-01-01T00:00:00Z", last_value: 5, last_evaluated_at: null, last_error: null } }] });
      if (p.endsWith("/destinations")) return json(200, { data: [] });
      if (p.endsWith("/history")) return json(200, { data: [{ id: 9, actor_user_id: null, incident_id: null, detail: {}, at: "2026-01-01T00:00:00Z", kind: XSS, from_state: "NORMAL", to_state: "FIRING", value: 12 }], next_cursor: null });
      if (p.endsWith("/usage")) return json(200, { data: [{ period_start: "2026-01-01T00:00:00Z", events: 3, bytes: 2048 }], totals: { events: 3, bytes: 2048 }, plan: { retention_days: 30 } });
      return undefined;
    });
    for (const [path, text] of [
      [`/o/${ORG}/members`, "Members of Acme"],
      [`/o/${ORG}/audit`, "Older events"],
      [`${P}/alerts`, "FIRING"],
      [`${P}/alerts/a1/history`, "NORMAL → FIRING"],
      [`${P}/usage`, "2.0 KB"],
    ] as const) {
      const { container, unmount } = renderApp(path);
      await screen.findAllByText(text);
      expect(container.querySelector("img, script")).toBeNull();
      unmount();
    }
  });

  it("alert creation validates and posts the documented shape", async () => {
    const m = mockFetch(baseHandler, (c) => {
      const p = c.url.split("?")[0]!;
      if (p.endsWith("/alerts") && c.method === "POST") return json(201, { id: "a", name: "n", enabled: true, severity: "warning" });
      if (p.endsWith("/alerts") || p.endsWith("/destinations")) return json(200, { data: [] });
      return undefined;
    });
    renderApp(`${P}/alerts`);
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Name"), "Errors");
    await user.clear(screen.getByLabelText("Window (minutes)"));
    await user.type(screen.getByLabelText("Window (minutes)"), "0.5");
    await user.click(screen.getByRole("button", { name: "Create alert rule" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("at least 1 minute");
    expect(m.calls.some((c) => c.method === "POST")).toBe(false);
    await user.clear(screen.getByLabelText("Window (minutes)"));
    await user.type(screen.getByLabelText("Window (minutes)"), "5");
    await user.click(screen.getByRole("button", { name: "Create alert rule" }));
    await screen.findByText("No alert rules yet.");
    const post = m.calls.find((c) => c.method === "POST")!;
    expect(post.body).toMatchObject({
      name: "Errors", kind: "threshold", window_seconds: 300,
      condition: { field: "level", operator: "equals", value: "ERROR" },
      threshold: { operator: "greater_than", value: 10 },
    });
  });
});

describe("mapping validation", () => {
  it("rejects bad paths and redact entries", () => {
    const ok = { fields: { level: "meta.lvl" }, defaults: {}, redact: "password", keepRaw: true };
    expect(validateMappingDraft(ok)).toBeNull();
    expect(validateMappingDraft({ ...ok, fields: { level: "a..b" } })).toMatch(/dotted path/);
    expect(validateMappingDraft({ ...ok, redact: "a.b" })).toMatch(/key names/);
  });
});
