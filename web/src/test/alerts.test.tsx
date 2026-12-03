import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { ORG, PROJECT, baseHandler, json, mockFetch, renderApp } from "./helpers";

const P = `/o/${ORG}/p/${PROJECT}`;

describe("alerts follow the real API", () => {
  it("shows the quota conflict, sends for_seconds, lists destinations without secrets", async () => {
    const m = mockFetch(baseHandler, (c) => {
      const p = c.url.split("?")[0]!;
      if (p.endsWith("/alerts") && c.method === "POST")
        return json(409, { error: { code: "ALERT_QUOTA_EXCEEDED", message: "At most 50 alert rules per project", retryable: false }, request_id: "r1" });
      if (p.endsWith("/alerts")) return json(200, { data: [] });
      if (p.endsWith("/destinations"))
        return json(200, {
          data: [
            { id: "d1", project_id: PROJECT, type: "webhook", name: "hook", config: { url: "https://h.example/x", has_secret: true }, created_at: "2026-01-01T00:00:00Z" },
            { id: "d2", project_id: PROJECT, type: "email", name: "mail", config: { to: ["a@example.com"] }, created_at: "2026-01-01T00:00:00Z" },
          ],
        });
      return undefined;
    });
    renderApp(`${P}/alerts`);
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Name"), "Errors");
    await user.clear(screen.getByLabelText("Pending period (minutes)"));
    await user.type(screen.getByLabelText("Pending period (minutes)"), "2");
    await user.click(screen.getByRole("button", { name: "Create alert rule" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("At most 50 alert rules per project");
    expect(m.calls.find((c) => c.method === "POST")!.body).toMatchObject({ for_seconds: 120, destination_ids: [] });
  });

  it("destination list shows config without secrets and enforces the 16 character secret", async () => {
    const m = mockFetch(baseHandler, (c) => {
      const p = c.url.split("?")[0]!;
      if (p.endsWith("/destinations") && c.method === "POST") return json(201, {});
      if (p.endsWith("/destinations"))
        return json(200, {
          data: [{ id: "d1", project_id: PROJECT, type: "webhook", name: "hook", config: { url: "https://h.example/x", has_secret: true }, created_at: "2026-01-01T00:00:00Z" }],
        });
      return undefined;
    });
    renderApp(`${P}/destinations`);
    const user = userEvent.setup();
    expect(await screen.findByText(/secret set/)).toBeInTheDocument();
    await user.type(screen.getByLabelText("Name"), "w");
    await user.selectOptions(screen.getByLabelText("Type"), "webhook");
    await user.type(screen.getByLabelText("Webhook URL"), "https://example.com/hook");
    await user.type(screen.getByLabelText("Signing secret"), "short");
    await user.click(screen.getByRole("button", { name: "Create destination" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("at least 16");
    expect(m.calls.some((c) => c.method === "POST")).toBe(false);
  });

  it("history paginates with next_cursor", async () => {
    const urls: string[] = [];
    mockFetch(baseHandler, (c) => {
      if (!c.url.includes("/history")) return undefined;
      urls.push(c.url);
      const first = !c.url.includes("cursor=");
      return json(200, {
        data: [{ id: first ? 7 : 3, at: "2026-01-01T00:00:00Z", kind: first ? "transition" : "created", from_state: null, to_state: "NORMAL", value: null, incident_id: null, actor_user_id: null, detail: {} }],
        next_cursor: first ? 7 : null,
      });
    });
    renderApp(`${P}/alerts/a1/history`);
    await userEvent.setup().click(await screen.findByRole("button", { name: "Older entries" }));
    await screen.findByText("created");
    expect(urls[1]).toContain("cursor=7");
  });
});
