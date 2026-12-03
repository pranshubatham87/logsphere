import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it } from "vitest";
import { App } from "../App";
import { api } from "../api/client";
import { AuthProvider } from "../auth";
import { ME, ORG, PROJECT, baseHandler, json, mockFetch, renderApp } from "./helpers";

const tokens = { token_type: "Bearer", access_token: "acc2", refresh_token: "ref2", expires_in: 900 };
const projectsList = (c: { url: string }) => (c.url.startsWith("/control/v1/projects?") ? json(200, { data: [] }) : undefined);
const mfaStatus = (over = {}) => json(200, { enabled: false, enrollment_pending: false, recovery_codes_remaining: 0, required: false, ...over });

describe("two-step login", () => {
  it("asks for the code, sends challenge + code, and signs in", async () => {
    const m = mockFetch(
      (c) => (c.url.endsWith("/auth/login") ? json(200, { mfa_required: true, challenge_token: "CHAL", expires_in: 300 }) : undefined),
      (c) => (c.url.endsWith("/auth/mfa/verify") ? json(200, tokens) : undefined),
      baseHandler,
      projectsList,
    );
    renderApp("/login", false);
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Email"), "a@example.com");
    await user.type(screen.getByLabelText("Password"), "pw-123456789");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await user.type(await screen.findByLabelText(/Authenticator code/), "123456");
    await user.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("heading", { name: /Projects in Acme/ })).toBeInTheDocument();
    expect(m.calls.find((c) => c.url.endsWith("/mfa/verify"))!.body).toEqual({ challenge_token: "CHAL", code: "123456" });
    expect(JSON.stringify(localStorage) + JSON.stringify(sessionStorage) + window.location.href).not.toMatch(/CHAL|acc2|ref2/);
  });

  it("shows a wrong code error and lets the user start over", async () => {
    mockFetch(
      (c) => (c.url.endsWith("/auth/login") ? json(200, { mfa_required: true, challenge_token: "CHAL", expires_in: 300 }) : undefined),
      (c) =>
        c.url.endsWith("/mfa/verify")
          ? json(401, { error: { code: "UNAUTHORIZED", message: "Invalid or expired code", retryable: false }, request_id: "r" })
          : undefined,
    );
    renderApp("/login", false);
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("Email"), "a@example.com");
    await user.type(screen.getByLabelText("Password"), "pw");
    await user.click(screen.getByRole("button", { name: "Sign in" }));
    await user.type(await screen.findByLabelText(/Authenticator code/), "000000");
    await user.click(screen.getByRole("button", { name: "Verify" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Invalid or expired code");
    await user.click(screen.getByRole("button", { name: "Start over" }));
    expect(await screen.findByLabelText("Password")).toBeInTheDocument();
  });
});

describe("email links carry the token in the fragment", () => {
  it("verify-email reads #token, strips it, and posts it once", async () => {
    window.history.replaceState(null, "", "/verify-email#token=VTOKEN");
    const m = mockFetch((c) => (c.url.endsWith("/auth/verify-email") ? json(204, null) : undefined));
    renderApp("/verify-email", false);
    expect(await screen.findByText("Your email address is verified.")).toBeInTheDocument();
    expect(window.location.href).not.toContain("VTOKEN");
    expect(m.calls.filter((c) => c.url.endsWith("/auth/verify-email"))).toHaveLength(1);
    expect(m.calls[0]!.body).toEqual({ token: "VTOKEN" });
    expect(m.calls[0]!.headers["Authorization"]).toBeUndefined();
  });

  it("reset-password reads the fragment", async () => {
    window.history.replaceState(null, "", "/reset-password#token=RTOKEN");
    const m = mockFetch((c) => (c.url.endsWith("/auth/reset-password") ? json(204, null) : undefined));
    renderApp("/reset-password", false);
    expect(window.location.hash).toBe("");
    const user = userEvent.setup();
    await user.type(screen.getByLabelText("New password"), "a-long-new-password");
    await user.click(screen.getByRole("button", { name: "Set new password" }));
    await screen.findByText(/password was changed/);
    expect(m.calls[0]!.body).toMatchObject({ token: "RTOKEN" });
  });

  it("accept-invitation reads the fragment", async () => {
    window.history.replaceState(null, "", "/accept-invitation#token=ITOKEN");
    const m = mockFetch(
      baseHandler,
      projectsList,
      (c) =>
        c.url.endsWith("/invitations/accept")
          ? json(200, { id: ORG, name: "Acme", plan_id: "free", status: "active", created_at: "", role: "member" })
          : undefined,
    );
    renderApp("/accept-invitation", true);
    expect(window.location.href).not.toContain("ITOKEN");
    await userEvent.setup().click(await screen.findByRole("button", { name: "Accept invitation" }));
    await screen.findByRole("heading", { name: /Projects in Acme/ });
    expect(m.calls.find((c) => c.url.endsWith("/invitations/accept"))!.body).toEqual({ token: "ITOKEN" });
  });
});

describe("account security page", () => {
  it("MFA enrollment shows recovery codes once", async () => {
    let enabled = false;
    mockFetch(baseHandler, (c) => {
      const p = c.url.split("?")[0]!;
      if (p === "/control/v1/auth/mfa/enroll")
        return json(200, { secret: "JBSWY3DPEHPK3PXP", otpauth_uri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", digits: 6, period_seconds: 30 });
      if (p === "/control/v1/auth/mfa/confirm") {
        enabled = true;
        return json(200, { enabled: true, recovery_codes: ["aaaa-bbbb-cccc-dddd", "1111-2222-3333-4444"] });
      }
      if (p === "/control/v1/auth/mfa") return mfaStatus(enabled ? { enabled: true, recovery_codes_remaining: 2 } : {});
      if (p === "/control/v1/personal-access-tokens") return json(200, { data: [] });
      if (p === "/control/v1/users/me/security-events") return json(200, { data: [], next_before: null });
      return undefined;
    });
    renderApp("/account/security");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Set up two-factor" }));
    expect(await screen.findByLabelText("Authenticator secret")).toHaveTextContent("JBSWY3DPEHPK3PXP");
    await user.type(screen.getByLabelText("Code from the app"), "123456");
    await user.click(screen.getByRole("button", { name: "Turn on two-factor" }));
    expect(await screen.findByText("aaaa-bbbb-cccc-dddd")).toBeInTheDocument();
    expect(JSON.stringify(localStorage) + JSON.stringify(sessionStorage)).not.toContain("aaaa-bbbb");
    await user.click(screen.getByRole("button", { name: "I have saved the codes" }));
    expect(document.body.textContent).not.toContain("aaaa-bbbb-cccc-dddd");
    expect(await screen.findByText(/2 recovery codes left/)).toBeInTheDocument();
  });

  it("personal tokens: secret shown once, events as text, double submit sends one request", async () => {
    let posts = 0;
    const m = mockFetch(baseHandler, async (c) => {
      const p = c.url.split("?")[0]!;
      if (p === "/control/v1/auth/mfa") return mfaStatus();
      if (p === "/control/v1/users/me/security-events")
        return json(200, {
          data: [{ id: 1, action: "<img src=x onerror=alert(1)>", details: { ip: "1.2.3.4" }, request_id: "r", created_at: "2026-01-01T00:00:00Z" }],
          next_before: null,
        });
      if (p === "/control/v1/personal-access-tokens" && c.method === "POST") {
        posts += 1;
        await new Promise((r) => setTimeout(r, 300));
        return json(201, { id: "t1", name: "ci", organization_id: ORG, role_cap: "member", expires_at: null, revoked_at: null, last_used_at: null, created_at: "2026-01-01T00:00:00Z", token: "ls_pat_SECRETPAT" });
      }
      if (p === "/control/v1/personal-access-tokens") return json(200, { data: [] });
      return undefined;
    });
    const { container } = renderApp("/account/security");
    const user = userEvent.setup();
    expect(await screen.findByText("<img src=x onerror=alert(1)>")).toBeInTheDocument();
    expect(container.querySelector("img")).toBeNull();
    await user.type(await screen.findByLabelText("Token name"), "ci");
    await user.dblClick(screen.getByRole("button", { name: "Create token" }));
    expect(((await screen.findByLabelText("Token")) as HTMLInputElement).value).toBe("ls_pat_SECRETPAT");
    expect(posts).toBe(1);
    expect(m.calls.find((c) => c.method === "POST")!.body).toEqual({ name: "ci", organization_id: ORG, role_cap: "member", expires_in_days: 90 });
    expect(JSON.stringify(localStorage) + JSON.stringify(sessionStorage)).not.toContain("SECRETPAT");
    await user.click(screen.getByRole("button", { name: "I have saved the token" }));
    expect(document.body.textContent).not.toContain("SECRETPAT");
  });

  it("shows the verification banner and requests a mail", async () => {
    const m = mockFetch(
      (c) => (c.url.endsWith("/verify-email/request") ? json(202, { status: "accepted", verified: false }) : undefined),
      baseHandler,
      (c) => {
        const p = c.url.split("?")[0]!;
        if (p === "/control/v1/auth/mfa") return mfaStatus();
        if (p.includes("personal-access")) return json(200, { data: [] });
        if (p.includes("security-events")) return json(200, { data: [], next_before: null });
        return undefined;
      },
    );
    api.setTokens({ access_token: "acc1", refresh_token: "ref1" });
    render(
      <MemoryRouter initialEntries={["/account/security"]}>
        <AuthProvider initialMe={{ ...ME, email_verified: false }}>
          <App />
        </AuthProvider>
      </MemoryRouter>,
    );
    await userEvent.setup().click(await screen.findByRole("button", { name: "Send verification email" }));
    expect(await screen.findByText(/verification link was sent/)).toBeInTheDocument();
    expect(m.calls.filter((c) => c.url.endsWith("/verify-email/request"))).toHaveLength(1);
    void PROJECT;
  });
});
