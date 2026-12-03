import { useState, type FormEvent } from "react";
import { Navigate, NavLink, Outlet, useLocation, useNavigate, useParams } from "react-router-dom";
import * as ep from "../api/endpoints";
import type { Role } from "../api/types";
import { useAuth } from "../auth";
import { ErrorMessage, Field, PageTitle } from "../components/ui";
import { useAction } from "../lib/hooks";
import { VerificationBanner } from "./AccountPages";

export const isAdmin = (role: Role | undefined): boolean => role === "owner" || role === "admin";
export const isMember = (role: Role | undefined): boolean => isAdmin(role) || role === "member";

/** Redirects to the login page, remembering a same-origin path to come back to. */
export function RequireAuth() {
  const { me } = useAuth();
  const location = useLocation();
  if (!me) {
    const next = location.pathname.startsWith("/") ? location.pathname : "/";
    return <Navigate to={`/login?next=${encodeURIComponent(next)}`} replace />;
  }
  return <Outlet />;
}

export function useCurrentOrg() {
  const { orgId = "" } = useParams();
  const { me } = useAuth();
  const org = me?.organizations.find((o) => o.id === orgId);
  return { orgId, org, role: org?.role };
}

function CreateOrganization({ onCreated }: { onCreated: (id: string) => void }) {
  const { refreshMe } = useAuth();
  const [name, setName] = useState("");
  const action = useAction(async () => {
    const org = await ep.createOrganization(name.trim());
    await refreshMe();
    setName("");
    onCreated(org.id);
  });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void action.run();
  };
  return (
    <form onSubmit={submit} aria-label="Create organization">
      <Field label="Organization name">
        {(id) => <input id={id} required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}
      </Field>
      <ErrorMessage error={action.error} />
      <button type="submit" disabled={action.pending}>
        {action.pending ? "Creating…" : "Create organization"}
      </button>
    </form>
  );
}

/** "/" : sends the user to their first organization, or to onboarding. */
export function Home() {
  const { me } = useAuth();
  const navigate = useNavigate();
  const first = me?.organizations[0];
  if (first) return <Navigate to={`/o/${encodeURIComponent(first.id)}/projects`} replace />;
  return (
    <main>
      <PageTitle>Welcome to LogSphere</PageTitle>
      <p>Create an organization to get started. You can invite your team afterwards.</p>
      <CreateOrganization onCreated={(id) => navigate(`/o/${encodeURIComponent(id)}/projects`)} />
    </main>
  );
}

export function AppLayout() {
  const { me, signOut } = useAuth();
  const navigate = useNavigate();
  const { orgId } = useParams();
  const [adding, setAdding] = useState(false);
  const out = useAction(async () => {
    await signOut();
    navigate("/login", { replace: true });
  });
  if (!me) return null;
  return (
    <>
      <a className="skip" href="#content">
        Skip to content
      </a>
      <header className="top">
        <strong>LogSphere</strong>
        <div className="switcher">
          <label htmlFor="org-switcher">Organization</label>
          <select
            id="org-switcher"
            value={orgId ?? ""}
            onChange={(e) => {
              if (e.target.value === "__new") setAdding(true);
              else navigate(`/o/${encodeURIComponent(e.target.value)}/projects`);
            }}
          >
            {orgId && !me.organizations.some((o) => o.id === orgId) ? <option value={orgId}>(unknown)</option> : null}
            {orgId === undefined ? <option value="">Select…</option> : null}
            {me.organizations.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name} ({o.role})
              </option>
            ))}
            <option value="__new">New organization…</option>
          </select>
        </div>
        <nav aria-label="Organization">
          {orgId ? (
            <>
              <NavLink to={`/o/${encodeURIComponent(orgId)}/projects`}>Projects</NavLink>
              <NavLink to={`/o/${encodeURIComponent(orgId)}/members`}>Members</NavLink>
              <NavLink to={`/o/${encodeURIComponent(orgId)}/audit`}>Audit log</NavLink>
            </>
          ) : null}
        </nav>
        <NavLink to="/account/security">Account</NavLink>
        <span className="who">{me.email}</span>
        <button type="button" disabled={out.pending} onClick={() => void out.run()}>
          Sign out
        </button>
      </header>
      <div id="content" className="content">
        <VerificationBanner />
        {adding ? (
          <section aria-label="New organization">
            <CreateOrganization
              onCreated={(id) => {
                setAdding(false);
                navigate(`/o/${encodeURIComponent(id)}/projects`);
              }}
            />
            <button type="button" onClick={() => setAdding(false)}>
              Cancel
            </button>
          </section>
        ) : null}
        <Outlet />
      </div>
    </>
  );
}
