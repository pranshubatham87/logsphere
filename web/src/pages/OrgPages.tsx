import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import * as ep from "../api/endpoints";
import { ROLES, type AuditEvent, type Invitation, type Member, type Project, type Role } from "../api/types";
import { useAuth } from "../auth";
import { ConfirmButton, DataState, ErrorMessage, Field, Notice, PageTitle } from "../components/ui";
import { useAction, useLoad } from "../lib/hooks";
import { displayValue, formatTime } from "../lib/safe";
import { isAdmin, useCurrentOrg } from "./Layout";

export function ProjectsPage() {
  const { orgId, org, role } = useCurrentOrg();
  const state = useLoad((s) => ep.listProjects(orgId, s), [orgId]);
  const [name, setName] = useState("");
  const create = useAction(async () => {
    await ep.createProject(orgId, name.trim());
    setName("");
    state.reload();
  });
  if (!org) return <p role="alert" className="error">Organization not found.</p>;
  const submit = (e: FormEvent) => {
    e.preventDefault();
    void create.run();
  };
  return (
    <main>
      <PageTitle>Projects in {org.name}</PageTitle>
      <DataState state={state} empty="No projects yet. Create the first one below.">
        {(data) => (
          <ul className="cards">
            {(data as { data: Project[] }).data.map((p) => (
              <li key={p.id}>
                <Link to={`/o/${encodeURIComponent(orgId)}/p/${encodeURIComponent(p.id)}/explorer`}>{p.name}</Link>{" "}
                <span className="meta">
                  {p.status !== "active" ? `${p.status} · ` : ""}retention {p.retention_days} days
                </span>
              </li>
            ))}
          </ul>
        )}
      </DataState>
      {isAdmin(role) ? (
        <form onSubmit={submit} aria-label="Create project">
          <h2>New project</h2>
          <Field label="Project name">
            {(id) => <input id={id} required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}
          </Field>
          <ErrorMessage error={create.error} />
          <button type="submit" disabled={create.pending}>
            {create.pending ? "Creating…" : "Create project"}
          </button>
        </form>
      ) : (
        <p className="hint">Only admins and owners can create projects.</p>
      )}
    </main>
  );
}

export function MembersPage() {
  const { orgId, org, role } = useCurrentOrg();
  const { me } = useAuth();
  const admin = isAdmin(role);
  const members = useLoad((s) => ep.listMembers(orgId, s), [orgId]);
  const invites = useLoad(async (s) => (admin ? ep.listInvitations(orgId, s) : { data: [] as Invitation[] }), [orgId, admin]);
  const [email, setEmail] = useState("");
  const [inviteRole, setInviteRole] = useState<Role>("member");
  const [sent, setSent] = useState<string | null>(null);
  const invite = useAction(async () => {
    await ep.createInvitation(orgId, email.trim(), inviteRole);
    setSent(email.trim());
    setEmail("");
    invites.reload();
  });
  const change = useAction(async (userId: string, next: Role) => {
    await ep.changeRole(orgId, userId, next);
    members.reload();
  });
  const remove = useAction(async (userId: string) => {
    await ep.removeMember(orgId, userId);
    members.reload();
  });
  const revoke = useAction(async (id: string) => {
    await ep.revokeInvitation(orgId, id);
    invites.reload();
  });
  if (!org) return <p role="alert" className="error">Organization not found.</p>;
  return (
    <main>
      <PageTitle>Members of {org.name}</PageTitle>
      <ErrorMessage error={change.error ?? remove.error} />
      <DataState state={members}>
        {(data) => (
          <table>
            <caption className="sr">Members</caption>
            <thead>
              <tr>
                <th scope="col">Email</th>
                <th scope="col">Role</th>
                <th scope="col">Joined</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {(data as { data: Member[] }).data.map((m) => (
                <tr key={m.user_id}>
                  <td>{m.email}</td>
                  <td>
                    {admin ? (
                      <select
                        aria-label={`Role of ${m.email}`}
                        value={m.role}
                        disabled={change.pending}
                        onChange={(e) => void change.run(m.user_id, e.target.value as Role)}
                      >
                        {ROLES.map((r) => (
                          <option key={r} value={r}>
                            {r}
                          </option>
                        ))}
                      </select>
                    ) : (
                      m.role
                    )}
                  </td>
                  <td>{formatTime(m.joined_at)}</td>
                  <td>
                    {admin || m.user_id === me?.id ? (
                      <ConfirmButton
                        label={m.user_id === me?.id ? "Leave" : "Remove"}
                        pending={remove.pending}
                        onConfirm={() => void remove.run(m.user_id)}
                      />
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </DataState>

      {admin ? (
        <>
          <h2>Invitations</h2>
          <ErrorMessage error={revoke.error} />
          <DataState state={invites} empty="No pending invitations.">
            {(data) => (
              <ul>
                {(data as { data: Invitation[] }).data.map((i) => (
                  <li key={i.id}>
                    {i.email} as {i.role}, expires {formatTime(i.expires_at)}{" "}
                    <ConfirmButton label="Revoke" pending={revoke.pending} onConfirm={() => void revoke.run(i.id)} />
                  </li>
                ))}
              </ul>
            )}
          </DataState>
          <form
            aria-label="Invite member"
            onSubmit={(e) => {
              e.preventDefault();
              void invite.run();
            }}
          >
            <Field label="Email to invite">
              {(id) => <input id={id} type="email" required value={email} onChange={(e) => setEmail(e.target.value)} />}
            </Field>
            <Field label="Role">
              {(id) => (
                <select id={id} value={inviteRole} onChange={(e) => setInviteRole(e.target.value as Role)}>
                  {ROLES.map((r) => (
                    <option key={r} value={r}>
                      {r}
                    </option>
                  ))}
                </select>
              )}
            </Field>
            <ErrorMessage error={invite.error} />
            {sent ? <Notice>An invitation was sent to {sent}. The link works for 7 days.</Notice> : null}
            <button type="submit" disabled={invite.pending}>
              {invite.pending ? "Sending…" : "Send invitation"}
            </button>
          </form>
        </>
      ) : null}
    </main>
  );
}

export function AuditPage() {
  const { orgId, org, role } = useCurrentOrg();
  const [before, setBefore] = useState<number | undefined>(undefined);
  const state = useLoad((s) => ep.listAuditEvents(orgId, before, s), [orgId, before]);
  if (!org) return <p role="alert" className="error">Organization not found.</p>;
  if (!isAdmin(role)) return <p>The audit log is visible to admins and owners.</p>;
  return (
    <main>
      <PageTitle>Audit log</PageTitle>
      <DataState state={state} empty="No audit events.">
        {(raw) => {
          const page = raw as { data: AuditEvent[]; next_before: number | null };
          return (
            <>
              <table>
                <caption className="sr">Audit events, newest first</caption>
                <thead>
                  <tr>
                    <th scope="col">Time</th>
                    <th scope="col">Action</th>
                    <th scope="col">Target</th>
                    <th scope="col">Details</th>
                    <th scope="col">Request</th>
                  </tr>
                </thead>
                <tbody>
                  {page.data.map((e) => (
                    <tr key={e.id}>
                      <td>{formatTime(e.created_at)}</td>
                      <td>{e.action}</td>
                      <td>
                        {e.target_type} {e.target_id}
                      </td>
                      <td className="mono">{displayValue(e.details)}</td>
                      <td className="mono">{e.request_id}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              <p>
                {before !== undefined ? (
                  <button type="button" onClick={() => setBefore(undefined)}>
                    Newest
                  </button>
                ) : null}{" "}
                {page.next_before !== null ? (
                  <button type="button" onClick={() => setBefore(page.next_before ?? undefined)}>
                    Older events
                  </button>
                ) : null}
              </p>
            </>
          );
        }}
      </DataState>
    </main>
  );
}
