import { useState } from "react";
import * as ep from "../api/endpoints";
import { ROLES, type CreatedPersonalToken, type MfaEnrollment, type PersonalToken, type Role, type SecurityEvent } from "../api/types";
import { useAuth } from "../auth";
import { ConfirmButton, DataState, ErrorMessage, Field, Notice, PageTitle } from "../components/ui";
import { useAction, useLoad } from "../lib/hooks";
import { displayValue, formatTime } from "../lib/safe";
import { CopyButton } from "./ProjectPages";

export function VerificationBanner() {
  const { me } = useAuth();
  const [sent, setSent] = useState(false);
  const send = useAction(async () => {
    await ep.requestEmailVerification();
    setSent(true);
  });
  if (!me || me.email_verified) return null;
  return (
    <div className="notice" role="region" aria-label="Email verification">
      Your email address is not verified.{" "}
      {sent ? (
        <span role="status">A verification link was sent to {me.email}.</span>
      ) : (
        <button type="button" disabled={send.pending} onClick={() => void send.run()}>
          {send.pending ? "Sending…" : "Send verification email"}
        </button>
      )}
      <ErrorMessage error={send.error} />
    </div>
  );
}

// ---- MFA ---------------------------------------------------------------------------------

/** Recovery codes are shown once, from component state only. */
function RecoveryCodes({ codes, onDone }: { codes: string[]; onDone: () => void }) {
  return (
    <section className="secret" aria-label="Recovery codes">
      <Notice>Save these recovery codes now. Each works once, and they cannot be shown again.</Notice>
      <ul className="mono" aria-label="Recovery code list">
        {codes.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <CopyButton text={codes.join("\n")} label="Copy recovery codes" />
      <p>
        <button type="button" onClick={onDone}>
          I have saved the codes
        </button>
      </p>
    </section>
  );
}

function CodeForm({ label, button, onSubmit, pending, error }: {
  label: string;
  button: string;
  onSubmit: (code: string) => void;
  pending: boolean;
  error: unknown;
}) {
  const [code, setCode] = useState("");
  return (
    <form
      aria-label={button}
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit(code.trim());
        setCode("");
      }}
    >
      <Field label={label}>
        {(id) => <input id={id} autoComplete="one-time-code" required maxLength={64} value={code} onChange={(e) => setCode(e.target.value)} />}
      </Field>
      <ErrorMessage error={error} />
      <button type="submit" disabled={pending}>
        {pending ? "Working…" : button}
      </button>
    </form>
  );
}

function MfaSection() {
  const { refreshMe } = useAuth();
  const status = useLoad((s) => ep.mfaStatus(s), []);
  const [enrollment, setEnrollment] = useState<MfaEnrollment | null>(null);
  const [codes, setCodes] = useState<string[] | null>(null);
  const enroll = useAction(async () => {
    setEnrollment(await ep.mfaEnroll());
  });
  const confirm = useAction(async (code: string) => {
    const r = await ep.mfaConfirm(code);
    setEnrollment(null);
    setCodes(r.recovery_codes);
    status.reload();
    await refreshMe().catch(() => {});
  });
  const disable = useAction(async (code: string) => {
    await ep.mfaDisable(code);
    status.reload();
    await refreshMe().catch(() => {});
  });
  const regen = useAction(async (code: string) => {
    const r = await ep.mfaNewRecoveryCodes(code);
    setCodes(r.recovery_codes);
    status.reload();
  });
  return (
    <section aria-labelledby="mfa-h">
      <h2 id="mfa-h">Two-factor authentication</h2>
      {codes ? <RecoveryCodes codes={codes} onDone={() => setCodes(null)} /> : null}
      <DataState state={status} isEmpty={() => false}>
        {(s) => (
          <>
            <p>
              Status: <strong>{s.enabled ? "enabled" : s.enrollment_pending ? "setup not finished" : "off"}</strong>
              {s.required ? " (required for administrators)" : ""}
              {s.enabled ? `, ${s.recovery_codes_remaining} recovery codes left` : ""}
            </p>
            {!s.enabled ? (
              enrollment ? (
                <div>
                  <p>
                    Add this key to your authenticator app, then enter the {enrollment.digits} digit code it shows.
                  </p>
                  <p>
                    Secret: <code className="mono" aria-label="Authenticator secret">{enrollment.secret}</code>{" "}
                    <CopyButton text={enrollment.secret} label="Copy secret" />
                  </p>
                  <p>
                    Setup URI (for apps that accept a link): <code className="mono">{enrollment.otpauth_uri}</code>
                  </p>
                  <CodeForm label="Code from the app" button="Turn on two-factor" onSubmit={(c) => void confirm.run(c)} pending={confirm.pending} error={confirm.error} />
                </div>
              ) : (
                <>
                  <ErrorMessage error={enroll.error} />
                  <button type="button" disabled={enroll.pending} onClick={() => void enroll.run()}>
                    {s.enrollment_pending ? "Restart setup" : "Set up two-factor"}
                  </button>
                </>
              )
            ) : (
              <>
                <h3>New recovery codes</h3>
                <CodeForm label="Current code, to replace recovery codes" button="Generate new recovery codes" onSubmit={(c) => void regen.run(c)} pending={regen.pending} error={regen.error} />
                <h3>Turn off</h3>
                <CodeForm label="Current code, to turn off two-factor" button="Turn off two-factor" onSubmit={(c) => void disable.run(c)} pending={disable.pending} error={disable.error} />
              </>
            )}
          </>
        )}
      </DataState>
    </section>
  );
}

// ---- personal access tokens -------------------------------------------------------------------

function TokensSection() {
  const { me } = useAuth();
  const list = useLoad((s) => ep.listPersonalTokens(s), []);
  const [name, setName] = useState("");
  const [orgId, setOrgId] = useState(me?.organizations[0]?.id ?? "");
  const [cap, setCap] = useState<Role>("member");
  const [days, setDays] = useState("90");
  const [problem, setProblem] = useState<string | null>(null);
  // The only copy of the secret: component state, gone on dismiss or navigation.
  const [created, setCreated] = useState<CreatedPersonalToken | null>(null);
  const create = useAction(async () => {
    const d = days.trim() === "" ? null : Number(days);
    if (d !== null && (!Number.isInteger(d) || d < 1 || d > 3650)) return setProblem("Expiry must be 1 to 3650 days, or empty for no expiry.");
    if (!orgId) return setProblem("Choose an organization.");
    setProblem(null);
    setCreated(await ep.createPersonalToken({ name: name.trim(), organization_id: orgId, role_cap: cap, expires_in_days: d }));
    setName("");
    list.reload();
  });
  const revoke = useAction(async (id: string) => {
    await ep.revokePersonalToken(id);
    list.reload();
  });
  const orgName = (id: string) => me?.organizations.find((o) => o.id === id)?.name ?? id;
  return (
    <section aria-labelledby="pat-h">
      <h2 id="pat-h">Personal access tokens</h2>
      <p className="hint">For scripts that manage projects. A token never exceeds the role you pick and can be revoked.</p>
      {created ? (
        <section className="secret" aria-label="New personal access token">
          <Notice>Copy this token now. It cannot be shown again.</Notice>
          <label htmlFor="new-pat">Token</label>
          <input id="new-pat" readOnly className="mono" value={created.token} onFocus={(e) => e.currentTarget.select()} />
          <CopyButton text={created.token} label="Copy token" />
          <p>
            <button type="button" onClick={() => setCreated(null)}>
              I have saved the token
            </button>
          </p>
        </section>
      ) : null}
      <ErrorMessage error={revoke.error} />
      <DataState state={list} empty="No personal access tokens.">
        {(page) => (
          <table>
            <caption className="sr">Personal access tokens</caption>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Organization</th>
                <th scope="col">Role cap</th>
                <th scope="col">Expires</th>
                <th scope="col">Last used</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {page.data.map((t: PersonalToken) => (
                <tr key={t.id}>
                  <td>{t.name}</td>
                  <td>{orgName(t.organization_id)}</td>
                  <td>{t.role_cap}</td>
                  <td>{t.revoked_at ? `revoked ${formatTime(t.revoked_at)}` : t.expires_at ? formatTime(t.expires_at) : "never"}</td>
                  <td>{formatTime(t.last_used_at) || "never"}</td>
                  <td>
                    {!t.revoked_at ? (
                      <ConfirmButton label={`Revoke ${t.name}`} pending={revoke.pending} onConfirm={() => void revoke.run(t.id)} />
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </DataState>
      <form
        aria-label="Create personal access token"
        onSubmit={(e) => {
          e.preventDefault();
          void create.run();
        }}
      >
        <Field label="Token name">{(id) => <input id={id} required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
        <Field label="Organization">
          {(id) => (
            <select id={id} value={orgId} onChange={(e) => setOrgId(e.target.value)}>
              {me?.organizations.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Highest role">
          {(id) => (
            <select id={id} value={cap} onChange={(e) => setCap(e.target.value as Role)}>
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Expires in (days)" hint="Leave empty for no expiry.">
          {(id, hint) => <input id={id} aria-describedby={hint} inputMode="numeric" value={days} onChange={(e) => setDays(e.target.value)} />}
        </Field>
        {problem ? (
          <p role="alert" className="error">
            {problem}
          </p>
        ) : null}
        <ErrorMessage error={create.error} />
        <button type="submit" disabled={create.pending}>
          {create.pending ? "Creating…" : "Create token"}
        </button>
      </form>
    </section>
  );
}

// ---- security events ------------------------------------------------------------------------------

function EventsSection() {
  const [before, setBefore] = useState<number | undefined>(undefined);
  const state = useLoad((s) => ep.listSecurityEvents(before, s), [before]);
  return (
    <section aria-labelledby="ev-h">
      <h2 id="ev-h">Sign-in and security events</h2>
      <DataState state={state} empty="No events.">
        {(page) => (
          <>
            <table>
              <caption className="sr">Your security events, newest first</caption>
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Event</th>
                  <th scope="col">Details</th>
                  <th scope="col">Request</th>
                </tr>
              </thead>
              <tbody>
                {page.data.map((e: SecurityEvent) => (
                  <tr key={e.id}>
                    <td>{formatTime(e.created_at)}</td>
                    <td>{e.action}</td>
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
        )}
      </DataState>
    </section>
  );
}

export function SecurityPage() {
  return (
    <main>
      <PageTitle>Account security</PageTitle>
      <MfaSection />
      <TokensSection />
      <EventsSection />
    </main>
  );
}
