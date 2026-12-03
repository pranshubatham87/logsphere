import { useEffect, useRef, useState, type FormEvent } from "react";
import { NavLink, Outlet, useNavigate, useOutletContext, useParams } from "react-router-dom";
import * as ep from "../api/endpoints";
import type { ApiKeyMeta, CreatedApiKey, Environment, FieldMapping, Project, Role } from "../api/types";
import { BarChart } from "../components/BarChart";
import { ConfirmButton, DataState, ErrorMessage, Field, Notice } from "../components/ui";
import { useAction, useLoad } from "../lib/hooks";
import { buildSnippets } from "../lib/snippets";
import { formatBytes, formatTime } from "../lib/safe";
import { isAdmin, useCurrentOrg } from "./Layout";

export interface ProjectContext {
  project: Project;
  orgId: string;
  role: Role | undefined;
}
export const useProject = () => useOutletContext<ProjectContext>();

export function ProjectLayout() {
  const { orgId, role } = useCurrentOrg();
  const { projectId = "" } = useParams();
  const state = useLoad((s) => ep.getProject(projectId, s), [projectId]);
  const base = `/o/${encodeURIComponent(orgId)}/p/${encodeURIComponent(projectId)}`;
  return (
    <main>
      <DataState state={state} isEmpty={() => false}>
        {(project) => (
          <>
            <h1 tabIndex={-1}>{project.name}</h1>
            {project.status !== "active" ? (
              <Notice>This project is {project.status}. Ingestion is blocked and its data is being removed.</Notice>
            ) : null}
            <nav aria-label="Project" className="tabs">
              <NavLink to={`${base}/explorer`}>Log explorer</NavLink>
              <NavLink to={`${base}/searches`}>Saved searches</NavLink>
              <NavLink to={`${base}/keys`}>API keys</NavLink>
              <NavLink to={`${base}/mappings`}>Field mappings</NavLink>
              <NavLink to={`${base}/usage`}>Usage and retention</NavLink>
              <NavLink to={`${base}/alerts`}>Alerts</NavLink>
              <NavLink to={`${base}/destinations`}>Destinations</NavLink>
              <NavLink to={`${base}/settings`}>Settings</NavLink>
            </nav>
            <Outlet context={{ project, orgId, role } satisfies ProjectContext} />
          </>
        )}
      </DataState>
    </main>
  );
}

// ---- copy button ----------------------------------------------------------------------

export function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  useEffect(() => () => clearTimeout(timer.current), []);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setState("copied");
    } catch {
      setState("failed");
    }
    clearTimeout(timer.current);
    timer.current = setTimeout(() => setState("idle"), 2500);
  };
  return (
    <>
      <button type="button" onClick={() => void copy()}>
        {label}
      </button>
      <span role="status" className="sr-or-small">
        {state === "copied" ? "Copied" : state === "failed" ? "Copy failed: select the text and copy it manually" : ""}
      </span>
    </>
  );
}

// ---- API keys ---------------------------------------------------------------------------

export function ApiKeysPage() {
  const { project, role } = useProject();
  const admin = isAdmin(role);
  const keys = useLoad((s) => ep.listApiKeys(project.id, s), [project.id]);
  const [name, setName] = useState("");
  // The only copy of the secret. Component state: gone on dismiss, navigation or reload.
  const [created, setCreated] = useState<CreatedApiKey | null>(null);
  const create = useAction(async () => {
    const key = await ep.createApiKey(project.id, name.trim());
    setCreated(key);
    setName("");
    keys.reload();
  });
  const revoke = useAction(async (id: string) => {
    await ep.revokeApiKey(id);
    keys.reload();
  });
  const snippets = created ? buildSnippets(created.key) : null;
  return (
    <section aria-labelledby="keys-h">
      <h2 id="keys-h">API keys</h2>
      <p className="hint">Ingestion keys only send logs. A key is shown once, when you create it.</p>
      {created && snippets ? (
        <section className="secret" aria-label="New API key" role="region">
          <Notice>Copy this key now. It cannot be shown again.</Notice>
          <p>
            <strong>{created.name}</strong>
          </p>
          <label htmlFor="new-key">API key</label>
          <input id="new-key" readOnly className="mono" value={created.key} onFocus={(e) => e.currentTarget.select()} />
          <CopyButton text={created.key} label="Copy key" />
          {(["python", "node", "curl", "otlp"] as const).map((kind) => (
            <div key={kind}>
              <h3>{kind === "python" ? "Python SDK" : kind === "node" ? "Node SDK" : kind === "curl" ? "curl" : "OpenTelemetry (OTLP/HTTP)"}</h3>
              <pre tabIndex={0} aria-label={`${kind} snippet`}>
                {snippets[kind]}
              </pre>
              <CopyButton text={snippets[kind]} label={`Copy ${kind} snippet`} />
            </div>
          ))}
          <p>
            <button type="button" onClick={() => setCreated(null)}>
              I have saved the key
            </button>
          </p>
        </section>
      ) : null}
      <DataState state={keys} empty="No API keys yet.">
        {(page) => (
          <table>
            <caption className="sr">API keys</caption>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Prefix</th>
                <th scope="col">Created</th>
                <th scope="col">Status</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {page.data.map((k: ApiKeyMeta) => (
                <tr key={k.id}>
                  <td>{k.name}</td>
                  <td className="mono">{k.prefix}</td>
                  <td>{formatTime(k.created_at)}</td>
                  <td>{k.revoked_at ? `revoked ${formatTime(k.revoked_at)}` : "active"}</td>
                  <td>
                    {admin && !k.revoked_at ? (
                      <ConfirmButton label="Revoke" pending={revoke.pending} onConfirm={() => void revoke.run(k.id)} />
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </DataState>
      <ErrorMessage error={revoke.error} />
      {admin ? (
        <form
          aria-label="Create API key"
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            void create.run();
          }}
        >
          <Field label="Key name">
            {(id) => <input id={id} required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}
          </Field>
          <ErrorMessage error={create.error} />
          <button type="submit" disabled={create.pending}>
            {create.pending ? "Creating…" : "Create API key"}
          </button>
        </form>
      ) : (
        <p className="hint">Only admins and owners can create or revoke keys.</p>
      )}
    </section>
  );
}

// ---- settings: environments, rename, delete -------------------------------------------------

export function SettingsPage() {
  const { project, orgId, role } = useProject();
  const admin = isAdmin(role);
  const navigate = useNavigate();
  const envs = useLoad((s) => ep.listEnvironments(project.id, s), [project.id]);
  const [env, setEnv] = useState("");
  const [name, setName] = useState(project.name);
  const [typed, setTyped] = useState("");
  const [deleted, setDeleted] = useState(false);
  const addEnv = useAction(async () => {
    await ep.createEnvironment(project.id, env.trim());
    setEnv("");
    envs.reload();
  });
  const dropEnv = useAction(async (n: string) => {
    await ep.deleteEnvironment(project.id, n);
    envs.reload();
  });
  const rename = useAction(async () => {
    await ep.renameProject(project.id, name.trim());
  });
  const del = useAction(async () => {
    await ep.deleteProject(project.id);
    setDeleted(true);
    navigate(`/o/${encodeURIComponent(orgId)}/projects`, { replace: true });
  });
  const matches = typed === project.name;
  return (
    <section aria-labelledby="set-h">
      <h2 id="set-h">Environments</h2>
      <p className="hint">Once a project has environments, ingestion accepts only those names.</p>
      <DataState state={envs} empty="No environments: any environment name is accepted.">
        {(page) => (
          <ul>
            {page.data.map((e: Environment) => (
              <li key={e.name}>
                <span className="mono">{e.name}</span>{" "}
                {admin ? (
                  <ConfirmButton label="Delete" pending={dropEnv.pending} onConfirm={() => void dropEnv.run(e.name)} />
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </DataState>
      <ErrorMessage error={dropEnv.error} />
      {admin ? (
        <>
          <form
            aria-label="Add environment"
            onSubmit={(e) => {
              e.preventDefault();
              void addEnv.run();
            }}
          >
            <Field label="Environment name" hint="Letters, digits, dot, underscore and dash; up to 64 characters.">
              {(id, hint) => (
                <input
                  id={id}
                  aria-describedby={hint}
                  required
                  pattern="[A-Za-z0-9._\-]{1,64}"
                  value={env}
                  onChange={(e) => setEnv(e.target.value)}
                />
              )}
            </Field>
            <ErrorMessage error={addEnv.error} />
            <button type="submit" disabled={addEnv.pending}>
              Add environment
            </button>
          </form>

          <h2>Project name</h2>
          <form
            aria-label="Rename project"
            onSubmit={(e) => {
              e.preventDefault();
              void rename.run();
            }}
          >
            <Field label="Name">
              {(id) => <input id={id} required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}
            </Field>
            <ErrorMessage error={rename.error} />
            <button type="submit" disabled={rename.pending}>
              Rename
            </button>
          </form>

          <h2>Delete project</h2>
          <form
            className="danger-zone"
            aria-label="Delete project"
            onSubmit={(e) => {
              e.preventDefault();
              if (matches) void del.run();
            }}
          >
            <p>
              This blocks ingestion immediately and removes the project&apos;s log data after a grace period. Type the
              project name to confirm.
            </p>
            <Field label={`Type "${project.name}" to confirm`}>
              {(id) => (
                <input id={id} autoComplete="off" value={typed} onChange={(e) => setTyped(e.target.value)} />
              )}
            </Field>
            <ErrorMessage error={del.error} />
            <button type="submit" className="danger" disabled={!matches || del.pending || deleted}>
              {del.pending ? "Deleting…" : "Delete this project"}
            </button>
          </form>
        </>
      ) : (
        <p className="hint">Only admins and owners can change project settings.</p>
      )}
    </section>
  );
}

// ---- field mappings -----------------------------------------------------------------------------

const CANONICAL = ["timestamp", "level", "message", "service", "trace_id", "span_id", "request_id"] as const;

interface MappingDraft {
  fields: Record<string, string>;
  defaults: Record<string, string>;
  redact: string;
  keepRaw: boolean;
}

const draftFrom = (m?: FieldMapping): MappingDraft => ({
  fields: { ...(m?.fields ?? {}) },
  defaults: { ...(m?.defaults ?? {}) },
  redact: (m?.redact_fields ?? []).join("\n"),
  keepRaw: m?.keep_raw ?? true,
});

export function validateMappingDraft(d: MappingDraft): string | null {
  for (const [field, path] of Object.entries(d.fields)) {
    if (path === "") continue;
    const parts = path.split(".");
    if (path.length > 256 || parts.length > 16 || parts.some((p) => p === "")) {
      return `The path for ${field} must be a dotted path without empty parts (for example "meta.ts").`;
    }
  }
  const redact = d.redact.split("\n").map((r) => r.trim()).filter(Boolean);
  if (redact.length > 100) return "At most 100 redacted field names.";
  if (redact.some((r) => r.includes(".") || r.length > 128)) {
    return "Redacted fields are key names, not dotted paths (up to 128 characters).";
  }
  return null;
}

export function MappingsPage() {
  const { project, role } = useProject();
  const admin = isAdmin(role);
  const list = useLoad((s) => ep.listMappings(project.id, s), [project.id]);
  const [draft, setDraft] = useState<MappingDraft>(draftFrom());
  const [seeded, setSeeded] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  useEffect(() => {
    if (!seeded && list.data) {
      setDraft(draftFrom(list.data.data[0]));
      setSeeded(true);
    }
  }, [list.data, seeded]);
  const save = useAction(async () => {
    const issue = validateMappingDraft(draft);
    setProblem(issue);
    if (issue) return;
    const clean = (o: Record<string, string>) =>
      Object.fromEntries(Object.entries(o).filter(([, v]) => v.trim() !== "").map(([k, v]) => [k, v.trim()]));
    await ep.createMapping(project.id, {
      fields: clean(draft.fields),
      defaults: clean(draft.defaults),
      redact_fields: draft.redact.split("\n").map((r) => r.trim()).filter(Boolean),
      keep_raw: draft.keepRaw,
    });
    list.reload();
  });
  return (
    <section aria-labelledby="map-h">
      <h2 id="map-h">Field mappings</h2>
      <p className="hint">
        Map the names in your JSON to LogSphere&apos;s standard fields. Every save creates a new version; the newest
        version is active for events accepted from now on.
      </p>
      {admin ? (
        <form
          aria-label="Field mapping editor"
          onSubmit={(e) => {
            e.preventDefault();
            void save.run();
          }}
        >
          {CANONICAL.map((f) => (
            <fieldset key={f}>
              <legend>{f}</legend>
              <Field label={`Source path for ${f}`}>
                {(id) => (
                  <input
                    id={id}
                    value={draft.fields[f] ?? ""}
                    onChange={(e) => setDraft({ ...draft, fields: { ...draft.fields, [f]: e.target.value } })}
                  />
                )}
              </Field>
              <Field label={`Default value for ${f}`}>
                {(id) => (
                  <input
                    id={id}
                    value={draft.defaults[f] ?? ""}
                    onChange={(e) => setDraft({ ...draft, defaults: { ...draft.defaults, [f]: e.target.value } })}
                  />
                )}
              </Field>
            </fieldset>
          ))}
          <Field label="Redacted field names (one per line)">
            {(id) => (
              <textarea id={id} rows={3} value={draft.redact} onChange={(e) => setDraft({ ...draft, redact: e.target.value })} />
            )}
          </Field>
          <label>
            <input
              type="checkbox"
              checked={draft.keepRaw}
              onChange={(e) => setDraft({ ...draft, keepRaw: e.target.checked })}
            />{" "}
            Keep the raw event
          </label>
          {problem ? (
            <p role="alert" className="error">
              {problem}
            </p>
          ) : null}
          <ErrorMessage error={save.error} />
          <button type="submit" disabled={save.pending}>
            {save.pending ? "Saving…" : "Save as new version"}
          </button>
        </form>
      ) : (
        <p className="hint">Only admins and owners can change mappings.</p>
      )}
      <h3>Versions</h3>
      <DataState state={list} empty="No mapping saved yet: events use the standard field names.">
        {(page) => (
          <ol reversed className="versions">
            {page.data.map((m: FieldMapping, i: number) => (
              <li key={m.version}>
                Version {m.version}
                {i === 0 ? " (active)" : ""}, {formatTime(m.created_at)}: {Object.keys(m.fields).length} mapped,{" "}
                {m.redact_fields.length} redacted
                {admin ? (
                  <>
                    {" "}
                    <button type="button" onClick={() => setDraft(draftFrom(m))}>
                      Load version {m.version} into the editor
                    </button>
                  </>
                ) : null}
              </li>
            ))}
          </ol>
        )}
      </DataState>
    </section>
  );
}

// ---- usage and retention ---------------------------------------------------------------------------

export function UsagePage() {
  const { project, role } = useProject();
  const admin = isAdmin(role);
  const state = useLoad(
    (s) => {
      const to = new Date();
      const from = new Date(to.getTime() - 30 * 86_400_000);
      return ep.getUsage(project.id, from.toISOString(), to.toISOString(), s);
    },
    [project.id],
  );
  const [days, setDays] = useState(String(project.retention_days));
  const [saved, setSaved] = useState<number | null>(null);
  const save = useAction(async () => {
    const result = await ep.setRetention(project.id, Number(days));
    setSaved(result.retention_days);
  });
  const valid = /^\d+$/.test(days) && Number(days) >= 1 && Number(days) <= 36_500;
  return (
    <section aria-labelledby="use-h">
      <h2 id="use-h">Usage, last 30 days</h2>
      <DataState state={state} isEmpty={(u) => u.totals.events === 0 && u.data.every((d) => d.events === 0)} empty="No events were stored in the last 30 days.">
        {(u) => (
          <>
            <p>
              <strong>{u.totals.events.toLocaleString("en-US")}</strong> events, <strong>{formatBytes(u.totals.bytes)}</strong> stored.
              Plan retention: {u.plan.retention_days} days.
            </p>
            <BarChart
              title="Events per day"
              points={u.data.map((d) => ({ label: d.period_start.slice(0, 10), value: d.events }))}
            />
          </>
        )}
      </DataState>
      <h2>Retention</h2>
      <p>
        Current retention: <strong>{saved ?? project.retention_days} days</strong>. A change applies to events accepted from
        now on; stored events keep their expiry.
      </p>
      {admin ? (
        <form
          aria-label="Retention"
          onSubmit={(e) => {
            e.preventDefault();
            if (valid) void save.run();
          }}
        >
          <Field label="Retention in days" hint="1 to 36500, within your plan's limit.">
            {(id, hint) => (
              <input
                id={id}
                aria-describedby={hint}
                inputMode="numeric"
                aria-invalid={!valid}
                value={days}
                onChange={(e) => setDays(e.target.value)}
              />
            )}
          </Field>
          <ErrorMessage error={save.error} />
          <button type="submit" disabled={!valid || save.pending}>
            Save retention
          </button>
        </form>
      ) : null}
    </section>
  );
}
