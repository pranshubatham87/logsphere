import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import * as ep from "../api/endpoints";
import type {
  AlertHistoryEntry,
  AlertRule,
  AlertRuleInput,
  Destination,
  SavedQuery,
  ThresholdOperator,
} from "../api/types";
import { ConfirmButton, DataState, ErrorMessage, Field, Notice } from "../components/ui";
import { useAction, useLoad } from "../lib/hooks";
import { displayValue, formatTime, toFilterField } from "../lib/safe";
import { isAdmin, isMember } from "./Layout";
import { useProject } from "./ProjectPages";

// ---- saved searches ----------------------------------------------------------------------

export function SavedSearchesPage() {
  const { project, orgId, role } = useProject();
  const navigate = useNavigate();
  const state = useLoad((s) => ep.listSavedQueries(project.id, s), [project.id]);
  const del = useAction(async (id: string) => {
    await ep.deleteSavedQuery(id);
    state.reload();
  });
  const base = `/o/${encodeURIComponent(orgId)}/p/${encodeURIComponent(project.id)}`;
  return (
    <section aria-labelledby="ss-h">
      <h2 id="ss-h">Saved searches</h2>
      <ErrorMessage error={del.error} />
      <DataState state={state} empty="No saved searches. Save one from the log explorer.">
        {(page) => (
          <ul>
            {page.data.map((q: SavedQuery) => (
              <li key={q.id}>
                <strong>{q.name}</strong>{" "}
                <button type="button" onClick={() => navigate(`${base}/explorer`, { state: { spec: q.query } })}>
                  Run {q.name}
                </button>{" "}
                {isMember(role) ? (
                  <ConfirmButton label={`Delete ${q.name}`} pending={del.pending} onConfirm={() => void del.run(q.id)} />
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </DataState>
    </section>
  );
}

// ---- alerts --------------------------------------------------------------------------------

const THRESHOLD_OPS: ThresholdOperator[] = [
  "greater_than",
  "greater_than_or_equal",
  "less_than",
  "less_than_or_equal",
  "equals",
];

export function AlertsPage() {
  const { project, orgId, role } = useProject();
  const admin = isAdmin(role);
  const rules = useLoad((s) => ep.listAlerts(project.id, s), [project.id]);
  const dests = useLoad((s) => ep.listDestinations(project.id, s), [project.id]);
  const toggle = useAction(async (r: AlertRule) => {
    await ep.updateAlert(r.id, { enabled: !r.enabled });
    rules.reload();
  });
  const del = useAction(async (id: string) => {
    await ep.deleteAlert(id);
    rules.reload();
  });
  const base = `/o/${encodeURIComponent(orgId)}/p/${encodeURIComponent(project.id)}`;

  const [kind, setKind] = useState<"threshold" | "no_logs">("threshold");
  const [name, setName] = useState("");
  const [field, setField] = useState("level");
  const [value, setValue] = useState("ERROR");
  const [service, setService] = useState("");
  const [thOp, setThOp] = useState<ThresholdOperator>("greater_than");
  const [thValue, setThValue] = useState("10");
  const [windowMin, setWindowMin] = useState("5");
  const [cooldownMin, setCooldownMin] = useState("5");
  const [forMin, setForMin] = useState("0");
  const [severity, setSeverity] = useState<"warning" | "critical">("warning");
  const [chosen, setChosen] = useState<string[]>([]);
  const [problem, setProblem] = useState<string | null>(null);

  const create = useAction(async () => {
    const windowSeconds = Math.round(Number(windowMin) * 60);
    const cooldown = Math.round(Number(cooldownMin) * 60);
    if (!Number.isFinite(windowSeconds) || windowSeconds < 60) return setProblem("The window must be at least 1 minute.");
    if (!Number.isFinite(cooldown) || cooldown < 0) return setProblem("The cooldown must be 0 or more minutes.");
    const forSeconds = Math.round(Number(forMin) * 60);
    if (!Number.isFinite(forSeconds) || forSeconds < 0 || forSeconds > 86_400) return setProblem("\"Stay above for\" must be 0 to 1440 minutes.");
    const common = {
      name: name.trim(),
      enabled: true,
      window_seconds: windowSeconds,
      severity,
      cooldown_seconds: cooldown,
      for_seconds: forSeconds,
      destination_ids: chosen,
    };
    let rule: AlertRuleInput;
    if (kind === "no_logs") {
      if (!service.trim()) return setProblem("Enter the service to watch.");
      rule = { ...common, kind, service: service.trim() };
    } else {
      const f = toFilterField(field);
      const n = Number(thValue);
      if (f === null) return setProblem("Enter a valid field name (level, service, attributes.x ...).");
      if (!Number.isFinite(n) || n < 0 || thValue.trim() === "") return setProblem("The threshold must be a number of 0 or more.");
      rule = { ...common, kind, condition: { field: f, operator: "equals", value }, threshold: { operator: thOp, value: n } };
    }
    setProblem(null);
    await ep.createAlert(project.id, rule);
    setName("");
    rules.reload();
  });

  return (
    <section aria-labelledby="al-h">
      <h2 id="al-h">Alert rules</h2>
      <ErrorMessage error={toggle.error ?? del.error} />
      <DataState state={rules} empty="No alert rules yet.">
        {(page) => (
          <table>
            <caption className="sr">Alert rules</caption>
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">State</th>
                <th scope="col">Severity</th>
                <th scope="col">Enabled</th>
                <th scope="col">Actions</th>
              </tr>
            </thead>
            <tbody>
              {page.data.map((r: AlertRule) => (
                <tr key={r.id}>
                  <td>{r.name}</td>
                  <td>
                    {r.state ? r.state.state : "NORMAL"}
                    {r.state?.last_error ? <span className="meta"> (evaluation error: {r.state.last_error})</span> : null}
                  </td>
                  <td>{r.severity}</td>
                  <td>{r.enabled ? "yes" : "no"}</td>
                  <td>
                    <Link to={`${base}/alerts/${encodeURIComponent(r.id)}/history`}>History of {r.name}</Link>
                    {admin ? (
                      <>
                        {" "}
                        <button type="button" disabled={toggle.pending} onClick={() => void toggle.run(r)}>
                          {r.enabled ? "Disable" : "Enable"} {r.name}
                        </button>{" "}
                        <ConfirmButton label={`Delete ${r.name}`} pending={del.pending} onConfirm={() => void del.run(r.id)} />
                      </>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </DataState>

      {admin ? (
        <form
          aria-label="Create alert rule"
          onSubmit={(e) => {
            e.preventDefault();
            void create.run();
          }}
        >
          <h3>New alert rule</h3>
          <Field label="Name">
            {(id) => <input id={id} required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}
          </Field>
          <Field label="Rule type">
            {(id) => (
              <select id={id} value={kind} onChange={(e) => setKind(e.target.value as "threshold" | "no_logs")}>
                <option value="threshold">Count of matching logs</option>
                <option value="no_logs">A service stopped sending logs</option>
              </select>
            )}
          </Field>
          {kind === "threshold" ? (
            <>
              <Field label="Field">{(id) => <input id={id} value={field} onChange={(e) => setField(e.target.value)} />}</Field>
              <Field label="Equals value">{(id) => <input id={id} value={value} onChange={(e) => setValue(e.target.value)} />}</Field>
              <Field label="Fire when the count is">
                {(id) => (
                  <select id={id} value={thOp} onChange={(e) => setThOp(e.target.value as ThresholdOperator)}>
                    {THRESHOLD_OPS.map((o) => (
                      <option key={o} value={o}>
                        {o.replace(/_/g, " ")}
                      </option>
                    ))}
                  </select>
                )}
              </Field>
              <Field label="Threshold">{(id) => <input id={id} inputMode="numeric" value={thValue} onChange={(e) => setThValue(e.target.value)} />}</Field>
            </>
          ) : (
            <Field label="Service">{(id) => <input id={id} value={service} onChange={(e) => setService(e.target.value)} />}</Field>
          )}
          <Field label="Window (minutes)">{(id) => <input id={id} inputMode="decimal" value={windowMin} onChange={(e) => setWindowMin(e.target.value)} />}</Field>
          <Field label="Cooldown (minutes)">{(id) => <input id={id} inputMode="decimal" value={cooldownMin} onChange={(e) => setCooldownMin(e.target.value)} />}</Field>
          <Field label="Pending period (minutes)" hint="The condition must hold this long before the alert fires. 0 fires at once.">
            {(id, hint) => <input id={id} aria-describedby={hint} inputMode="decimal" value={forMin} onChange={(e) => setForMin(e.target.value)} />}
          </Field>
          <Field label="Severity">
            {(id) => (
              <select id={id} value={severity} onChange={(e) => setSeverity(e.target.value as "warning" | "critical")}>
                <option value="warning">warning</option>
                <option value="critical">critical</option>
              </select>
            )}
          </Field>
          <fieldset>
            <legend>Notify</legend>
            {dests.data?.data.length ? (
              dests.data.data.map((d: Destination) => (
                <label key={d.id}>
                  <input
                    type="checkbox"
                    checked={chosen.includes(d.id)}
                    onChange={(e) => setChosen(e.target.checked ? [...chosen, d.id] : chosen.filter((c) => c !== d.id))}
                  />{" "}
                  {d.name} ({d.type})
                </label>
              ))
            ) : (
              <p className="hint">No destinations yet. Add one on the Destinations tab.</p>
            )}
          </fieldset>
          {problem ? (
            <p role="alert" className="error">
              {problem}
            </p>
          ) : null}
          <ErrorMessage error={create.error} />
          <button type="submit" disabled={create.pending}>
            {create.pending ? "Creating…" : "Create alert rule"}
          </button>
        </form>
      ) : (
        <p className="hint">Only admins and owners can create or change alert rules.</p>
      )}
    </section>
  );
}

export function AlertHistoryPage() {
  const { alertId = "" } = useParams();
  const [cursor, setCursor] = useState<number | undefined>(undefined);
  const state = useLoad((s) => ep.alertHistory(alertId, cursor, s), [alertId, cursor]);
  return (
    <section aria-labelledby="ah-h">
      <h2 id="ah-h">Alert history</h2>
      <DataState state={state} empty="This rule has not changed state yet.">
        {(page) => (
          <>
            <table>
              <caption className="sr">History, newest first</caption>
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Event</th>
                  <th scope="col">Change</th>
                  <th scope="col">Value</th>
                  <th scope="col">Details</th>
                </tr>
              </thead>
              <tbody>
                {page.data.map((h: AlertHistoryEntry) => (
                  <tr key={h.id}>
                    <td>{formatTime(h.at)}</td>
                    <td>{h.kind}</td>
                    <td>
                      {h.from_state ?? ""} → {h.to_state ?? ""}
                    </td>
                    <td>{h.value ?? ""}</td>
                    <td className="mono">{displayValue(h.detail)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            <p>
              {cursor !== undefined ? (
                <button type="button" onClick={() => setCursor(undefined)}>
                  Newest
                </button>
              ) : null}{" "}
              {page.next_cursor !== null ? (
                <button type="button" onClick={() => setCursor(page.next_cursor ?? undefined)}>
                  Older entries
                </button>
              ) : null}
            </p>
          </>
        )}
      </DataState>
    </section>
  );
}

// ---- destinations -------------------------------------------------------------------------------

export function DestinationsPage() {
  const { project, role } = useProject();
  const admin = isAdmin(role);
  const state = useLoad((s) => ep.listDestinations(project.id, s), [project.id]);
  const [type, setType] = useState<"email" | "webhook">("email");
  const [name, setName] = useState("");
  const [to, setTo] = useState("");
  const [url, setUrl] = useState("");
  const [secret, setSecret] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [tested, setTested] = useState<string | null>(null);
  const create = useAction(async () => {
    if (type === "email") {
      const list = to.split(/[,\s]+/).filter(Boolean);
      if (list.length < 1 || list.length > 10) return setProblem("Enter 1 to 10 email addresses.");
      setProblem(null);
      await ep.createDestination(project.id, { type, name: name.trim(), config: { to: list } });
    } else {
      let ok = false;
      try {
        ok = new URL(url).protocol === "https:";
      } catch {
        ok = false;
      }
      if (!ok) return setProblem("The webhook URL must be a valid https:// address.");
      if (secret.length < 16) return setProblem("The signing secret must be at least 16 characters.");
      setProblem(null);
      await ep.createDestination(project.id, { type, name: name.trim(), config: { url, secret } });
    }
    // The secret is write-only: drop it from the form as soon as it is sent.
    setSecret("");
    setName("");
    setTo("");
    setUrl("");
    state.reload();
  });
  const del = useAction(async (id: string) => {
    await ep.deleteDestination(id);
    state.reload();
  });
  const test = useAction(async (d: Destination) => {
    await ep.testDestination(d.id);
    setTested(d.name);
  });
  return (
    <section aria-labelledby="de-h">
      <h2 id="de-h">Notification destinations</h2>
      <ErrorMessage error={del.error ?? test.error} />
      {tested ? <Notice>A test notification was sent to {tested}.</Notice> : null}
      <DataState state={state} empty="No destinations yet.">
        {(page) => (
          <ul>
            {page.data.map((d: Destination) => (
              <li key={d.id}>
                <strong>{d.name}</strong> ({d.type}:{" "}
                {"to" in d.config ? d.config.to.join(", ") : `${d.config.url}, ${d.config.has_secret ? "secret set" : "no secret"}`}){" "}
                {isMember(role) ? (
                  <button type="button" disabled={test.pending} onClick={() => void test.run(d)}>
                    Send test to {d.name}
                  </button>
                ) : null}{" "}
                {admin ? (
                  <ConfirmButton label={`Delete ${d.name}`} pending={del.pending} onConfirm={() => void del.run(d.id)} />
                ) : null}
              </li>
            ))}
          </ul>
        )}
      </DataState>
      {admin ? (
        <form
          aria-label="Create destination"
          onSubmit={(e) => {
            e.preventDefault();
            void create.run();
          }}
        >
          <h3>New destination</h3>
          <Field label="Name">{(id) => <input id={id} required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} />}</Field>
          <Field label="Type">
            {(id) => (
              <select id={id} value={type} onChange={(e) => setType(e.target.value as "email" | "webhook")}>
                <option value="email">Email</option>
                <option value="webhook">Webhook</option>
              </select>
            )}
          </Field>
          {type === "email" ? (
            <Field label="Recipients" hint="Separate addresses with commas.">
              {(id, hint) => <input id={id} aria-describedby={hint} value={to} onChange={(e) => setTo(e.target.value)} />}
            </Field>
          ) : (
            <>
              <Field label="Webhook URL">{(id) => <input id={id} type="url" value={url} onChange={(e) => setUrl(e.target.value)} />}</Field>
              <Field label="Signing secret" hint="At least 16 characters. It is stored encrypted and never shown again.">
                {(id, hint) => (
                  <input
                    id={id}
                    aria-describedby={hint}
                    type="password"
                    autoComplete="new-password"
                    value={secret}
                    onChange={(e) => setSecret(e.target.value)}
                  />
                )}
              </Field>
            </>
          )}
          {problem ? (
            <p role="alert" className="error">
              {problem}
            </p>
          ) : null}
          <ErrorMessage error={create.error} />
          <button type="submit" disabled={create.pending}>
            {create.pending ? "Creating…" : "Create destination"}
          </button>
        </form>
      ) : null}
    </section>
  );
}
