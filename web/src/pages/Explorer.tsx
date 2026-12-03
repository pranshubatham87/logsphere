import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { useLocation } from "react-router-dom";
import { errorText, isAbortError } from "../api/client";
import * as ep from "../api/endpoints";
import type { DiscoveredField, LogEvent, SavedQuerySpec } from "../api/types";
import { BarChart, type BarPoint } from "../components/BarChart";
import { ErrorMessage, Field, Notice } from "../components/ui";
import { useAction, useLoad } from "../lib/hooks";
import {
  LEVELS,
  OPERATORS,
  PRESETS,
  buildApplied,
  chartInterval,
  fillBuckets,
  formFromSpec,
  newRowId,
  toSavedSpec,
  type Applied,
  type ExplorerForm,
  type FilterRow,
  type ValueType,
} from "../lib/explorerLogic";
import { displayValue, formatTime, toFilterField } from "../lib/safe";
import { useProject } from "./ProjectPages";

const initialForm = (): ExplorerForm => ({
  preset: "1h",
  customFrom: "",
  customTo: "",
  level: "",
  service: "",
  text: "",
  rows: [],
  sort: "timestamp_desc",
});

interface Results {
  status: "idle" | "loading" | "done" | "error";
  events: LogEvent[];
  nextCursor: string | null;
  error?: unknown;
  moreError?: unknown;
  loadingMore: boolean;
  tookMs?: number;
}

const EMPTY: Results = { status: "idle", events: [], nextCursor: null, loadingMore: false };

export function ExplorerPage() {
  const { project } = useProject();
  const location = useLocation();
  const spec = (location.state as { spec?: SavedQuerySpec } | null)?.spec;
  const [form, setForm] = useState<ExplorerForm>(() => ({ ...initialForm(), ...(spec ? formFromSpec(spec) : {}) }));
  const [formError, setFormError] = useState<string | null>(null);
  const [applied, setApplied] = useState<Applied | null>(null);
  const [results, setResults] = useState<Results>(EMPTY);
  const [chart, setChart] = useState<{ points: BarPoint[]; error?: unknown } | null>(null);
  const [fields, setFields] = useState<{ list: DiscoveredField[]; error?: unknown } | null>(null);
  const [selected, setSelected] = useState<LogEvent | null>(null);
  const [saving, setSaving] = useState(false);
  const [saveName, setSaveName] = useState("");
  const [savedNotice, setSavedNotice] = useState<string | null>(null);

  // Only the newest search may write state; older ones are aborted AND ignored.
  const seq = useRef(0);
  const controller = useRef<AbortController | null>(null);
  useEffect(() => () => controller.current?.abort(), []);

  const run = useCallback(
    (a: Applied) => {
      controller.current?.abort();
      const ctl = new AbortController();
      controller.current = ctl;
      const id = ++seq.current;
      const current = () => id === seq.current;
      setApplied(a);
      setSelected(null);
      setResults({ ...EMPTY, status: "loading" });
      setChart(null);
      setFields(null);
      const base = { projectId: project.id, range: a.range, filters: a.filters, searchText: a.searchText };

      ep.searchLogs({ ...base, sort: a.sort, limit: a.limit }, ctl.signal)
        .then((r) => {
          if (current())
            setResults({
              status: "done",
              events: r.data,
              nextCursor: r.pagination.has_more ? r.pagination.next_cursor : null,
              loadingMore: false,
              tookMs: r.query.duration_ms,
            });
        })
        .catch((error: unknown) => {
          if (current() && !isAbortError(error)) setResults({ ...EMPTY, status: "error", error });
        });

      const interval = chartInterval(a.range);
      ep.aggregateLogs(base, interval, ctl.signal)
        .then((r) => {
          if (current()) setChart({ points: fillBuckets(a.range, interval, r.data) });
        })
        .catch((error: unknown) => {
          if (current() && !isAbortError(error)) setChart({ points: [], error });
        });

      ep.discoverFields(project.id, a.range, ctl.signal)
        .then((r) => {
          if (current()) setFields({ list: r.data });
        })
        .catch((error: unknown) => {
          if (current() && !isAbortError(error)) setFields({ list: [], error });
        });
    },
    [project.id],
  );

  const loadMore = () => {
    if (!applied || !results.nextCursor || results.loadingMore) return;
    const id = seq.current;
    const ctl = controller.current ?? new AbortController();
    setResults((r) => ({ ...r, loadingMore: true, moreError: undefined }));
    ep.searchLogs({ projectId: project.id, ...applied, cursor: results.nextCursor }, ctl.signal)
      .then((r) => {
        if (id !== seq.current) return;
        setResults((prev) => ({
          ...prev,
          events: [...prev.events, ...r.data],
          nextCursor: r.pagination.has_more ? r.pagination.next_cursor : null,
          loadingMore: false,
        }));
      })
      .catch((error: unknown) => {
        if (id === seq.current && !isAbortError(error)) setResults((prev) => ({ ...prev, loadingMore: false, moreError: error }));
      });
  };

  // First search on arrival (or with the saved search that sent us here).
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    const built = buildApplied(form);
    if (built.applied) run(built.applied);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const built = buildApplied(form);
    setFormError(built.error ?? null);
    if (built.applied) run(built.applied);
  };

  const addRow = (field = "", operator: FilterRow["operator"] = "equals") =>
    setForm((f) => ({
      ...f,
      rows: f.rows.length >= 20 ? f.rows : [...f.rows, { id: newRowId(), field, operator, valueType: "string", value: "" }],
    }));
  const updateRow = (id: number, patch: Partial<FilterRow>) =>
    setForm((f) => ({ ...f, rows: f.rows.map((r) => (r.id === id ? { ...r, ...patch } : r)) }));

  const save = useAction(async () => {
    if (!applied) return;
    const saved = await ep.saveQuery(project.id, saveName.trim(), toSavedSpec(applied));
    setSavedNotice(`Saved as "${saved.name}".`);
    setSaving(false);
    setSaveName("");
  });

  return (
    <section aria-labelledby="exp-h">
      <h2 id="exp-h">Log explorer</h2>
      <form onSubmit={submit} aria-label="Search logs" className="filters">
        <Field label="Time range">
          {(id) => (
            <select id={id} value={form.preset} onChange={(e) => setForm({ ...form, preset: e.target.value })}>
              {PRESETS.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          )}
        </Field>
        {form.preset === "custom" ? (
          <>
            <Field label="From">
              {(id) => (
                <input id={id} type="datetime-local" value={form.customFrom} onChange={(e) => setForm({ ...form, customFrom: e.target.value })} />
              )}
            </Field>
            <Field label="To">
              {(id) => (
                <input id={id} type="datetime-local" value={form.customTo} onChange={(e) => setForm({ ...form, customTo: e.target.value })} />
              )}
            </Field>
          </>
        ) : null}
        <Field label="Level">
          {(id) => (
            <select id={id} value={form.level} onChange={(e) => setForm({ ...form, level: e.target.value })}>
              <option value="">Any level</option>
              {LEVELS.map((l) => (
                <option key={l} value={l}>
                  {l}
                </option>
              ))}
            </select>
          )}
        </Field>
        <Field label="Service">
          {(id) => <input id={id} value={form.service} onChange={(e) => setForm({ ...form, service: e.target.value })} />}
        </Field>
        <Field label="Search text">
          {(id) => <input id={id} type="search" maxLength={1024} value={form.text} onChange={(e) => setForm({ ...form, text: e.target.value })} />}
        </Field>
        <Field label="Order">
          {(id) => (
            <select id={id} value={form.sort} onChange={(e) => setForm({ ...form, sort: e.target.value as ExplorerForm["sort"] })}>
              <option value="timestamp_desc">Newest first</option>
              <option value="timestamp_asc">Oldest first</option>
            </select>
          )}
        </Field>

        <fieldset>
          <legend>Attribute filters</legend>
          {form.rows.map((row, i) => (
            <div key={row.id} className="filter-row" role="group" aria-label={`Filter ${i + 1}`}>
              <input
                aria-label={`Filter ${i + 1} field`}
                placeholder="attributes.user_id"
                value={row.field}
                onChange={(e) => updateRow(row.id, { field: e.target.value })}
              />
              <select
                aria-label={`Filter ${i + 1} operator`}
                value={row.operator}
                onChange={(e) => updateRow(row.id, { operator: e.target.value as FilterRow["operator"] })}
              >
                {OPERATORS.map((o) => (
                  <option key={o} value={o}>
                    {o}
                  </option>
                ))}
              </select>
              <select
                aria-label={`Filter ${i + 1} value type`}
                value={row.valueType}
                onChange={(e) => updateRow(row.id, { valueType: e.target.value as ValueType })}
              >
                <option value="string">text</option>
                <option value="number">number</option>
                <option value="boolean">true/false</option>
              </select>
              {row.operator !== "exists" ? (
                <input
                  aria-label={`Filter ${i + 1} value`}
                  value={row.value}
                  onChange={(e) => updateRow(row.id, { value: e.target.value })}
                />
              ) : null}
              <button type="button" onClick={() => setForm((f) => ({ ...f, rows: f.rows.filter((r) => r.id !== row.id) }))}>
                Remove filter {i + 1}
              </button>
            </div>
          ))}
          <button type="button" onClick={() => addRow()}>
            Add filter
          </button>
        </fieldset>

        {formError ? (
          <p role="alert" className="error">
            {formError}
          </p>
        ) : null}
        <button type="submit">
          {results.status === "loading" ? "Searching… (search again to restart)" : "Search"}
        </button>
      </form>

      <div className="explorer-grid">
        <div>
          <h3>Events over time</h3>
          {chart === null ? (
            <p role="status">Loading chart…</p>
          ) : chart.error ? (
            <ErrorMessage error={chart.error} />
          ) : (
            <BarChart title="Matching events over time" points={chart.points} />
          )}

          <h3>Results</h3>
          {savedNotice ? <Notice>{savedNotice}</Notice> : null}
          {applied && results.status === "done" ? (
            saving ? (
              <form
                aria-label="Save search"
                onSubmit={(e) => {
                  e.preventDefault();
                  void save.run();
                }}
              >
                <Field label="Name for this search">
                  {(id) => <input id={id} required maxLength={100} value={saveName} onChange={(e) => setSaveName(e.target.value)} />}
                </Field>
                <ErrorMessage error={save.error} />
                <button type="submit" disabled={save.pending}>
                  Save
                </button>{" "}
                <button type="button" onClick={() => setSaving(false)}>
                  Cancel
                </button>
              </form>
            ) : (
              <button type="button" onClick={() => setSaving(true)}>
                Save this search
              </button>
            )
          ) : null}
          <ResultsTable results={results} onOpen={setSelected} onMore={loadMore} />
        </div>
        <aside aria-label="Discovered fields">
          <h3>Fields</h3>
          {fields === null ? (
            <p role="status">Loading fields…</p>
          ) : fields.error ? (
            <ErrorMessage error={fields.error} />
          ) : fields.list.length === 0 ? (
            <p className="empty">No fields found in this time range.</p>
          ) : (
            <ul className="fields">
              {fields.list.map((f) => (
                <li key={f.name}>
                  <span className="mono">{f.name}</span> <span className="meta">{f.types.join(", ")} · {f.count}</span>{" "}
                  <button
                    type="button"
                    disabled={toFilterField(f.name) === null}
                    onClick={() => addRow(toFilterField(f.name) ?? "", "exists")}
                    aria-label={`Filter on ${f.name}`}
                  >
                    Filter
                  </button>
                </li>
              ))}
            </ul>
          )}
        </aside>
      </div>

      {selected ? <EventDrawer projectId={project.id} summary={selected} onClose={() => setSelected(null)} /> : null}
    </section>
  );
}

function ResultsTable({
  results,
  onOpen,
  onMore,
}: {
  results: Results;
  onOpen: (e: LogEvent) => void;
  onMore: () => void;
}) {
  if (results.status === "idle") return <p className="empty">Run a search to see events.</p>;
  if (results.status === "loading") return <p role="status">Searching…</p>;
  if (results.status === "error") return <ErrorMessage error={results.error} />;
  if (results.events.length === 0) return <p className="empty">No events match this search.</p>;
  return (
    <>
      <table className="logs">
        <caption className="sr">
          {results.events.length} events{results.tookMs !== undefined ? `, ${results.tookMs} ms` : ""}
        </caption>
        <thead>
          <tr>
            <th scope="col">Time</th>
            <th scope="col">Level</th>
            <th scope="col">Service</th>
            <th scope="col">Message</th>
          </tr>
        </thead>
        <tbody>
          {results.events.map((e) => (
            <tr key={e.event_id}>
              <td className="mono">{formatTime(e.timestamp)}</td>
              <td>{e.level}</td>
              <td>{e.service ?? ""}</td>
              <td>
                <button type="button" className="linklike" onClick={() => onOpen(e)}>
                  {(e.message ?? "(no message)").slice(0, 300)}
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <ErrorMessage error={results.moreError} />
      {results.nextCursor ? (
        <button type="button" disabled={results.loadingMore} onClick={onMore}>
          {results.loadingMore ? "Loading…" : "Load more"}
        </button>
      ) : (
        <p className="meta">End of results.</p>
      )}
    </>
  );
}

function EventDrawer({ projectId, summary, onClose }: { projectId: string; summary: LogEvent; onClose: () => void }) {
  const detail = useLoad((s) => ep.getEvent(projectId, summary.event_id, s), [projectId, summary.event_id]);
  const closeRef = useRef<HTMLButtonElement>(null);
  const panelRef = useRef<HTMLElement>(null);
  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    closeRef.current?.focus();
    return () => opener?.focus?.();
  }, []);
  const onKey = (e: React.KeyboardEvent) => {
    if (e.key === "Escape") {
      e.stopPropagation();
      onClose();
      return;
    }
    if (e.key === "Tab" && panelRef.current) {
      const items = panelRef.current.querySelectorAll<HTMLElement>("button, [href], input, select, textarea, [tabindex]:not([tabindex='-1'])");
      const first = items[0];
      const last = items[items.length - 1];
      if (e.shiftKey && document.activeElement === first) {
        e.preventDefault();
        last?.focus();
      } else if (!e.shiftKey && document.activeElement === last) {
        e.preventDefault();
        first?.focus();
      }
    }
  };
  const event = detail.data?.data ?? summary;
  const rows: [string, unknown][] = [
    ["event_id", event.event_id],
    ["timestamp", event.timestamp],
    ["received_at", event.received_at],
    ["level", event.level],
    ["level_original", event.level_original],
    ["service", event.service],
    ["environment", event.environment],
    ["trace_id", event.trace_id],
    ["span_id", event.span_id],
    ["request_id", event.request_id],
    ["batch_id", event.batch_id],
  ];
  return (
    <aside
      ref={panelRef}
      className="drawer"
      role="dialog"
      aria-modal="true"
      aria-labelledby="drawer-h"
      onKeyDown={onKey}
    >
      <div className="drawer-head">
        <h3 id="drawer-h">Event details</h3>
        <button type="button" ref={closeRef} onClick={onClose}>
          Close
        </button>
      </div>
      <p className="message">{event.message}</p>
      <dl>
        {rows
          .filter(([, v]) => v !== null && v !== undefined && v !== "")
          .map(([k, v]) => (
            <div key={k}>
              <dt>{k}</dt>
              <dd className="mono">{displayValue(v)}</dd>
            </div>
          ))}
      </dl>
      <h4>Attributes</h4>
      <pre tabIndex={0} aria-label="Attributes">{JSON.stringify(event.attributes ?? {}, null, 2)}</pre>
      <h4>Raw event</h4>
      {detail.error ? (
        <p role="alert" className="error">{errorText(detail.error)}</p>
      ) : detail.data === undefined ? (
        <p role="status">Loading raw event…</p>
      ) : detail.data.data.raw_event === undefined || detail.data.data.raw_event === null ? (
        <p className="empty">No raw event was kept.</p>
      ) : (
        <pre tabIndex={0} aria-label="Raw event">{JSON.stringify(detail.data.data.raw_event, null, 2)}</pre>
      )}
    </aside>
  );
}
