import { useId, useState, type ReactNode } from "react";
import { errorText } from "../api/client";
import type { Loaded } from "../lib/hooks";

export function ErrorMessage({ error }: { error: unknown }) {
  if (!error) return null;
  return (
    <p role="alert" className="error">
      {errorText(error)}
    </p>
  );
}

export function Notice({ children }: { children: ReactNode }) {
  return (
    <p role="status" className="notice">
      {children}
    </p>
  );
}

/** Loading, error (with retry) and empty states for a useLoad result. */
export function DataState<T>({
  state,
  isEmpty,
  empty,
  children,
}: {
  state: Loaded<T>;
  isEmpty?: (data: T) => boolean;
  empty?: ReactNode;
  children: (data: T) => ReactNode;
}) {
  if (state.data === undefined) {
    if (state.error) {
      return (
        <div>
          <ErrorMessage error={state.error} />
          <button type="button" onClick={state.reload}>
            Try again
          </button>
        </div>
      );
    }
    return (
      <p role="status" aria-live="polite">
        Loading…
      </p>
    );
  }
  const rows = (state.data as { data?: unknown }).data;
  const emptyNow = isEmpty ? isEmpty(state.data) : Array.isArray(rows) && rows.length === 0;
  return (
    <div aria-busy={state.loading}>
      {state.error ? (
        <div>
          <ErrorMessage error={state.error} />
          <button type="button" onClick={state.reload}>
            Try again
          </button>
        </div>
      ) : null}
      {emptyNow ? <p className="empty">{empty ?? "Nothing here yet."}</p> : children(state.data)}
    </div>
  );
}

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: string;
  children: (id: string, describedBy: string | undefined) => ReactNode;
}) {
  const id = useId();
  const hintId = hint ? id + "-hint" : undefined;
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      {children(id, hintId)}
      {hint ? (
        <small id={hintId} className="hint">
          {hint}
        </small>
      ) : null}
    </div>
  );
}

/**
 * Destructive action with an explicit second step. The confirm button is disabled
 * while the action runs, and the action itself is guarded against double submission
 * by useAction in the caller.
 */
export function ConfirmButton({
  label,
  confirmLabel = "Confirm",
  pending,
  onConfirm,
}: {
  label: string;
  confirmLabel?: string;
  pending: boolean;
  onConfirm: () => void;
}) {
  const [asking, setAsking] = useState(false);
  if (!asking) {
    return (
      <button type="button" className="danger" onClick={() => setAsking(true)}>
        {label}
      </button>
    );
  }
  return (
    <span className="confirm" role="group" aria-label={`Confirm: ${label}`}>
      <button
        type="button"
        className="danger"
        disabled={pending}
        onClick={() => {
          onConfirm();
        }}
      >
        {pending ? "Working…" : confirmLabel}
      </button>
      <button type="button" disabled={pending} onClick={() => setAsking(false)}>
        Cancel
      </button>
    </span>
  );
}

export function PageTitle({ children }: { children: ReactNode }) {
  return <h1 tabIndex={-1}>{children}</h1>;
}
