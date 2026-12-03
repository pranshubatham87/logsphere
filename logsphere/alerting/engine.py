"""The alert state machine and notification content. Pure functions, no I/O.

State machine (per rule, one evaluation result at a time)
---------------------------------------------------------
    NORMAL   --breach-->  PENDING   (only when for_seconds > 0)
    NORMAL   --breach-->  FIRING    (when for_seconds == 0)
    PENDING  --breach held for for_seconds-->  FIRING
    PENDING  --ok-->      NORMAL    (no notification: it never fired)
    FIRING   --breach-->  FIRING    (no new notification: one incident = one fire + one resolve)
    FIRING   --ok-->      RESOLVED  (resolve notification if the fire was notified)
    RESOLVED --ok-->      NORMAL
    RESOLVED --breach-->  PENDING / FIRING like NORMAL (a new incident)

Cooldown: a new FIRING notification is suppressed when the previous fire notification of the
same rule is younger than cooldown_seconds. The state still becomes FIRING and the history
records the suppression; the incident then also sends no resolve notification, so the
receiver never sees an unmatched "resolved". This is flap protection, not a repeat interval.
If such a suppressed incident is still firing when the cooldown ends, the FIRING notification is
sent once at that point (late, but never lost).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Literal

THRESHOLD_OPERATORS = {
    "greater_than": lambda value, limit: value > limit,
    "greater_than_or_equal": lambda value, limit: value >= limit,
    "less_than": lambda value, limit: value < limit,
    "less_than_or_equal": lambda value, limit: value <= limit,
    "equals": lambda value, limit: value == limit,
}

Notify = Literal["FIRING", "RESOLVED"]


def is_breach(kind: str, operator: str, threshold: float, count: float) -> bool:
    if kind == "no_logs":
        return count < 1
    return THRESHOLD_OPERATORS[operator](count, threshold)


@dataclass(frozen=True)
class StateView:
    state: str
    since: datetime
    pending_since: datetime | None
    incident_id: str | None
    incident_notified: bool
    last_fire_notified_at: datetime | None


@dataclass(frozen=True)
class Outcome:
    state: str
    since: datetime
    pending_since: datetime | None
    incident_id: str | None
    incident_notified: bool
    last_fire_notified_at: datetime | None
    notify: Notify | None = None
    suppressed: bool = False


def decide(
    current: StateView,
    *,
    breach: bool,
    now: datetime,
    for_seconds: int,
    cooldown_seconds: int,
    new_incident_id: str,
) -> Outcome:
    """The next state for one successful evaluation. Never called for failed evaluations."""
    state = current.state

    def keep(**changes: object) -> Outcome:
        values = dict(
            state=current.state,
            since=current.since,
            pending_since=current.pending_since,
            incident_id=current.incident_id,
            incident_notified=current.incident_notified,
            last_fire_notified_at=current.last_fire_notified_at,
        )
        values.update(changes)
        return Outcome(**values)  # type: ignore[arg-type]

    def fire(pending_since: datetime | None) -> Outcome:
        last = current.last_fire_notified_at
        suppressed = last is not None and now - last < timedelta(seconds=cooldown_seconds)
        return keep(
            state="FIRING",
            since=now,
            pending_since=pending_since,
            incident_id=new_incident_id,
            incident_notified=not suppressed,
            last_fire_notified_at=last if suppressed else now,
            notify=None if suppressed else "FIRING",
            suppressed=suppressed,
        )

    if state in ("NORMAL", "RESOLVED"):
        if breach:
            if for_seconds > 0:
                return keep(state="PENDING", since=now, pending_since=now)
            return fire(None)
        if state == "RESOLVED":
            return keep(state="NORMAL", since=now)
        return keep()
    if state == "PENDING":
        if not breach:
            return keep(state="NORMAL", since=now, pending_since=None)
        started = current.pending_since or current.since
        if now - started >= timedelta(seconds=for_seconds):
            return fire(started)
        return keep()
    if state == "FIRING":
        if breach:
            last = current.last_fire_notified_at
            if (
                not current.incident_notified
                and last is not None
                and now - last >= timedelta(seconds=cooldown_seconds)
            ):
                # The fire was suppressed by the cooldown and the rule is still broken: announce
                # it once, now that the cooldown is over. The resolve notification follows.
                return keep(incident_notified=True, last_fire_notified_at=now, notify="FIRING")
            return keep()
        return keep(
            state="RESOLVED",
            since=now,
            pending_since=None,
            notify="RESOLVED" if current.incident_notified else None,
        )
    raise ValueError(f"unknown alert state {state!r}")


_CONTROL = dict.fromkeys(range(32), " ")
_CONTROL[127] = " "


def one_line(text: str, limit: int) -> str:
    """Customer controlled text in a subject or a header must not contain line breaks."""
    return " ".join(text.translate(_CONTROL).split())[:limit]


def render_notification(
    *,
    transition: Notify,
    rule_name: str,
    rule_kind: str,
    severity: str,
    window_seconds: int,
    value: float | None,
    threshold_operator: str,
    threshold_value: float,
    condition: dict,
    incident_id: str,
    alert_id: str,
    project_id: str,
    at: datetime,
    reason: str | None = None,
) -> tuple[str, str, dict]:
    """Subject, plain text body and structured payload. Contains counts and the rule, never log
    content (customer data stays in the log store)."""
    name = one_line(rule_name, 100)
    label = "FIRING" if transition == "FIRING" else "RESOLVED"
    subject = f"[{severity.upper()}] {label}: {name}"
    shown = "n/a" if value is None else f"{value:g}"
    if rule_kind == "no_logs":
        service = condition.get("value")
        rule_text = f"no logs from service {service!r} for {window_seconds} seconds"
    else:
        rule_text = (
            f"count of matching logs in {window_seconds}s {threshold_operator} {threshold_value:g}"
        )
    lines = [
        f"Alert: {name}",
        f"Status: {label}",
        f"Severity: {severity}",
        f"Rule: {rule_text}",
        f"Observed count: {shown}",
        f"Time: {at.isoformat()}",
        f"Incident: {incident_id}",
    ]
    if reason:
        lines.append(f"Note: {reason}")
    payload = {
        "alert_id": alert_id,
        "project_id": project_id,
        "incident_id": incident_id,
        "name": name,
        "state": transition,
        "kind": rule_kind,
        "severity": severity,
        "window_seconds": window_seconds,
        "observed_count": value,
        "threshold": {"operator": threshold_operator, "value": threshold_value}
        if rule_kind == "threshold"
        else None,
        "condition": condition,
        "at": at.isoformat(),
        "reason": reason,
    }
    return subject, "\n".join(lines), payload


def idempotency_key(alert_id: str, incident_id: str, transition: str, destination_id: str) -> str:
    """Stable per state change and destination: receivers deduplicate on it."""
    return f"{alert_id}:{incident_id}:{transition}:{destination_id}"
