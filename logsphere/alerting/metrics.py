"""Alerting metrics. Labels are small fixed sets, never rule, project or tenant ids."""

from prometheus_client import Counter

EVALUATIONS = Counter(
    "logsphere_alert_evaluations_total",
    "Rule evaluations by result (ok, error, lost_lease, skipped)",
    ["result"],
)
TRANSITIONS = Counter(
    "logsphere_alert_transitions_total", "Alert state transitions by new state", ["to_state"]
)
NOTIFICATIONS = Counter(
    "logsphere_notifications_total",
    "Outbox deliveries by destination type and outcome (delivered, retry, dead)",
    ["destination_type", "outcome"],
)
