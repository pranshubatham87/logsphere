"""Processing metrics. Every label value comes from a fixed set."""

from prometheus_client import Counter, Gauge, Histogram

MESSAGES = Counter(
    "logsphere_processing_messages_total",
    "Broker messages by outcome",
    ["outcome"],  # committed | dead_lettered | stale_owner
)
EVENTS = Counter(
    "logsphere_processing_events_total",
    "Events by outcome",
    ["outcome"],  # stored | duplicate | dropped_inactive_project
)
FAILURES = Counter(
    "logsphere_processing_failures_total",
    "Failed attempts",
    # stage: broker|directory|mapping|storage|commit|dead_letter|prepare
    # kind: outage|poison|unknown_project
    ["stage", "kind"],
)
DEAD_LETTERS = Counter("logsphere_processing_dead_letters_total", "Dead letters", ["reason"])
LAG = Gauge("logsphere_processing_lag_messages", "Published and not yet committed messages")
BLOCKED_PARTITIONS = Gauge(
    "logsphere_processing_blocked_partitions", "Partitions waiting to retry in this worker"
)
FRESHNESS = Histogram(
    "logsphere_processing_freshness_seconds",
    "Time from acceptance to durable storage",
    buckets=(0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0, 300.0, 900.0, 3600.0),
)
USAGE = Counter(
    "logsphere_processing_usage_total",
    "Usage metering of stored batches by outcome",
    # recorded | buffered | dropped_overflow | dropped_expired | dropped_rejected
    # | dropped_shutdown
    ["outcome"],
)
USAGE_PENDING = Gauge(
    "logsphere_processing_usage_pending", "Stored batches not yet counted (in memory)"
)
