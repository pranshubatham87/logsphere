"""Ingestion metrics. Every label value comes from a fixed set."""

from prometheus_client import Counter, Gauge

from logsphere.common.http import BodyIncomplete, BodyTimeout
from logsphere.contracts.errors import (
    BadRequest,
    BrokerUnavailable,
    Forbidden,
    LogSphereError,
    PayloadTooLarge,
    RateLimited,
    Unauthorized,
    Unavailable,
    Unprocessable,
)

REJECTION_REASONS = frozenset(
    {
        "auth",
        "auth_throttled",
        "forbidden",
        "rate_limited",
        "too_large",
        "bad_request",
        "invalid_event",
        "body_incomplete",
        "overloaded",
        "tenant_backlog",
        "broker_unavailable",
        "dependency_unavailable",
        "internal",
    }
)

EVENTS = Counter(
    "logsphere_ingestion_events_total",
    "Events by outcome. Rejected events are counted only when the batch could be parsed.",
    ["outcome"],
)
BYTES = Counter(
    "logsphere_ingestion_bytes_total", "Request body bytes by outcome", ["outcome"]
)
REJECTED_REQUESTS = Counter(
    "logsphere_ingestion_rejected_requests_total", "Rejected requests", ["reason"]
)
RATE_LIMITER_FALLBACKS = Counter(
    "logsphere_ingestion_rate_limiter_fallback_total",
    "Quota decisions made by the local fallback limiter",
)
OTLP_REQUESTS = Counter(
    "logsphere_ingestion_otlp_requests_total", "OTLP log requests by wire format", ["format"]
)
IN_FLIGHT = Gauge("logsphere_ingestion_in_flight_requests", "Ingestion requests being handled")


def reason_for(exc: LogSphereError) -> str:
    # Some classes are matched by name so that this module does not import the
    # modules that use it.
    named = {
        "AuthThrottled": "auth_throttled",
        "IngestionOverloaded": "overloaded",
        "TenantBacklogFull": "tenant_backlog",
    }.get(type(exc).__name__)
    if named:
        return named
    for kind, reason in (
        (BodyTimeout, "body_incomplete"),
        (BodyIncomplete, "body_incomplete"),
        (Unauthorized, "auth"),
        (Forbidden, "forbidden"),
        (RateLimited, "rate_limited"),
        (PayloadTooLarge, "too_large"),
        (Unprocessable, "invalid_event"),
        (BadRequest, "bad_request"),
        (BrokerUnavailable, "broker_unavailable"),
        (Unavailable, "dependency_unavailable"),
    ):
        if isinstance(exc, kind):
            return reason
    return "internal"


def record_rejection(exc: LogSphereError, size: int) -> None:
    REJECTED_REQUESTS.labels(reason_for(exc)).inc()
    BYTES.labels("rejected").inc(size)
