"""Platform metrics. Labels must stay bounded: never tenant, project, key or request ids."""

from prometheus_client import Counter, Histogram

HTTP_REQUESTS = Counter(
    "logsphere_http_requests_total", "HTTP requests", ["service", "method", "route", "status"]
)
HTTP_DURATION = Histogram(
    "logsphere_http_request_duration_seconds",
    "HTTP request duration",
    ["service", "method", "route"],
    buckets=(0.01, 0.025, 0.05, 0.1, 0.2, 0.3, 0.5, 1.0, 2.0, 5.0, 10.0),
)
