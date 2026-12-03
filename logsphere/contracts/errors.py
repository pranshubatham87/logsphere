from __future__ import annotations

from typing import Any


class LogSphereError(Exception):
    """An error that is safe to show to API clients."""

    status = 500
    code = "INTERNAL_ERROR"
    retryable = False

    def __init__(
        self,
        message: str = "Internal error",
        *,
        code: str | None = None,
        retry_after: float | None = None,
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if code:
            self.code = code
        self.retry_after = retry_after
        self.details = details


class BadRequest(LogSphereError):
    status = 400
    code = "BAD_REQUEST"


class Unauthorized(LogSphereError):
    status = 401
    code = "UNAUTHORIZED"


class Forbidden(LogSphereError):
    status = 403
    code = "FORBIDDEN"


class NotFound(LogSphereError):
    status = 404
    code = "NOT_FOUND"


class Conflict(LogSphereError):
    status = 409
    code = "CONFLICT"


class PayloadTooLarge(LogSphereError):
    status = 413
    code = "PAYLOAD_TOO_LARGE"


class Unprocessable(LogSphereError):
    status = 422
    code = "INVALID_EVENT"


class RateLimited(LogSphereError):
    status = 429
    code = "RATE_LIMIT_EXCEEDED"
    retryable = True


class Unavailable(LogSphereError):
    """A dependency is down or full. The outcome of the request is not success."""

    status = 503
    code = "TEMPORARILY_UNAVAILABLE"
    retryable = True


class QueryTimeout(LogSphereError):
    status = 504
    code = "QUERY_TIMEOUT"
    retryable = True


class BrokerUnavailable(Unavailable):
    code = "INGESTION_UNAVAILABLE"


class StorageUnavailable(Unavailable):
    code = "STORAGE_UNAVAILABLE"


class StaleOwner(Exception):
    """A consumer tried to commit or reject after losing ownership of a partition."""


class PermanentStorageError(Exception):
    """The store rejected data in a way that retrying cannot fix."""
