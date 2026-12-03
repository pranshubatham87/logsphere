"""Pure ASGI middleware and error handling shared by every API."""

from __future__ import annotations

import asyncio
import ipaddress
import time
import uuid
from collections.abc import Awaitable, Callable
from typing import Any

import structlog
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.responses import Response

from logsphere.common import metrics
from logsphere.contracts.errors import BadRequest, LogSphereError, PayloadTooLarge, Unavailable

logger = structlog.get_logger("logsphere.http")

_REPLACED_HEADERS = {b"x-request-id", b"traceparent", b"tracestate", b"baggage"}
_BODYLESS_METHODS = {"GET", "HEAD", "OPTIONS"}

# A whole request body must arrive within this time.
DEFAULT_BODY_TIMEOUT_SECONDS = 15.0
# Requests whose body is still being received, in total and per client address.
DEFAULT_MAX_PENDING_BODIES = 64
DEFAULT_MAX_PENDING_BODIES_PER_CLIENT = 32

# Called when an admitted request ends; gets the error if its body was refused.
Release = Callable[["LogSphereError | None"], None]
# Looks at a request before its body is read. Raises LogSphereError to refuse it.
# Returning a Release means the service limits this request itself (the shared
# pending-body caps are skipped); returning None leaves it to the shared caps.
Admission = Callable[[dict], Awaitable["Release | None"]]


class BodyTimeout(Unavailable):
    pass


class BodyIncomplete(BadRequest):
    pass


def client_address(scope: dict) -> str:
    """The peer address, used to limit one client. IPv6 is grouped by /64.

    Forwarding headers are not trusted here: behind a proxy, configure the server
    (uvicorn --forwarded-allow-ips) to set the client address.
    """
    client = scope.get("client")
    host = client[0] if client else "unknown"
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return host[:64]
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        # One client usually controls a whole /64.
        return str(ipaddress.ip_network((address, 64), strict=False))
    return str(address)


def error_body(code: str, message: str, retryable: bool, request_id: str, details: Any = None) -> dict:
    error: dict[str, Any] = {"code": code, "message": message, "retryable": retryable}
    if details is not None:
        error["details"] = details
    return {"error": error, "request_id": request_id}


def _response(exc: LogSphereError, request_id: str) -> JSONResponse:
    headers = {}
    if exc.retry_after is not None:
        headers["Retry-After"] = str(max(1, int(exc.retry_after + 0.999)))
    if exc.status == 401:
        headers["WWW-Authenticate"] = "Bearer"
    return JSONResponse(
        error_body(exc.code, exc.message, exc.retryable, request_id, exc.details),
        status_code=exc.status,
        headers=headers,
    )


class EdgeMiddleware:
    """Request ids, body limits, security headers, access log and metrics.

    Every API is a public edge: client request ids and trace headers are dropped
    and a new request id is generated.

    Bodies of every method are limited in size and in the time they may take to
    arrive. Requests not admitted by the service are also limited in how many may be
    sending a body at once, so their unfinished bodies hold at most about
    max_pending_bodies * max_body_bytes of memory.
    """

    def __init__(
        self,
        app: Any,
        *,
        service: str,
        max_body_bytes: int,
        body_timeout_seconds: float = DEFAULT_BODY_TIMEOUT_SECONDS,
        max_pending_bodies: int = DEFAULT_MAX_PENDING_BODIES,
        max_pending_bodies_per_client: int = DEFAULT_MAX_PENDING_BODIES_PER_CLIENT,
        admission: Admission | None = None,
    ) -> None:
        self.app = app
        self.service = service
        self.max_body_bytes = max_body_bytes
        self.body_timeout = body_timeout_seconds
        self.max_pending = max_pending_bodies
        self.max_pending_per_client = max_pending_bodies_per_client
        self.admission = admission
        self._pending = 0
        self._pending_by_client: dict[str, int] = {}

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_id = f"req_{uuid.uuid4().hex}"
        headers = [(n, v) for n, v in scope.get("headers", []) if n.lower() not in _REPLACED_HEADERS]
        headers.append((b"x-request-id", request_id.encode("ascii")))
        scope["headers"] = headers
        scope.setdefault("state", {})["request_id"] = request_id

        started = time.perf_counter()
        status = 500
        response_started = False

        async def send_wrapper(message: dict) -> None:
            nonlocal status, response_started
            if message["type"] == "http.response.start":
                response_started = True
                status = message["status"]
                message["headers"] = [
                    *message.get("headers", []),
                    (b"x-request-id", request_id.encode("ascii")),
                    (b"x-content-type-options", b"nosniff"),
                    (b"cache-control", b"no-store"),
                ]
            await send(message)

        tokens = structlog.contextvars.bind_contextvars(request_id=request_id)
        release: Release | None = None
        refused: LogSphereError | None = None
        try:
            try:
                if self.admission is not None:
                    release = await self.admission(scope)
                # Read the body here so the limits also apply to chunked requests.
                body = await self._receive_body(scope, receive, capped=release is None)
            except Exception as exc:
                if isinstance(exc, LogSphereError):
                    refused = exc
                else:
                    logger.exception("http_request_failed")
                    refused = LogSphereError()
                await _response(refused, request_id)(scope, receive, send_wrapper)
                return
            delivered = False

            async def replay() -> dict:
                nonlocal delivered
                if not delivered:
                    delivered = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()

            try:
                await self.app(scope, replay, send_wrapper)
            except Exception:
                logger.exception("http_request_failed")
                if response_started:
                    raise
                exc = LogSphereError()
                await _response(exc, request_id)(scope, receive, send_wrapper)
        finally:
            if release is not None:
                release(refused)
            route = scope.get("route")
            route_path = getattr(route, "path", "unmatched")
            method = scope.get("method", "")
            if method not in {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}:
                method = "OTHER"
            duration = time.perf_counter() - started
            metrics.HTTP_REQUESTS.labels(self.service, method, route_path, str(status)).inc()
            metrics.HTTP_DURATION.labels(self.service, method, route_path).observe(duration)
            logger.info(
                "http_request_completed",
                method=method,
                route=route_path,
                status_code=status,
                duration_ms=round(duration * 1000, 2),
            )
            structlog.contextvars.reset_contextvars(**tokens)

    async def _receive_body(self, scope: dict, receive: Any, *, capped: bool) -> bytes:
        declared = False
        for name, value in scope["headers"]:
            lowered = name.lower()
            if lowered == b"content-length":
                try:
                    length = int(value)
                except ValueError:
                    raise BadRequest("Invalid Content-Length") from None
                if length > self.max_body_bytes:
                    raise PayloadTooLarge("Request body is too large")
                declared = declared or length > 0
            elif lowered == b"transfer-encoding":
                declared = True
        # Health checks and other bodyless requests are never refused by the caps.
        counted = capped and (declared or scope.get("method", "") not in _BODYLESS_METHODS)
        client = client_address(scope)
        if counted:
            mine = self._pending_by_client.get(client, 0)
            if self._pending >= self.max_pending or mine >= self.max_pending_per_client:
                raise Unavailable("Too many requests are sending a body", retry_after=1)
            self._pending += 1
            self._pending_by_client[client] = mine + 1
        try:
            async with asyncio.timeout(self.body_timeout):
                return await self._read_body(receive)
        except TimeoutError:
            raise BodyTimeout("The request body did not arrive in time", retry_after=1) from None
        finally:
            if counted:
                self._pending -= 1
                self._pending_by_client[client] -= 1
                if not self._pending_by_client[client]:
                    del self._pending_by_client[client]

    async def _read_body(self, receive: Any) -> bytes:
        chunks: list[bytes] = []
        size = 0
        while True:
            message = await receive()
            if message["type"] != "http.request":
                # A partial body must never be processed as if it were complete.
                raise BodyIncomplete("The request body is incomplete")
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > self.max_body_bytes:
                raise PayloadTooLarge("Request body is too large")
            chunks.append(chunk)
            if not message.get("more_body", False):
                return b"".join(chunks)


def install_common(
    app: FastAPI,
    *,
    service: str,
    max_body_bytes: int,
    body_timeout_seconds: float = DEFAULT_BODY_TIMEOUT_SECONDS,
    max_pending_bodies: int = DEFAULT_MAX_PENDING_BODIES,
    max_pending_bodies_per_client: int = DEFAULT_MAX_PENDING_BODIES_PER_CLIENT,
    admission: Admission | None = None,
) -> None:
    """Add error handlers, health endpoints, /metrics and the edge middleware.

    Readiness checks are async callables in app.state.readiness_checks.
    """
    app.state.readiness_checks = []

    def request_id_of(request: Request) -> str:
        return getattr(request.state, "request_id", "")

    @app.exception_handler(LogSphereError)
    async def _logsphere_error(request: Request, exc: LogSphereError) -> JSONResponse:
        return _response(exc, request_id_of(request))

    @app.exception_handler(RequestValidationError)
    async def _validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        # Input values are left out: they may contain secrets.
        details = [
            {"location": ".".join(str(p) for p in e["loc"]), "message": e["msg"]}
            for e in exc.errors()[:20]
        ]
        return JSONResponse(
            error_body("INVALID_REQUEST", "Request validation failed", False, request_id_of(request), details),
            status_code=422,
        )

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return JSONResponse(
            error_body("HTTP_ERROR", str(exc.detail), False, request_id_of(request)),
            status_code=exc.status_code,
            headers=exc.headers,
        )

    @app.get("/health/live", include_in_schema=False)
    async def live() -> dict:
        return {"status": "alive"}

    @app.get("/health/ready", include_in_schema=False)
    async def ready(request: Request) -> JSONResponse:
        for check in app.state.readiness_checks:
            try:
                await check()
            except Exception:
                logger.warning("readiness_check_failed", exc_info=True)
                return JSONResponse({"status": "not_ready"}, status_code=503)
        return JSONResponse({"status": "ready"})

    # Expose only on a private network.
    @app.get("/metrics", include_in_schema=False)
    async def prometheus_metrics() -> Response:
        return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)

    app.add_middleware(
        EdgeMiddleware,
        service=service,
        max_body_bytes=max_body_bytes,
        body_timeout_seconds=body_timeout_seconds,
        max_pending_bodies=max_pending_bodies,
        max_pending_bodies_per_client=max_pending_bodies_per_client,
        admission=admission,
    )


def bearer_token(request: Request) -> str:
    from logsphere.contracts.errors import Unauthorized

    header = request.headers.get("authorization", "")
    scheme, _, token = header.partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token or len(token) > 4096:
        raise Unauthorized("Missing or malformed bearer token")
    return token
