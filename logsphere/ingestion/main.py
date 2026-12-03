"""POST /v1/ingest/logs: 202 only after the batch is durably published.

Order of checks: before the body is read (see admission.py), capacity, key
verification, scope and a concurrency slot; then per-key and tenant request and byte
quotas, parsing and validation, project and environment, tenant event quota, publish.

Quota tokens are spent when they are checked. A request refused or failed later
(invalid events, broker down) does not get them back.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from datetime import UTC, datetime

import structlog
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response

from logsphere.broker.limits import broker_message_limit
from logsphere.common.config import Env, Settings
from logsphere.common.http import install_common
from logsphere.contracts.errors import (
    BadRequest,
    BrokerUnavailable,
    Forbidden,
    LogSphereError,
    PayloadTooLarge,
    RateLimited,
    Unprocessable,
)
from logsphere.contracts.models import EnvelopeEvent, EventEnvelope, Principal
from logsphere.contracts.ports import (
    Broker,
    BucketCost,
    KeyVerifier,
    RateDecision,
    RateLimiter,
)
from logsphere.ingestion import metrics
from logsphere.ingestion import otlp
from logsphere.ingestion.admission import (
    INGEST_PATH,
    OTLP_PATH,
    PRINCIPAL,
    RECORDED,
    IngestionAdmission,
)
from logsphere.ingestion.auth import Authenticator
from logsphere.ingestion.limits import IngestionLimits
from logsphere.ingestion.quota import QuotaGuard
from logsphere.ingestion.validation import (
    check_events,
    check_structure,
    is_environment,
    is_event_id,
    parse_body,
)

logger = structlog.get_logger("logsphere.ingestion")

__all__ = ["IngestionLimits", "create_app"]

# Larger bodies are parsed on a worker thread so other requests keep moving.
_THREAD_THRESHOLD_BYTES = 32_768


def _quota_exceeded(decision: RateDecision) -> RateLimited:
    return RateLimited(
        "Ingestion quota exceeded",
        retry_after=max(1.0, decision.retry_after_seconds),
        details={"limit": decision.limit_name},
    )


def _bucket(name: str, cost: float, rate: float, burst: float, *, floor: float = 0.0) -> BucketCost:
    capacity = max(rate * burst, floor) if rate > 0 else 0.0
    return BucketCost(name=name, cost=cost, rate=max(rate, 0.0), capacity=max(capacity, 0.0))


def _check_burst(bucket: BucketCost, what: str) -> None:
    # Waiting cannot help a request bigger than the whole burst, so do not say 429.
    if bucket.capacity > 0 and bucket.cost > bucket.capacity:
        raise PayloadTooLarge(f"The batch has more {what} than the quota allows at once")


def create_app(
    settings: Settings,
    *,
    key_verifier: KeyVerifier,
    broker: Broker,
    rate_limiter: RateLimiter,
    limits: IngestionLimits | None = None,
) -> FastAPI:
    limits = limits or IngestionLimits()
    production = settings.env is Env.PRODUCTION
    app = FastAPI(
        title="LogSphere ingestion",
        docs_url=None if production else "/docs",
        redoc_url=None,
        openapi_url=None if production else "/openapi.json",
    )
    guard = QuotaGuard(
        rate_limiter,
        timeout_seconds=limits.limiter_timeout_seconds,
        fallback_fraction=limits.fallback_rate_fraction,
        largest_costs={
            "events": settings.max_events_per_batch,
            "bytes": settings.max_request_bytes,
        },
    )
    message_limit = broker_message_limit(settings)
    admission = IngestionAdmission(Authenticator(key_verifier, guard, limits), limits)
    install_common(
        app,
        service="ingestion",
        max_body_bytes=settings.max_request_bytes,
        body_timeout_seconds=limits.body_timeout_seconds,
        admission=admission,
    )

    async def broker_ready() -> None:
        async with asyncio.timeout(2.0):
            await broker.ping()

    app.state.readiness_checks.append(broker_ready)

    async def charge_request(principal: Principal, size: int) -> None:
        quota = principal.quota
        key_rate = quota.requests_per_second * limits.key_request_fraction
        decision = await guard.acquire(
            f"key:{principal.key_id}",
            [_bucket("key_requests", 1, key_rate, quota.burst_seconds, floor=1)],
        )
        if not decision.allowed:
            raise _quota_exceeded(decision)
        byte_bucket = _bucket("bytes", size, quota.bytes_per_second, quota.burst_seconds)
        _check_burst(byte_bucket, "bytes")
        decision = await guard.acquire(
            f"tenant:{principal.tenant_id}",
            [
                _bucket("requests", 1, quota.requests_per_second, quota.burst_seconds, floor=1),
                byte_bucket,
            ],
        )
        if not decision.allowed:
            raise _quota_exceeded(decision)

    def read_batch(body: bytes) -> tuple[str, str | None, list]:
        payload = parse_body(body, max_event_depth=settings.max_json_depth)
        return check_structure(payload, max_events=settings.max_events_per_batch)

    def validate_events(events: list) -> None:
        check_events(
            events,
            max_bytes=settings.max_event_bytes,
            max_depth=settings.max_json_depth,
            max_key_length=limits.max_key_length,
            max_fields=limits.max_fields_per_event,
        )

    def build_message(
        principal: Principal,
        environment: str,
        events: list,
        request_id: str,
        idempotency_key: str | None,
    ) -> tuple[str, bytes]:
        namespace = principal.project_id

        def derived(index: int) -> str:
            if idempotency_key is None:
                return str(uuid.uuid4())
            # The content is included so that reusing a key for different data cannot
            # produce colliding ids, which storage would silently deduplicate.
            canonical = json.dumps(events[index], sort_keys=True, separators=(",", ":"))
            digest = hashlib.sha256(canonical.encode("ascii")).hexdigest()
            # Newlines cannot occur in a key, so the parts cannot run together.
            return str(uuid.uuid5(namespace, f"event\n{idempotency_key}\n{index}\n{digest}"))

        wrapped = tuple(
            EnvelopeEvent(
                event_id=event["event_id"] if "event_id" in event else derived(index), data=event
            )
            for index, event in enumerate(events)
        )
        if len({e.event_id for e in wrapped}) != len(wrapped):
            raise Unprocessable("Event ids in a batch must be unique")
        if idempotency_key is None:
            batch = uuid.uuid4()
        else:
            # Content included, like the event ids: the usage recorder counts a batch id
            # once, so a reused key with different data must not look like a retry.
            digest = hashlib.sha256(
                json.dumps(events, sort_keys=True, separators=(",", ":")).encode("ascii")
            ).hexdigest()
            batch = uuid.uuid5(namespace, f"batch\n{idempotency_key}\n{digest}")
        envelope = EventEnvelope(
            batch_id=f"batch_{batch.hex}",
            request_id=request_id,
            tenant_id=principal.tenant_id,
            project_id=principal.project_id,
            environment=environment,
            received_at=datetime.now(UTC),
            mapping_version=principal.mapping_version,
            retention_days=principal.retention_days,
            events=wrapped,
        )
        value = envelope.model_dump_json().encode("utf-8")
        if len(value) > message_limit:
            raise PayloadTooLarge("The batch is too large once encoded; send fewer events")
        return envelope.batch_id, value

    async def off_loop(size: int, function, *args):
        if size > _THREAD_THRESHOLD_BYTES:
            return await asyncio.to_thread(function, *args)
        return function(*args)

    async def publish(key: str, value: bytes) -> None:
        try:
            async with asyncio.timeout(limits.publish_timeout_seconds):
                await broker.publish(key, value)
        except RateLimited:
            raise  # this tenant's share of the backlog is full: 429
        except Exception as exc:
            logger.warning("publish_failed", error=type(exc).__name__)
            # The outcome may be unknown (timeout). Resending with the same
            # Idempotency-Key produces the same event ids.
            raise BrokerUnavailable(
                "Ingestion is temporarily unavailable",
                retry_after=getattr(exc, "retry_after", None) or 1,
            ) from exc

    async def handle(request: Request, progress: dict) -> JSONResponse:
        body = await request.body()
        progress["bytes"] = len(body)
        # Set by the admission check; without it the route must not run.
        principal: Principal = getattr(request.state, PRINCIPAL)
        await charge_request(principal, len(body))

        if request.headers.get("content-encoding", "identity").lower() != "identity":
            raise BadRequest("Compressed request bodies are not supported")
        keys = request.headers.getlist("idempotency-key")
        if len(keys) > 1 or (keys and not is_event_id(keys[0])):
            raise BadRequest("Idempotency-Key must be 1 to 128 letters, digits, '.', '_', ':', '-'")
        idempotency_key = keys[0] if keys else None

        environment, project, events = await off_loop(len(body), read_batch, body)
        progress["events"] = len(events)
        if project is not None:
            try:
                requested = uuid.UUID(project)
            except ValueError:
                raise BadRequest("project must be a UUID") from None
            if requested != principal.project_id:
                raise Forbidden("This key does not belong to that project")
        if principal.environments and environment not in principal.environments:
            raise Forbidden("This key may not write to that environment")
        await off_loop(len(body), validate_events, events)

        quota = principal.quota
        event_bucket = _bucket("events", len(events), quota.events_per_second, quota.burst_seconds)
        _check_burst(event_bucket, "events")
        decision = await guard.acquire(f"tenant:{principal.tenant_id}", [event_bucket])
        if not decision.allowed:
            raise _quota_exceeded(decision)

        batch_id, value = await off_loop(
            len(body),
            build_message,
            principal,
            environment,
            events,
            request.state.request_id,
            idempotency_key,
        )
        await publish(f"{principal.tenant_id}:{principal.project_id}", value)
        return JSONResponse(
            {
                "accepted": True,
                "batch_id": batch_id,
                "accepted_count": len(events),
                "rejected_count": 0,
            },
            status_code=202,
        )

    # ---- OTLP/HTTP logs ----------------------------------------------------------

    def otlp_messages(principal: Principal, decoded: otlp.Decoded, request_id: str) -> list[bytes]:
        """Envelopes for every environment, split by count and bytes. Deterministic ids."""
        namespace = principal.project_id
        messages: list[bytes] = []
        for environment, events in decoded.by_environment.items():
            ids = otlp.event_ids(namespace, events)
            sizes = decoded.sizes[environment]
            start = 0
            while start < len(events):
                end, size = start, 0
                while end < len(events) and end - start < settings.max_events_per_batch:
                    cost = sizes[end] + 64
                    if end > start and size + cost > settings.max_request_bytes:
                        break
                    size += cost
                    end += 1
                chunk = tuple(
                    EnvelopeEvent(event_id=ids[i], data=events[i]) for i in range(start, end)
                )
                digest = hashlib.sha256("\n".join(e.event_id for e in chunk).encode()).hexdigest()
                batch = uuid.uuid5(namespace, f"otlp-batch\n{environment}\n{digest}")
                envelope = EventEnvelope(
                    batch_id=f"batch_{batch.hex}",
                    request_id=request_id,
                    tenant_id=principal.tenant_id,
                    project_id=principal.project_id,
                    environment=environment,
                    received_at=datetime.now(UTC),
                    mapping_version=principal.mapping_version,
                    retention_days=principal.retention_days,
                    events=chunk,
                )
                value = envelope.model_dump_json().encode("utf-8")
                if len(value) > message_limit:
                    raise PayloadTooLarge("A batch is too large once encoded")
                messages.append(value)
                start = end
        return messages

    def otlp_decode(body: bytes, encoding: str, kind: str, environment: str | None):
        """Decompress (gzip only) and decode. Returns the decoded request and its size."""
        if encoding == "gzip":
            body = otlp.gunzip(
                body,
                max_output=settings.max_request_bytes * limits.max_decompressed_factor,
                max_ratio=limits.max_decompression_ratio,
            )
        decoded = otlp.decode(
            body,
            kind,
            environment=environment,
            max_event_bytes=settings.max_event_bytes,
            max_depth=settings.max_json_depth,
            max_key_length=limits.max_key_length,
            max_fields=limits.max_fields_per_event,
            max_records=limits.max_otlp_records_per_request,
            max_resource_bytes=limits.max_otlp_resource_bytes,
            max_total_event_bytes=settings.max_request_bytes * limits.max_otlp_event_bytes_factor,
        )
        return decoded, len(body)

    async def handle_otlp(request: Request, progress: dict) -> Response:
        body = await request.body()
        progress["bytes"] = len(body)
        principal: Principal = getattr(request.state, PRINCIPAL)
        await charge_request(principal, len(body))

        encoding = request.headers.get("content-encoding", "identity").strip().lower()
        if encoding not in ("identity", "gzip"):
            raise otlp.UnsupportedMediaType("Only gzip or no Content-Encoding is supported")
        media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
        if media_type not in (otlp.PROTOBUF, otlp.JSON):
            raise otlp.UnsupportedMediaType(
                "Content-Type must be application/x-protobuf or application/json"
            )
        environment = request.headers.get(otlp.ENVIRONMENT_HEADER)
        if environment is not None and not is_environment(environment):
            raise BadRequest("X-LogSphere-Environment must be 1 to 64 letters, digits, . _ or -")
        metrics.OTLP_REQUESTS.labels("protobuf" if media_type == otlp.PROTOBUF else "json").inc()

        quota = principal.quota
        if encoding == "gzip":
            # Always off the loop: decompression costs more than the body size suggests.
            decoded, size = await asyncio.to_thread(
                otlp_decode, body, encoding, media_type, environment
            )
        else:
            decoded, size = await off_loop(
                len(body), otlp_decode, body, encoding, media_type, environment
            )
        progress["events"] = decoded.total_records
        # The wire size was charged first. What is stored is larger when the body was
        # compressed or when records repeat their resource: charge the difference now,
        # before anything is published.
        billable = max(size, decoded.event_bytes)
        if billable > len(body):
            _check_burst(_bucket("bytes", billable, quota.bytes_per_second, quota.burst_seconds), "bytes")
            extra = _bucket(
                "bytes", billable - len(body), quota.bytes_per_second, quota.burst_seconds
            )
            decision = await guard.acquire(f"tenant:{principal.tenant_id}", [extra])
            if not decision.allowed:
                raise _quota_exceeded(decision)
        if principal.environments:
            for name in decoded.by_environment:
                if name not in principal.environments:
                    raise Forbidden("This key may not write to that environment")

        accepted = decoded.accepted
        if accepted:
            event_bucket = _bucket("events", accepted, quota.events_per_second, quota.burst_seconds)
            _check_burst(event_bucket, "events")
            decision = await guard.acquire(f"tenant:{principal.tenant_id}", [event_bucket])
            if not decision.allowed:
                raise _quota_exceeded(decision)
            messages = await off_loop(
                size, otlp_messages, principal, decoded, request.state.request_id
            )
            # All messages are durable before the 200. If one fails the sender retries the
            # whole request: ids and batch ids derive from content, so messages already
            # published are deduplicated by storage.
            for value in messages:
                await publish(f"{principal.tenant_id}:{principal.project_id}", value)
        progress["events"] = accepted
        progress["dropped"] = decoded.rejected_count
        return Response(
            otlp.response_body(media_type, decoded.rejected),
            status_code=200,
            media_type=media_type,
        )

    @app.post(INGEST_PATH, status_code=202)
    async def ingest_logs(request: Request) -> JSONResponse:
        progress = {"bytes": 0, "events": 0}
        setattr(request.state, RECORDED, True)
        outcome, reason = "rejected", "internal"
        try:
            response = await handle(request, progress)
            outcome = "accepted"
            return response
        except LogSphereError as exc:
            reason = metrics.reason_for(exc)
            raise
        finally:
            metrics.EVENTS.labels(outcome).inc(progress["events"])
            metrics.BYTES.labels(outcome).inc(progress["bytes"])
            if outcome == "rejected":
                metrics.REJECTED_REQUESTS.labels(reason).inc()

    @app.post(OTLP_PATH, status_code=200)
    async def ingest_otlp_logs(request: Request) -> Response:
        progress = {"bytes": 0, "events": 0, "dropped": 0}
        setattr(request.state, RECORDED, True)
        outcome, reason = "rejected", "internal"
        try:
            response = await handle_otlp(request, progress)
            outcome = "accepted"
            return response
        except LogSphereError as exc:
            reason = metrics.reason_for(exc)
            raise
        finally:
            metrics.EVENTS.labels(outcome).inc(progress["events"])
            if progress["dropped"]:
                metrics.EVENTS.labels("rejected").inc(progress["dropped"])
            metrics.BYTES.labels(outcome).inc(progress["bytes"])
            if outcome == "rejected":
                metrics.REJECTED_REQUESTS.labels(reason).inc()

    return app
