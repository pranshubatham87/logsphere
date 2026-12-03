"""Decides, from the headers alone, whether an ingestion request may send its body.

Order: free capacity, credential, scope, then a slot. An unauthenticated client
never holds a slot and its body is never read on the ingestion path. Slots are
bounded in total, per client address and per tenant, so request bodies being
handled hold at most max_in_flight * max_request_bytes.
"""

from __future__ import annotations

from collections import Counter
from uuid import UUID

from starlette.requests import Request

from logsphere.common.http import Release, client_address
from logsphere.contracts.errors import Forbidden, LogSphereError, RateLimited, Unavailable
from logsphere.contracts.models import Scope
from logsphere.ingestion import metrics
from logsphere.ingestion.auth import Authenticator
from logsphere.ingestion.limits import IngestionLimits

INGEST_PATH = "/v1/ingest/logs"
OTLP_PATH = "/v1/ingest/otlp/v1/logs"
# Keys in scope["state"].
PRINCIPAL = "ingest_principal"
RECORDED = "ingest_recorded"


class IngestionOverloaded(Unavailable):
    code = "INGESTION_OVERLOADED"

    def __init__(self) -> None:
        super().__init__("Ingestion is at capacity, retry later", retry_after=1)


class IngestionAdmission:
    def __init__(self, authenticator: Authenticator, limits: IngestionLimits) -> None:
        self._authenticator = authenticator
        self._limits = limits
        self.in_flight = 0
        self._by_address: Counter[str] = Counter()
        self._by_tenant: Counter[UUID] = Counter()

    async def __call__(self, scope: dict) -> Release | None:
        # Anything else falls under the shared body limits of every API.
        path = scope.get("path", "")
        if scope.get("method") != "POST" or not path.endswith((INGEST_PATH, OTLP_PATH)):
            return None
        address = client_address(scope)
        request = Request(scope)
        try:
            # Checked before authenticating so that overload costs no verification.
            self._check_capacity(address)
            principal = await self._authenticator.authenticate(
                request, address, lenient=path.endswith(OTLP_PATH)
            )
            if Scope.INGEST not in principal.scopes:
                raise Forbidden("This key may not send logs")
            # Checked again: others may have taken the room meanwhile.
            self._check_capacity(address)
            tenant = principal.tenant_id
            if self._by_tenant[tenant] >= self._limits.max_in_flight_per_tenant:
                raise RateLimited(
                    "Too many concurrent ingestion requests",
                    retry_after=1,
                    details={"limit": "tenant_concurrent_requests"},
                )
        except LogSphereError as exc:
            metrics.record_rejection(exc, _declared_length(request))
            raise

        self.in_flight += 1
        self._by_address[address] += 1
        self._by_tenant[tenant] += 1
        metrics.IN_FLIGHT.inc()
        state = scope.setdefault("state", {})
        state[PRINCIPAL] = principal

        def release(error: LogSphereError | None) -> None:
            self.in_flight -= 1
            for counter, key in ((self._by_address, address), (self._by_tenant, tenant)):
                counter[key] -= 1
                if not counter[key]:
                    del counter[key]
            metrics.IN_FLIGHT.dec()
            # The body was refused before the route could count the request.
            if error is not None and not state.get(RECORDED):
                metrics.record_rejection(error, _declared_length(request))

        return release

    def _check_capacity(self, address: str) -> None:
        if (
            self.in_flight >= self._limits.max_in_flight
            or self._by_address[address] >= self._limits.max_in_flight_per_address
        ):
            raise IngestionOverloaded()


def _declared_length(request: Request) -> int:
    value = request.headers.get("content-length", "")
    return int(value) if value.isascii() and value.isdigit() and len(value) < 16 else 0
