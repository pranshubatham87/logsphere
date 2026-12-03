"""Authentication that throttles failures without locking out valid keys.

An address may be shared by many clients (NAT, proxy, a fleet during key rotation),
so a valid key is never refused only because others failed from the same address.
Instead, the work an unknown key can cause is bounded:

- a key that was just refused is refused again without calling the verifier;
- once an address has used up its failure allowance it is "suspect": its failures
  get 429, and only a few verifications of unknown keys run for it (and for all
  suspect addresses together) at any moment;
- keys that recently verified successfully skip those limits. They are still
  verified on every request, so revocation takes effect at once.

Limit: while an address floods distinct junk keys, a valid key this instance has not
seen yet competes for the same few places and may get 429 until it gets one.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import time
from collections import Counter, OrderedDict
from collections.abc import Iterator
from urllib.parse import unquote

from starlette.requests import Request

from logsphere.common.http import bearer_token
from logsphere.contracts.errors import RateLimited, Unauthorized, Unavailable
from logsphere.contracts.models import Principal
from logsphere.contracts.ports import BucketCost, KeyVerifier
from logsphere.ingestion.limits import IngestionLimits
from logsphere.ingestion.quota import QuotaGuard

_MAX_REMEMBERED = 10_000


def _lenient_token(request: Request) -> str:
    """The key as OTLP exporters send it.

    OTEL_EXPORTER_OTLP_HEADERS="Authorization=Bearer <key>" arrives as a normal bearer
    header, but some exporters keep the URL-encoded form ("Bearer%20<key>"); others
    take a dedicated header, so X-LogSphere-Key is accepted too. Authorization wins.
    """
    header = request.headers.get("authorization", "")
    if header:
        if header[:9].lower() == "bearer%20":
            header = "Bearer " + unquote(header[9:])
        scheme, _, token = header.partition(" ")
        token = token.strip()
        if scheme.lower() == "bearer" and token and len(token) <= 4096:
            return token
        raise Unauthorized("Missing or malformed bearer token")
    token = request.headers.get("x-logsphere-key", "").strip()
    if not token or len(token) > 4096:
        raise Unauthorized("Missing or malformed bearer token")
    return token


class AuthThrottled(RateLimited):
    def __init__(self, retry_after: float = 1.0) -> None:
        super().__init__(
            "Too many failed authentication attempts", retry_after=max(1.0, retry_after)
        )


class _Expiring:
    """A bounded set of entries that expire."""

    def __init__(self) -> None:
        self._until: OrderedDict[object, float] = OrderedDict()

    def remaining(self, item: object) -> float:
        left = self._until.get(item, 0.0) - time.monotonic()
        if left <= 0:
            self._until.pop(item, None)
            return 0.0
        return left

    def add(self, item: object, seconds: float) -> None:
        self._until[item] = time.monotonic() + seconds
        self._until.move_to_end(item)
        while len(self._until) > _MAX_REMEMBERED:
            self._until.popitem(last=False)

    def discard(self, item: object) -> None:
        self._until.pop(item, None)


class Authenticator:
    def __init__(self, verifier: KeyVerifier, guard: QuotaGuard, limits: IngestionLimits) -> None:
        self._verifier = verifier
        self._guard = guard
        self._limits = limits
        self._suspects = _Expiring()
        self._refused = _Expiring()
        # Digests of keys that verified successfully. Tokens are never kept.
        self._known: OrderedDict[bytes, None] = OrderedDict()
        self._unverified: Counter[str] = Counter()
        self._suspect_active: Counter[str] = Counter()

    async def authenticate(
        self, request: Request, address: str, *, lenient: bool = False
    ) -> Principal:
        try:
            token = _lenient_token(request) if lenient else bearer_token(request)
        except Unauthorized as exc:
            await self._failed(address, exc)
        digest = hashlib.sha256(token.encode("utf-8")).digest()
        if self._refused.remaining(digest):
            await self._failed(address, Unauthorized("Invalid ingestion key"))
        lane = contextlib.nullcontext() if digest in self._known else self._lane(address)
        try:
            with lane:
                try:
                    async with asyncio.timeout(self._limits.verify_timeout_seconds):
                        principal = await self._verifier.verify(token)
                except TimeoutError:
                    raise Unavailable("Authentication is temporarily unavailable") from None
        except Unauthorized as exc:
            self._known.pop(digest, None)
            self._refused.add(digest, self._limits.rejected_key_cache_seconds)
            await self._failed(address, exc)
        self._refused.discard(digest)
        self._known[digest] = None
        self._known.move_to_end(digest)
        while len(self._known) > _MAX_REMEMBERED:
            self._known.popitem(last=False)
        return principal

    @contextlib.contextmanager
    def _lane(self, address: str) -> Iterator[None]:
        """A place to verify a key that is not known to be good."""
        suspect = bool(self._suspects.remaining(address))
        if self._unverified[address] >= self._limits.max_unverified_per_address or (
            suspect
            and (
                self._suspect_active[address] >= self._limits.suspect_verifications_per_address
                or self._suspect_active.total() >= self._limits.max_suspect_verifications
            )
        ):
            raise AuthThrottled()
        counters = [self._unverified]
        if suspect:
            counters.append(self._suspect_active)
        for counter in counters:
            counter[address] += 1
        try:
            yield
        finally:
            for counter in counters:
                counter[address] -= 1
                if not counter[address]:
                    del counter[address]

    async def _failed(self, address: str, error: Unauthorized) -> None:
        """Count one failure and raise: the error itself, or 429 over the allowance."""
        wait = self._suspects.remaining(address)
        if wait:
            raise AuthThrottled(wait)
        decision = await self._guard.acquire(
            f"authfail:{address}",
            [
                BucketCost(
                    name="auth_failures",
                    cost=1,
                    rate=self._limits.auth_failures_per_second,
                    capacity=self._limits.auth_failure_burst,
                )
            ],
        )
        if not decision.allowed:
            wait = max(1.0, decision.retry_after_seconds)
            self._suspects.add(address, wait)
            raise AuthThrottled(wait)
        raise error
