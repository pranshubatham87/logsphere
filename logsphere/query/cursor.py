"""Opaque, signed pagination cursors.

A cursor holds only the keyset position (timestamp, event_id). Its HMAC also
covers the query it was issued for: tenant, project, requested time range,
filters, search text and sort order. Changing the cursor or using it with a
different query fails verification. The page size is deliberately not bound.

The position is signed, not encrypted: it contains nothing the caller has not
already received.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from datetime import datetime
from uuid import UUID

from logsphere.contracts.errors import BadRequest
from logsphere.contracts.query import Cursor
from logsphere.query.schemas import SearchRequest

_TOKEN_RE = re.compile(r"^([A-Za-z0-9_-]{1,900})\.([A-Za-z0-9_-]{43})$")
_PURPOSE = b"logsphere.query.cursor.v1"


def _encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _decode(text: str) -> bytes:
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if _encode(data) != text:  # only the canonical spelling is accepted
        raise ValueError("non canonical encoding")
    return data


def _canonical(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


def _invalid() -> BadRequest:
    return BadRequest("Cursor is invalid for this query", code="INVALID_CURSOR")


class CursorCodec:
    def __init__(self, secret_key: str) -> None:
        # A separate key per purpose: a cursor MAC is useless anywhere else.
        self._key = hmac.new(secret_key.encode("utf-8"), _PURPOSE, hashlib.sha256).digest()

    def _mac(self, tenant_id: UUID, project_id: UUID, request: SearchRequest, payload: bytes) -> bytes:
        binding = _canonical(
            {
                "tenant": str(tenant_id),
                "project": str(project_id),
                "from": request.time_range.start.isoformat(),
                "to": request.time_range.end.isoformat(),
                "filters": [f.model_dump(mode="json") for f in request.filters],
                "search_text": request.search_text,
                "sort": request.sort.value,
            }
        )
        # The binding is hashed to a fixed length, so the two parts cannot be shifted.
        message = hashlib.sha256(binding).digest() + payload
        return hmac.new(self._key, message, hashlib.sha256).digest()

    def encode(
        self, tenant_id: UUID, project_id: UUID, request: SearchRequest, position: Cursor
    ) -> str:
        payload = _canonical({"t": position.timestamp.isoformat(), "e": position.event_id})
        return f"{_encode(payload)}.{_encode(self._mac(tenant_id, project_id, request, payload))}"

    def decode(self, tenant_id: UUID, project_id: UUID, request: SearchRequest, token: str) -> Cursor:
        match = _TOKEN_RE.fullmatch(token)
        if match is None:
            raise _invalid()
        try:
            payload = _decode(match.group(1))
            mac = _decode(match.group(2))
        except (ValueError, binascii.Error):
            raise _invalid() from None
        if not hmac.compare_digest(mac, self._mac(tenant_id, project_id, request, payload)):
            raise _invalid()
        try:
            data = json.loads(payload)
            timestamp = datetime.fromisoformat(data["t"])
            if timestamp.tzinfo is None:
                raise ValueError("naive timestamp")
            return Cursor(timestamp=timestamp, event_id=data["e"])
        except (ValueError, KeyError, TypeError):
            raise _invalid() from None
