"""Parse event timestamps. The result depends only on the arguments."""

from __future__ import annotations

import math
import re
from datetime import datetime, timedelta, timezone
from typing import Any

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)
EARLIEST = datetime(2000, 1, 1, tzinfo=timezone.utc)
MAX_FUTURE = timedelta(hours=24)
# Epoch numbers at least this large are milliseconds (as seconds: after year 5000).
_MILLISECONDS_FROM = 100_000_000_000
_EPOCH_TEXT = re.compile(r"[0-9]{9,17}(\.[0-9]{1,9})?")
_MAX_TEXT = 64


def _from_number(value: int | float) -> datetime | None:
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if not 0 < value < 10**17:
        return None
    if value >= _MILLISECONDS_FROM:
        return _EPOCH + timedelta(milliseconds=value)
    return _EPOCH + timedelta(seconds=value)


def parse_timestamp(value: Any, received_at: datetime) -> datetime | None:
    """ISO 8601 (naive means UTC) or epoch seconds or milliseconds.

    None for anything unreadable, before 2000, or more than a day after
    received_at (which must be timezone aware).
    """
    try:
        if isinstance(value, bool):
            return None
        if isinstance(value, (int, float)):
            parsed = _from_number(value)
        elif isinstance(value, str):
            text = value.strip()
            if not text or len(text) > _MAX_TEXT:
                return None
            if _EPOCH_TEXT.fullmatch(text):
                parsed = _from_number(float(text) if "." in text else int(text))
            else:
                parsed = datetime.fromisoformat(text)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                parsed = parsed.astimezone(timezone.utc)
        else:
            return None
        if parsed is None or parsed < EARLIEST or parsed - received_at > MAX_FUTURE:
            return None
        return parsed
    except (ValueError, OverflowError):
        return None
