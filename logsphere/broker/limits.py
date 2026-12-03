"""Limits shared by the brokers and the ingestion API."""

from __future__ import annotations

from logsphere.common.config import Settings
from logsphere.contracts.errors import RateLimited

# Room for the platform fields the envelope adds around the customer's events.
_PER_EVENT_OVERHEAD = 256
_ENVELOPE_OVERHEAD = 65_536


class TenantBacklogFull(RateLimited):
    """One tenant holds its whole share of the backlog; others can still publish."""

    def __init__(self) -> None:
        super().__init__(
            "Too many of your batches are waiting to be processed",
            retry_after=5,
            details={"limit": "tenant_backlog"},
        )


def tenant_of(key: str) -> str:
    """Message keys are "<tenant_id>:<project_id>"."""
    return key.partition(":")[0]


def tenant_backlog_limit(max_backlog: int, share: float) -> int:
    if not 0 < share <= 1:
        raise ValueError("max_tenant_share must be above 0 and at most 1")
    return max(1, int(max_backlog * share))


def broker_message_limit(settings: Settings) -> int:
    """Largest broker message value, in bytes, that ingestion may publish.

    A request that fits max_request_bytes normally serializes to less than this.
    Unusual input (for example many numbers in short exponent notation) can grow
    when re-serialized; ingestion rejects that with 413 instead of publishing it.
    """
    return (
        settings.max_request_bytes
        + settings.max_events_per_batch * _PER_EVENT_OVERHEAD
        + _ENVELOPE_OVERHEAD
    )
