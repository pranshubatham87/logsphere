from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

ENVELOPE_SCHEMA_VERSION = 1

# Client supplied event ids and environment names must match these.
EVENT_ID_PATTERN = r"^[A-Za-z0-9._:-]{1,128}$"
ENVIRONMENT_PATTERN = r"^[A-Za-z0-9._-]{1,64}$"


class Frozen(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Severity(StrEnum):
    TRACE = "TRACE"
    DEBUG = "DEBUG"
    INFO = "INFO"
    WARN = "WARN"
    ERROR = "ERROR"
    FATAL = "FATAL"
    UNKNOWN = "UNKNOWN"


class Scope(StrEnum):
    INGEST = "logs:ingest"


class Role(StrEnum):
    OWNER = "owner"
    ADMIN = "admin"
    MEMBER = "member"
    VIEWER = "viewer"


class ProjectStatus(StrEnum):
    ACTIVE = "active"
    PENDING_DELETION = "pending_deletion"
    DELETED = "deleted"


class Quota(Frozen):
    """Per tenant ingestion limits. Rates are per second."""

    requests_per_second: float = 50.0
    events_per_second: float = 1_000.0
    bytes_per_second: float = 1_000_000.0
    # A bucket holds rate * burst_seconds tokens.
    burst_seconds: float = 10.0


class Principal(Frozen):
    """Who an ingestion key is. Built by the server, never from client input."""

    key_id: UUID
    tenant_id: UUID
    project_id: UUID
    scopes: frozenset[str]
    quota: Quota = Quota()
    retention_days: int = 7
    mapping_version: int | None = None
    # Empty means any environment name is accepted.
    environments: frozenset[str] = frozenset()


class AccessContext(Frozen):
    """An authorized dashboard or management user for exactly one project."""

    user_id: UUID
    tenant_id: UUID
    project_id: UUID
    role: Role
    retention_days: int = 7
    max_query_range_hours: int = 24 * 31
    max_concurrent_queries: int = 5


class ProjectState(Frozen):
    tenant_id: UUID
    project_id: UUID
    status: ProjectStatus
    retention_days: int


class FieldMapping(Frozen):
    """Maps canonical field names to dotted paths in the customer's JSON."""

    version: int
    fields: dict[str, str] = Field(default_factory=dict)
    defaults: dict[str, str] = Field(default_factory=dict)
    # Extra key names to redact, on top of the platform defaults.
    redact_fields: tuple[str, ...] = ()
    keep_raw: bool = True


class EnvelopeEvent(Frozen):
    event_id: str = Field(pattern=EVENT_ID_PATTERN)
    data: dict[str, Any]


class EventEnvelope(Frozen):
    """The broker message. Tenant and project come only from the Principal."""

    schema_version: int = ENVELOPE_SCHEMA_VERSION
    batch_id: str
    request_id: str
    tenant_id: UUID
    project_id: UUID
    environment: str = Field(pattern=ENVIRONMENT_PATTERN)
    received_at: datetime
    mapping_version: int | None = None
    retention_days: int
    events: tuple[EnvelopeEvent, ...]


class ProcessedEvent(Frozen):
    """The canonical stored record.

    (tenant_id, project_id, event_id) identifies an event. Reprocessing the same
    envelope must produce the same record except for ingested_at.
    """

    tenant_id: UUID
    project_id: UUID
    event_id: str
    batch_id: str
    environment: str
    timestamp: datetime
    received_at: datetime
    ingested_at: datetime
    expires_at: datetime
    level: Severity
    level_original: str = ""
    service: str = ""
    message: str = ""
    trace_id: str = ""
    span_id: str = ""
    request_id: str = ""
    attributes: dict[str, Any] = Field(default_factory=dict)
    raw_event: str = ""
