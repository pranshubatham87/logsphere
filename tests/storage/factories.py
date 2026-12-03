from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

from logsphere.contracts.models import ProcessedEvent, Severity
from logsphere.contracts.query import Filter, LogQuery

# Close to the real clock so that a real ClickHouse TTL does not remove test rows.
NOW = datetime.now(timezone.utc).replace(microsecond=0)


def make_event(tenant_id: UUID, project_id: UUID, event_id: str | None = None, **changes) -> ProcessedEvent:
    at = changes.pop("timestamp", NOW - timedelta(minutes=5))
    values = {
        "tenant_id": tenant_id,
        "project_id": project_id,
        "event_id": event_id or uuid4().hex,
        "batch_id": "batch-1",
        "environment": "production",
        "timestamp": at,
        "received_at": NOW,
        "ingested_at": NOW,
        "expires_at": NOW + timedelta(days=7),
        "level": Severity.INFO,
        "level_original": "info",
        "service": "payments",
        "message": "hello",
        "attributes": {},
        "raw_event": "{}",
    }
    values.update(changes)
    return ProcessedEvent(**values)


def make_query(tenant_id: UUID, project_id: UUID, *filters: tuple, **changes) -> LogQuery:
    values = {
        "tenant_id": tenant_id,
        "project_id": project_id,
        "start": NOW - timedelta(days=1),
        "end": NOW + timedelta(days=1),
        "filters": tuple(
            Filter(field=item[0], operator=item[1], value=item[2] if len(item) > 2 else None)
            for item in filters
        ),
        "limit": 1000,
    }
    values.update(changes)
    return LogQuery(**values)
