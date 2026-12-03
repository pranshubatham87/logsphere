"""Usage tables, on the control plane's declarative Base.

What is counted
---------------
``events``  number of events in a batch that was accepted by ingestion and stored.
``bytes``   the sum, over those events, of the UTF-8 length of the event's JSON object
            serialized compactly (``json.dumps(data, ensure_ascii=False,
            separators=(",", ":"))``). That is the very measure ingestion applies to
            its per-event size limit. It excludes the event id, the envelope, the
            HTTP request overhead and anything the platform adds (batch id, timestamps),
            and it is measured before redaction and mapping, i.e. on what the customer sent.

A batch is counted by its (project_id, batch_id), not by unique event ids: a client that
sends the same events again under a new batch is billed for sending them again.
Batches that were dropped because the project no longer accepts data are not counted.
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID

from sqlalchemy import BigInteger, CheckConstraint, ForeignKey, Index, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from logsphere.control_plane.tables import Base, UTCDateTime

MAX_BATCH_ID_LENGTH = 128


class UsageHourly(Base):
    """Counters per project and UTC hour (hour_start is aligned to the hour)."""

    __tablename__ = "usage_hourly"
    __table_args__ = (CheckConstraint("events >= 0 AND bytes >= 0", name="non_negative"),)

    project_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True
    )
    hour_start: Mapped[datetime] = mapped_column(UTCDateTime, primary_key=True)
    events: Mapped[int] = mapped_column(BigInteger, default=0)
    bytes: Mapped[int] = mapped_column(BigInteger, default=0)


class UsageBatch(Base):
    """Which batches were already counted. Rows older than the retention are removed."""

    __tablename__ = "usage_batches"
    __table_args__ = (Index("ix_usage_batches_recorded_at", "recorded_at"),)

    project_id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("projects.id", ondelete="CASCADE"), primary_key=True
    )
    batch_id: Mapped[str] = mapped_column(String(MAX_BATCH_ID_LENGTH), primary_key=True)
    recorded_at: Mapped[datetime] = mapped_column(UTCDateTime)
