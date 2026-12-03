"""Alerting tables, declared on the shared control plane Base.

Design notes
------------
* Every row carries tenant_id and project_id taken from the AccessContext that created the
  rule. The evaluator never trusts anything else when it queries the log store.
* Rules are soft deleted (deleted_at) so alert_history stays complete for audits.
* alert_state has one row per rule; it also is the lease/claim row that keeps two evaluator
  instances from evaluating (and firing) the same rule at once.
* notification_outbox is written in the same transaction as the state change that causes it.
  idempotency_key is UNIQUE, so even a replayed transition can never enqueue twice.
* Destination secrets are only ever stored encrypted (secret_enc), never in config_json.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from logsphere.control_plane.tables import Base, UTCDateTime

STATES = ("NORMAL", "PENDING", "FIRING", "RESOLVED")
OUTBOX_STATUSES = ("pending", "delivered", "dead")

# SQLite only autoincrements a column declared exactly INTEGER PRIMARY KEY.
_SEQ = BigInteger().with_variant(Integer(), "sqlite")


class AlertRule(Base):
    __tablename__ = "alert_rules"
    __table_args__ = (
        CheckConstraint("kind IN ('threshold', 'no_logs')", name="kind"),
        CheckConstraint("severity IN ('warning', 'critical')", name="severity"),
        Index("ix_alert_rules_project_id_deleted_at", "project_id", "deleted_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(Uuid)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(100))
    kind: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    window_seconds: Mapped[int] = mapped_column(Integer)
    # Filter as JSON (logsphere.contracts.query.Filter); for no_logs it is the service filter.
    condition_json: Mapped[dict[str, Any]] = mapped_column(JSON)
    threshold_operator: Mapped[str] = mapped_column(String(24), default="greater_than")
    threshold_value: Mapped[float] = mapped_column(Float, default=0.0)
    severity: Mapped[str] = mapped_column(String(16))
    cooldown_seconds: Mapped[int] = mapped_column(Integer)
    for_seconds: Mapped[int] = mapped_column(Integer, default=0)
    destination_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    # Bumped by every change so a stale evaluation can be recognized.
    version: Mapped[int] = mapped_column(Integer, default=1)
    # When the current definition started to be evaluated (creation, enable, material change).
    # no_logs rules do not fire before a full window of history exists after this moment.
    armed_at: Mapped[datetime] = mapped_column(UTCDateTime)
    created_by: Mapped[UUID | None] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime)
    deleted_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class AlertState(Base):
    __tablename__ = "alert_state"
    __table_args__ = (
        CheckConstraint("state IN ('NORMAL', 'PENDING', 'FIRING', 'RESOLVED')", name="state"),
        Index("ix_alert_state_next_eval_at", "next_eval_at"),
    )

    rule_id: Mapped[UUID] = mapped_column(
        ForeignKey("alert_rules.id", ondelete="CASCADE"), primary_key=True
    )
    state: Mapped[str] = mapped_column(String(16), default="NORMAL")
    since: Mapped[datetime] = mapped_column(UTCDateTime)
    pending_since: Mapped[datetime | None] = mapped_column(UTCDateTime)
    incident_id: Mapped[str | None] = mapped_column(String(36))
    incident_notified: Mapped[bool] = mapped_column(Boolean, default=False)
    last_fire_notified_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_value: Mapped[float | None] = mapped_column(Float)
    last_evaluated_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    # A short category such as "store_unavailable", never a message from a dependency.
    last_error: Mapped[str | None] = mapped_column(String(64))
    error_count: Mapped[int] = mapped_column(Integer, default=0)
    next_eval_at: Mapped[datetime] = mapped_column(UTCDateTime)
    # The claim. lease_token is the fencing token: only its holder may write evaluation results.
    lease_token: Mapped[str | None] = mapped_column(String(36))
    lease_owner: Mapped[str | None] = mapped_column(String(64))
    lease_expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime)


class AlertHistory(Base):
    __tablename__ = "alert_history"
    __table_args__ = (Index("ix_alert_history_rule_id_seq", "rule_id", "seq"),)

    seq: Mapped[int] = mapped_column(_SEQ, primary_key=True, autoincrement=True)
    rule_id: Mapped[UUID] = mapped_column(ForeignKey("alert_rules.id", ondelete="CASCADE"))
    tenant_id: Mapped[UUID] = mapped_column(Uuid)
    project_id: Mapped[UUID] = mapped_column(Uuid)
    at: Mapped[datetime] = mapped_column(UTCDateTime)
    # transition | created | updated | deleted | notification
    kind: Mapped[str] = mapped_column(String(16))
    from_state: Mapped[str | None] = mapped_column(String(16))
    to_state: Mapped[str | None] = mapped_column(String(16))
    value: Mapped[float | None] = mapped_column(Float)
    incident_id: Mapped[str | None] = mapped_column(String(36))
    actor_user_id: Mapped[UUID | None] = mapped_column(Uuid)  # null: the system
    detail: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)


class AlertDestination(Base):
    __tablename__ = "alert_destinations"
    __table_args__ = (Index("ix_alert_destinations_project_id", "project_id"),)

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    tenant_id: Mapped[UUID] = mapped_column(Uuid)
    project_id: Mapped[UUID] = mapped_column(ForeignKey("projects.id", ondelete="CASCADE"))
    type: Mapped[str] = mapped_column(String(16))
    name: Mapped[str] = mapped_column(String(100))
    # Non-secret settings only: {"to": [...]} or {"url": ...}.
    config_json: Mapped[dict[str, Any]] = mapped_column(JSON)
    # Fernet token (see logsphere.alerting.secrets). Write-only through the API.
    secret_enc: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[UUID | None] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)


class NotificationOutbox(Base):
    __tablename__ = "notification_outbox"
    __table_args__ = (
        CheckConstraint("status IN ('pending', 'delivered', 'dead')", name="status"),
        Index("ix_notification_outbox_status_next_attempt_at", "status", "next_attempt_at"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    # Unique: one row per (rule, incident, transition, destination), however often it is replayed.
    idempotency_key: Mapped[str] = mapped_column(String(200), unique=True)
    tenant_id: Mapped[UUID] = mapped_column(Uuid)
    project_id: Mapped[UUID] = mapped_column(Uuid)
    alert_id: Mapped[UUID] = mapped_column(Uuid)
    destination_id: Mapped[UUID] = mapped_column(Uuid)
    destination_type: Mapped[str] = mapped_column(String(16))
    transition: Mapped[str] = mapped_column(String(16))  # FIRING | RESOLVED
    subject: Mapped[str] = mapped_column(String(300))
    body: Mapped[str] = mapped_column(Text)
    payload_json: Mapped[dict[str, Any]] = mapped_column(JSON)
    status: Mapped[str] = mapped_column(String(16), default="pending")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime] = mapped_column(UTCDateTime)
    lease_token: Mapped[str | None] = mapped_column(String(36))
    lease_expires_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    last_error: Mapped[str | None] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
    # Set when a dead row is put back into the queue; its delivery age counts from here.
    redriven_at: Mapped[datetime | None] = mapped_column(UTCDateTime)
