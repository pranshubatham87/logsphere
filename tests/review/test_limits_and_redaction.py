"""Limits that disagree between components, and secrets that reach storage."""

import uuid
from datetime import UTC, datetime

import pytest
from pydantic import ValidationError

from logsphere.broker.limits import broker_message_limit
from logsphere.common.config import Settings
from logsphere.contracts.models import EnvelopeEvent, EventEnvelope, FieldMapping
from logsphere.control_plane.configuration import MappingRequest
from logsphere.ingestion.validation import check_events
from logsphere.processing.normalize import normalize_event
from logsphere.processing.worker import MAX_MESSAGE_BYTES


def settings(**overrides):
    return Settings(_env_file=None, env="test", secret_key="x" * 32, **overrides)


def accept_and_normalize(data, mapping=None, **overrides):
    """What ingestion accepts, as processing stores it."""
    config = settings(**overrides)
    check_events(
        [data], max_bytes=config.max_event_bytes, max_depth=config.max_json_depth,
        max_key_length=256, max_fields=1000,
    )
    now = datetime.now(UTC)
    event = EnvelopeEvent(event_id="e", data=data)
    envelope = EventEnvelope(
        batch_id="b", request_id="r", tenant_id=uuid.uuid4(), project_id=uuid.uuid4(),
        environment="prod", received_at=now, retention_days=3, events=(event,),
    )
    return normalize_event(envelope, event, mapping, ingested_at=now)


def test_ingestion_never_publishes_what_the_worker_dead_letters_by_size():
    try:
        config = settings(max_request_bytes=20 * 1024 * 1024)
    except ValidationError:
        return  # rejecting the configuration is a valid fix
    assert broker_message_limit(config) <= MAX_MESSAGE_BYTES


def test_a_message_accepted_under_a_raised_event_limit_is_not_replaced():
    try:
        stored = accept_and_normalize({"message": "word " * 40_000}, max_event_bytes=262_144)
    except ValidationError:
        return
    assert stored.message.startswith("word "), f"stored message is {stored.message[:40]!r}"


def test_a_large_array_does_not_erase_level_and_message_of_an_accepted_event():
    stored = accept_and_normalize({"items": [0] * 6000, "level": "ERROR", "message": "boom"})
    assert (stored.level.value, stored.message) == ("ERROR", "boom")


@pytest.mark.parametrize("key", ["auth_token", "session_token", "x-auth-token", "api_token"])
def test_token_named_fields_are_not_stored_in_clear(key):
    stored = accept_and_normalize({"message": "m", key: "s3cr3t-value-123"})
    assert "s3cr3t-value-123" not in stored.raw_event + str(stored.attributes)


def test_a_dotted_redact_field_accepted_by_the_control_plane_redacts():
    try:
        request = MappingRequest(redact_fields=("user.email",))
    except ValidationError:
        return  # rejecting it at configuration time is a valid fix
    mapping = FieldMapping(version=1, redact_fields=request.redact_fields)
    stored = accept_and_normalize({"message": "m", "user": {"email": "a@example.com"}}, mapping)
    assert "a@example.com" not in stored.raw_event + str(stored.attributes)
