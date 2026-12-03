import asyncio
import io
import json
import logging
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import httpx
import pytest
import structlog
from fastapi import FastAPI, Request
from pydantic import ValidationError

from logsphere.common.config import Settings
from logsphere.common.http import bearer_token, install_common
from logsphere.common.logging import configure_logging
from logsphere.common.redaction import REDACTED, build_key_set, redact
from logsphere.contracts.errors import RateLimited
from logsphere.contracts.query import Filter, LogQuery

CANARY = "canary-s3cret-value"
SECRET = "x" * 32


def test_redaction_covers_nested_case_variants_and_text():
    source = {
        "Password": CANARY,
        "nested": [{"Access-Token": CANARY, "user_password": CANARY}],
        "url": f"https://h/p?token={CANARY}&a=1",
        "dsn": f"postgres://user:{CANARY}@db/x",
        "header": f"Bearer {CANARY}",
        "error": f"login failed password={CANARY}",
    }
    out = redact(source)
    assert CANARY not in json.dumps(out)
    assert out["Password"] == REDACTED
    assert source["Password"] == CANARY  # input untouched


def test_redaction_keeps_ordinary_fields_and_honours_extra_keys():
    out = redact({"order_id": "ORD-1", "token_count": 5, "email": "a@b.c"}, build_key_set(["E-mail"]))
    assert out == {"order_id": "ORD-1", "token_count": 5, "email": REDACTED}


def test_redaction_bounds_depth():
    value: dict = {}
    node = value
    for _ in range(200):
        node["a"] = {}
        node = node["a"]
    json.dumps(redact(value))


@pytest.fixture
def log_stream():
    root = logging.getLogger()
    saved_handlers, saved_level = root.handlers[:], root.level
    stream = io.StringIO()
    configure_logging("unit-service", stream=stream)
    yield stream
    root.handlers, root.level = saved_handlers, saved_level
    structlog.reset_defaults()


def test_every_log_line_is_json_with_service_and_redacted_exception(log_stream):
    structlog.get_logger().info("hello", api_key=CANARY)
    try:
        raise RuntimeError(f"boom password={CANARY}")
    except RuntimeError:
        structlog.get_logger().exception("failed")
    logging.getLogger("third.party").warning("token=%s", CANARY)
    lines = [json.loads(line) for line in log_stream.getvalue().splitlines()]
    assert len(lines) == 3
    assert all(line["service"] == "unit-service" for line in lines)
    assert "RuntimeError" in lines[1]["exception"]
    assert CANARY not in log_stream.getvalue()


def make_app(max_body=100) -> FastAPI:
    app = FastAPI()
    install_common(app, service="t", max_body_bytes=max_body)

    @app.post("/echo")
    async def echo(request: Request):
        await asyncio.sleep(0.01)
        return {
            "request_id": request.state.request_id,
            "header": request.headers.get("x-request-id"),
            "traceparent": request.headers.get("traceparent"),
            "context": structlog.contextvars.get_contextvars().get("request_id"),
            "size": len(await request.body()),
        }

    @app.get("/limited")
    async def limited():
        raise RateLimited("slow down", retry_after=2.2)

    @app.get("/crash")
    async def crash():
        raise RuntimeError(CANARY)

    @app.get("/auth")
    async def auth(request: Request):
        return {"token": bearer_token(request)}

    return app


def client_for(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test")


async def test_client_cannot_choose_request_id_or_trace():
    async with client_for(make_app()) as client:
        r = await client.post("/echo", headers={"X-Request-ID": "evil", "traceparent": "00-a-b-01"})
    data = r.json()
    assert data["request_id"] != "evil"
    assert data["header"] == data["request_id"] == data["context"] == r.headers["x-request-id"]
    assert data["traceparent"] is None


async def test_context_does_not_leak_between_concurrent_requests():
    async with client_for(make_app()) as client:
        responses = await asyncio.gather(*(client.post("/echo") for _ in range(50)))
    assert all(r.json()["context"] == r.headers["x-request-id"] for r in responses)
    assert len({r.headers["x-request-id"] for r in responses}) == 50


async def test_body_limit_applies_with_and_without_content_length():
    async def chunks():
        for _ in range(5):
            yield b"x" * 40

    async with client_for(make_app()) as client:
        ok = await client.post("/echo", content=b"x" * 100)
        declared = await client.post("/echo", content=b"x" * 101)
        chunked = await client.post("/echo", content=chunks())
    assert ok.json()["size"] == 100
    assert declared.status_code == chunked.status_code == 413
    assert chunked.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"


async def test_error_shapes_hide_internals():
    async with client_for(make_app()) as client:
        limited = await client.get("/limited")
        crash = await client.get("/crash")
        auth = await client.get("/auth", headers={"Authorization": "Basic abc"})
        metrics = await client.get("/metrics")
    assert limited.status_code == 429 and limited.headers["retry-after"] == "3"
    assert limited.json()["error"]["retryable"] is True
    assert crash.status_code == 500 and CANARY not in crash.text
    assert crash.headers["x-request-id"] == crash.json()["request_id"]
    assert auth.status_code == 401
    assert 'route="/limited"' in metrics.text


def test_settings_fail_safe():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, env="development", secret_key="short")
    with pytest.raises(ValidationError):
        Settings(_env_file=None, env="production", secret_key=SECRET)  # in-memory limiter
    with pytest.raises(ValidationError):
        Settings(_env_file=None, env="test", secret_key=SECRET, broker_backend="kafka")
    assert SECRET not in repr(Settings(_env_file=None, env="test", secret_key=SECRET))


@pytest.mark.parametrize(
    "bad",
    [
        {"field": "tenant_id", "operator": "equals", "value": "x"},
        {"field": "attributes.a') OR 1=1 --", "operator": "equals", "value": "x"},
        {"field": "level", "operator": "gt", "value": "ERROR"},
        {"field": "attributes.n", "operator": "gt", "value": "5"},
        {"field": "service", "operator": "in", "value": []},
        {"field": "service", "operator": "exists", "value": "x"},
        {"field": "service", "operator": "matches", "value": "x"},
    ],
)
def test_filter_rejects_unsafe_input(bad):
    with pytest.raises(ValidationError):
        Filter.model_validate(bad)


def test_filter_keeps_value_types():
    assert Filter(field="attributes.n", operator="equals", value=1).value == 1
    assert Filter(field="attributes.n", operator="equals", value="1").value == "1"
    assert Filter(field="attributes.n", operator="equals", value=True).value is True


def test_log_query_requires_aware_ordered_range():
    now = datetime.now(timezone.utc)
    ids = {"tenant_id": uuid4(), "project_id": uuid4()}
    with pytest.raises(ValidationError):
        LogQuery(**ids, start=now, end=now)
    with pytest.raises(ValidationError):
        LogQuery(**ids, start=datetime(2026, 1, 1), end=datetime(2026, 1, 2))
    assert LogQuery(**ids, start=now - timedelta(1), end=now).limit == 100
