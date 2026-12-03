"""Round 2 review of OTLP ingestion and usage metering. Tests marked FAILS currently fail."""

from __future__ import annotations

import json
import uuid

import httpx
import pytest

from logsphere.common.config import Settings
from logsphere.contracts.errors import Unauthorized
from logsphere.contracts.models import Principal, Scope
from logsphere.contracts.ports import PublishAck
from logsphere.ingestion.main import IngestionLimits, create_app
from logsphere.ratelimit.memory import MemoryRateLimiter

GOOD = "ls_ingest_good"
NATIVE = "/v1/ingest/logs"
OTLP = "/v1/ingest/otlp/v1/logs"


class Verifier:
    principal = Principal(
        key_id=uuid.uuid4(), tenant_id=uuid.uuid4(), project_id=uuid.uuid4(),
        scopes=frozenset({Scope.INGEST}),
    )

    async def verify(self, token):
        if token != GOOD:
            raise Unauthorized("Invalid ingestion key")
        return self.principal


class Broker:
    def __init__(self):
        self.messages: list[bytes] = []

    async def publish(self, key, value):
        self.messages.append(value)
        return PublishAck(partition=0, offset=len(self.messages))

    async def ping(self):
        pass


def make(**limits):
    broker = Broker()
    app = create_app(
        Settings(_env_file=None, env="test", secret_key="x" * 32),
        key_verifier=Verifier(), broker=broker, rate_limiter=MemoryRateLimiter(),
        limits=IngestionLimits(**limits),
    )
    client = httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, client=("10.0.0.1", 1)), base_url="http://t"
    )
    return client, broker


AUTH = {"Authorization": f"Bearer {GOOD}"}


async def test_fails_otlp_resource_attributes_amplify_stored_bytes_far_beyond_the_charged_bytes():
    """The byte quota is charged on the request body, but every record carries a full copy of the
    resource attributes. One 30 KB resource and 400 empty records (about 45 KB on the wire) become
    about 12 MB of events: a quota bypass of two orders of magnitude, and the native route has
    no such multiplier."""
    resource = {"attributes": [{"key": "blob", "value": {"stringValue": "x" * 30_000}}]}
    records = [{"timeUnixNano": str(1_700_000_000_000_000_000 + i), "body": {"stringValue": "a"}}
               for i in range(400)]
    body = json.dumps({"resourceLogs": [{"resource": resource, "scopeLogs": [{"logRecords": records}]}]}).encode()
    client, broker = make()
    async with client:
        answer = await client.post(OTLP, content=body, headers={**AUTH, "Content-Type": "application/json"})
    assert answer.status_code == 200, answer.text
    stored = sum(len(m) for m in broker.messages)
    assert stored <= 20 * len(body), f"{len(body)} bytes charged, {stored} bytes published"


async def test_fails_reusing_an_idempotency_key_for_different_data_is_counted_as_a_new_batch():
    """batch_id derives from the key alone, event ids also from the content. Two different bodies
    under one key therefore store both sets of events but share one batch id, and the usage
    recorder (idempotent per project and batch id) counts only the first: free storage."""
    client, broker = make()
    headers = {**AUTH, "Idempotency-Key": "same-key"}
    async with client:
        first = await client.post(NATIVE, headers=headers, json={
            "environment": "prod", "events": [{"message": "one"}]})
        second = await client.post(NATIVE, headers=headers, json={
            "environment": "prod", "events": [{"message": "two"}, {"message": "three"}] + [
                {"message": "x" * 5000}]})
        same = await client.post(NATIVE, headers=headers, json={
            "environment": "prod", "events": [{"message": "one"}]})
    assert first.status_code == second.status_code == same.status_code == 202
    assert same.json()["batch_id"] == first.json()["batch_id"]  # a true retry is still deduplicated
    assert second.json()["batch_id"] != first.json()["batch_id"]  # different data is a different batch


def _empty_records_protobuf(count: int) -> bytes:
    """ExportLogsServiceRequest with one ScopeLogs holding `count` empty LogRecords (2 bytes each)."""
    from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest

    request = ExportLogsServiceRequest()
    scope = request.resource_logs.add().scope_logs.add()
    for _ in range(count):
        scope.log_records.add()
    return request.SerializeToString()


def _peak_memory_bytes() -> int:
    """Peak resident memory of this process, without third party packages."""
    import sys

    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD)] + [
                (name, ctypes.c_size_t)
                for name in ("PeakWorkingSetSize", "WorkingSetSize", "QuotaPeakPagedPoolUsage",
                             "QuotaPagedPoolUsage", "QuotaPeakNonPagedPoolUsage",
                             "QuotaNonPagedPoolUsage", "PagefileUsage", "PeakPagefileUsage")
            ]

        counters = Counters()
        counters.cb = ctypes.sizeof(Counters)
        handle = ctypes.windll.kernel32.GetCurrentProcess()
        ctypes.windll.psapi.GetProcessMemoryInfo.argtypes = [
            wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        ctypes.windll.psapi.GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb)
        return counters.PeakWorkingSetSize
    import resource

    return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024


_CHILD = """
import sys
sys.path.insert(0, ".")
from tests.review2.test_ingestion_usage_review import _peak_memory_bytes
from logsphere.contracts.errors import PayloadTooLarge
from logsphere.ingestion import otlp
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
body = open(sys.argv[1], "rb").read()
before = _peak_memory_bytes()
try:
    otlp.decode(body, otlp.PROTOBUF, environment=None, max_event_bytes=65536, max_depth=32,
                max_key_length=256, max_fields=1000, max_records=10000)
except PayloadTooLarge:
    pass
print(_peak_memory_bytes() - before)
"""


def test_fails_protobuf_record_cap_is_enforced_after_the_whole_message_is_materialised(tmp_path):
    """decode() parses the complete body into protobuf objects and only then counts records. A
    1 MB gzip bomb inflates (ratio limit 100) to 8 MB, i.e. about 4 million LogRecords. A fresh
    process decodes 1.2 MB (600k empty records) and its peak memory growth must stay small."""
    import subprocess
    import sys

    body = _empty_records_protobuf(600_000)
    path = tmp_path / "body.bin"
    path.write_bytes(body)
    del body
    done = subprocess.run(
        [sys.executable, "-c", _CHILD, str(path)], capture_output=True, text=True, timeout=120
    )
    assert done.returncode == 0, done.stderr[-500:]
    grown = int(done.stdout.strip().splitlines()[-1])
    assert grown < 20 * path.stat().st_size, f"{path.stat().st_size} byte body grew peak memory by {grown} bytes"
