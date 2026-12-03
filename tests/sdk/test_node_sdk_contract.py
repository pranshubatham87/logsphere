"""The Node.js SDK's output must satisfy the server's own validation, byte for byte."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from logsphere.ingestion.validation import check_events, check_structure, parse_body

NODE = shutil.which("node")
FIXTURE = Path(__file__).resolve().parents[2] / "sdks" / "nodejs" / "test" / "emit_fixture.js"

pytestmark = pytest.mark.skipif(NODE is None, reason="node is not installed")


def test_hostile_events_become_batches_the_server_accepts():
    done = subprocess.run([NODE, str(FIXTURE)], capture_output=True, timeout=60, check=True)
    requests = json.loads(done.stdout)
    assert requests
    seen = 0
    for request in requests:
        payload = parse_body(request["raw"].encode("utf-8"), max_event_depth=16)
        assert len(request["raw"].encode("utf-8")) <= 1_048_576
        environment, project, events = check_structure(payload, max_events=500)
        assert environment == "production"
        check_events(events, max_bytes=65_536, max_depth=16, max_key_length=256, max_fields=1_000)
        ids = [e["event_id"] for e in events]
        assert len(set(ids)) == len(ids)
        seen += len(events)
    assert seen == 8  # nothing dropped: every hostile event was repaired, not refused
