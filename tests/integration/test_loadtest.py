"""The load test script's arithmetic and behaviour against a stub server with known behaviour."""

import importlib.util
import json
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

SCRIPT = Path(__file__).parents[2] / "deploy" / "loadtest" / "loadtest.py"
spec = importlib.util.spec_from_file_location("loadtest", SCRIPT)
loadtest = importlib.util.module_from_spec(spec)
sys.modules["loadtest"] = loadtest
spec.loader.exec_module(loadtest)


def test_percentile_is_nearest_rank():
    values = list(range(1, 101))
    assert loadtest.percentile(values, 50) == 50
    assert loadtest.percentile(values, 99) == 99
    assert loadtest.percentile(values, 100) == 100
    assert loadtest.percentile([5.0], 99) == 5.0
    assert loadtest.percentile([], 50) != loadtest.percentile([], 50)  # NaN


@pytest.fixture
def stub():
    state = {"delay": 0.02, "reject_every": 0, "count": 0, "keys": set(), "events": 0}
    lock = threading.Lock()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            with lock:
                state["count"] += 1
                n = state["count"]
                state["keys"].add(self.headers.get("Authorization"))
            time.sleep(state["delay"])
            if state["reject_every"] and n % state["reject_every"] == 0:
                self.send_response(429)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            payload = json.dumps({"accepted": True, "accepted_count": len(body["events"])}).encode()
            with lock:
                state["events"] += len(body["events"])
            self.send_response(202)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    state["url"] = f"http://127.0.0.1:{server.server_address[1]}"
    yield state
    server.shutdown()


def run(stub, *extra):
    args = loadtest.parse(["--url", stub["url"], "--key", "k-secret", "--duration", "1.5",
                           "--warmup", "1", *extra])
    return args, loadtest.asyncio.run(loadtest.run(args))


def test_closed_loop_counts_accepted_events_and_latency(stub):
    args, result = run(stub, "--concurrency", "4", "--batch-size", "10")
    summary = result.summary()
    assert summary["success_ratio"] == 1.0
    assert summary["events_accepted"] == summary["requests_accepted_202"] * 10
    latency = summary["latency_ms_of_accepted_requests"]
    assert 18 <= latency["p50"] < 80
    # Little's law for a closed loop: throughput x mean latency = number of senders.
    assert 3.0 < summary["accepted_requests_per_second"] * latency["mean"] / 1000 < 4.6
    assert stub["keys"] == {"Bearer k-secret"}


def test_rejections_are_counted_and_not_treated_as_throughput(stub):
    stub["reject_every"] = 2
    args, result = run(stub, "--concurrency", "2", "--batch-size", "5")
    summary = result.summary()
    assert "429" in summary["statuses"]
    assert 0.3 < summary["success_ratio"] < 0.7
    assert summary["events_accepted"] == summary["requests_accepted_202"] * 5
    assert "WARNING" in loadtest.render(args, summary)


def test_open_loop_measures_from_the_scheduled_time(stub):
    stub["delay"] = 0.2  # slower than the 50 ms arrival interval
    args, result = run(stub, "--rate", "20", "--batch-size", "1")
    summary = result.summary()
    assert 20 <= summary["requests"] <= 32
    # Every request still takes about 200 ms because the stub serves in parallel threads.
    assert 190 <= summary["latency_ms_of_accepted_requests"]["p50"] < 400


def test_unreachable_target_reports_errors_and_exit_code():
    args = loadtest.parse(["--url", "http://127.0.0.1:1", "--key", "k", "--duration", "1", "--warmup", "0",
                           "--concurrency", "1", "--timeout", "1"])
    result = loadtest.asyncio.run(loadtest.run(args))
    assert result.statuses.get("202", 0) == 0
    assert any(key.startswith("error:") for key in result.statuses)
    assert result.summary()["success_ratio"] == 0.0


def test_key_is_required_and_never_printed(monkeypatch, capsys):
    monkeypatch.delenv("LOGSPHERE_LOADTEST_KEY", raising=False)
    args = loadtest.parse(["--duration", "1"])
    with pytest.raises(SystemExit):
        loadtest.asyncio.run(loadtest.run(args))
    args = loadtest.parse(["--key", "super-secret-key"])
    assert "super-secret-key" not in loadtest.render(args, loadtest.Result().summary())
