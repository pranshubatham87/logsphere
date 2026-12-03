"""A real socket and a real interpreter exit, against a short-lived local server."""

import json
import os
import subprocess
import sys
import textwrap
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from logsphere_sdk import LogSphereClient
from tests.sdk.fakes import KEY

SDK_PATH = str(Path(__file__).resolve().parents[2] / "sdks" / "python")


class LocalIngest:
    def __init__(self, status: int = 202) -> None:
        self.events: list[dict] = []
        self.client_ports: list[int] = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                owner.client_ports.append(self.client_address[1])
                if status == 202:
                    owner.events.extend(json.loads(body)["events"])
                self.send_response(status)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"

    def __enter__(self):
        self.thread = threading.Thread(target=self.server.serve_forever, args=(0.05,))
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(5)


def test_one_connection_is_reused(monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://192.0.2.1:9")  # must be ignored for localhost
    with LocalIngest() as ingest:
        with LogSphereClient(KEY, ingest.url, max_batch_events=1) as client:
            for i in range(10):
                client.info(str(i))
            assert client.flush(timeout=10)
    assert len(ingest.events) == 10
    assert len(ingest.client_ports) == 10 and len(set(ingest.client_ports)) == 1


def run_script(source: str, url: str) -> subprocess.CompletedProcess:
    environment = os.environ | {"PYTHONPATH": SDK_PATH, "TEST_URL": url, "TEST_KEY": KEY}
    return subprocess.run(
        [sys.executable, "-c", textwrap.dedent(source)],
        env=environment,
        capture_output=True,
        text=True,
        timeout=40,
    )


@pytest.mark.parametrize(
    "script",
    [
        """
        import os
        from logsphere_sdk import LogSphereClient
        client = LogSphereClient(os.environ["TEST_KEY"], os.environ["TEST_URL"], flush_interval=600)
        for i in range(3):
            client.info(str(i))
        """,
        """
        import logging, os
        from logsphere_sdk import LogSphereHandler
        logging.getLogger().addHandler(LogSphereHandler(
            api_key=os.environ["TEST_KEY"], endpoint=os.environ["TEST_URL"], flush_interval=600))
        logging.getLogger().setLevel(logging.DEBUG)
        for i in range(3):
            logging.getLogger("app").info("%d", i)
        """,
    ],
    ids=["client", "logging-handler"],
)
def test_pending_events_are_sent_at_interpreter_exit(script):
    with LocalIngest() as ingest:
        result = run_script(script, ingest.url)
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    assert [e["message"] for e in ingest.events] == ["0", "1", "2"]


def test_exit_is_bounded_when_the_server_keeps_failing():
    script = """
        import os, time, atexit
        started = []
        atexit.register(lambda: print(time.monotonic() - started[0], flush=True))
        from logsphere_sdk import LogSphereClient
        clients = [LogSphereClient(os.environ["TEST_KEY"], os.environ["TEST_URL"],
                                   shutdown_timeout=1.0) for _ in range(3)]
        for client in clients:
            client.info("lost")
        started.append(time.monotonic())
        """
    with LocalIngest(status=503) as ingest:
        result = run_script(script, ingest.url)
    assert result.returncode == 0, result.stderr
    # exit hooks run last registered first, so this one runs after the SDK's.
    assert float(result.stdout.strip()) < 2.5  # one shared deadline, not 3 x 1 s
    assert KEY not in result.stdout + result.stderr


@pytest.mark.skipif(not hasattr(os, "fork"), reason="needs os.fork (not available on Windows)")
def test_real_fork_sends_from_parent_and_child():
    script = """
        import os
        from logsphere_sdk import LogSphereClient
        client = LogSphereClient(os.environ["TEST_KEY"], os.environ["TEST_URL"], flush_interval=600)
        client.info("parent")
        child = os.fork()
        if child == 0:
            client.info("child")
            os._exit(0 if client.close(10) else 1)
        _, status = os.waitpid(child, 0)
        assert status == 0
        assert client.close(10)
        """
    with LocalIngest() as ingest:
        result = run_script(script, ingest.url)
    assert result.returncode == 0, result.stderr
    assert sorted(e["message"] for e in ingest.events) == ["child", "parent"]
