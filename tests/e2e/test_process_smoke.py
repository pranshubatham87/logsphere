"""A: the four real processes, talked to over HTTP and through the SDK."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import time
import uuid

import httpx
import pytest

from logsphere_sdk import LogSphereClient
from tests.e2e.harness import (
    PASSWORD,
    ROOT,
    bearer,
    expect,
    free_port,
    json_lines,
    time_range,
)

SERVICES = ("control-plane", "ingestion", "query", "worker")
STARTUP_SECONDS = 40
SEARCHABLE_SECONDS = 30  # the freshness objective of blueprint section 17
_NEW_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)


class Processes:
    def __init__(self, tmp_path):
        self.dir = tmp_path
        self.secret = "smoke-secret-" + uuid.uuid4().hex + uuid.uuid4().hex
        data = (tmp_path / "data").as_posix()
        # Nothing of the developer's environment, and the working directory is the
        # temporary one, so a .env file of the project cannot be picked up.
        self.env = {k: v for k, v in os.environ.items() if not k.upper().startswith("LOGSPHERE_")}
        self.env.update(
            PYTHONPATH=os.pathsep.join([str(ROOT), str(ROOT / "sdks" / "python")]),
            PYTHONUNBUFFERED="1",
            LOGSPHERE_ENV="development",
            LOGSPHERE_SECRET_KEY=self.secret,
            LOGSPHERE_DATABASE_URL=f"sqlite+aiosqlite:///{data}/metadata.db",
            LOGSPHERE_BROKER_SQLITE_PATH=f"{data}/broker.db",
            LOGSPHERE_STORE_SQLITE_PATH=f"{data}/logs.db",
        )
        # Settings reads .env from the working directory; real variables must win.
        (tmp_path / ".env").write_text(
            "LOGSPHERE_ENV=production\nLOGSPHERE_LOG_LEVEL=INFO\n", encoding="utf-8"
        )
        self.running: dict[str, subprocess.Popen] = {}
        self.ports = {name: free_port() for name in SERVICES}

    def command(self, name):
        command = [sys.executable, "-m", "logsphere", name]
        if name == "worker":
            return [*command, "--metrics-port", str(self.ports[name])]
        return [*command, "--port", str(self.ports[name])]

    def start(self, name):
        with open(self.dir / f"{name}.out", "wb") as out, open(self.dir / f"{name}.err", "wb") as err:
            self.running[name] = subprocess.Popen(
                self.command(name),
                cwd=self.dir,
                env=self.env,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                creationflags=_NEW_GROUP,
            )

    def output(self, name, stream="out"):
        return (self.dir / f"{name}.{stream}").read_text("utf-8", "replace")

    def url(self, name):
        return f"http://127.0.0.1:{self.ports[name]}"

    def wait_ready(self, name):
        path = "/metrics" if name == "worker" else "/health/ready"
        deadline = time.monotonic() + STARTUP_SECONDS
        with httpx.Client(trust_env=False, timeout=2) as client:
            while time.monotonic() < deadline:
                process = self.running[name]
                assert process.poll() is None, (
                    f"{name} exited with {process.returncode}\n{self.output(name)}\n"
                    f"{self.output(name, 'err')}"
                )
                try:
                    if client.get(self.url(name) + path).status_code == 200:
                        return
                except httpx.TransportError:
                    pass
                time.sleep(0.1)
        raise AssertionError(f"{name} not ready\n{self.output(name)}\n{self.output(name, 'err')}")

    def stop(self, name, timeout=30) -> int:
        """The graceful signal a supervisor sends: CTRL_BREAK on Windows, SIGTERM elsewhere."""
        process = self.running[name]
        if process.poll() is None:
            process.send_signal(getattr(signal, "CTRL_BREAK_EVENT", signal.SIGTERM))
        return process.wait(timeout)

    def kill_all(self):
        for process in self.running.values():
            if process.poll() is None:
                process.kill()
        for process in self.running.values():
            process.wait(10)


@pytest.fixture
def processes(tmp_path):
    built = Processes(tmp_path)
    try:
        yield built
    finally:
        built.kill_all()


def start_all(processes):
    initialized = subprocess.run(
        [sys.executable, "-m", "logsphere", "init-db"],
        cwd=processes.dir,
        env=processes.env,
        capture_output=True,
        text=True,
        timeout=STARTUP_SECONDS,
    )
    assert initialized.returncode == 0, initialized.stdout + initialized.stderr
    for name in SERVICES:
        processes.start(name)
    for name in SERVICES:
        processes.wait_ready(name)


def onboard(control: httpx.Client) -> dict:
    email = f"smoke-{uuid.uuid4().hex[:8]}@example.com"
    credentials = {"email": email, "password": PASSWORD}
    expect(control.post("/v1/auth/register", json=credentials), 202)
    tokens = expect(control.post("/v1/auth/login", json=credentials), 200).json()
    auth = bearer(tokens["access_token"])
    org = expect(control.post("/v1/organizations", json={"name": "Smoke"}, headers=auth), 201)
    project = expect(
        control.post(
            "/v1/projects",
            json={"organization_id": org.json()["id"], "name": "smoke"},
            headers=auth,
        ),
        201,
    ).json()["id"]
    key = expect(
        control.post(f"/v1/projects/{project}/api-keys", json={"name": "smoke"}, headers=auth), 201
    ).json()
    return {"auth": auth, "tokens": tokens, "project": project, "key": key}


@pytest.mark.timeout(150)
def test_four_processes_serve_the_whole_customer_journey(processes):
    start_all(processes)
    secret_in_log = "smoke-canary-" + uuid.uuid4().hex
    customer_text = "customer-text-" + uuid.uuid4().hex

    options = {"trust_env": False, "timeout": 20}
    with (
        httpx.Client(base_url=processes.url("control-plane"), **options) as control,
        httpx.Client(base_url=processes.url("query"), **options) as query,
        httpx.Client(base_url=processes.url("ingestion"), **options) as ingestion,
    ):
        account = onboard(control)
        auth, project, token = account["auth"], account["project"], account["key"]["key"]
        trace = uuid.uuid4().hex

        with LogSphereClient(
            token, processes.url("ingestion"), service="checkout", flush_interval=0.2
        ) as sdk:
            assert sdk.log(
                "ERROR",
                f"payment failed {customer_text}",
                event_id="smoke-1",
                trace_id=trace,
                attributes={"order_id": "ORD-101", "amount": 500, "password": secret_in_log},
            )
            assert sdk.log("INFO", "order created", event_id="smoke-2", attributes={"amount": 7})
            assert sdk.warning("slow response", milliseconds=900)
            assert sdk.flush(timeout=20), sdk.stats()
            assert sdk.stats().sent == 3 and sdk.stats().dropped_total == 0

        search = {"project_id": project, "time_range": time_range()}
        deadline = time.monotonic() + SEARCHABLE_SECONDS
        while True:
            found = expect(query.post("/v1/logs/search", json=search, headers=auth), 200).json()
            if len(found["data"]) >= 3:
                break
            assert time.monotonic() < deadline, f"not searchable in time: {found}"
            time.sleep(0.25)
        assert len(found["data"]) == 3

        filtered = expect(
            query.post(
                "/v1/logs/search",
                json={
                    **search,
                    "filters": [
                        {"field": "level", "operator": "equals", "value": "ERROR"},
                        {"field": "attributes.order_id", "operator": "equals", "value": "ORD-101"},
                    ],
                    "search_text": "PAYMENT",
                },
                headers=auth,
            ),
            200,
        ).json()["data"]
        assert [e["event_id"] for e in filtered] == ["smoke-1"]
        event = filtered[0]
        assert event["service"] == "checkout" and event["environment"] == "production"
        assert event["level"] == "ERROR" and event["trace_id"] == trace
        assert event["message"] == f"payment failed {customer_text}"
        assert event["attributes"] == {
            "order_id": "ORD-101",
            "amount": 500,
            "password": "[REDACTED]",
        }
        assert "raw_event" not in event

        counts = expect(
            query.post(
                "/v1/logs/aggregate",
                json={**search, "interval_seconds": 3600, "group_by": "level"},
                headers=auth,
            ),
            200,
        ).json()["data"]
        totals = {}
        for bucket in counts:
            totals[bucket["group"]] = totals.get(bucket["group"], 0) + bucket["count"]
        assert totals == {"ERROR": 1, "INFO": 1, "WARN": 1}

        fields = expect(query.post("/v1/logs/fields", json=search, headers=auth), 200).json()
        assert {"attributes.order_id", "attributes.amount"} <= {f["name"] for f in fields["data"]}

        single = expect(
            query.get("/v1/logs/smoke-1", params={"project_id": project}, headers=auth), 200
        ).json()["data"]
        assert single["event_id"] == "smoke-1" and customer_text in single["raw_event"]
        assert secret_in_log not in single["raw_event"]

        # Revocation, observed over raw HTTP and by the SDK.
        expect(control.delete(f"/v1/api-keys/{account['key']['id']}", headers=auth), 204)
        refused = ingestion.post(
            "/v1/ingest/logs",
            json={"environment": "production", "events": [{"message": "after revoke"}]},
            headers=bearer(token),
        )
        expect(refused, 401)
        assert refused.json()["error"]["code"] == "UNAUTHORIZED"
        with LogSphereClient(token, processes.url("ingestion"), flush_interval=0.1) as sdk:
            sdk.info("after revoke through sdk")
            assert not sdk.flush(timeout=10)
            assert sdk.stats().sent == 0 and sdk.stats().dropped["rejected"] == 1
        # A key in a query string is a classic way to leak it into access logs.
        ingestion.get("/health/live", params={"api_key": token})

    alive = {name: p.poll() for name, p in processes.running.items()}
    assert alive == dict.fromkeys(SERVICES), f"a process died during the test: {alive}"
    for name in SERVICES:
        processes.stop(name)

    forbidden = {
        "password": PASSWORD,
        "access token": account["tokens"]["access_token"],
        "refresh token": account["tokens"]["refresh_token"],
        "ingestion key": token,
        "ingestion key secret": token.split("_", 3)[3],
        "platform secret key": processes.secret,
        "secret inside a customer log": secret_in_log,
        "customer message": customer_text,
    }
    for name in SERVICES:
        stdout, stderr = processes.output(name), processes.output(name, "err")
        records = json_lines(stdout)
        assert records, f"{name} wrote nothing to stdout"
        assert {r.get("service") for r in records} == {name}, f"{name}: bad service fields"
        for label, value in forbidden.items():
            assert value not in stdout, f"{label} appears in stdout of {name}"
            assert value not in stderr, f"{label} appears in stderr of {name}"
        assert "Traceback" not in stderr, stderr[-3000:]
        assert [r for r in records if r.get("level") in ("error", "critical")] == [], name


@pytest.mark.timeout(120)
def test_graceful_stop_signal_ends_every_process_cleanly(processes):
    """A supervisor's stop signal must run the shutdown code and report success.

    runtime.api_application closes the broker, store, database and rate limiter
    after the server returns, so a process killed by its own signal skips that.
    """
    start_all(processes)
    codes = {name: processes.stop(name) for name in SERVICES}
    assert codes == dict.fromkeys(SERVICES, 0)
