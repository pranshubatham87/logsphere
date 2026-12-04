"""Five real processes (python -m logsphere ...) on SQLite files in a temporary directory."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import signal
import sqlite3
import struct
import subprocess
import sys
import time
import uuid
from collections.abc import Callable
from pathlib import Path

import httpx

from tests.e2e.harness import PASSWORD, ROOT, bearer, expect, free_port, time_range

SERVICES = ("control-plane", "ingestion", "query", "alerting", "worker")
STARTUP_SECONDS = 45
_NEW_GROUP = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
OPTIONS = {"trust_env": False, "timeout": 20}


def wait_for(check: Callable[[], object], timeout: float, what: str, interval: float = 0.3):
    """Bounded polling: returns the first truthy result, fails when the time is up."""
    deadline = time.monotonic() + timeout
    result = check()
    while not result:
        assert time.monotonic() < deadline, f"timed out after {timeout}s waiting for {what}"
        time.sleep(interval)
        result = check()
    return result


class Processes:
    def __init__(self, directory: Path, *, extra_env: dict[str, str] | None = None) -> None:
        self.dir = directory
        directory.mkdir(parents=True, exist_ok=True)
        self.secret = "e2e2-secret-" + uuid.uuid4().hex + uuid.uuid4().hex
        self.data = directory / "data"
        data = self.data.as_posix()
        self.env = {k: v for k, v in os.environ.items() if not k.upper().startswith("LOGSPHERE_")}
        self.env.update(
            PYTHONPATH=os.pathsep.join([str(ROOT), str(ROOT / "sdks" / "python")]),
            PYTHONUNBUFFERED="1",
            LOGSPHERE_ENV="development",
            LOGSPHERE_SECRET_KEY=self.secret,
            LOGSPHERE_DATABASE_URL=f"sqlite+aiosqlite:///{data}/metadata.db",
            LOGSPHERE_BROKER_SQLITE_PATH=f"{data}/broker.db",
            LOGSPHERE_STORE_SQLITE_PATH=f"{data}/logs.db",
            LOGSPHERE_ALERT_EVALUATION_INTERVAL_SECONDS="1",
            LOGSPHERE_DELETION_GRACE_SECONDS="5",
            LOGSPHERE_DELETION_POLL_SECONDS="1",
        )
        self.env.update(extra_env or {})
        # Real variables must win over a .env in the working directory.
        (directory / ".env").write_text("LOGSPHERE_ENV=production\n", encoding="utf-8")
        self.running: dict[str, subprocess.Popen] = {}
        self.ports = {name: free_port() for name in SERVICES}

    @property
    def metadata_db(self) -> str:
        return (self.data / "metadata.db").as_posix()

    @property
    def logs_db(self) -> str:
        return (self.data / "logs.db").as_posix()

    def command(self, name: str) -> list[str]:
        command = [sys.executable, "-m", "logsphere", name]
        flag = "--metrics-port" if name == "worker" else "--port"
        return [*command, flag, str(self.ports[name])]

    def start(self, name: str) -> None:
        mode = "ab" if (self.dir / f"{name}.out").exists() else "wb"
        with open(self.dir / f"{name}.out", mode) as out, open(self.dir / f"{name}.err", mode) as err:
            self.running[name] = subprocess.Popen(
                self.command(name),
                cwd=self.dir,
                env=self.env,
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=err,
                creationflags=_NEW_GROUP,
            )

    def output(self, name: str, stream: str = "out") -> str:
        return (self.dir / f"{name}.{stream}").read_text("utf-8", "replace")

    def url(self, name: str) -> str:
        return f"http://127.0.0.1:{self.ports[name]}"

    def wait_ready(self, name: str) -> None:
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

    def init_db(self) -> None:
        self.data.mkdir(parents=True, exist_ok=True)
        done = subprocess.run(
            [sys.executable, "-m", "logsphere", "init-db"],
            cwd=self.dir,
            env=self.env,
            capture_output=True,
            text=True,
            timeout=STARTUP_SECONDS,
        )
        assert done.returncode == 0, done.stdout + done.stderr

    def start_all(self, *, init: bool = True) -> None:
        if init:
            self.init_db()
        for name in SERVICES:
            self.start(name)
        for name in SERVICES:
            self.wait_ready(name)

    def stop(self, name: str, timeout: float = 30) -> int:
        process = self.running[name]
        if process.poll() is None:
            process.send_signal(getattr(signal, "CTRL_BREAK_EVENT", signal.SIGTERM))
        return process.wait(timeout)

    def kill_all(self) -> None:
        for process in self.running.values():
            if process.poll() is None:
                process.kill()
        for process in self.running.values():
            process.wait(10)

    def dead(self) -> dict[str, int]:
        return {n: p.returncode for n, p in self.running.items() if p.poll() is not None}

    def clients(self) -> dict[str, httpx.Client]:
        return {
            name: httpx.Client(base_url=self.url(name), **OPTIONS)
            for name in ("control-plane", "ingestion", "query", "alerting")
        }


class Account:
    """One customer: user, organization, project and an ingestion key."""

    def __init__(self, control: httpx.Client, name: str = "e2e2") -> None:
        self.control = control
        self.email = f"{name}-{uuid.uuid4().hex[:8]}@example.com"
        credentials = {"email": self.email, "password": PASSWORD}
        expect(control.post("/v1/auth/register", json=credentials), 202)
        self.tokens = expect(control.post("/v1/auth/login", json=credentials), 200).json()
        self.token = self.tokens["access_token"]
        self.auth = bearer(self.token)
        self.user_id = expect(control.get("/v1/users/me", headers=self.auth), 200).json()["id"]
        org = expect(control.post("/v1/organizations", json={"name": name}, headers=self.auth), 201)
        self.org_id = org.json()["id"]
        self.project_id, self.key, self.key_id = self.new_project(f"{name}-project")

    def new_project(self, name: str) -> tuple[str, str, str]:
        project = expect(
            self.control.post(
                "/v1/projects",
                json={"organization_id": self.org_id, "name": name},
                headers=self.auth,
            ),
            201,
        ).json()["id"]
        key = expect(
            self.control.post(
                f"/v1/projects/{project}/api-keys", json={"name": "key"}, headers=self.auth
            ),
            201,
        ).json()
        return project, key["key"], key["id"]


def set_plan(processes: Processes, org_id: str, plan: str = "enterprise") -> None:
    """Move an organization to another plan directly in the metadata database.

    There is deliberately no customer API for this. Tests that send a burst of requests need
    it: the free plan allows only about 80 requests in a burst, so on a fast machine the
    product correctly answers 429 and the outcome would depend on how quickly the test runs.
    """
    connection = sqlite3.connect(processes.metadata_db, timeout=10)
    try:
        # Ids are stored without dashes by SQLAlchemy's Uuid type; accept either spelling.
        updated = connection.execute(
            "UPDATE organizations SET plan_id = ? WHERE id IN (?, ?)",
            (plan, org_id.replace("-", ""), org_id),
        ).rowcount
        connection.commit()
    finally:
        connection.close()
    assert updated == 1, f"expected to change one organization, changed {updated}"


def restart_if_dead(processes: Processes, name: str) -> None:
    """Bring a process back if a test left it dead, so one failure cannot cascade into the rest."""
    process = processes.running.get(name)
    if process is None or process.poll() is not None:
        processes.start(name)
        processes.wait_ready(name)


def search_count(query: httpx.Client, account: Account, project_id: str | None = None, **body) -> int:
    payload = {"project_id": project_id or account.project_id, "time_range": time_range(), **body}
    found = expect(query.post("/v1/logs/search", json=payload, headers=account.auth), 200).json()
    return len(found["data"])


def ingest_raw(ingestion: httpx.Client, key: str, events: list[dict], **headers) -> httpx.Response:
    return ingestion.post(
        "/v1/ingest/logs",
        json={"environment": "production", "events": events},
        headers={**bearer(key), **headers},
    )


# TOTP (RFC 6238 over RFC 4226), written out here on purpose and not taken from the product.


def totp_code(secret_base32: str, unix_time: float) -> str:
    padded = secret_base32 + "=" * (-len(secret_base32) % 8)
    key = base64.b32decode(padded)
    counter = int(unix_time // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**6).zfill(6)


def assert_clean_output(processes: Processes, forbidden: dict[str, str]) -> None:
    for name in SERVICES:
        stdout, stderr = processes.output(name), processes.output(name, "err")
        for label, value in forbidden.items():
            assert value not in stdout, f"{label} appears in stdout of {name}"
            assert value not in stderr, f"{label} appears in stderr of {name}"
        assert "Traceback" not in stderr, f"{name}: {stderr[-3000:]}"
