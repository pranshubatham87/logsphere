"""Walk through the customer journey against locally running services.

Start the services first (see README.md), then run:
    uv run --no-sync python scripts/demo.py
"""

from __future__ import annotations

import secrets
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sdks" / "python"))

from logsphere_sdk import LogSphereClient  # noqa: E402

CONTROL = "http://127.0.0.1:8000"
INGESTION = "http://127.0.0.1:8001"
QUERY = "http://127.0.0.1:8002"


def check(response: httpx.Response) -> dict:
    if response.is_error:
        sys.exit(f"{response.request.url.path} failed: {response.status_code} {response.text}")
    return response.json() if response.content else {}


def main() -> None:
    credentials = {
        "email": f"demo-{secrets.token_hex(4)}@example.com",
        "password": secrets.token_urlsafe(24),
    }
    with httpx.Client(timeout=20, trust_env=False) as http:
        check(http.post(f"{CONTROL}/v1/auth/register", json=credentials))
        token = check(http.post(f"{CONTROL}/v1/auth/login", json=credentials))["access_token"]
        auth = {"Authorization": f"Bearer {token}"}
        org = check(http.post(f"{CONTROL}/v1/organizations", json={"name": "Demo"}, headers=auth))
        project = check(
            http.post(
                f"{CONTROL}/v1/projects",
                json={"organization_id": org["id"], "name": "demo"},
                headers=auth,
            )
        )["id"]
        key = check(
            http.post(f"{CONTROL}/v1/projects/{project}/api-keys", json={"name": "demo"}, headers=auth)
        )["key"]
        print(f"project {project} created")

        with LogSphereClient(key, INGESTION, service="demo-shop") as logs:
            logs.log("INFO", "order created", attributes={"order_id": "ORD-100", "amount": 500})
            logs.log(
                "ERROR",
                "payment failed",
                attributes={"order_id": "ORD-101", "password": "this-is-redacted"},
            )
            if not logs.flush(timeout=20):
                sys.exit(f"logs were not delivered: {logs.stats()}")
        print("2 events accepted")

        body = {
            "project_id": project,
            "time_range": {
                "from": (datetime.now(UTC) - timedelta(hours=1)).isoformat(),
                "to": (datetime.now(UTC) + timedelta(hours=1)).isoformat(),
            },
        }
        deadline = time.monotonic() + 30
        while True:
            events = check(http.post(f"{QUERY}/v1/logs/search", json=body, headers=auth))["data"]
            if len(events) >= 2:
                break
            if time.monotonic() > deadline:
                sys.exit("events are not searchable; is the worker running?")
            time.sleep(0.25)
        for event in events:
            print(event["timestamp"], event["level"], event["message"], event["attributes"])


if __name__ == "__main__":
    main()
