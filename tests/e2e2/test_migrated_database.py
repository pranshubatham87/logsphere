"""D: a database made by `python -m alembic upgrade head` serves the whole customer journey."""

from __future__ import annotations

import sqlite3
import subprocess
import sys

import httpx
import pytest

from logsphere_sdk import LogSphereClient
from tests.e2e.harness import ROOT, bearer, expect, time_range
from tests.e2e2.stack import OPTIONS, Account, Processes, ingest_raw, search_count, wait_for


def schema(path: str) -> dict[str, list[tuple]]:
    connection = sqlite3.connect(path)
    try:
        tables = [
            r[0]
            for r in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            )
        ]
        return {
            t: [
                (c[1], c[2].upper(), c[3], c[5])
                for c in connection.execute(f'PRAGMA table_info("{t}")')
            ]
            for t in tables
        }
    finally:
        connection.close()


@pytest.mark.timeout(240)
def test_alembic_head_on_an_empty_file_then_the_customer_journey(tmp_path):
    processes = Processes(tmp_path / "migrated")
    processes.data.mkdir(parents=True)
    # An empty SQLite file, as an operator would have before the first run.
    open(processes.metadata_db, "wb").close()

    # The command of logsphere/migrations/MIGRATIONS.md, run from the repository root.
    upgraded = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=ROOT, env=processes.env, capture_output=True, text=True, timeout=120,
    )
    assert upgraded.returncode == 0, upgraded.stdout + upgraded.stderr
    migrated = schema(processes.metadata_db)
    assert "alembic_version" in migrated
    for table in ("users", "projects", "api_keys", "alert_rules", "alert_state", "alert_history",
                  "alert_destinations", "notification_outbox", "usage_hourly", "usage_batches",
                  "user_mfa", "personal_access_tokens"):
        assert table in migrated, f"alembic head lacks {table}"

    # Running it again changes nothing; the database is at head.
    again = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=ROOT, env=processes.env, capture_output=True, text=True, timeout=120,
    )
    assert again.returncode == 0, again.stdout + again.stderr
    current = subprocess.run(
        [sys.executable, "-m", "alembic", "current"],
        cwd=ROOT, env=processes.env, capture_output=True, text=True, timeout=60,
    )
    assert "(head)" in current.stdout + current.stderr, current.stdout + current.stderr

    try:
        processes.start_all(init=False)  # no init-db: the migrations made the schema
        with (
            httpx.Client(base_url=processes.url("control-plane"), **OPTIONS) as control,
            httpx.Client(base_url=processes.url("query"), **OPTIONS) as query,
            httpx.Client(base_url=processes.url("ingestion"), **OPTIONS) as ingestion,
            httpx.Client(base_url=processes.url("alerting"), **OPTIONS) as alerting,
        ):
            account = Account(control, "migrated")
            with LogSphereClient(
                account.key, processes.url("ingestion"), service="migrated", flush_interval=0.2
            ) as sdk:
                for i in range(3):
                    assert sdk.error(f"after migration {i}", i=i)
                assert sdk.flush(timeout=20), sdk.stats()
            events = [{"message": "raw", "level": "INFO"}]
            expect(ingest_raw(ingestion, account.key, events), 202)
            wait_for(lambda: search_count(query, account) == 4, 30, "events searchable")

            usage = expect(
                query.get(f"/v1/projects/{account.project_id}/usage", headers=account.auth), 200
            ).json()
            wait_for(
                lambda: expect(
                    query.get(f"/v1/projects/{account.project_id}/usage", headers=account.auth), 200
                ).json()["totals"]["events"] == 4,
                30,
                "usage on the migrated database",
            )
            assert usage["plan"]["retention_days"] > 0

            # Alerting on the migrated database: destination, rule, evaluation and a delivered webhook
            # is covered by the live suite; here the tables must accept the whole write path.
            destination = expect(
                alerting.post(
                    f"/v1/projects/{account.project_id}/destinations",
                    json={"type": "email", "name": "m", "config": {"to": ["m@example.com"]}},
                    headers=account.auth,
                ),
                201,
            ).json()
            rule = expect(
                alerting.post(
                    f"/v1/projects/{account.project_id}/alerts",
                    json={
                        "name": "errors", "window_seconds": 60,
                        "condition": {"field": "level", "operator": "equals", "value": "ERROR"},
                        "threshold": {"operator": "greater_than", "value": 2},
                        "destination_ids": [destination["id"]],
                    },
                    headers=account.auth,
                ),
                201,
            ).json()

            def fired() -> bool:
                rows = expect(
                    alerting.get(f"/v1/alerts/{rule['id']}/history", headers=account.auth), 200
                ).json()["data"]
                return any(r["kind"] == "transition" and r["to_state"] == "FIRING" for r in rows)

            wait_for(fired, 30, "the rule to fire on the migrated database")

            # MFA and personal tokens need the revision-2 tables.
            token = expect(
                control.post(
                    "/v1/personal-access-tokens",
                    json={"name": "t", "organization_id": account.org_id, "role_cap": "viewer"},
                    headers=account.auth,
                ),
                201,
            ).json()["token"]
            body = {"project_id": account.project_id, "time_range": time_range()}
            expect(query.post("/v1/logs/search", json=body, headers=bearer(token)), 200)
            expect(control.post("/v1/auth/mfa/enroll", headers=account.auth), 200)

        assert processes.dead() == {}
        for name in processes.running:
            assert "Traceback" not in processes.output(name, "err")
    finally:
        processes.kill_all()

    # What the migrations built is what create_schema builds (init-db on another file).
    reference = Processes(tmp_path / "reference")
    reference.init_db()
    assert schema(processes.metadata_db).keys() - {"alembic_version"} == schema(reference.metadata_db).keys()
    differences = {
        table: (columns, schema(reference.metadata_db)[table])
        for table, columns in schema(processes.metadata_db).items()
        if table != "alembic_version" and columns != schema(reference.metadata_db)[table]
    }
    assert differences == {}, "alembic head and create_schema disagree"
