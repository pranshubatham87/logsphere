"""A, C, E and F against one set of five real processes (see conftest.live)."""

from __future__ import annotations

import hashlib
import hmac
import json
import shutil
import sqlite3
import subprocess
import time
import uuid

import httpx
import pytest
from opentelemetry.proto.collector.logs.v1.logs_service_pb2 import ExportLogsServiceRequest
from opentelemetry.proto.common.v1.common_pb2 import AnyValue, KeyValue
from opentelemetry.proto.logs.v1.logs_pb2 import LogRecord, ResourceLogs, ScopeLogs
from opentelemetry.proto.resource.v1.resource_pb2 import Resource

from logsphere_sdk import LogSphereClient
from tests.e2e.harness import PASSWORD, ROOT, bearer, database_bytes, expect, time_range
from tests.e2e2.stack import (
    OPTIONS,
    SERVICES,
    Account,
    assert_clean_output,
    ingest_raw,
    restart_if_dead,
    search_count,
    set_plan,
    totp_code,
    wait_for,
)

OTLP_PATH = "/v1/ingest/otlp/v1/logs"
WEBHOOK_SECRET = "whsec-" + uuid.uuid4().hex


def kv(key: str, value: str) -> KeyValue:
    return KeyValue(key=key, value=AnyValue(string_value=value))


def otlp_request(service: str, records: list[tuple[int, str]]) -> bytes:
    now = time.time_ns()
    logs = [
        LogRecord(
            time_unix_nano=now,
            severity_number=severity,
            body=AnyValue(string_value=text),
            attributes=[kv("source", "otlp")],
        )
        for severity, text in records
    ]
    request = ExportLogsServiceRequest(
        resource_logs=[
            ResourceLogs(
                resource=Resource(attributes=[kv("service.name", service)]),
                scope_logs=[ScopeLogs(log_records=logs)],
            )
        ]
    )
    return request.SerializeToString()


def clients(live):
    return {n: httpx.Client(base_url=live.url(n), **OPTIONS) for n in
            ("control-plane", "ingestion", "query", "alerting")}


def close_all(items):
    for item in items.values():
        item.close()


def make_rule(alerting, account, name, destinations, *, project_id=None, threshold=4, window=60):
    body = {
        "name": name,
        "window_seconds": window,
        "condition": {"field": "level", "operator": "equals", "value": "ERROR"},
        "threshold": {"operator": "greater_than", "value": threshold},
        "severity": "critical",
        "destination_ids": destinations,
    }
    project = project_id or account.project_id
    return expect(
        alerting.post(f"/v1/projects/{project}/alerts", json=body, headers=account.auth), 201
    ).json()


def make_destinations(alerting, account, hook_name, live, project_id=None):
    project = project_id or account.project_id
    hook = expect(
        alerting.post(
            f"/v1/projects/{project}/destinations",
            json={
                "type": "webhook",
                "name": "hook",
                "config": {"url": live.webhook.url(hook_name), "secret": WEBHOOK_SECRET},
            },
            headers=account.auth,
        ),
        201,
    ).json()
    email = expect(
        alerting.post(
            f"/v1/projects/{project}/destinations",
            json={"type": "email", "name": "mail", "config": {"to": [f"{hook_name}@example.com"]}},
            headers=account.auth,
        ),
        201,
    ).json()
    return hook, email


def history(alerting, account, rule_id) -> list[dict]:
    response = alerting.get(f"/v1/alerts/{rule_id}/history", params={"limit": 200}, headers=account.auth)
    return expect(response, 200).json()["data"]


def verify_hook(hook, expected_event: str) -> dict:
    """Signature, timestamp and idempotency key of one webhook request; returns the body."""
    timestamp = hook.headers["x-logsphere-timestamp"]
    assert abs(time.time() - int(timestamp)) < 300
    expected = hmac.new(
        WEBHOOK_SECRET.encode(), f"{timestamp}.".encode() + hook.body, hashlib.sha256
    ).hexdigest()
    assert hmac.compare_digest(hook.headers["x-logsphere-signature"], f"v1={expected}")
    document = json.loads(hook.body)
    assert document["event"] == expected_event
    assert hook.headers["idempotency-key"] == document["id"]
    return document


# ---------------------------------------------------------------------------------------------
# A: the whole alerting journey over real processes
# ---------------------------------------------------------------------------------------------


@pytest.mark.timeout(300)
def test_a_alert_fires_notifies_once_and_resolves(live):
    http = clients(live)
    try:
        account = Account(http["control-plane"], "alerts")
        alerting, query = http["alerting"], http["query"]
        canary = "customer-canary-" + uuid.uuid4().hex
        hook, email = make_destinations(alerting, account, "journey", live)
        # The secret is write only.
        listed = expect(
            alerting.get(f"/v1/projects/{account.project_id}/destinations", headers=account.auth), 200
        )
        assert WEBHOOK_SECRET not in listed.text and WEBHOOK_SECRET not in json.dumps(hook)
        rule = make_rule(alerting, account, "too many errors", [hook["id"], email["id"]])
        assert WEBHOOK_SECRET not in json.dumps(rule)

        # Three ERROR events through the Python SDK: below the threshold of "more than 4".
        with LogSphereClient(
            account.key, live.url("ingestion"), service="checkout", flush_interval=0.2
        ) as sdk:
            for i in range(3):
                assert sdk.error(f"sdk failure {i} {canary}", order=i)
            assert sdk.info("sdk fine")
            assert sdk.flush(timeout=20), sdk.stats()
            assert sdk.stats().sent == 4
        wait_for(lambda: search_count(query, account) == 4, 30, "SDK events searchable")
        time.sleep(3)  # a few evaluations of 3 errors
        assert live.webhook.received("journey") == [], "3 errors must not breach 'more than 4'"

        # Three more through OTLP/HTTP protobuf: 6 in total.
        response = httpx.post(
            live.url("ingestion") + OTLP_PATH,
            content=otlp_request("payments", [(17, f"otlp failure {canary}")] * 3 + [(9, "otlp fine")]),
            headers={**bearer(account.key), "Content-Type": "application/x-protobuf"},
            **OPTIONS,
        )
        expect(response, 200)
        wait_for(lambda: search_count(query, account) == 8, 30, "OTLP events searchable")
        errors = search_count(
            query, account, filters=[{"field": "level", "operator": "equals", "value": "ERROR"}]
        )
        assert errors == 6
        sent_at = time.monotonic()

        # Firing: exactly one webhook, one email, signed and carrying an idempotency key.
        wait_for(lambda: live.webhook.received("journey"), 40, "the firing webhook")
        wait_for(lambda: live.smtp.sent("journey@example.com"), 40, "the firing email")
        time.sleep(4)  # more evaluations while FIRING: no repeat may follow
        firing = live.webhook.received("journey")
        assert len(firing) == 1, [h.body for h in firing]
        document = verify_hook(firing[0], "alert.firing")
        data = document["data"]
        assert data["state"] == "FIRING" and data["observed_count"] >= 5
        assert data["alert_id"] == rule["id"] and data["project_id"] == account.project_id
        assert document["id"].startswith(f"{rule['id']}:{data['incident_id']}:FIRING:{hook['id']}")
        assert canary not in firing[0].body.decode(), "alerts carry counts, never log content"

        mails = live.smtp.sent("journey@example.com")
        assert len(mails) == 1
        assert mails[0].authenticated == ("alerts", live.smtp_password)
        assert mails[0].sender == "alerts@logsphere.test"
        assert "FIRING" in mails[0].subject and "too many errors" in mails[0].subject
        assert canary not in mails[0].text and WEBHOOK_SECRET not in mails[0].text

        def notifications():
            rows = history(alerting, account, rule["id"])
            return [r for r in rows if r["kind"] == "notification"]

        delivered = wait_for(lambda: len(notifications()) == 2 and notifications(), 20, "history")
        assert {n["detail"]["destination_type"] for n in delivered} == {"webhook", "email"}
        assert {n["detail"]["status"] for n in delivered} == {"delivered"}
        transitions = [r for r in history(alerting, account, rule["id"]) if r["kind"] == "transition"]
        assert [(t["from_state"], t["to_state"]) for t in transitions] == [("NORMAL", "FIRING")]

        # Resolving: the events leave the 60 second window.
        wait_for(lambda: len(live.webhook.received("journey")) >= 2, 120, "the resolve webhook")
        wait_for(lambda: len(live.smtp.sent("journey@example.com")) >= 2, 30, "the resolve email")
        time.sleep(3)
        hooks = live.webhook.received("journey")
        assert [verify_hook(h, e)["data"]["state"] for h, e in zip(hooks, ("alert.firing", "alert.resolved"))] == [
            "FIRING",
            "RESOLVED",
        ]
        assert len(hooks) == 2, "one incident is one fire and one resolve"
        assert len({h.headers["idempotency-key"] for h in hooks}) == 2
        assert time.monotonic() - sent_at > 55, "cannot resolve while the events are inside the window"
        assert len(live.smtp.sent("journey@example.com")) == 2
        assert "RESOLVED" in live.smtp.sent("journey@example.com")[1].subject
        rows = history(alerting, account, rule["id"])
        transitions = [r for r in reversed(rows) if r["kind"] == "transition"]
        path = [(t["from_state"], t["to_state"]) for t in transitions]
        # RESOLVED settles to NORMAL on the next evaluation, which notifies nobody.
        assert path in (
            [("NORMAL", "FIRING"), ("FIRING", "RESOLVED")],
            [("NORMAL", "FIRING"), ("FIRING", "RESOLVED"), ("RESOLVED", "NORMAL")],
        ), path
        assert transitions[0]["incident_id"] == transitions[1]["incident_id"]
        wait_for(
            lambda: len([r for r in history(alerting, account, rule["id"]) if r["kind"] == "notification"]) == 4,
            20,
            "four delivered notifications in the history",
        )
    finally:
        close_all(http)

    # No secret in any process output, and no plaintext webhook secret in the database files.
    assert_clean_output(
        live.processes,
        {
            "webhook secret": WEBHOOK_SECRET,
            "smtp password": live.smtp_password,
            "ingestion key": account.key,
            "ingestion key secret": account.key.split("_", 3)[3],
            "access token": account.tokens["access_token"],
            "refresh token": account.tokens["refresh_token"],
            "password": PASSWORD,
            "platform secret key": live.processes.secret,
            "customer message": canary,
        },
    )
    assert WEBHOOK_SECRET.encode() not in database_bytes(live.processes.metadata_db)
    assert live.processes.dead() == {}


# ---------------------------------------------------------------------------------------------
# C: credentials across services
# ---------------------------------------------------------------------------------------------


def make_pat(control, account, role_cap, org_id=None) -> dict:
    response = control.post(
        "/v1/personal-access-tokens",
        json={"name": f"pat-{role_cap}", "organization_id": org_id or account.org_id, "role_cap": role_cap},
        headers=account.auth,
    )
    return expect(response, 201).json()


@pytest.mark.timeout(120)
def test_c_personal_access_tokens_across_services(live):
    http = clients(live)
    control, ingestion, query, alerting = (http[n] for n in ("control-plane", "ingestion", "query", "alerting"))
    try:
        owner = Account(control, "pat-owner")
        outsider = Account(control, "pat-outsider")
        expect(ingest_raw(ingestion, owner.key, [{"message": "pat journey", "level": "INFO"}]), 202)
        wait_for(lambda: search_count(query, owner) == 1, 30, "event searchable")
        projects = {"mine": owner.project_id, "theirs": outsider.project_id}

        viewer = make_pat(control, owner, "viewer")["token"]
        member = make_pat(control, owner, "member")["token"]
        admin = make_pat(control, owner, "admin")
        assert all(t.startswith("ls_pat_") for t in (viewer, member, admin["token"]))

        def as_user(token):
            return bearer(token)

        window = {"project_id": owner.project_id, "time_range": time_range()}
        # Within the cap: every role reads logs, usage and alerts.
        for token in (viewer, member, admin["token"]):
            expect(query.post("/v1/logs/search", json=window, headers=as_user(token)), 200)
            expect(query.get(f"/v1/projects/{owner.project_id}/usage", headers=as_user(token)), 200)
            expect(alerting.get(f"/v1/projects/{owner.project_id}/alerts", headers=as_user(token)), 200)
        # Above the cap: writes need admin. The owner could do it, the capped token cannot.
        destination = {"type": "email", "name": "x", "config": {"to": ["pat@example.com"]}}
        for token in (viewer, member):
            refused = alerting.post(
                f"/v1/projects/{owner.project_id}/destinations", json=destination, headers=as_user(token)
            )
            assert refused.status_code == 403, refused.text
        created = alerting.post(
            f"/v1/projects/{owner.project_id}/destinations", json=destination, headers=as_user(admin["token"])
        )
        expect(created, 201)

        # Another organization: the same 404 as for an unknown project.
        unknown = str(uuid.uuid4())
        for target in (projects["theirs"], unknown):
            body = {"project_id": target, "time_range": time_range()}
            assert query.post("/v1/logs/search", json=body, headers=as_user(admin["token"])).status_code == 404
            assert query.get(f"/v1/projects/{target}/usage", headers=as_user(admin["token"])).status_code == 404
            assert alerting.get(f"/v1/projects/{target}/alerts", headers=as_user(admin["token"])).status_code == 404
            assert alerting.post(
                f"/v1/projects/{target}/destinations", json=destination, headers=as_user(admin["token"])
            ).status_code == 404

        # A token cannot mint tokens, and never reaches ingestion.
        minted = control.post(
            "/v1/personal-access-tokens",
            json={"name": "x", "organization_id": owner.org_id, "role_cap": "viewer"},
            headers=as_user(admin["token"]),
        )
        assert minted.status_code in (401, 403), minted.text
        for token in (viewer, member, admin["token"], owner.token):
            for path, kwargs in (
                ("/v1/ingest/logs", {"json": {"environment": "production", "events": [{"message": "no"}]}}),
                (OTLP_PATH, {"content": otlp_request("x", [(9, "no")]),
                             "headers": {"Content-Type": "application/x-protobuf"}}),
            ):
                headers = {**kwargs.pop("headers", {}), **as_user(token)}
                refused = ingestion.post(path, headers=headers, **kwargs)
                assert refused.status_code == 401, (path, refused.status_code, refused.text)
        assert search_count(query, owner) == 1, "nothing was accepted through a user credential"

        # Revocation is immediate on the services that read the database.
        expect(control.delete(f"/v1/personal-access-tokens/{admin['id']}", headers=owner.auth), 204)
        for response in (
            query.post("/v1/logs/search", json=window, headers=as_user(admin["token"])),
            alerting.get(f"/v1/projects/{owner.project_id}/alerts", headers=as_user(admin["token"])),
            query.get(f"/v1/projects/{owner.project_id}/usage", headers=as_user(admin["token"])),
        ):
            assert response.status_code == 401, response.text

        # A token is bound to its organization: a member of two organizations gets two tokens.
        other_org = expect(
            control.post("/v1/organizations", json={"name": "second"}, headers=owner.auth), 201
        ).json()["id"]
        second_project = expect(
            control.post(
                "/v1/projects", json={"organization_id": other_org, "name": "second"}, headers=owner.auth
            ),
            201,
        ).json()["id"]
        # The owner of both organizations: the first token must not see the second organization.
        body = {"project_id": second_project, "time_range": time_range()}
        assert query.post("/v1/logs/search", json=body, headers=as_user(viewer)).status_code == 404
        scoped = make_pat(control, owner, "viewer", org_id=other_org)["token"]
        expect(query.post("/v1/logs/search", json=body, headers=as_user(scoped)), 200)
        assert query.post("/v1/logs/search", json=window, headers=as_user(scoped)).status_code == 404
    finally:
        close_all(http)


@pytest.mark.timeout(120)
def test_c_ingestion_keys_never_work_on_user_apis(live):
    http = clients(live)
    control, ingestion, query, alerting = (http[n] for n in ("control-plane", "ingestion", "query", "alerting"))
    try:
        account = Account(control, "key-user")
        key = bearer(account.key)
        project = account.project_id
        expect(ingest_raw(ingestion, account.key, [{"message": "ok"}]), 202)  # the key itself is valid
        destination = {"type": "email", "name": "x", "config": {"to": ["k@example.com"]}}
        attempts = [
            control.get("/v1/users/me", headers=key),
            control.get("/v1/organizations", headers=key),
            control.get("/v1/projects", headers=key),
            control.get(f"/v1/projects/{project}", headers=key),
            control.post("/v1/personal-access-tokens",
                         json={"name": "x", "organization_id": account.org_id, "role_cap": "viewer"}, headers=key),
            control.post(f"/v1/projects/{project}/api-keys", json={"name": "n"}, headers=key),
            query.post("/v1/logs/search", json={"project_id": project, "time_range": time_range()}, headers=key),
            query.post("/v1/logs/aggregate",
                       json={"project_id": project, "time_range": time_range(), "interval_seconds": 3600}, headers=key),
            query.get("/v1/logs/some-event", params={"project_id": project}, headers=key),
            query.get(f"/v1/projects/{project}/usage", headers=key),
            alerting.get(f"/v1/projects/{project}/alerts", headers=key),
            alerting.post(f"/v1/projects/{project}/destinations", json=destination, headers=key),
            alerting.get(f"/v1/projects/{project}/destinations", headers=key),
        ]
        for response in attempts:
            assert response.status_code == 401, (response.request.url.path, response.status_code, response.text)
        # A made-up credential of the same shape is refused the same way.
        fake = bearer("ls_ingest_" + "a" * 8 + "_" + "b" * 40)
        assert ingestion.post("/v1/ingest/logs", json={"environment": "production", "events": [{"m": 1}]},
                              headers=fake).status_code == 401
    finally:
        close_all(http)


@pytest.mark.timeout(120)
def test_c_mfa_two_step_login_replay_and_recovery_codes(live):
    http = clients(live)
    control, query = http["control-plane"], http["query"]
    try:
        account = Account(control, "mfa")
        expect(control.get("/v1/auth/mfa", headers=account.auth), 200)
        enroll = expect(control.post("/v1/auth/mfa/enroll", headers=account.auth), 200).json()
        secret = enroll["secret"]
        # A wrong code does not enable it; the right one returns ten recovery codes once.
        wrong = "000000" if totp_code(secret, time.time()) != "000000" else "111111"
        assert control.post("/v1/auth/mfa/confirm", json={"code": wrong}, headers=account.auth).status_code == 400
        confirmed = expect(
            control.post("/v1/auth/mfa/confirm", json={"code": totp_code(secret, time.time())}, headers=account.auth),
            200,
        ).json()
        recovery = confirmed["recovery_codes"]
        assert len(recovery) == 10 and len(set(recovery)) == 10

        credentials = {"email": account.email, "password": PASSWORD}

        def first_step() -> str:
            step = expect(control.post("/v1/auth/login", json=credentials), 200).json()
            assert step["mfa_required"] is True and "access_token" not in step
            return step["challenge_token"]

        def second_step(challenge: str, code: str) -> httpx.Response:
            return control.post(
                "/v1/auth/mfa/verify", json={"challenge_token": challenge, "code": code}
            )

        # The password alone gives nothing: the challenge is no session.
        challenge = first_step()
        assert control.get("/v1/users/me", headers=bearer(challenge)).status_code == 401
        assert query.post("/v1/logs/search", json={"project_id": account.project_id, "time_range": time_range()},
                          headers=bearer(challenge)).status_code == 401
        # The code of the step used at confirmation is spent; the next step's code is accepted.
        assert second_step(challenge, totp_code(secret, time.time())).status_code == 401
        challenge = first_step()
        wrong_again = "000000" if totp_code(secret, time.time() + 30) != "000000" else "111111"
        assert second_step(challenge, wrong_again).status_code == 401
        code = totp_code(secret, time.time() + 30)
        tokens = expect(second_step(challenge, code), 200).json()
        me = expect(control.get("/v1/users/me", headers=bearer(tokens["access_token"])), 200).json()
        assert me["email"] == account.email
        expect(
            query.post("/v1/logs/search", json={"project_id": account.project_id, "time_range": time_range()},
                       headers=bearer(tokens["access_token"])),
            200,
        )
        # Replaying the accepted code is refused, also with a fresh challenge.
        assert second_step(challenge, code).status_code == 401
        assert second_step(first_step(), code).status_code == 401

        # Recovery codes: each works once, and a used one is refused with a fresh challenge.
        used = recovery[0]
        recovered = expect(second_step(first_step(), used), 200).json()
        expect(control.get("/v1/users/me", headers=bearer(recovered["access_token"])), 200)
        assert second_step(first_step(), used).status_code == 401
        assert second_step(first_step(), used.replace("-", "").upper()).status_code == 401
        expect(second_step(first_step(), recovery[1]), 200)
        status = expect(control.get("/v1/auth/mfa", headers=account.auth), 200).json()
        assert status["enabled"] is True and status["recovery_codes_remaining"] == 8
    finally:
        close_all(http)


# ---------------------------------------------------------------------------------------------
# A, continued: a receiver that fails first gets the same notification again, with the same key
# ---------------------------------------------------------------------------------------------


@pytest.mark.timeout(150)
def test_a_flaky_receiver_gets_retries_with_one_idempotency_key(live):
    http = clients(live)
    try:
        account = Account(http["control-plane"], "flaky")
        alerting = http["alerting"]
        hook, _mail = make_destinations(alerting, account, "flaky", live)
        live.webhook.statuses["/flaky"] = 503
        rule = make_rule(alerting, account, "flaky rule", [hook["id"]], threshold=2)
        events = [{"message": f"flaky {i}", "level": "ERROR"} for i in range(4)]
        expect(ingest_raw(http["ingestion"], account.key, events), 202)

        # The sender retries inside one call and the outbox worker retries again later.
        wait_for(lambda: len(live.webhook.received("flaky")) >= 3, 60, "retries against the 503")
        live.webhook.statuses["/flaky"] = 200

        def delivered():
            rows = history(alerting, account, rule["id"])
            return [r for r in rows if r["kind"] == "notification" and r["detail"]["status"] == "delivered"]

        wait_for(lambda: delivered(), 60, "delivery once the receiver recovers")
        time.sleep(3)
        hooks = live.webhook.received("flaky")
        assert len(hooks) >= 4
        assert len({h.headers["idempotency-key"] for h in hooks}) == 1, "the receiver can deduplicate"
        for h in hooks:
            assert verify_hook(h, "alert.firing")["data"]["alert_id"] == rule["id"]
        assert len(delivered()) == 1
        sent_after = len(live.webhook.received("flaky"))
        time.sleep(4)
        assert len(live.webhook.received("flaky")) == sent_after, "no retries after success"
    finally:
        close_all(http)


# ---------------------------------------------------------------------------------------------
# B, over real processes: kill -9 of the worker, restart, and the numbers are still exact
# ---------------------------------------------------------------------------------------------


@pytest.mark.timeout(240)
def test_b_usage_and_search_stay_exact_when_the_worker_process_is_killed(live):
    processes = live.processes
    http = clients(live)
    try:
        account = Account(http["control-plane"], "kill")
        # The flood below is 83 requests in a burst. The free plan allows about 80, so a fast
        # machine would (correctly) get 429; the point of this test is the worker kill, not quotas.
        set_plan(processes, account.org_id)
        query, ingestion = http["query"], http["ingestion"]

        def usage() -> dict:
            response = query.get(
                f"/v1/projects/{account.project_id}/usage",
                params={"from": time_range()["from"], "to": time_range()["to"], "interval": "hour"},
                headers=account.auth,
            )
            return expect(response, 200).json()["totals"]

        sent_events, sent_bytes = 0, 0
        def send(prefix: str, batches: int, size: int) -> None:
            nonlocal sent_events, sent_bytes
            for b in range(batches):
                events = [
                    {"event_id": f"{prefix}-{b}-{i}", "message": f"{prefix} {b} {i}", "level": "INFO"}
                    for i in range(size)
                ]
                expect(ingest_raw(ingestion, account.key, events), 202)
                sent_events += size
                sent_bytes += sum(
                    len(json.dumps(e, ensure_ascii=False, separators=(",", ":")).encode()) for e in events
                )

        send("before", 3, 10)
        wait_for(lambda: usage()["events"] == 30, 30, "first batches counted")

        # A flood, and the worker dies while it is still working through it.
        send("flood", 80, 25)
        processes.running["worker"].kill()
        processes.running["worker"].wait(10)
        counted_at_death = usage()["events"]
        stored_at_death = search_count(query, account, limit=500)
        # Ingestion does not need the worker: more data arrives while it is down.
        send("while-down", 5, 10)
        processes.start("worker")
        processes.wait_ready("worker")

        def drained() -> bool:
            return usage()["events"] == sent_events

        wait_for(drained, 120, f"usage to reach {sent_events} (was {counted_at_death} at death)")
        time.sleep(2)  # nothing may be counted twice afterwards
        assert usage() == {"events": sent_events, "bytes": sent_bytes}

        def stored() -> int:
            connection = sqlite3.connect(processes.logs_db, timeout=5)
            try:
                return connection.execute(
                    "SELECT count(*) FROM logs WHERE project_id = ?", (account.project_id,)
                ).fetchone()[0]
            finally:
                connection.close()

        assert stored() == sent_events, "stored rows equal accepted events: nothing lost, nothing doubled"
        assert counted_at_death < sent_events and stored_at_death <= sent_events
        assert processes.dead() == {}
    finally:
        close_all(http)
        # This test kills the worker on purpose. If it fails before restarting it, every later
        # test in the module would time out waiting for a dead worker and hide the real cause.
        restart_if_dead(processes, "worker")


@pytest.mark.timeout(120)
def test_b2_a_burst_over_the_free_plan_is_refused_and_a_larger_plan_accepts_it(live):
    """Why test B needs set_plan: the per-key request budget is a token bucket (free plan: about
    80 in a burst), so how many requests a test may send in a hurry depends on its plan, not on
    luck. CI is fast enough to hit the limit; a slow laptop is not."""
    from concurrent.futures import ThreadPoolExecutor

    processes = live.processes
    http = clients(live)
    try:
        account = Account(http["control-plane"], "burst")
        ingestion_url = live.url("ingestion")

        def burst(count: int) -> list[int]:
            def one(i: int) -> int:
                with httpx.Client(base_url=ingestion_url, trust_env=False, timeout=20) as client:
                    return ingest_raw(client, account.key, [{"message": f"burst {i}", "event_id": f"b-{uuid.uuid4().hex}"}]).status_code

            with ThreadPoolExecutor(max_workers=16) as pool:
                return list(pool.map(one, range(count)))

        free = burst(200)
        assert 429 in free, "200 requests in a burst must exhaust the free plan's per-key budget"
        assert set(free) <= {202, 429}, set(free)

        set_plan(processes, account.org_id)
        upgraded = burst(200)
        assert upgraded == [202] * 200, sorted(set(upgraded))
    finally:
        close_all(http)


@pytest.mark.timeout(120)
def test_b3_a_dead_worker_is_brought_back_so_one_failure_cannot_cascade(live):
    """In CI, test B failed after killing the worker; the tests after it then timed out waiting
    for a worker that was never restarted. The cleanup helper must undo that."""
    processes = live.processes
    processes.running["worker"].kill()
    processes.running["worker"].wait(10)
    assert "worker" in processes.dead()

    restart_if_dead(processes, "worker")

    assert processes.dead() == {}
    restart_if_dead(processes, "worker")  # and it does nothing when the worker is healthy
    assert processes.dead() == {}


# ---------------------------------------------------------------------------------------------
# E: project deletion
# ---------------------------------------------------------------------------------------------


@pytest.mark.timeout(240)
def test_e_project_deletion_stops_alerting_and_usage_and_spares_other_projects(live):
    http = clients(live)
    control, ingestion, query, alerting = (http[n] for n in ("control-plane", "ingestion", "query", "alerting"))
    try:
        account = Account(control, "delete")
        doomed = account.project_id
        other, other_key, _ = account.new_project("survivor")
        hook_a, mail_a = make_destinations(alerting, account, "doomed", live, doomed)
        hook_b, mail_b = make_destinations(alerting, account, "survivor", live, other)
        rule_a = make_rule(alerting, account, "doomed rule", [hook_a["id"], mail_a["id"]], project_id=doomed, threshold=2)
        rule_b = make_rule(alerting, account, "survivor rule", [hook_b["id"], mail_b["id"]], project_id=other, threshold=2)

        events = [{"message": f"boom {i}", "level": "ERROR"} for i in range(4)]
        for key in (account.key, other_key):
            expect(ingest_raw(ingestion, key, events), 202)
        for project in (doomed, other):
            wait_for(lambda p=project: search_count(query, account, p) == 4, 30, "events searchable")
        usage = lambda p: expect(  # noqa: E731
            query.get(f"/v1/projects/{p}/usage", headers=account.auth), 200
        ).json()["totals"]
        wait_for(lambda: usage(doomed)["events"] == 4 and usage(other)["events"] == 4, 30, "usage counted")
        wait_for(lambda: live.webhook.received("doomed") and live.webhook.received("survivor"), 40, "both fire")
        wait_for(lambda: live.smtp.sent("doomed@example.com") and live.smtp.sent("survivor@example.com"), 40, "mails")
        assert len(live.webhook.received("doomed")) == 1 and len(live.webhook.received("survivor")) == 1

        def evaluated(rule_id: str):
            connection = sqlite3.connect(live.processes.metadata_db, timeout=5)
            try:
                return connection.execute(
                    "SELECT last_evaluated_at FROM alert_state WHERE rule_id = ?", (rule_id.replace("-", ""),)
                ).fetchone()
            finally:
                connection.close()

        assert evaluated(rule_a["id"]) and evaluated(rule_a["id"])[0] is not None

        expect(control.delete(f"/v1/projects/{doomed}", headers=account.auth), 202)
        # Ingestion stops at once.
        assert ingest_raw(ingestion, account.key, [{"message": "late"}]).status_code in (401, 403, 404, 409, 410)
        # Data is gone after the grace period (5 s here) and the deletion poll (1 s).
        def gone() -> bool:
            connection = sqlite3.connect(live.processes.logs_db, timeout=5)
            try:
                rows = connection.execute("SELECT count(*) FROM logs WHERE project_id = ?", (doomed,)).fetchone()
                return rows[0] == 0
            finally:
                connection.close()

        wait_for(gone, 60, "the doomed project's logs to be purged")
        marker = evaluated(rule_a["id"])
        survivor_marker = evaluated(rule_b["id"])
        time.sleep(6)
        assert evaluated(rule_a["id"]) == marker, "the deleted project's rule is still being evaluated"
        assert evaluated(rule_b["id"]) != survivor_marker, "the other project's rule stopped being evaluated"

        # The doomed project's management surface is closed: alerting, usage and queries 404.
        assert alerting.get(f"/v1/projects/{doomed}/alerts", headers=account.auth).status_code == 404
        assert alerting.get(f"/v1/alerts/{rule_a['id']}/history", headers=account.auth).status_code == 404
        assert query.get(f"/v1/projects/{doomed}/usage", headers=account.auth).status_code == 404
        assert query.post("/v1/logs/search", json={"project_id": doomed, "time_range": time_range()},
                          headers=account.auth).status_code == 404
        connection = sqlite3.connect(live.processes.metadata_db, timeout=5)
        try:
            stuck = connection.execute(
                "SELECT count(*) FROM notification_outbox WHERE alert_id = ? AND status = 'pending'",
                (rule_a["id"].replace("-", ""),),
            ).fetchone()[0]
        finally:
            connection.close()
        assert stuck == 0, "notifications of the deleted project are still queued"
        assert len(live.webhook.received("doomed")) == 1, "no notification after the deletion"
        assert len(live.smtp.sent("doomed@example.com")) == 1

        # The other project is untouched: data, usage, alerts and ingestion still work.
        assert search_count(query, account, other) == 4
        assert usage(other)["events"] == 4
        expect(alerting.get(f"/v1/projects/{other}/alerts", headers=account.auth), 200)
        expect(ingest_raw(ingestion, other_key, [{"message": "after", "level": "INFO"}]), 202)
        wait_for(lambda: search_count(query, account, other) == 5, 30, "new event in the other project")
        wait_for(lambda: usage(other)["events"] == 5, 30, "usage of the other project")
        assert len(live.webhook.received("survivor")) == 1
    finally:
        close_all(http)


# ---------------------------------------------------------------------------------------------
# F: the Node.js SDK
# ---------------------------------------------------------------------------------------------

NODE_SCRIPT = """
import { LogSphereClient } from %(sdk)s;
const client = new LogSphereClient({
  apiKey: process.env.E2E_KEY, endpoint: process.env.E2E_ENDPOINT,
  service: 'node-checkout', flushIntervalMs: 200,
});
client.info('node order created', { order_id: 'N-1', amount: 12 });
client.error('node payment failed %(canary)s', { order_id: 'N-2' });
client.warn('node slow call', { milliseconds: 900 });
const ok = await client.flush(20000);
const stats = client.stats();
await client.close(5000);
console.log(JSON.stringify({ ok, sent: stats.sent, dropped: stats.droppedTotal }));
"""


@pytest.mark.timeout(120)
def test_f_nodejs_sdk_events_appear_in_search(live, tmp_path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    http = clients(live)
    try:
        account = Account(http["control-plane"], "node")
        canary = "nodecanary-" + uuid.uuid4().hex
        sdk = (ROOT / "sdks" / "nodejs" / "src" / "index.js").as_uri()
        script = tmp_path / "send.mjs"
        script.write_text(NODE_SCRIPT % {"sdk": json.dumps(sdk), "canary": canary}, encoding="utf-8")
        done = subprocess.run(
            [node, str(script)],
            cwd=tmp_path,
            env={"PATH": __import__("os").environ["PATH"], "SystemRoot": __import__("os").environ.get("SystemRoot", ""),
                 "E2E_KEY": account.key, "E2E_ENDPOINT": live.url("ingestion")},
            capture_output=True, text=True, timeout=60,
        )
        assert done.returncode == 0, done.stdout + done.stderr
        assert json.loads(done.stdout.strip().splitlines()[-1]) == {"ok": True, "sent": 3, "dropped": 0}
        assert account.key not in done.stdout + done.stderr

        query = http["query"]
        wait_for(lambda: search_count(query, account) == 3, 30, "node events searchable")
        errors = expect(
            query.post(
                "/v1/logs/search",
                json={"project_id": account.project_id, "time_range": time_range(),
                      "filters": [{"field": "level", "operator": "equals", "value": "ERROR"}],
                      "search_text": canary},
                headers=account.auth,
            ),
            200,
        ).json()["data"]
        assert len(errors) == 1
        event = errors[0]
        assert event["service"] == "node-checkout" and event["message"] == f"node payment failed {canary}"
        assert event["attributes"]["order_id"] == "N-2" and event["environment"] == "production"
        info = expect(
            query.post(
                "/v1/logs/search",
                json={"project_id": account.project_id, "time_range": time_range(),
                      "filters": [{"field": "attributes.order_id", "operator": "equals", "value": "N-1"}]},
                headers=account.auth,
            ),
            200,
        ).json()["data"]
        assert [e["level"] for e in info] == ["INFO"] and info[0]["attributes"]["amount"] == 12
        # A revoked key is refused and the SDK reports the drop instead of hanging.
        expect(http["control-plane"].delete(f"/v1/api-keys/{account.key_id}", headers=account.auth), 204)
        script.write_text(NODE_SCRIPT % {"sdk": json.dumps(sdk), "canary": "x"}, encoding="utf-8")
        refused = subprocess.run(
            [node, str(script)], cwd=tmp_path,
            env={"PATH": __import__("os").environ["PATH"], "SystemRoot": __import__("os").environ.get("SystemRoot", ""),
                 "E2E_KEY": account.key, "E2E_ENDPOINT": live.url("ingestion")},
            capture_output=True, text=True, timeout=60,
        )
        assert refused.returncode == 0, refused.stderr
        outcome = json.loads(refused.stdout.strip().splitlines()[-1])
        assert outcome["ok"] is False and outcome["sent"] == 0 and outcome["dropped"] == 3
        assert search_count(query, account) == 3
    finally:
        close_all(http)


def test_zz_every_process_still_alive_and_clean(live):
    assert live.processes.dead() == {}
    for name in SERVICES:
        stderr = live.processes.output(name, "err")
        assert "Traceback" not in stderr, f"{name}: {stderr[-2000:]}"
        records = [json.loads(line) for line in live.processes.output(name).splitlines() if line.strip().startswith("{")]
        bad = [r for r in records if r.get("level") in ("error", "critical")]
        assert bad == [], f"{name} logged errors: {bad[:3]}"
