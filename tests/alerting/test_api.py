from __future__ import annotations

import itertools
import json
from uuid import uuid4

import pytest
from sqlalchemy import text

from logsphere.alerting.tables import AlertDestination, AlertHistory, AlertRule, AlertState
from logsphere.contracts.errors import Unavailable
from tests.alerting.support import Actor, make_project, rule_payload, set_project_status, table_rows

WEBHOOK = {"url": "http://127.0.0.1:9/hook?token=abc", "secret": "s3cret-value-0123456789"}


async def create_rule(world, client, actor=None, **overrides):
    response = await client.post(
        f"/v1/projects/{world.project}/alerts",
        headers=(actor or world.admin).headers,
        json=rule_payload(**overrides),
    )
    assert response.status_code == 201, response.text
    return response.json()


async def create_destination(world, client, kind="email", **config):
    body = {"type": "email", "name": "ops", "config": {"to": ["ops@example.com"]}}
    if kind == "webhook":
        body = {"type": "webhook", "name": "hook", "config": config or WEBHOOK}
    response = await client.post(
        f"/v1/projects/{world.project}/destinations", headers=world.admin.headers, json=body
    )
    assert response.status_code == 201, response.text
    return response.json()


# ---------------------------------------------------------------- role matrix


async def test_role_matrix_for_every_endpoint(world):
    """viewer and member read; admin and owner write; everyone gets the 403 before any effect."""
    async with world.client() as client:
        rule = await create_rule(world, client)
        destination = await create_destination(world, client)
        p = world.project
        calls = {
            "list_rules": ("GET", f"/v1/projects/{p}/alerts", None, "read"),
            "history": ("GET", f"/v1/alerts/{rule['id']}/history", None, "read"),
            "list_dest": ("GET", f"/v1/projects/{p}/destinations", None, "read"),
            "create_rule": ("POST", f"/v1/projects/{p}/alerts", rule_payload(name="x"), "write"),
            "patch_rule": ("PATCH", f"/v1/alerts/{rule['id']}", {"name": "renamed"}, "write"),
            "create_dest": (
                "POST",
                f"/v1/projects/{p}/destinations",
                {"type": "email", "name": "d", "config": {"to": ["a@example.com"]}},
                "write",
            ),
            "test_dest": ("POST", f"/v1/destinations/{destination['id']}/test", None, "write"),
        }
        for role in ("viewer", "member"):
            actor = getattr(world, role)
            for name, (method, url, body, kind) in calls.items():
                response = await client.request(method, url, headers=actor.headers, json=body)
                expected = 200 if kind == "read" else 403
                assert response.status_code == expected, (role, name, response.text)
            for method, url in (
                ("DELETE", f"/v1/alerts/{rule['id']}"),
                ("DELETE", f"/v1/destinations/{destination['id']}"),
            ):
                response = await client.request(method, url, headers=actor.headers)
                assert response.status_code == 403, (role, url)
        # nothing changed
        assert (await client.get(f"/v1/projects/{p}/alerts", headers=world.owner.headers)).json()[
            "data"
        ][0]["name"] == "errors"
        for role in ("admin", "owner"):
            actor = getattr(world, role)
            r = await client.patch(
                f"/v1/alerts/{rule['id']}", headers=actor.headers, json={"name": f"by-{role}"}
            )
            assert r.status_code == 200
            assert (
                await client.post(
                    f"/v1/destinations/{destination['id']}/test", headers=actor.headers
                )
            ).status_code in (200, 429)


async def test_authentication_failures(world):
    async with world.client() as client:
        rule = await create_rule(world, client)
        urls = [
            ("GET", f"/v1/projects/{world.project}/alerts"),
            ("GET", f"/v1/alerts/{rule['id']}/history"),
            ("DELETE", f"/v1/alerts/{rule['id']}"),
        ]
        for method, url in urls:
            assert (await client.request(method, url)).status_code == 401
            bad = await client.request(method, url, headers={"Authorization": "Bearer nope"})
            assert bad.status_code == 401
            ingest = await client.request(
                method, url, headers={"Authorization": "Bearer ls_ingest_abc_def"}
            )
            assert ingest.status_code == 401
        # a bad token on an unknown id is still 401, not 404
        bad = await client.get(f"/v1/alerts/{uuid4()}/history", headers={"Authorization": "Bearer nope"})
        assert bad.status_code == 401


async def test_outsiders_and_unknown_ids_get_the_same_404(world):
    other_tenant, other_project = await make_project(world.db)
    outsider = world.authorizer.add(Actor("tok-outsider", other_tenant, other_project, role=world.owner.access.role))
    async with world.client() as client:
        rule = await create_rule(world, client)
        destination = await create_destination(world, client)
        cases = [
            ("GET", f"/v1/projects/{world.project}/alerts", None),
            ("POST", f"/v1/projects/{world.project}/alerts", rule_payload()),
            ("GET", f"/v1/projects/{world.project}/destinations", None),
            ("POST", f"/v1/projects/{world.project}/destinations", {"type": "email", "name": "d", "config": {"to": ["a@example.com"]}}),
            ("PATCH", f"/v1/alerts/{rule['id']}", {"name": "hijack"}),
            ("DELETE", f"/v1/alerts/{rule['id']}", None),
            ("GET", f"/v1/alerts/{rule['id']}/history", None),
            ("DELETE", f"/v1/destinations/{destination['id']}", None),
            ("POST", f"/v1/destinations/{destination['id']}/test", None),
        ]
        unknown = {
            "alerts": f"/v1/alerts/{uuid4()}",
            "destinations": f"/v1/destinations/{uuid4()}",
        }
        for method, url, body in cases:
            foreign = await client.request(method, url, headers=outsider.headers, json=body)
            assert foreign.status_code == 404, (method, url, foreign.text)
            assert foreign.json()["error"]["code"] == "NOT_FOUND"
        missing = [
            await client.patch(unknown["alerts"], headers=outsider.headers, json={"name": "x"}),
            await client.delete(unknown["alerts"], headers=outsider.headers),
            await client.get(unknown["alerts"] + "/history", headers=outsider.headers),
            await client.delete(unknown["destinations"], headers=outsider.headers),
            await client.post(unknown["destinations"] + "/test", headers=outsider.headers),
        ]
        assert {r.status_code for r in missing} == {404}
        # same body shape for an unknown project and for a foreign one
        unknown_project = await client.get(f"/v1/projects/{uuid4()}/alerts", headers=outsider.headers)
        foreign_project = await client.get(f"/v1/projects/{world.project}/alerts", headers=outsider.headers)
        assert unknown_project.status_code == foreign_project.status_code == 404
        assert unknown_project.json()["error"]["message"] == foreign_project.json()["error"]["message"]
        # nothing was changed or leaked
        rules = await table_rows(world.db, AlertRule)
        assert [r.name for r in rules] == ["errors"] and rules[0].deleted_at is None


async def test_inactive_project_is_not_found(world):
    async with world.client() as client:
        await set_project_status(world.db, world.project, "pending_deletion")
        for actor in (world.owner, world.viewer):
            r = await client.get(f"/v1/projects/{world.project}/alerts", headers=actor.headers)
            assert r.status_code == 404
        r = await client.post(
            f"/v1/projects/{world.project}/alerts", headers=world.owner.headers, json=rule_payload()
        )
        assert r.status_code == 404


async def test_authorizer_outage_is_503_not_a_leak(world):
    async with world.client() as client:
        world.authorizer.error = Unavailable("down")
        r = await client.get(f"/v1/projects/{world.project}/alerts", headers=world.owner.headers)
        assert r.status_code == 503


# ----------------------------------------------------------------- validation


@pytest.mark.parametrize(
    "overrides",
    [
        {"window_seconds": 59},  # below the minimum
        {"window_seconds": 0},
        {"window_seconds": -5},
        {"window_seconds": 86_401},  # above alert_max_window_seconds
        {"window_seconds": 8 * 86_400},  # above retention (7 days) and the maximum
        {"threshold": {"operator": "approximately", "value": 1}},
        {"threshold": {"operator": "greater_than", "value": -1}},
        {"threshold": {"operator": "greater_than", "value": "many"}},
        {"threshold": {"operator": "greater_than", "value": 1e30}},
        {"threshold": None},
        {"condition": None},
        {"condition": {"field": "nope", "operator": "equals", "value": "x"}},
        {"condition": {"field": "level", "operator": "gt", "value": 3}},
        {"condition": {"field": "level", "operator": "regex", "value": "x"}},
        {"condition": {"field": "attributes.a b", "operator": "equals", "value": "x"}},
        {"severity": "fatal"},
        {"cooldown_seconds": -1},
        {"cooldown_seconds": 10**9},
        {"name": ""},
        {"name": "x" * 101},
        {"destination_ids": ["not-a-uuid"]},
        {"destination_ids": [str(uuid4())]},  # unknown destination
        {"service": "payments"},  # service belongs to no_logs
        {"kind": "magic"},
        {"extra_field": 1},
    ],
)
async def test_invalid_rules_are_rejected_and_not_stored(world, overrides):
    async with world.client() as client:
        r = await client.post(
            f"/v1/projects/{world.project}/alerts",
            headers=world.admin.headers,
            json=rule_payload(**overrides),
        )
        assert r.status_code == 422, r.text
        assert await table_rows(world.db, AlertRule) == []


async def test_no_logs_rule_shape(world):
    async with world.client() as client:
        base = {"name": "silent", "kind": "no_logs", "window_seconds": 600, "service": "payments"}
        r = await client.post(
            f"/v1/projects/{world.project}/alerts", headers=world.admin.headers, json=base
        )
        assert r.status_code == 201, r.text
        body = r.json()
        assert body["kind"] == "no_logs" and body["service"] == "payments"
        assert body["condition"] is None and body["threshold"] is None
        assert body["state"]["state"] == "NORMAL"
        for bad in (
            {k: v for k, v in base.items() if k != "service"},
            {**base, "threshold": {"operator": "greater_than", "value": 1}},
            {**base, "condition": {"field": "level", "operator": "equals", "value": "ERROR"}},
        ):
            r = await client.post(
                f"/v1/projects/{world.project}/alerts", headers=world.admin.headers, json=bad
            )
            assert r.status_code == 422


async def test_rule_response_and_state_start_normal(world):
    async with world.client() as client:
        rule = await create_rule(world, client, destination_ids=[])
        assert rule["state"]["state"] == "NORMAL"
        assert rule["condition"] == {"field": "level", "operator": "equals", "value": "ERROR"}
        assert rule["threshold"] == {"operator": "greater_than", "value": 5.0}
        assert rule["enabled"] is True


async def test_quota_per_project_and_deleted_rules_do_not_count(world):
    async with world.client() as client:
        ids = [(await create_rule(world, client, name=f"r{i}"))["id"] for i in range(3)]
        r = await client.post(
            f"/v1/projects/{world.project}/alerts", headers=world.admin.headers, json=rule_payload()
        )
        assert r.status_code == 409 and r.json()["error"]["code"] == "ALERT_QUOTA_EXCEEDED"
        assert (await client.delete(f"/v1/alerts/{ids[0]}", headers=world.admin.headers)).status_code == 204
        await create_rule(world, client, name="again")
        # another project has its own quota
        t2, p2 = await make_project(world.db)
        other = world.authorizer.add(Actor("tok-p2", t2, p2, world.owner.access.role))
        r = await client.post(f"/v1/projects/{p2}/alerts", headers=other.headers, json=rule_payload())
        assert r.status_code == 201


async def test_quota_holds_under_concurrent_creates(world):
    import asyncio

    async with world.client() as client:
        results = await asyncio.gather(
            *(
                client.post(
                    f"/v1/projects/{world.project}/alerts",
                    headers=world.admin.headers,
                    json=rule_payload(name=f"c{i}"),
                )
                for i in range(8)
            )
        )
    codes = sorted(r.status_code for r in results)
    assert codes == [201] * 3 + [409] * 5
    assert len(await table_rows(world.db, AlertRule)) == 3


# ------------------------------------------------------------------- updates


async def test_patch_updates_and_history_is_audit_friendly(world):
    async with world.client() as client:
        rule = await create_rule(world, client)
        r = await client.patch(
            f"/v1/alerts/{rule['id']}",
            headers=world.admin.headers,
            json={"threshold": {"operator": "greater_than_or_equal", "value": 9}, "name": "new"},
        )
        assert r.status_code == 200
        assert r.json()["threshold"] == {"operator": "greater_than_or_equal", "value": 9.0}
        # invalid patches change nothing
        for bad in ({"window_seconds": 5}, {"kind": "no_logs"}, {"service": "x"}, {"destination_ids": [str(uuid4())]}):
            assert (
                await client.patch(f"/v1/alerts/{rule['id']}", headers=world.admin.headers, json=bad)
            ).status_code == 422
        history = (
            await client.get(f"/v1/alerts/{rule['id']}/history", headers=world.viewer.headers)
        ).json()
        kinds = [(h["kind"], h["actor_user_id"]) for h in history["data"]]
        assert kinds == [
            ("updated", str(world.admin.access.user_id)),
            ("created", str(world.admin.access.user_id)),
        ]
        assert history["data"][0]["detail"]["fields"] == ["name", "threshold"]
        assert (await client.patch(f"/v1/alerts/{rule['id']}", headers=world.admin.headers, json={"name": "new"})).status_code == 200
        again = (await client.get(f"/v1/alerts/{rule['id']}/history", headers=world.viewer.headers)).json()
        assert len(again["data"]) == 2  # a no-op patch is not a change


async def test_history_pagination_and_survives_delete_of_rule_hidden(world):
    async with world.client() as client:
        rule = await create_rule(world, client)
        for i in range(5):
            await client.patch(
                f"/v1/alerts/{rule['id']}", headers=world.admin.headers, json={"name": f"n{i}"}
            )
        url = f"/v1/alerts/{rule['id']}/history"
        page1 = (await client.get(url, headers=world.viewer.headers, params={"limit": 4})).json()
        assert len(page1["data"]) == 4 and page1["next_cursor"]
        page2 = (
            await client.get(
                url, headers=world.viewer.headers, params={"limit": 4, "cursor": page1["next_cursor"]}
            )
        ).json()
        assert len(page2["data"]) == 2 and page2["next_cursor"] is None
        ids = [h["id"] for h in page1["data"] + page2["data"]]
        assert ids == sorted(ids, reverse=True) and len(set(ids)) == 6
        assert (await client.get(url, headers=world.viewer.headers, params={"limit": 0})).status_code == 422
        assert (await client.get(url, headers=world.viewer.headers, params={"limit": 201})).status_code == 422
        await client.delete(f"/v1/alerts/{rule['id']}", headers=world.admin.headers)
        assert (await client.get(url, headers=world.viewer.headers)).status_code == 404
    # the audit rows still exist
    rows = await table_rows(world.db, AlertHistory)
    assert {r.kind for r in rows} == {"created", "updated", "deleted"}


async def test_delete_is_soft_and_second_delete_is_404(world):
    async with world.client() as client:
        rule = await create_rule(world, client)
        assert (await client.delete(f"/v1/alerts/{rule['id']}", headers=world.admin.headers)).status_code == 204
        assert (await client.delete(f"/v1/alerts/{rule['id']}", headers=world.admin.headers)).status_code == 404
        assert (await client.patch(f"/v1/alerts/{rule['id']}", headers=world.admin.headers, json={"name": "z"})).status_code == 404
        listing = (await client.get(f"/v1/projects/{world.project}/alerts", headers=world.viewer.headers)).json()
        assert listing["data"] == []
    assert len(await table_rows(world.db, AlertRule)) == 1


async def test_material_change_resets_state_and_queues_resolve_for_firing_rule(world):
    from datetime import timedelta

    from logsphere.alerting.tables import NotificationOutbox
    from tests.alerting.support import now

    async with world.client() as client:
        dest = await create_destination(world, client)
        rule = await create_rule(world, client, destination_ids=[dest["id"]])
        incident = str(uuid4())
        async with world.db.transaction() as session:
            state = await session.get(AlertState, __import__("uuid").UUID(rule["id"]))
            state.state, state.incident_id, state.incident_notified = "FIRING", incident, True
            state.since = now() - timedelta(minutes=5)
        r = await client.patch(f"/v1/alerts/{rule['id']}", headers=world.admin.headers, json={"enabled": False})
        assert r.status_code == 200 and r.json()["state"]["state"] == "NORMAL"
    outbox = await table_rows(world.db, NotificationOutbox)
    assert [(o.transition, o.payload_json["incident_id"]) for o in outbox] == [("RESOLVED", incident)]


# --------------------------------------------------------------- destinations


async def test_secrets_are_write_only_and_encrypted_at_rest(world):
    async with world.client() as client:
        created = await create_destination(world, client, "webhook", **WEBHOOK)
        assert created["config"] == {"url": "http://127.0.0.1:9/***", "has_secret": True}
        listing = await client.get(f"/v1/projects/{world.project}/destinations", headers=world.viewer.headers)
        dumped = json.dumps([created, listing.json()])
        assert WEBHOOK["secret"] not in dumped and "token=abc" not in dumped and "secret_enc" not in dumped
    # at rest: neither the plaintext nor a recognizable form of it is in the database file
    async with world.db.read() as session:
        rows = (await session.execute(text("SELECT config_json, secret_enc FROM alert_destinations"))).all()
    flat = json.dumps([list(r) for r in rows])
    assert WEBHOOK["secret"] not in flat
    assert rows[0][1] and rows[0][1].startswith("gAAAA")  # a Fernet token
    raw = open(world.settings.database_url.split("///", 1)[1], "rb").read()
    assert WEBHOOK["secret"].encode() not in raw


async def test_secret_never_reaches_logs(world, capsys):
    import structlog

    async with world.client() as client:
        with structlog.testing.capture_logs() as logs:
            created = await create_destination(world, client, "webhook", **WEBHOOK)
            await client.post(f"/v1/destinations/{created['id']}/test", headers=world.admin.headers)
            await client.post(  # invalid: the error must not echo the secret either
                f"/v1/projects/{world.project}/destinations",
                headers=world.admin.headers,
                json={"type": "webhook", "name": "x", "config": {"url": "ftp://x", "secret": WEBHOOK["secret"]}},
            )
    assert WEBHOOK["secret"] not in json.dumps(logs, default=str)
    assert WEBHOOK["secret"] not in capsys.readouterr().out


@pytest.mark.parametrize(
    "body",
    [
        {"type": "email", "name": "d", "config": {"to": []}},
        {"type": "email", "name": "d", "config": {"to": ["not-an-address"]}},
        {"type": "email", "name": "d", "config": {"to": ["a@example.com"] * 11}},
        {"type": "email", "name": "d", "config": {"to": ["a@example.com"], "url": "x"}},
        {"type": "sms", "name": "d", "config": {}},
        {"type": "webhook", "name": "d", "config": {"url": "https://example.com/h"}},
        {"type": "webhook", "name": "d", "config": {"url": "https://example.com/h", "secret": "short"}},
        {"type": "webhook", "name": "d", "config": {"url": "ftp://example.com/h", "secret": "x" * 20}},
        {"type": "webhook", "name": "d", "config": {"url": "https://user:pw@example.com/h", "secret": "x" * 20}},
        {"type": "webhook", "name": "d", "config": {"url": "http://example.com/h", "secret": "x" * 20}},
        {"type": "webhook", "name": "d", "config": {"url": "https://169.254.169.254/latest", "secret": "x" * 20}},
        {"type": "webhook", "name": "d", "config": {"url": "https://2130706433/", "secret": "x" * 20}},
        {"type": "webhook", "name": "d", "config": {"url": "https://[::ffff:10.0.0.1]/", "secret": "x" * 20}},
        {"type": "webhook", "name": "", "config": {"url": "https://example.com/h", "secret": "x" * 20}},
    ],
)
async def test_invalid_destinations_rejected(world, body):
    async with world.client() as client:
        r = await client.post(
            f"/v1/projects/{world.project}/destinations", headers=world.admin.headers, json=body
        )
        assert r.status_code == 422, r.text
        assert "x" * 20 not in r.text
        assert await table_rows(world.db, AlertDestination) == []


async def test_deleting_a_destination_detaches_it_from_rules(world):
    async with world.client() as client:
        d1 = await create_destination(world, client)
        d2 = await create_destination(world, client)
        rule = await create_rule(world, client, destination_ids=[d1["id"], d2["id"]])
        assert (await client.delete(f"/v1/destinations/{d1['id']}", headers=world.admin.headers)).status_code == 204
        listing = (await client.get(f"/v1/projects/{world.project}/alerts", headers=world.viewer.headers)).json()
        assert listing["data"][0]["destination_ids"] == [d2["id"]]
        assert (await client.delete(f"/v1/destinations/{d1['id']}", headers=world.admin.headers)).status_code == 404
        # a destination of another project cannot be attached
        t2, p2 = await make_project(world.db)
        other = world.authorizer.add(Actor("tok-p2", t2, p2, world.owner.access.role))
        foreign = (await client.post(
            f"/v1/projects/{p2}/destinations", headers=other.headers,
            json={"type": "email", "name": "f", "config": {"to": ["f@example.com"]}},
        )).json()
        r = await client.patch(f"/v1/alerts/{rule['id']}", headers=world.admin.headers, json={"destination_ids": [foreign["id"]]})
        assert r.status_code == 422 and r.json()["error"]["code"] == "UNKNOWN_DESTINATION"


async def test_destination_test_endpoint(world):
    from logsphere.contracts.errors import Unavailable
    from logsphere.notifications.errors import PermanentDeliveryError

    async with world.client() as client:
        hook = await create_destination(world, client, "webhook", **WEBHOOK)
        r = await client.post(f"/v1/destinations/{hook['id']}/test", headers=world.admin.headers)
        assert r.status_code == 200 and r.json() == {"delivered": True}
        notification, config = world.sender.calls[-1]
        assert config["secret"] == WEBHOOK["secret"] and config["url"].endswith("token=abc")
        assert notification.destination_type == "webhook" and notification.idempotency_key.startswith("test:")
        # rate limited per destination
        again = await client.post(f"/v1/destinations/{hook['id']}/test", headers=world.admin.headers)
        assert again.status_code == 429 and "Retry-After" in again.headers
        email = await create_destination(world, client)
        world.sender.error = Unavailable("smtp down")
        assert (await client.post(f"/v1/destinations/{email['id']}/test", headers=world.admin.headers)).status_code == 503
        other = await create_destination(world, client)
        world.sender.error = PermanentDeliveryError("destination_blocked")
        r = await client.post(f"/v1/destinations/{other['id']}/test", headers=world.admin.headers)
        assert r.status_code == 422 and r.json()["error"]["code"] == "DESTINATION_REJECTED"
    assert len(world.sender.calls) == 3


async def test_destination_quota(world):
    async with world.client() as client:
        for _ in range(20):
            await create_destination(world, client)
        r = await client.post(
            f"/v1/projects/{world.project}/destinations", headers=world.admin.headers,
            json={"type": "email", "name": "d", "config": {"to": ["a@example.com"]}},
        )
        assert r.status_code == 409


async def test_listing_is_tenant_scoped(world):
    t2, p2 = await make_project(world.db)
    other = world.authorizer.add(Actor("tok-p2", t2, p2, world.owner.access.role))
    async with world.client() as client:
        await create_rule(world, client, name="mine")
        r = await client.post(f"/v1/projects/{p2}/alerts", headers=other.headers, json=rule_payload(name="theirs"))
        assert r.status_code == 201
        mine = (await client.get(f"/v1/projects/{world.project}/alerts", headers=world.viewer.headers)).json()
        theirs = (await client.get(f"/v1/projects/{p2}/alerts", headers=other.headers)).json()
        assert [x["name"] for x in mine["data"]] == ["mine"]
        assert [x["name"] for x in theirs["data"]] == ["theirs"]
        # the other tenant's token cannot read ours even with our rule id
        assert (await client.get(f"/v1/alerts/{mine['data'][0]['id']}/history", headers=other.headers)).status_code == 404


async def test_health_and_ready(world):
    async with world.client() as client:
        assert (await client.get("/health/live")).status_code == 200
        assert (await client.get("/health/ready")).status_code == 200
