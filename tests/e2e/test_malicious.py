"""Blueprint test 5: hostile payloads, log injection and secrets."""

from __future__ import annotations

import asyncio
import json
import logging
import uuid

from logsphere.contracts.ports import PROCESSING_GROUP
from logsphere_sdk import LogSphereHandler
from tests.e2e.harness import (
    PASSWORD,
    bearer,
    database_bytes,
    expect,
    json_lines,
    serve,
    time_range,
)


async def post_raw(stack, key: str, body: bytes):
    return await stack.ingestion.post(
        "/v1/ingest/logs",
        content=body,
        headers={**bearer(key), "Content-Type": "application/json"},
    )


def batch(*events: str) -> bytes:
    return ('{"environment":"production","events":[' + ",".join(events) + "]}").encode()


async def test_huge_deep_and_malformed_requests_are_refused_cleanly(stack):
    # A large plan, so that quotas do not answer before validation does.
    tenant = await stack.tenant("hostile", plan="enterprise")
    good = '{"message":"fine"}'
    deep_event = "{" + '"a":{' * 20 + "}" * 21
    cases: list[tuple[str, bytes, int]] = [
        ("body over 1 MiB", batch('{"message":"' + "A" * 1_100_000 + '"}'), 413),
        ("event over 64 KiB", batch(good, '{"message":"' + "A" * 70_000 + '"}'), 422),
        ("too many events", batch(*[good] * 501), 413),
        ("too many fields", batch(json.dumps({f"f{i}": i for i in range(1001)})), 422),
        ("key too long", batch(json.dumps({"k" * 300: 1})), 422),
        ("event nested too deeply", batch(good, deep_event), 422),
        ("100k nested arrays", batch('{"a":' + "[" * 100_000 + "]" * 100_000 + "}"), 400),
        ("unterminated nesting", b"[" * 500_000, 400),
        ("not json", b"this is not json", 400),
        ("truncated json", batch(good)[:-3], 400),
        ("empty body", b"", 400),
        ("top level array", b"[1,2,3]", 400),
        ("invalid utf-8", batch('{"message":"x"}').replace(b"x", b"\xff\xfe"), 400),
        ("NaN", batch('{"n":NaN}'), 400),
        ("Infinity", batch('{"n":-Infinity}'), 400),
        ("float overflow", batch('{"n":1e999999}'), 422),
        ("huge integer", batch('{"n":' + "9" * 10_000 + "}"), 400),
        ("integer over 64 bit", batch('{"n":99999999999999999999999}'), 422),
        ("duplicate keys", batch('{"level":"INFO","level":"ERROR"}'), 400),
        ("null byte", batch('{"message":"a\\u0000b"}'), 422),
        ("lone surrogate", batch('{"message":"\\ud800"}'), 422),
        ("control char in key", batch('{"a\\nb":1}'), 422),
        ("empty key", batch('{"":1}'), 422),
        ("event is a string", batch('"just text"'), 422),
        ("bad event id", batch('{"event_id":"has space"}'), 422),
        ("duplicate event ids", batch('{"event_id":"a"}', '{"event_id":"a"}'), 422),
        ("injected environment", b'{"environment":"prod\\nERROR","events":[{}]}', 400),
        ("no events", batch(), 400),
        ("raw control characters", batch('{"message":"a\nb"}'), 400),
    ]
    for name, body, status in cases:
        response = await post_raw(stack, tenant.key, body)
        assert response.status_code == status, f"{name}: {response.status_code} {response.text[:300]}"
        error = response.json()
        assert set(error) == {"error", "request_id"}, name
        assert "AAAAAAAA" not in response.text and len(response.content) < 20_000, name
    mixed = await post_raw(stack, tenant.key, batch(good, '"bad"', good, '{"":1}'))
    assert [d["index"] for d in mixed.json()["error"]["details"]] == [1, 3]
    compressed = await stack.ingestion.post(
        "/v1/ingest/logs",
        content=batch(good),
        headers={**bearer(tenant.key), "Content-Encoding": "gzip"},
    )
    expect(compressed, 400)

    async def chunks():
        for _ in range(40):
            yield b" " * 65_536

    chunked = await stack.ingestion.post(
        "/v1/ingest/logs", content=chunks(), headers=bearer(tenant.key)
    )
    expect(chunked, 413)

    assert await stack.lag() == 0, "a refused request queued something"
    expect(await post_raw(stack, tenant.key, batch(good)), 202)
    await stack.drain()
    assert len(await stack.all_events(tenant)) == 1


async def test_awkward_but_valid_events_are_stored_without_poisoning_anything(stack):
    tenant = await stack.tenant("awkward", plan="enterprise")
    nested: dict = {"leaf": 1}
    for _ in range(14):
        nested = {"n": nested}
    awkward = [
        {"event_id": "empty"},
        {"event_id": "deep", "value": nested},
        {"event_id": "types", "level": {"x": 1}, "message": ["a"], "service": 5, "timestamp": "no"},
        {"event_id": "longs", "message": "m" * 60_000},
        {"event_id": "run", "blob": "a" * 60_000},
        {"event_id": "sql", "message": "'); DROP TABLE logs;--", "service": "' OR 1=1 --"},
        {"event_id": "keys", "a.b": 1, "$where": "x", "__proto__": {"x": 1}, "_logsphere": "mine"},
        {"event_id": "html", "message": "<script>alert(1)</script> %s %n ${jndi:ldap://x}"},
        {"event_id": "uni", "message": "snowman \u2603 rtl \u202e end"},
        {"event_id": "future", "timestamp": "9999-12-31T23:59:59Z"},
        {"event_id": "past", "timestamp": -5},
        {"event_id": "retention", "expires_at": "9999-01-01", "retention_days": 99999},
    ]
    await stack.accept(tenant.key, awkward)
    await stack.drain()
    assert await stack.dead_letters() == []
    stored = {e["event_id"]: e for e in await stack.all_events(tenant)}
    assert set(stored) == {e["event_id"] for e in awkward}
    assert stored["sql"]["message"] == "'); DROP TABLE logs;--"
    assert stored["sql"]["service"] == "' OR 1=1 --"
    assert stored["html"]["message"] == awkward[7]["message"]
    assert stored["uni"]["message"] == awkward[8]["message"]
    assert stored["keys"]["attributes"]["_logsphere_customer"] == "mine"
    # The platform decides expiry, not the event.
    lifetimes = stack.rows("SELECT DISTINCT expires_us - received_us FROM logs")
    assert lifetimes == [(7 * 86_400 * 1_000_000,)], "the project's retention, capped by the plan"
    for event_id in stored:
        response = await stack.query.get(
            f"/v1/logs/{event_id}", params={"project_id": tenant.project_id}, headers=tenant.auth
        )
        expect(response, 200)


async def test_line_breaks_and_fake_prefixes_stay_inside_one_event(stack, platform_logs):
    tenant = await stack.tenant("inject")
    forged = (
        "user logged in\r\n"
        '{"level":"error","service":"control-plane","event":"forged-platform-line"}\n'
        "2026-11-30T00:00:00Z FATAL [admin] forged-text-line\x1b[2J\u2028"
    )
    await stack.accept(
        tenant.key,
        [{"event_id": "inject", "level": "INFO", "message": forged, "service": "app\nFATAL"}],
    )
    # The same text through paths the platform logs about.
    expect(await stack.ingest("ls_ingest_bad\tforged-platform-line", [{"m": 1}]), 401)
    expect(await stack.ingest(tenant.key, [{"message": forged, "": 1}]), 422)
    bad = await stack.ingestion.post(
        "/v1/ingest/logs?x=%0Aforged-platform-line", content=forged, headers=bearer(tenant.key)
    )
    expect(bad, 400)
    await stack.query.get(
        "/v1/logs/%0Aforged-platform-line",
        params={"project_id": tenant.project_id},
        headers={**tenant.auth, "X-Request-ID": "forged-platform-line"},
    )
    await stack.drain()

    events = await stack.all_events(tenant)
    assert len(events) == 1, "line breaks must not create events"
    assert events[0]["message"] == forged and events[0]["level"] == "INFO"
    assert events[0]["service"] == "app\nFATAL"
    errors = [{"field": "level", "operator": "in", "value": ["ERROR", "FATAL"]}]
    assert await stack.all_events(tenant, filters=errors) == []

    output = platform_logs.getvalue()
    records = json_lines(output)
    assert records and all(r["service"] == "e2e" for r in records)
    assert "forged" not in output, "customer text reached the platform's own logs"


def plant() -> tuple[dict[str, str], list[dict]]:
    """Events carrying a distinct canary in each place a secret commonly turns up."""
    names = (
        "top_password nested_key header_auth header_cookie list_apikey suffix_key text_assign "
        "text_json text_bearer url_userinfo url_query jwt exception_text sdk_style custom_field "
        "mapped_message service_text key_in_attr nested_attributes escaped_json basic_auth "
        "private_key long_run_tail raw_only quoted_spaces env_style"
    ).split()
    c = {name: "CANARY" + uuid.uuid4().hex for name in names}
    jwt = f"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIx{c['jwt']}.sig{c['jwt']}"
    events = [
        {"event_id": "1", "message": "a", "password": c["top_password"]},
        {"event_id": "2", "message": "b", "user": {"auth": [{"Pass-Word": c["nested_key"]}]}},
        {
            "event_id": "3",
            "message": "c",
            "headers": {
                "Authorization": f"Token {c['header_auth']}",
                "Set-Cookie": f"sid={c['header_cookie']}",
            },
        },
        {"event_id": "4", "message": "d", "calls": [{"X-API-Key": c["list_apikey"]}]},
        {"event_id": "5", "message": "e", "db_user_password": c["suffix_key"]},
        {"event_id": "6", "message": f"login failed password={c['text_assign']} for bob"},
        {"event_id": "7", "message": 'body {"api_key": "' + c["text_json"] + '"}'},
        {"event_id": "8", "message": f"sent Authorization: Bearer {c['text_bearer']}"},
        {"event_id": "9", "message": f"connect postgres://svc:{c['url_userinfo']}@db:5432/x"},
        {"event_id": "10", "message": f"GET /cb?client_secret={c['url_query']}&state=1"},
        {"event_id": "11", "message": f"token was {jwt} ok"},
        {"event_id": "12", "message": "boom", "exception": f"Err: secret='{c['exception_text']}'"},
        {"event_id": "13", "message": "sdk", "attributes": {"token": c["sdk_style"]}},
        {"event_id": "14", "message": "m", "profile": {"national_id": c["custom_field"]}},
        {"event_id": "15", "auth": {"password": c["mapped_message"]}},
        {"event_id": "16", "message": "s", "service": f"worker token={c['service_text']}"},
        {"event_id": "17", "message": f"x ls_ingest_{c['key_in_attr']}", "note": f"ls_ingest_{c['key_in_attr']}"},
        {"event_id": "18", "message": "n", "attributes": {"a": {"refreshToken": c["nested_attributes"]}}},
        {"event_id": "19", "message": json.dumps({"inner": json.dumps({"password": c["escaped_json"]})})},
        {"event_id": "20", "message": f"proxy said Basic {c['basic_auth']}"},
        {"event_id": "21", "message": "k", "privateKey": f"-----BEGIN-----{c['private_key']}"},
        {"event_id": "22", "message": "z" * 2000 + f".password={c['long_run_tail']}"},
        {"event_id": "23", "message": "r", "ignored": {"cvv": c["raw_only"]}},
        {"event_id": "24", "message": f'password="two words {c["quoted_spaces"]}"'},
        {"event_id": "25", "message": f"env DB_PASSWORD={c['env_style']}"},
    ]
    return c, events


async def test_secrets_never_reach_the_log_database(stack, platform_logs):
    tenant = await stack.tenant("secrets", plan="enterprise")
    expect(
        await stack.control.post(
            f"/v1/projects/{tenant.project_id}/field-mappings",
            json={
                # A mapping that points a canonical field at a secret.
                "fields": {"request_id": "auth.password"},
                "redact_fields": ["national_id"],
            },
            headers=tenant.auth,
        ),
        201,
    )
    canaries, events = plant()
    await stack.accept(tenant.key, events)
    # The platform's own key logged by mistake, and a secret in a refused batch.
    await stack.accept(tenant.key, [{"event_id": "own", "note": f"using {tenant.key}"}])
    refused = "CANARY" + uuid.uuid4().hex
    response = await stack.ingest(tenant.key, [{"password": refused, "": 1}])
    expect(response, 422)
    assert refused not in response.text

    # And the way an application would really leak: the logging handler.
    sdk_secret = "CANARY" + uuid.uuid4().hex
    async with serve(stack.apps["ingestion"]) as url:

        def log_through_handler() -> None:
            handler = LogSphereHandler(api_key=tenant.key, endpoint=url, flush_interval=60)
            application = logging.getLogger("customer.app")
            application.addHandler(handler)
            application.propagate = False
            try:
                try:
                    raise RuntimeError(f"auth failed password={sdk_secret}")
                except RuntimeError:
                    application.exception(
                        "request failed", extra={"authorization": sdk_secret, "token": sdk_secret}
                    )
            finally:
                application.removeHandler(handler)
                application.propagate = True
                handler.close()

        await asyncio.to_thread(log_through_handler)

    await stack.drain()
    stored = await stack.all_events(tenant)
    assert len(stored) == len(events) + 2 and await stack.dead_letters() == []

    everything = json.dumps(stored)
    for event in stored:
        single = await stack.query.get(
            f"/v1/logs/{event['event_id']}",
            params={"project_id": tenant.project_id},
            headers=tenant.auth,
        )
        everything += expect(single, 200).text
    disk = database_bytes(stack.settings.store_sqlite_path)
    everything_bytes = disk + everything.encode()
    all_secrets = canaries | {"refused_batch": refused, "sdk_handler": sdk_secret}
    leaked = sorted(n for n, v in all_secrets.items() if v.encode() in everything_bytes)
    assert leaked == [], f"secrets readable in the log database or query results: {leaked}"
    assert tenant.key.encode() not in everything_bytes
    assert "[REDACTED]" in everything

    output = platform_logs.getvalue()
    assert [n for n, v in all_secrets.items() if v in output] == []
    assert tenant.key not in output and tenant.token not in output

    metadata = database_bytes(stack.settings.database_url.split("///", 1)[1])
    for label, value in (
        ("password", PASSWORD),
        ("access token", tenant.token),
        ("refresh token", tenant.refresh),
        ("ingestion key", tenant.key),
        ("ingestion key secret", tenant.key.split("_", 3)[3]),
    ):
        assert value.encode() not in metadata, f"{label} stored in clear text in the metadata"


async def test_free_text_cookie_and_authorization_secrets_are_redacted(stack):
    """Blueprint section 11 names authorization headers and session cookies.

    These are the forms in which web servers and HTTP clients print them.
    """
    tenant = await stack.tenant("headers")
    canaries = {
        name: "CANARY" + uuid.uuid4().hex
        for name in ("cookie_line", "set_cookie_line", "authorization_token", "session_id")
    }
    await stack.accept(
        tenant.key,
        [
            {"message": f"request headers Cookie: session={canaries['cookie_line']}; theme=dark"},
            {"message": f"response Set-Cookie: sid={canaries['set_cookie_line']}; HttpOnly"},
            {"message": f"upstream got Authorization: Token {canaries['authorization_token']}"},
            {"message": f"resumed sessionid={canaries['session_id']}"},
        ],
    )
    await stack.drain()
    assert len(await stack.all_events(tenant)) == 4
    disk = database_bytes(stack.settings.store_sqlite_path)
    leaked = sorted(n for n, v in canaries.items() if v.encode() in disk)
    assert leaked == [], f"stored in clear text: {leaked}"


async def test_hostile_events_are_not_dead_lettered_or_slow(stack):
    """Worst case shapes for the redaction patterns, within the accepted limits."""
    tenant = await stack.tenant("slow", plan="enterprise")
    hostile = [
        "eyJ" * 20_000,
        "password" * 7_000,
        "password=" * 6_000,
        "a://" * 14_000,
        "bearer " * 8_000,
        'token="' + "\\" * 30_000,
        "\\\\\\\"" * 8_000,
        ("a." * 500 + " ") * 55,
    ]
    for i, text in enumerate(hostile):
        await stack.accept(tenant.key, [{"event_id": f"h{i}", "message": text}])
    async with asyncio.timeout(30):
        await stack.drain()
    assert len(await stack.all_events(tenant)) == len(hostile)
    assert await stack.dead_letters() == []
    assert await stack.broker.lag(PROCESSING_GROUP) == 0
    expect(
        await stack.query.post(
            "/v1/logs/search",
            json={"project_id": tenant.project_id, "time_range": time_range()},
            headers=tenant.auth,
        ),
        200,
    )
