import asyncio
import sqlite3
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy.engine import make_url

from logsphere.contracts.errors import Forbidden, NotFound, Unauthorized, Unavailable
from logsphere.contracts.models import ProjectStatus, Quota, Role
from logsphere.contracts.ports import (
    KeyVerifier,
    MappingProvider,
    ProjectAuthorizer,
    ProjectDirectory,
)
from logsphere.control_plane.db import Database
from logsphere.control_plane.main import create_app
from logsphere.control_plane.organizations import set_plan
from logsphere.control_plane.providers import (
    SqlKeyVerifier,
    SqlMappingProvider,
    SqlProjectAuthorizer,
    SqlProjectDirectory,
)


async def setup(h, tag="a"):
    owner = await h.signup(f"{tag}@example.com")
    org = await h.organization(owner)
    project = await h.project(owner, org)
    key = await h.api_key(owner, project)
    return owner, UUID(org), UUID(project), key


def providers(db, settings, clock=None):
    return (
        SqlKeyVerifier(db, settings),
        SqlProjectAuthorizer(db, settings, **({"clock": clock} if clock else {})),
        SqlMappingProvider(db),
        SqlProjectDirectory(db),
    )


async def test_providers_implement_the_ports(h, settings):
    for provider, port in zip(
        providers(h.db, settings),
        (KeyVerifier, ProjectAuthorizer, MappingProvider, ProjectDirectory),
        strict=True,
    ):
        assert isinstance(provider, port)


async def test_principal_reflects_current_configuration(h, settings):
    owner, org, project, key = await setup(h)
    verifier = SqlKeyVerifier(h.db, settings)
    principal = await verifier.verify(key["key"])
    assert (principal.tenant_id, principal.project_id) == (org, project)
    assert principal.key_id == UUID(key["id"])
    assert principal.scopes == {"logs:ingest"}
    assert principal.retention_days == 3 and principal.mapping_version is None
    assert principal.environments == frozenset()
    assert principal.quota == Quota(
        requests_per_second=10, events_per_second=200, bytes_per_second=200_000
    )

    base = f"/v1/projects/{project}"
    await h.call(owner, "POST", f"{base}/environments", 201, json={"name": "prod"})
    await h.call(owner, "POST", f"{base}/field-mappings", 201, json={})
    await h.call(owner, "POST", f"{base}/field-mappings", 201, json={})
    await set_plan(h.ctx, org, "business")
    await h.call(owner, "PUT", f"{base}/retention", 200, json={"retention_days": 20})
    principal = await verifier.verify(key["key"])
    assert principal.environments == {"prod"}
    assert principal.mapping_version == 2 and principal.retention_days == 20
    assert principal.quota.requests_per_second == 200


async def test_verifier_rejects_every_bad_token(h, settings):
    owner, _, _, key = await setup(h)
    token = key["key"]
    verifier = SqlKeyVerifier(h.db, settings)
    last = "A" if token[-1] != "A" else "B"
    unknown_prefix = "ls_ingest_" + "0" * 16 + token[len("ls_ingest_") + 16 :]
    for bad in [
        "",
        "ls_ingest_",
        token[:-1],
        token[:-1] + last,
        token + "x",
        token + "\n",
        token.upper(),
        unknown_prefix,
        owner.access,
        owner.refresh,
        "ls_ingest_" + "x" * 10_000,
        f"ls_ingest_{key['prefix']}_{'A' * 43}",
    ]:
        with pytest.raises(Unauthorized):
            await verifier.verify(bad)
    other = settings.model_copy(update={"secret_key": SecretStr("t" * 40)})
    with pytest.raises(Unauthorized):
        await SqlKeyVerifier(h.db, other).verify(token)
    await verifier.verify(token)


async def test_inactive_project_is_forbidden_only_to_the_real_key_holder(h, settings):
    owner, _, project, key = await setup(h)
    await h.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    verifier = SqlKeyVerifier(h.db, settings)
    with pytest.raises(Forbidden):
        await verifier.verify(key["key"])
    with pytest.raises(Unauthorized):
        await verifier.verify(f"ls_ingest_{key['prefix']}_{'A' * 43}")


async def test_authorizer(h, settings, clock):
    owner, org, project, key = await setup(h, "a")
    outsider, _, other_project, _ = await setup(h, "b")
    viewer = await h.join(owner, str(org), "v@example.com", "viewer")
    authorizer = SqlProjectAuthorizer(h.db, settings, clock=clock)
    context = await authorizer.authorize(owner.access, project)
    assert context.role is Role.OWNER
    assert (context.tenant_id, context.project_id, context.user_id) == (org, project, UUID(owner.id))
    assert (context.retention_days, context.max_query_range_hours) == (3, 72)
    assert context.max_concurrent_queries == 2
    assert (await authorizer.authorize(viewer.access, project)).role is Role.VIEWER

    messages = set()
    for token, target in [(outsider.access, project), (owner.access, other_project),
                          (owner.access, uuid4())]:
        with pytest.raises(NotFound) as error:
            await authorizer.authorize(token, target)
        messages.add((error.value.message, error.value.code))
    assert len(messages) == 1
    for bad in [key["key"], owner.refresh, "junk", ""]:
        with pytest.raises(Unauthorized):
            await authorizer.authorize(bad, project)
    await h.call(viewer, "POST", "/v1/auth/logout", 204)
    with pytest.raises(Unauthorized):
        await authorizer.authorize(viewer.access, project)
    await h.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    with pytest.raises(NotFound):
        await authorizer.authorize(owner.access, project)
    clock.advance(hours=1)
    with pytest.raises(Unauthorized):
        await authorizer.authorize(outsider.access, other_project)


async def test_mapping_and_directory_are_tenant_scoped(h):
    owner, org, project, _ = await setup(h, "a")
    _, other_org, other_project, _ = await setup(h, "b")
    base = f"/v1/projects/{project}/field-mappings"
    await h.call(owner, "POST", base, 201, json={"fields": {"message": "m1"}})
    await h.call(owner, "POST", base, 201, json={"fields": {"message": "m2"}})
    mappings = SqlMappingProvider(h.db)
    first = await mappings.get_mapping(org, project, 1)
    assert first.version == 1 and first.fields == {"message": "m1"}
    assert (await mappings.get_mapping(org, project, 2)).fields == {"message": "m2"}
    assert await mappings.get_mapping(org, project, 3) is None
    assert await mappings.get_mapping(other_org, project, 1) is None
    assert await mappings.get_mapping(org, other_project, 1) is None

    directory = SqlProjectDirectory(h.db)
    state = await directory.get_project_state(org, project)
    assert state.status is ProjectStatus.ACTIVE and state.retention_days == 3
    assert await directory.get_project_state(other_org, project) is None
    assert await directory.get_project_state(org, other_project) is None
    await h.call(owner, "DELETE", f"/v1/projects/{project}", 202)
    state = await directory.get_project_state(org, project)
    assert state.status is ProjectStatus.PENDING_DELETION


async def assert_all_unavailable(db, settings, access, key):
    verifier, authorizer, mappings, directory = providers(db, settings)
    for call in (
        verifier.verify(key),
        authorizer.authorize(access, uuid4()),
        mappings.get_mapping(uuid4(), uuid4(), 1),
        directory.get_project_state(uuid4(), uuid4()),
    ):
        with pytest.raises(Unavailable):
            await call


async def test_database_failures_are_unavailable(h, settings, tmp_path):
    owner, _, _, key = await setup(h)
    # Not a database file.
    broken_path = tmp_path / "broken.db"
    broken_path.write_bytes(b"this is not a sqlite database" * 200)
    missing_tables = tmp_path / "empty.db"
    directory_as_file = tmp_path / "folder.db"
    directory_as_file.mkdir()
    for path in (broken_path, missing_tables, directory_as_file):
        db = Database(f"sqlite+aiosqlite:///{path.as_posix()}")
        try:
            await assert_all_unavailable(db, settings, owner.access, key["key"])
            app = create_app(settings, database=db)
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://test"
            ) as client:
                ready = await client.get("/health/ready")
                response = await client.get("/v1/users/me", headers=owner.auth)
            app.state.control_plane.passwords.close()
            assert ready.status_code == 503
            assert response.status_code == 503
            assert response.json()["error"]["retryable"] is True
            assert "sqlite" not in response.text.lower()
        finally:
            await db.close()
    assert (await h.client.get("/health/ready")).status_code == 200


async def test_a_locked_database_is_unavailable_and_recovers(h, settings):
    owner, org, _, _ = await setup(h)
    db = Database(settings.database_url, busy_timeout_seconds=0.1)
    app = create_app(settings, database=db)
    path = make_url(settings.database_url).database
    blocker = sqlite3.connect(Path(path), isolation_level=None)
    try:
        blocker.execute("BEGIN IMMEDIATE")
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as client:
            url = "/v1/organizations"
            for _ in range(2):
                locked = await client.post(url, headers=owner.auth, json={"name": "n"})
                assert locked.status_code == 503, locked.text
            # Readers keep working while a writer holds the lock.
            assert (await client.get(url, headers=owner.auth)).status_code == 200
            blocker.execute("ROLLBACK")
            assert (await client.post(url, headers=owner.auth, json={"name": "n"})).status_code == 201
    finally:
        blocker.close()
        app.state.control_plane.passwords.close()
        await db.close()


async def test_verification_while_writes_are_in_flight(make_harness, settings):
    one, two = await make_harness(), await make_harness()
    owner, _, project, key = await setup(one)
    verifier = SqlKeyVerifier(two.db, settings)
    url = f"/v1/projects/{project}/field-mappings"
    results = await asyncio.gather(
        *(one.client.post(url, headers=owner.auth, json={}) for _ in range(10)),
        *(verifier.verify(key["key"]) for _ in range(30)),
    )
    assert all(r.status_code == 201 for r in results[:10])
    assert all(p.project_id == project for p in results[10:])


def test_unsupported_in_memory_database():
    with pytest.raises(ValueError):
        Database("sqlite+aiosqlite:///:memory:")
