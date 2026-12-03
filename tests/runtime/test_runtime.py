import asyncio
from datetime import UTC, datetime

import httpx
import pytest

from logsphere import runtime
from logsphere.common.config import Settings


def local_settings(tmp_path, **overrides) -> Settings:
    root = tmp_path.as_posix()
    values = {
        "env": "test",
        "secret_key": "x" * 32,
        "database_url": f"sqlite+aiosqlite:///{root}/metadata.db",
        "broker_sqlite_path": f"{root}/broker.db",
        "store_sqlite_path": f"{root}/logs.db",
        **overrides,
    }
    return Settings(_env_file=None, **values)


@pytest.mark.parametrize("service", runtime.API_SERVICES)
async def test_each_api_starts_and_reports_ready(tmp_path, service):
    async with runtime.api_application(service, local_settings(tmp_path)) as app:
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
            assert (await client.get("/health/live")).status_code == 200
            ready = await client.get("/health/ready")
    assert ready.status_code == 200, ready.text


async def test_unknown_service_is_refused(tmp_path):
    with pytest.raises(ValueError):
        async with runtime.api_application("billing", local_settings(tmp_path)):
            pass


async def test_all_services_can_start_at_once_on_fresh_files(tmp_path):
    settings = local_settings(tmp_path)

    async def start(service):
        async with runtime.api_application(service, settings):
            await asyncio.sleep(0)

    await asyncio.gather(*(start(s) for s in runtime.API_SERVICES * 2))


async def test_worker_starts_and_stops_cleanly(tmp_path):
    stop = asyncio.Event()
    task = asyncio.create_task(runtime.run_worker(local_settings(tmp_path), stop))
    await asyncio.sleep(1.0)
    assert not task.done()
    stop.set()
    await asyncio.wait_for(task, 20)


async def test_worker_fails_loudly_if_a_background_task_dies(tmp_path, monkeypatch):
    async def broken(self, stop, poll_seconds=60.0):
        raise RuntimeError("deletion loop died")

    monkeypatch.setattr(runtime.DeletionWorker, "run_forever", broken)
    with pytest.raises(RuntimeError, match="deletion loop died"):
        await asyncio.wait_for(runtime.run_worker(local_settings(tmp_path), asyncio.Event()), 20)


async def test_alert_history_purge_runs_in_maintenance_and_its_failure_is_isolated(
    tmp_path, monkeypatch
):
    calls = []

    async def failing_purge(database, **kwargs):
        calls.append("alerts")
        raise RuntimeError("metadata database down")

    class Store:
        async def purge_expired(self, now):
            calls.append("logs")
            return 0

    monkeypatch.setattr(runtime, "purge_old", failing_purge)
    settings = local_settings(tmp_path)
    db = runtime.Database(settings.database_url)
    try:
        await runtime.run_maintenance(settings, Store(), object(), database=db)
    finally:
        await db.close()
    assert calls == ["alerts", "logs"]


async def test_maintenance_failure_of_one_task_does_not_skip_the_other():
    calls = []

    class Store:
        async def purge_expired(self, now):
            calls.append("logs")
            raise RuntimeError("storage down")

    class Broker:
        async def purge_dead_letters(self, older_than):
            calls.append("dead_letters")
            return 0

    settings = Settings(_env_file=None, env="test", secret_key="x" * 32)
    await runtime.run_maintenance(settings, Store(), Broker(), now=lambda: datetime.now(UTC))
    assert calls == ["logs", "dead_letters"]
