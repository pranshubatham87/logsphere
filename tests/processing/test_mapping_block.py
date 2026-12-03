"""A batch whose mapping version cannot be found blocks its partition; it is never dead-lettered."""

import pytest

from logsphere.contracts.models import FieldMapping
from tests.processing.test_worker import World, metric


@pytest.fixture
async def world(tmp_path):
    instance = World(tmp_path)
    yield instance
    await instance.store.close()


async def test_missing_mapping_blocks_without_dead_letter_and_resumes_when_found(world):
    world.send("before")
    world.send("lost", mapping_version=42)
    world.send("after")
    worker = world.worker(max_attempts=2)
    before = metric(
        "logsphere_processing_failures_total", stage="mapping", kind="mapping_not_found"
    )
    assert await worker.run_once() == 1  # only "before"
    for _ in range(10):  # far more rounds than max_attempts
        await world.rounds(worker, 1)
    assert world.broker.dead == []
    assert world.broker.position(0) == 1
    assert await world.stored() == ["before"]  # nothing after the blocked batch is stored
    assert metric(
        "logsphere_processing_failures_total", stage="mapping", kind="mapping_not_found"
    ) > before
    world.mappings.add(world.tenant, world.project, FieldMapping(version=42))
    await world.rounds(worker, 2)
    assert await world.stored() == ["after", "before", "lost"]
    assert world.broker.position(0) == 3 and world.broker.dead == []
