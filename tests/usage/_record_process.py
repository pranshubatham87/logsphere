"""Run as a separate process by test_recorder: records batches into a shared database file."""

import asyncio
import sys
from uuid import UUID

from logsphere.usage.recorder import SqlUsageRecorder
from tests.usage.helpers import T0, open_database


async def main(path: str, tenant: str, project: str, first: int, last: int) -> None:
    db = await open_database(path)
    recorder = SqlUsageRecorder(db)
    for number in range(first, last):
        await recorder.record_batch(
            tenant_id=UUID(tenant), project_id=UUID(project), batch_id=f"b{number}",
            events=1, byte_count=10, at=T0,
        )
    await db.close()


if __name__ == "__main__":
    asyncio.run(main(sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5])))
