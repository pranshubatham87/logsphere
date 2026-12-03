"""Switching to WAL fails at once, without the busy handler, while another connection holds a lock."""

import asyncio
import sqlite3

import pytest

from logsphere.contracts.errors import Unavailable
from logsphere.control_plane.db import Database


def locked_database(path) -> sqlite3.Connection:
    holder = sqlite3.connect(path, isolation_level=None)
    holder.execute("CREATE TABLE holder (x)")
    holder.execute("BEGIN EXCLUSIVE")
    return holder


async def test_create_schema_waits_for_a_temporary_lock(tmp_path):
    path = tmp_path / "m.db"
    holder = locked_database(path)
    db = Database(f"sqlite+aiosqlite:///{path.as_posix()}", busy_timeout_seconds=0.05)
    try:
        task = asyncio.create_task(db.create_schema())
        await asyncio.sleep(0.5)
        assert not task.done()
        holder.execute("COMMIT")
        await task
        await db.ping()
        # A fresh connection: the holder still has the old mode cached.
        fresh = sqlite3.connect(path)
        try:
            assert fresh.execute("PRAGMA journal_mode").fetchone()[0] == "wal"
        finally:
            fresh.close()
    finally:
        holder.close()
        await db.close()


async def test_create_schema_gives_up_after_the_deadline(tmp_path):
    path = tmp_path / "m.db"
    holder = locked_database(path)
    db = Database(
        f"sqlite+aiosqlite:///{path.as_posix()}", busy_timeout_seconds=0.05, lock_timeout_seconds=0.3
    )
    try:
        with pytest.raises(Unavailable):
            await asyncio.wait_for(db.create_schema(), 5)
    finally:
        holder.close()
        await db.close()
