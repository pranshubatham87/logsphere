"""Log stores. Adapters are imported lazily so optional drivers stay optional."""

from __future__ import annotations

from logsphere.common.config import Settings
from logsphere.contracts.ports import LogStore

__all__ = ["create_log_store"]


def create_log_store(settings: Settings) -> LogStore:
    if settings.store_backend == "sqlite":
        from logsphere.storage.sqlite import SqliteLogStore

        return SqliteLogStore(settings.store_sqlite_path)
    if settings.store_backend == "clickhouse":
        from logsphere.storage.clickhouse import ClickHouseLogStore

        return ClickHouseLogStore(settings.clickhouse_url)
    raise ValueError("unsupported store backend")
