"""Modules that declare tables on the shared declarative Base.

Importing them registers their tables for create_all and for migrations.
"""

from __future__ import annotations

import importlib

TABLE_MODULES = (
    "logsphere.control_plane.tables",
    "logsphere.alerting.tables",
    "logsphere.usage.tables",
)


def import_all_tables() -> None:
    for name in TABLE_MODULES:
        try:
            importlib.import_module(name)
        except ModuleNotFoundError as exc:
            # A component that is not built yet is skipped; any other import error is real.
            if exc.name != name:
                raise
