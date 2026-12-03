"""The migrations produce exactly the models' schema, in both directions, concurrently."""

import re
import subprocess
import sys

import pytest
import sqlalchemy as sa
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from sqlalchemy.dialects import sqlite

from logsphere.common.orm import import_all_tables
from logsphere.control_plane.db import Database
from logsphere.control_plane.tables import Base
from logsphere.migrations import runner

import_all_tables()

# Every registered table module (control plane, alerting, usage) is covered.
CONTROL_TABLES = {t.name for t in Base.metadata.sorted_tables}
HEAD = "0004"


def only_control(obj, name, type_, reflected, compare_to) -> bool:
    table = name if type_ == "table" else getattr(getattr(obj, "table", None), "name", None)
    return table is None or table in CONTROL_TABLES


@pytest.fixture
def url(tmp_path) -> str:
    return f"sqlite+aiosqlite:///{(tmp_path / 'm.db').as_posix()}"


def sync_engine(url: str) -> sa.Engine:
    return sa.create_engine(url.replace("+aiosqlite", ""))


def norm(sql: str) -> str:
    return re.sub(r"[\s`\"()]", "", sql).lower()


def describe_metadata() -> dict:
    out = {}
    for table in Base.metadata.sorted_tables:
        if table.name not in CONTROL_TABLES:
            continue
        info = {
            "columns": {
                c.name: (c.type.compile(dialect=sqlite.dialect()).upper(), c.nullable)
                for c in table.columns
            },
            "pk": tuple(c.name for c in table.primary_key.columns),
            "fks": {
                (fk.name, tuple(e.parent.name for e in fk.elements),
                 fk.elements[0].column.table.name, tuple(e.column.name for e in fk.elements),
                 (fk.ondelete or "").upper())
                for fk in table.foreign_key_constraints
            },
            "uniques": {
                (u.name, tuple(c.name for c in u.columns))
                for u in table.constraints if isinstance(u, sa.UniqueConstraint)
            },
            "indexes": {(i.name, tuple(c.name for c in i.columns), bool(i.unique)) for i in table.indexes},
            "checks": {
                (c.name, norm(str(c.sqltext)))
                for c in table.constraints if isinstance(c, sa.CheckConstraint)
            },
        }
        out[table.name] = info
    return out


def describe_database(engine: sa.Engine) -> dict:
    inspector = sa.inspect(engine)
    out = {}
    for name in inspector.get_table_names():
        if name not in CONTROL_TABLES:
            continue
        out[name] = {
            "columns": {
                c["name"]: (str(c["type"]).upper(), c["nullable"])
                for c in inspector.get_columns(name)
            },
            "pk": tuple(inspector.get_pk_constraint(name)["constrained_columns"]),
            "fks": {
                (fk["name"], tuple(fk["constrained_columns"]), fk["referred_table"],
                 tuple(fk["referred_columns"]), (fk["options"].get("ondelete") or "").upper())
                for fk in inspector.get_foreign_keys(name)
            },
            "uniques": {
                (u["name"], tuple(u["column_names"])) for u in inspector.get_unique_constraints(name)
            },
            "indexes": {
                (i["name"], tuple(i["column_names"]), bool(i["unique"]))
                for i in inspector.get_indexes(name)
            },
            "checks": {
                (c["name"], norm(c["sqltext"])) for c in inspector.get_check_constraints(name)
            },
        }
    return out


def current_revision(engine: sa.Engine) -> str | None:
    with engine.connect() as connection:
        return MigrationContext.configure(connection).get_current_revision()


def test_upgrade_head_equals_the_models_exactly(url):
    runner.upgrade(url)
    engine = sync_engine(url)
    expected, actual = describe_metadata(), describe_database(engine)
    assert set(actual) == set(expected)
    for table in expected:
        for key in expected[table]:
            assert actual[table][key] == expected[table][key], (table, key)
    with engine.connect() as connection:
        context = MigrationContext.configure(connection, opts={"compare_type": True, "include_object": only_control})
        assert compare_metadata(context, Base.metadata) == []
    engine.dispose()


def test_downgrade_to_base_and_back(url):
    runner.upgrade(url)
    runner.downgrade(url, "0001")
    engine = sync_engine(url)
    tables = set(sa.inspect(engine).get_table_names())
    assert "personal_access_tokens" not in tables and "users" in tables
    assert "verified_at" not in {c["name"] for c in sa.inspect(engine).get_columns("users")}
    runner.downgrade(url, "base")
    assert set(sa.inspect(engine).get_table_names()) == {"alembic_version"}
    runner.upgrade(url)
    assert current_revision(engine) == HEAD
    engine.dispose()


def test_upgrade_twice_changes_nothing(url):
    runner.upgrade(url)
    engine = sync_engine(url)
    before = describe_database(engine)
    runner.upgrade(url)
    assert describe_database(engine) == before
    assert current_revision(engine) == HEAD
    engine.dispose()


def test_two_processes_upgrading_at_once(url):
    code = f"from logsphere.migrations.runner import upgrade; upgrade({url!r})"
    processes = [
        subprocess.Popen(
            [sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        for _ in range(3)
    ]
    results = [(p.wait(timeout=120), p.stderr.read()) for p in processes]
    assert [r[0] for r in results] == [0, 0, 0], results
    engine = sync_engine(url)
    assert current_revision(engine) == HEAD
    assert describe_database(engine) == describe_metadata()
    engine.dispose()


def test_failed_migration_rolls_back_completely(url, monkeypatch):
    """DDL is transactional: a failure leaves no half-applied revision."""
    runner.upgrade(url, "0001")
    engine = sync_engine(url)
    with engine.begin() as connection:
        connection.execute(sa.text("CREATE TABLE mfa_challenges (x INTEGER)"))  # blocks 0002
    with pytest.raises(Exception):
        runner.upgrade(url)
    inspector = sa.inspect(engine)
    assert current_revision(engine) == "0001"
    assert "email_verification_tokens" not in inspector.get_table_names()
    assert "verified_at" not in {c["name"] for c in inspector.get_columns("users")}
    engine.dispose()


async def test_create_schema_matches_migrations(url, tmp_path):
    other = f"sqlite+aiosqlite:///{(tmp_path / 'c.db').as_posix()}"
    runner.upgrade(url)
    db = Database(other)
    await db.create_schema()
    await db.close()
    a, b = sync_engine(url), sync_engine(other)
    assert describe_database(a) == describe_database(b)
    a.dispose()
    b.dispose()


def test_all_registered_table_modules_are_in_the_metadata():
    assert {"alert_rules", "alert_state", "alert_history", "alert_destinations",
            "notification_outbox", "usage_hourly", "usage_batches", "users"} <= CONTROL_TABLES


def test_0003_round_trip_keeps_earlier_tables(url):
    runner.upgrade(url)
    engine = sync_engine(url)
    full = describe_database(engine)
    runner.downgrade(url, "0002")
    tables = set(sa.inspect(engine).get_table_names())
    assert not tables & {"alert_rules", "alert_state", "alert_history", "alert_destinations",
                         "notification_outbox", "usage_hourly", "usage_batches"}
    assert {"users", "personal_access_tokens", "projects"} <= tables
    assert current_revision(engine) == "0002"
    runner.upgrade(url)
    assert describe_database(engine) == full == describe_metadata()
    engine.dispose()


def test_0004_round_trip_adds_and_removes_the_outbox_column(url):
    runner.upgrade(url)
    engine = sync_engine(url)
    full = describe_database(engine)
    assert "redriven_at" in {c["name"] for c in sa.inspect(engine).get_columns("notification_outbox")}
    runner.downgrade(url, "0003")
    columns = {c["name"] for c in sa.inspect(engine).get_columns("notification_outbox")}
    assert "redriven_at" not in columns and current_revision(engine) == "0003"
    # The rest of the table, its indexes and constraints survive the SQLite table rebuild.
    runner.upgrade(url)
    assert describe_database(engine) == full == describe_metadata()
    engine.dispose()
