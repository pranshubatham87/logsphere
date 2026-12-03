import pytest
from pydantic import ValidationError

from logsphere.common.config import Settings

BASE = {
    "_env_file": None,
    "env": "production",
    "secret_key": "x" * 32,
    "ratelimit_backend": "redis",
    "redis_url": "redis://cache:6379/0",
}
MANAGED = {
    "database_url": "postgresql+asyncpg://u:p@db/logsphere",
    "broker_backend": "kafka",
    "kafka_bootstrap_servers": "kafka:9092",
    "store_backend": "clickhouse",
    "clickhouse_url": "http://clickhouse:8123/logs",
}


def test_production_accepts_managed_infrastructure():
    assert Settings(**BASE, **MANAGED).allow_single_node is False


@pytest.mark.parametrize(
    "local",
    [
        {"database_url": "sqlite+aiosqlite:///./m.db"},
        {"broker_backend": "sqlite"},
        {"store_backend": "sqlite"},
    ],
)
def test_production_refuses_single_node_storage_without_consent(local):
    with pytest.raises(ValidationError, match="single-host SQLite"):
        Settings(**BASE, **{**MANAGED, **local})
    assert Settings(**BASE, **{**MANAGED, **local}, allow_single_node=True)


def test_production_refuses_a_short_deletion_grace():
    with pytest.raises(ValidationError, match="deletion_grace_seconds"):
        Settings(**BASE, **MANAGED, deletion_grace_seconds=1)


def test_production_is_the_default_environment():
    with pytest.raises(ValidationError):
        Settings(_env_file=None, secret_key="x" * 32)
