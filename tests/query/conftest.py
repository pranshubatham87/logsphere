import pytest

from logsphere.common.config import Settings
from tests.query.fakes import SECRET, FakeAuthorizer, FakeStore, Tenant, serve_app


@pytest.fixture
def alice() -> Tenant:
    return Tenant("alice")


@pytest.fixture
def bob() -> Tenant:
    return Tenant("bob")


@pytest.fixture
def store() -> FakeStore:
    return FakeStore()


@pytest.fixture
def settings() -> Settings:
    return Settings(_env_file=None, env="test", secret_key=SECRET)


@pytest.fixture
def authorizer(alice, bob) -> FakeAuthorizer:
    return FakeAuthorizer(alice, bob)


@pytest.fixture
def serve(settings, authorizer, store):
    """async with serve() as (client, app)."""

    def _serve(**overrides):
        overrides.setdefault("settings", settings)
        return serve_app(authorizer=authorizer, store=store, **overrides)

    return _serve
