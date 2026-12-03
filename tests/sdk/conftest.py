import pytest

from tests.sdk.fakes import Server, make_client


@pytest.fixture
def build():
    """build(server, **options) -> client; every client and server gate is cleaned up."""
    created = []

    def _build(server=None, **options):
        server = server or Server()
        client = make_client(server, **options)
        created.append((client, server))
        return client

    yield _build
    for client, server in created:
        if isinstance(server, Server):
            server.open.set()
        client.close(timeout=2)
