import io
import logging

import pytest
import structlog

from logsphere.common.logging import configure_logging
from tests.e2e import harness


@pytest.fixture
async def stack(tmp_path):
    async with harness.platform(tmp_path) as built:
        yield built


@pytest.fixture
def platform_logs():
    """LogSphere's own log output, formatted exactly as the services write it."""
    root = logging.getLogger()
    handlers, level = root.handlers[:], root.level
    stream = io.StringIO()
    configure_logging("e2e", "DEBUG", stream=stream)
    # DEBUG output of third party drivers is not something a service emits at INFO.
    root.setLevel("INFO")
    # httpx here is the test's own client and logs the URL it sends; no service uses it.
    client_logger = logging.getLogger("httpx")
    client_level = client_logger.level
    client_logger.setLevel("WARNING")
    try:
        yield stream
    finally:
        root.handlers = handlers
        root.setLevel(level)
        client_logger.setLevel(client_level)
        structlog.reset_defaults()
