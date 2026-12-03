import logging
import threading
from datetime import datetime

import httpx
import pytest

from logsphere_sdk import LogSphereHandler
from tests.sdk.fakes import KEY, URL, Server


@pytest.fixture
def logger():
    # Not registered with the logging manager, so pytest's capture handlers (which
    # format every record themselves and re-raise errors) never see these records.
    instance = logging.Logger("tests.sdk.app", logging.DEBUG)
    yield instance
    instance.handlers = []


@pytest.fixture
def at_root():
    """Attach a handler to the root logger at DEBUG, as an application would."""
    root = logging.getLogger()
    level, added = root.level, []

    def attach(handler):
        root.addHandler(handler)
        root.setLevel(logging.DEBUG)
        added.append(handler)

    yield attach
    for handler in added:
        root.removeHandler(handler)
    root.setLevel(level)


def attached(build, logger, server, **options):
    client = build(server, **options)
    handler = LogSphereHandler(client)
    logger.addHandler(handler)
    return client, handler


def test_record_becomes_an_event(build, logger):
    server = Server()
    client, _ = attached(build, logger, server)
    logger.warning(
        "order %s failed",
        "ORD-1",
        extra={"trace_id": "t-1", "service": "orders", "amount": 5, "obj": object()},
    )
    try:
        raise ValueError("card declined")
    except ValueError:
        logger.exception("payment", stack_info=True)
    logger.critical("down")
    logger.log(5, "fine detail")  # below the logger level
    assert client.flush(timeout=5)
    warning, error, critical = server.accepted
    assert warning["message"] == "order ORD-1 failed" and warning["level"] == "WARN"
    assert warning["trace_id"] == "t-1" and warning["service"] == "orders"
    assert warning["attributes"]["amount"] == 5
    assert warning["attributes"]["obj"].startswith("<object object")
    assert warning["attributes"]["logger"] == "tests.sdk.app"
    assert warning["attributes"]["function"] == "test_record_becomes_an_event"
    assert "args" not in warning["attributes"] and "msg" not in warning["attributes"]
    assert datetime.fromisoformat(warning["timestamp"]).tzinfo
    assert error["level"] == "ERROR" and error["attributes"]["exception_type"] == "ValueError"
    assert "card declined" in error["attributes"]["exception"]
    assert "stack" in error["attributes"]
    assert critical["level"] == "FATAL"


def test_formatter_and_bad_format_arguments(build, logger):
    server = Server()
    client, handler = attached(build, logger, server)
    logger.info("number %d", "not a number")
    handler.setFormatter(logging.Formatter("%(name)s|%(message)s"))
    logger.info("hello")
    assert client.flush(timeout=5)
    assert [e["message"] for e in server.accepted] == ["number %d", "tests.sdk.app|hello"]


def test_huge_exception_keeps_its_end(build, logger):
    server = Server()
    client, _ = attached(build, logger, server)
    try:
        raise ValueError("x" * 100_000 + "THE-END")
    except ValueError:
        logger.exception("big")
    assert client.flush(timeout=5)
    text = server.accepted[0]["attributes"]["exception"]
    assert len(text) <= 8_000 and text.rstrip().endswith("THE-END")


def test_sdk_and_transport_logs_do_not_recurse(build, at_root):
    def noisy(body):
        # Logging from the sender thread, under library names and any other name.
        for name in ("httpx", "httpcore.connection", "anything.else"):
            logging.getLogger(name).error("from the sender thread")
        return 400 if body["events"][0]["message"] == "reject me" else 202

    server = Server(default=noisy)
    client = build(server, max_batch_events=1)
    handler = LogSphereHandler(client)
    at_root(handler)
    logging.getLogger("app").info("reject me")  # makes the SDK log a warning too
    logging.getLogger("app").info("ok")
    for name in ("httpx", "httpcore.http11", "h11", "logsphere_sdk"):
        logging.getLogger(name).error("from an application thread")
    logging.getLogger("httpx_like").info("not a transport logger")
    assert client.flush(timeout=5) is False
    assert client.flush(timeout=5)
    assert client.stats().enqueued == 3
    assert [e["message"] for e in server.accepted] == ["ok", "not a transport logger"]


def test_a_value_that_logs_while_serialized_does_not_recurse(build, logger):
    class Chatty:
        def __str__(self):
            logger.warning("%s", self)
            return "chatty"

    server = Server()
    client, _ = attached(build, logger, server)
    logger.info("value: %s", Chatty(), extra={"thing": Chatty()})
    assert client.flush(timeout=5)
    assert client.stats().enqueued == 1
    assert server.accepted[0]["message"] == "value: chatty"
    assert server.accepted[0]["attributes"]["thing"] == "chatty"


def test_emit_never_raises_or_prints_the_record(build, logger, capsys):
    class Explosive:
        def __str__(self):
            raise RecursionError("boom")

    server = Server()
    client, handler = attached(build, logger, server)
    logger.info("secret-%s %s", "payload", Explosive())
    client.emit = lambda event: (_ for _ in ()).throw(RuntimeError("secret-payload"))
    logger.info("secret-payload")
    assert "secret-payload" not in capsys.readouterr().err
    assert client.stats().dropped["invalid"] == 1


def test_flush_under_the_handler_lock_does_not_deadlock(build, at_root):
    """logging.shutdown() holds the handler lock while flushing."""

    def log_then_accept(body):
        logging.getLogger("transport.plugin").warning("sending")
        return 202

    server = Server(default=log_then_accept)
    client = build(server)
    handler = LogSphereHandler(client)
    at_root(handler)
    logging.getLogger("app").info("a")
    result: list[bool] = []

    def shutdown_like():
        handler.acquire()
        try:
            result.append(client.flush(timeout=5))
        finally:
            handler.release()

    thread = threading.Thread(target=shutdown_like, daemon=True)
    thread.start()
    thread.join(10)
    assert result == [True]


def test_handler_owns_only_the_client_it_created(build):
    shared = build()
    LogSphereHandler(shared).close()
    assert shared.info("still open")

    owned = LogSphereHandler(
        api_key=KEY, endpoint=URL, transport=httpx.MockTransport(Server()), level=logging.ERROR
    )
    assert owned.level == logging.ERROR
    owned.close()
    assert owned.client.info("closed") is False
    owned.close()
    owned.flush()

    with pytest.raises(TypeError):
        LogSphereHandler(shared, api_key=KEY)
    with pytest.raises(ValueError):
        LogSphereHandler(api_key=KEY, endpoint="http://remote.example")
