"""Retries, backoff, idempotency, splitting, shutdown and concurrency."""

import logging
import threading
import time
from email.utils import format_datetime
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from tests.sdk.fakes import KEY, Clock, Server

retry_after = lambda status, value: httpx.Response(status, headers={"Retry-After": value})  # noqa: E731


def retrying(build, server, **options):
    clock = Clock()
    options.setdefault("rng", lambda: 1.0)
    return build(server, clock=clock, sleep=clock.sleep, **options), clock


@pytest.mark.parametrize(
    "failure",
    [
        500,
        502,
        503,
        504,
        408,
        425,
        429,
        httpx.ConnectError("refused"),
        httpx.ReadTimeout("slow"),
        httpx.RemoteProtocolError("lost the acknowledgement"),
        RuntimeError("broken transport"),
    ],
)
def test_transient_failures_are_retried_with_the_same_identity(build, failure):
    server = Server(failure, failure)
    client, clock = retrying(build, server)
    client.info("a")
    client.info("b")
    assert client.flush(timeout=5)
    assert len(server.requests) == 3
    assert len({r.content for r in server.requests}) == 1  # same event ids
    assert len(set(server.keys())) == 1
    assert clock.sleeps == [0.5, 1.0]
    assert client.stats().retries == 2 and client.stats().sent == 2


@pytest.mark.parametrize("jitter,expected", [(0.0, [0.25, 0.5, 1.0, 2.0, 2.0]), (1.0, [0.5, 1, 2, 4, 4])])
def test_backoff_is_exponential_capped_and_jittered(build, jitter, expected):
    server = Server(*[503] * 5)
    client, clock = retrying(build, server, rng=lambda: jitter, backoff_max=4)
    client.info("a")
    assert client.flush(timeout=5)
    assert clock.sleeps == expected


@pytest.mark.parametrize("status", [429, 503])
def test_retry_after_is_respected(build, status):
    server = Server(retry_after(status, "7"), retry_after(status, "0"))
    client, clock = retrying(build, server)
    client.info("a")
    assert client.flush(timeout=5)
    assert clock.sleeps == [7.0, 1.0]  # never shorter than the backoff either


def test_retry_after_as_http_date_and_garbage(build):
    later = format_datetime(datetime.now(timezone.utc) + timedelta(seconds=30), usegmt=True)
    server = Server(
        retry_after(429, later), retry_after(429, "soon"), retry_after(429, "nan")
    )
    client, clock = retrying(build, server)
    client.info("a")
    assert client.flush(timeout=5)
    assert 27 <= clock.sleeps[0] <= 30
    assert clock.sleeps[1:] == [1.0, 2.0]


def test_attempts_are_bounded(build):
    server = Server(default=503)
    client, clock = retrying(build, server, max_attempts=4)
    client.info("a")
    assert client.flush(timeout=5) is False
    assert len(server.requests) == 4 and len(clock.sleeps) == 3
    assert client.stats().dropped["retry_exhausted"] == 1


def test_retry_time_is_bounded(build):
    server = Server(default=httpx.ConnectError("down"))
    client, clock = retrying(build, server, max_attempts=1000, max_retry_seconds=30, backoff_max=8)
    client.info("a")
    assert client.flush(timeout=5) is False
    assert sum(clock.sleeps) < 30
    assert client.stats().dropped["retry_exhausted"] == 1
    # The request timeout shrinks so one slow attempt cannot overrun the budget.
    assert server.requests[-1].extensions["timeout"]["read"] <= 30 - sum(clock.sleeps)


def test_excessive_retry_after_drops_the_batch_and_pauses_the_sender(build):
    server = Server(retry_after(429, "120"))
    client, clock = retrying(build, server, max_retry_seconds=60, max_batch_events=1)
    client.info("a")
    assert client.flush(timeout=5) is False
    assert len(server.requests) == 1 and not clock.sleeps
    client.info("b")
    assert client.flush(timeout=0.05) is False  # the server asked to be left alone
    assert len(server.requests) == 1
    clock.now += 121
    assert client.flush(timeout=5)
    assert [e["message"] for e in server.accepted] == ["b"]


@pytest.mark.parametrize("status", [200, 301, 400, 401, 403, 404, 409, 422, 501, 505])
def test_permanent_answers_are_not_retried(build, status):
    server = Server(httpx.Response(status, headers={"Location": "https://evil.test/"}))
    client, clock = retrying(build, server)
    client.info("a")
    assert client.flush(timeout=5) is False
    assert len(server.requests) == 1 and not clock.sleeps
    assert client.stats().dropped["rejected"] == 1
    client.info("b")
    assert client.flush(timeout=5)  # delivery continues afterwards


def test_413_splits_the_batch_and_keeps_event_ids(build):
    limit = lambda body: 413 if len(body["events"]) > 2 else 202  # noqa: E731
    server = Server(default=limit)
    client = build(server)
    for i in range(9):
        client.emit({"event_id": f"e{i}", "message": "m"})
    assert client.flush(timeout=5)
    assert [e["event_id"] for e in server.accepted] == [f"e{i}" for i in range(9)]
    assert len(set(server.keys())) == len(server.keys())  # new content, new key
    stats = client.stats()
    assert stats.sent == 9 and stats.dropped_total == 0 and stats.in_flight == 0


def test_a_single_event_refused_with_413_is_dropped_alone(build):
    refuse = lambda body: 413 if any(e["message"] == "big" for e in body["events"]) else 202  # noqa: E731
    server = Server(default=refuse)
    client = build(server)
    for message in ["a", "b", "big", "c", "d"]:
        client.info(message)
    assert client.flush(timeout=5) is False
    assert sorted(e["message"] for e in server.accepted) == ["a", "b", "c", "d"]
    assert client.stats().dropped["oversize"] == 1 and client.stats().sent == 4


# --- concurrency --------------------------------------------------------------


def test_threads_with_failures_deliver_every_event_at_least_once(build):
    calls = 0

    def flaky(body):
        nonlocal calls
        calls += 1
        return 503 if calls % 3 == 0 else 202

    server = Server(default=flaky)
    clock = Clock()
    client = build(server, max_batch_events=37, clock=clock, sleep=clock.sleep)
    barrier = threading.Barrier(8)

    def produce(worker):
        barrier.wait()
        for i in range(300):
            assert client.emit({"event_id": f"{worker}-{i}", "message": "m"})

    threads = [threading.Thread(target=produce, args=(w,)) for w in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert client.flush(timeout=30)
    ids = [e["event_id"] for e in server.accepted]
    assert len(ids) == 2400 == len(set(ids))
    for worker in range(8):  # each producer's order is preserved
        mine = [int(i.split("-")[1]) for i in ids if i.startswith(f"{worker}-")]
        assert mine == list(range(300))
    assert client.stats().sent == 2400


def test_close_while_threads_log_accounts_for_every_event(build):
    server = Server()
    client = build(server, max_batch_events=10)
    results: list[bool] = []
    started = threading.Barrier(5)

    def produce():
        started.wait()
        results.extend(client.info("m") for _ in range(500))

    threads = [threading.Thread(target=produce) for _ in range(4)]
    for thread in threads:
        thread.start()
    started.wait()
    closers = [threading.Thread(target=client.close) for _ in range(3)]
    for thread in closers:
        thread.start()
    for thread in threads + closers:
        thread.join(30)
    stats = client.stats()
    assert results.count(True) == stats.enqueued == stats.sent == len(server.accepted)
    assert stats.dropped["closed"] == results.count(False)
    assert stats.enqueued + stats.dropped["closed"] == 2000


# --- shutdown -----------------------------------------------------------------


def test_close_flushes_then_refuses_new_events(build):
    server = Server()
    client = build(server)
    with client:
        client.info("a")
    assert [e["message"] for e in server.accepted] == ["a"]
    assert client.info("late") is False
    assert client.stats().dropped["closed"] == 1
    assert client.close() is True and client.flush() is True
    assert not client._thread.is_alive() and client._http is None


def test_close_without_any_log_starts_no_thread(build):
    client = build()
    assert client.close() is True and client._thread is None


def test_close_gives_up_at_the_deadline_when_the_server_is_down(build):
    server = Server(default=503)
    client, clock = retrying(build, server, max_batch_events=2, max_attempts=100)
    started = clock.now
    # Holding the first request keeps every event queued until close has begun.
    server.open.clear()
    for i in range(6):
        client.info(str(i))
    server.wait_requests(1)
    client._begin_close(3)
    server.open.set()
    assert client._finish_close(10) is False
    assert clock.now - started <= 3
    stats = client.stats()
    assert stats.dropped["shutdown"] == 6 and stats.sent == 0
    assert (stats.queued, stats.in_flight) == (0, 0)


def test_close_returns_on_time_although_a_request_hangs(build):
    server = Server()
    server.open.clear()
    client = build(server, max_batch_events=1)
    client.info("a")
    client.info("b")
    server.wait_requests(1)
    began = time.monotonic()
    assert client.close(timeout=0.1) is False
    assert time.monotonic() - began < 5
    stats = client.stats()
    assert stats.dropped["shutdown"] == 1 and stats.in_flight == 1
    server.open.set()
    client._thread.join(5)
    # The request already on the wire still completes and is counted.
    assert client.stats().sent == 1 and client.stats().in_flight == 0
    assert len(server.requests) == 1


def test_close_interrupts_a_long_backoff(build):
    server = Server(default=retry_after(503, "50"))
    client = build(server)  # real clock and sleep
    client.info("a")
    client.flush(timeout=0.01)
    server.wait_requests(1)
    began = time.monotonic()
    assert client.close(timeout=1) is False
    assert time.monotonic() - began < 5
    client._thread.join(5)
    assert not client._thread.is_alive()
    assert client.stats().dropped["shutdown"] == 1


def test_a_short_wait_still_completes_during_close(build):
    server = Server(503)
    client = build(server, backoff_base=0.01)
    client.info("a")
    assert client.close(timeout=5) is True
    assert len(server.requests) == 2


# --- fork ---------------------------------------------------------------------


def end_parent_thread(client, thread, condition):
    """A real child has no copy of the parent's sender thread; stop the simulated one."""
    client.close()
    with condition:
        condition.notify_all()
    thread.join(5)
    assert not thread.is_alive()


def test_child_process_starts_clean_even_if_a_lock_was_held(build):
    from logsphere_sdk import client as module

    parent_request = threading.Event()

    def stuck(body):
        parent_request.wait(10)
        return 202

    server = Server(stuck)
    client = build(server, max_batch_events=1)
    client.info("parent-in-flight")
    client.info("parent-queued")
    server.wait_requests(1)
    old_thread, old_http, old_cond = client._thread, client._http, client._cond
    held, release = threading.Event(), threading.Event()

    def hold():
        with old_cond:
            held.set()
            release.wait(10)

    holder = threading.Thread(target=hold)
    holder.start()
    held.wait(5)
    try:
        module._reset_all_in_child()  # what os.register_at_fork runs in a child
        stats = client.stats()
        assert (stats.enqueued, stats.queued, stats.in_flight) == (0, 0, 0)
        assert client._thread is None and client._http is None
        assert not old_http.is_closed  # the parent still uses that connection
        assert client.info("child")
        assert client.flush(timeout=5)
        assert client._thread is not old_thread and client._http is not old_http
        assert [e["message"] for e in server.accepted] == ["child"]
        assert not old_http.is_closed
    finally:
        release.set()
        holder.join(5)
        client.close()
        parent_request.set()
        end_parent_thread(client, old_thread, old_cond)
        old_http.close()


def test_changed_pid_is_detected_without_the_fork_hook(build, monkeypatch):
    server = Server()
    client = build(server)
    client.info("parent")
    old_thread, old_cond = client._thread, client._cond
    real = client._pid
    monkeypatch.setattr("logsphere_sdk.client.os.getpid", lambda: real + 1)
    assert client.info("child")
    assert client._thread is not old_thread and client.stats().enqueued == 1
    assert client.flush(timeout=5)
    assert [e["message"] for e in server.accepted] == ["child"]
    end_parent_thread(client, old_thread, old_cond)


# --- secrets ------------------------------------------------------------------


def test_the_api_key_is_never_logged(build, caplog):
    caplog.set_level(logging.DEBUG)
    leaky = httpx.LocalProtocolError(f"Illegal header value b'Bearer {KEY}'")
    server = Server(leaky, leaky, 401, RuntimeError(KEY), 400)
    client, _ = retrying(build, server, max_attempts=2, max_batch_events=1)
    for i in range(3):
        client.info(str(i))
    client.flush(timeout=5)
    client.close()
    assert len(server.requests) == 5
    warnings = [r for r in caplog.records if r.name == "logsphere_sdk"]
    assert warnings, "failures must be reported"
    everything = caplog.text + "".join(str(r.__dict__) for r in caplog.records)
    assert "canarySECRET" not in everything
    assert "canarySECRET" not in repr(client) + repr(client.stats())


def test_repeated_failures_warn_once_per_interval(build, caplog):
    caplog.set_level(logging.WARNING, logger="logsphere_sdk")
    server = Server(default=400)
    client, clock = retrying(build, server, max_batch_events=1)
    for i in range(20):
        client.info(str(i))
    client.flush(timeout=5)
    assert len([r for r in caplog.records if r.name == "logsphere_sdk"]) == 1
    clock.now += 31
    client.info("x")
    client.flush(timeout=5)
    assert len([r for r in caplog.records if r.name == "logsphere_sdk"]) == 2


def test_a_broken_log_handler_does_not_stop_delivery(build):
    class Broken(logging.Handler):
        def emit(self, record):
            raise RuntimeError("handler broke")

    sdk_logger = logging.getLogger("logsphere_sdk")
    broken = Broken()
    sdk_logger.addHandler(broken)
    try:
        server = Server(400)
        client = build(server, max_batch_events=1)
        client.info("a")
        client.info("b")
        client.flush(timeout=5)
        assert [e["message"] for e in server.accepted] == ["b"]
        assert client._thread.is_alive()
    finally:
        sdk_logger.removeHandler(broken)


def test_flush_reports_a_loss_that_happened_before_it_was_called_exactly_once(build):
    server = Server(400)
    client = build(server, max_batch_events=1)
    client.info("a")
    while client.stats().dropped["rejected"] == 0:  # dropped before any flush
        client._thread.join(0.001)
    assert client.flush(timeout=5) is False
    assert client.flush(timeout=5) is True


def test_close_reports_an_unflushed_loss(build):
    server = Server(400)
    client = build(server, max_batch_events=1)
    client.info("a")
    while client.stats().dropped["rejected"] == 0:
        client._thread.join(0.001)
    assert client.close() is False
