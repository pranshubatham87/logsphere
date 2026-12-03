"""Long legitimate content is kept; hostile content stays bounded in time and memory.

History: sanitize replaced every opaque run over 1024 characters because the shared
redaction used to be quadratic on them. Redaction is linear now (measured below), so the
workaround was removed and these tests pin the behaviour that replaced it.
"""

import json
import time
from uuid import uuid4

import pytest

from logsphere.common.redaction import REDACTED, redact_text
from logsphere.processing.normalize import MAX_ATTRIBUTE_STRING, MAX_MESSAGE, normalize_event
from logsphere.processing.sanitize import MAX_TOTAL_CHARS, TRUNCATED, clean_text, sanitize
from tests.processing.fakes import NOW, envelope

TENANT, PROJECT = uuid4(), uuid4()


def normalize(data):
    item = envelope(TENANT, PROJECT, data)
    return normalize_event(item, item.events[0], None, ingested_at=NOW)


def test_clean_text_only_replaces_nul_and_lone_surrogates():
    assert clean_text("a\x00b\ud800c") == "a\ufffdb\ufffdc"
    run = "A" * 100_000
    assert clean_text(run) == run
    assert clean_text(run, is_key=True) == run


@pytest.mark.parametrize("unit", ["a", "ab.", "0123456789abcdef+/", "token_", "-"])
def test_long_runs_survive_sanitize_whole(unit):
    run = (unit * 60_000)[:100_000]
    cleaned, truncated = sanitize({"message": run, "blob": run[:5000], run[:3000]: 1})
    assert cleaned["message"] == run and cleaned["blob"] == run[:5000]
    assert run[:3000] in cleaned
    assert not truncated


def test_a_long_base64_attribute_is_kept_up_to_the_final_attribute_limit():
    blob = "QUJD" * 5000  # 20,000 characters, e.g. an inlined image or a stack dump
    event = normalize({"message": "m", "payload": blob, "short": blob[:4000]})
    # Cut once, at the end, by the attribute limit (after redaction); never replaced whole.
    assert event.attributes["payload"] == blob[:MAX_ATTRIBUTE_STRING]
    assert event.attributes["short"] == blob[:4000]
    assert event.attributes["_logsphere"]["truncated"] is True


def test_a_long_message_is_cut_only_at_the_final_limit():
    event = normalize({"message": "x" * 100_000})
    assert event.message == "x" * MAX_MESSAGE
    assert TRUNCATED not in event.message
    assert event.attributes["_logsphere"]["truncated"] is True


def test_secrets_are_still_redacted_after_and_inside_a_long_run():
    long = "A" * 5000
    event = normalize(
        {"message": f"{long} password=hunter2 {long}", "note": f"{long}.token=abc123xyz {long}",
         "auth": f"{long} Bearer abcdefghijkl1234"}
    )
    text = json.dumps(event.model_dump(mode="json"))
    assert "hunter2" not in text and "abc123xyz" not in text and "abcdefghijkl1234" not in text
    assert REDACTED in event.message
    assert event.message == f"{long} password=[REDACTED] {long}"  # the runs are intact


def test_a_secret_hidden_at_the_end_of_a_long_key_is_still_redacted():
    event = normalize({"message": "m", ("k" * 3000) + "_password": "hunter2"})
    assert "hunter2" not in json.dumps(event.model_dump(mode="json"))


def test_memory_bound_still_applies_to_one_event():
    huge = "z" * (MAX_TOTAL_CHARS + 1)
    cleaned, truncated = sanitize({"message": "ok", "a": huge})
    assert cleaned["message"] == "ok" and cleaned["a"] == TRUNCATED and truncated
    many = {f"k{i}": "y" * 1000 for i in range(500)}
    cleaned, truncated = sanitize(many)
    spent = sum(len(k) + len(v) for k, v in cleaned.items() if v != TRUNCATED)
    assert spent <= MAX_TOTAL_CHARS + 600 * 5 and truncated


HOSTILE = {
    "alnum": "a", "dots": "a.", "jwt": "eyJabcdefgh.abcde.abcde.", "dash": "a-", "plus": "a+",
    "token": "token", "assign": "token=", "quoted": 'token="', "spaced": "token ",
    "bearer": "bearer ", "scheme": "a://u:", "url": "http://a:b ", "cookie": "cookie:",
    "authz": "authorization: ", "colon": ":", "quote": '"', "ingest": "ls_ingest_aaaaaaaa ",
}


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_redaction_of_the_largest_allowed_string_is_fast(name):
    """Measured 0.01-0.12 s on a laptop for 128 KiB; 3 s catches a quadratic regression
    (the old behaviour was about 10 s for 64 KiB) with room for slow CI machines."""
    unit = HOSTILE[name]
    text = (unit * (MAX_TOTAL_CHARS // len(unit) + 1))[:MAX_TOTAL_CHARS]
    started = time.perf_counter()
    redact_text(text)
    assert time.perf_counter() - started < 3.0


@pytest.mark.parametrize("name", ["alnum", "dots", "assign", "colon", "scheme"])
def test_redaction_time_grows_linearly(name):
    unit = HOSTILE[name]

    def cost(size):
        text = (unit * (size // len(unit) + 1))[:size]
        best = float("inf")
        for _ in range(3):
            started = time.perf_counter()
            redact_text(text)
            best = min(best, time.perf_counter() - started)
        return best

    small, large = cost(16_384), cost(131_072)  # 8x the input
    # Linear is about 8x; quadratic would be about 64x. Allow generous noise.
    assert large < max(small, 0.002) * 30


def test_whole_event_of_hostile_runs_normalizes_fast():
    started = time.perf_counter()
    event = normalize({"message": "a." * 60_000, "x": "token=" * 20_000})
    assert event.message
    assert time.perf_counter() - started < 5.0
