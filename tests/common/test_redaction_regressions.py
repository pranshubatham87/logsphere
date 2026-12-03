import time

import pytest

from logsphere.common.redaction import redact_text

CANARY = "canary-s3cret-value"


@pytest.mark.parametrize(
    "hostile",
    [
        "a" * 200_000,  # URL scheme pattern
        "eyJ-" * 50_000,  # JWT pattern
        "a." * 100_000,
        "Bearer " * 25_000,
        "password " * 20_000,
        "password" + " " * 200_000,
        "x://" * 50_000,
        'password="' * 20_000,
        'password="' + "\\" * 200_000,
    ],
    ids=["scheme", "jwt", "dots", "bearer", "keyword", "spaces", "urls", "openquote", "escapes"],
)
def test_hostile_strings_are_processed_in_linear_time(hostile):
    started = time.perf_counter()
    redact_text(hostile)
    # Linear scanning takes milliseconds; quadratic backtracking takes many seconds.
    assert time.perf_counter() - started < 1.0


@pytest.mark.parametrize(
    "text",
    [
        f'{{"password": "{CANARY}"}}',
        f"{{'api_key': '{CANARY}'}}",
        f'{{"user_password":"{CANARY}","a":1}}',
        f'password="first {CANARY}"',
        f'"token" : "ab\\"{CANARY}"',
        f"db_password={CANARY}",
        f'{{"password": "{CANARY}',  # truncated text, no closing quote
        f"postgres://user:{CANARY}@db/x",
        f"https://h/p?access_token={CANARY}",
    ],
)
def test_secrets_in_free_text_are_removed(text):
    assert CANARY not in redact_text(text)


@pytest.mark.parametrize(
    "text",
    ["token_count=5", "the password policy changed", 'see "secret garden": chapter', "mypasswordless=1"],
)
def test_ordinary_text_is_unchanged(text):
    assert redact_text(text) == text


@pytest.mark.parametrize(
    "text",
    [
        f'{{\\"password\\": \\"{CANARY}\\"}}',  # JSON encoded inside a string
        f"jwt eyJabcdefgh.{CANARY}.signature",
        f"id-eyJabcdefgh.{CANARY}.signature tail",
        f"{'a' * 100}postgres://user:{CANARY}@db",
    ],
)
def test_embedded_secrets_are_removed(text):
    assert CANARY not in redact_text(text)


def test_redaction_is_idempotent():
    once = redact_text(f'password="{CANARY}" token={CANARY} Bearer {CANARY}')
    assert redact_text(once) == once
