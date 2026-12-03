import time

import pytest

from logsphere.common.redaction import REDACTED, redact, redact_text

CANARY = "canary-s3cret-value"


@pytest.mark.parametrize(
    "text",
    [
        f"Cookie: session={CANARY}; theme=dark",
        f"Cookie: theme=dark; session={CANARY}",
        f"Set-Cookie: sid={CANARY}; HttpOnly",
        f"Authorization: Token {CANARY}",
        f"authorization={CANARY}",
        f"Proxy-Authorization: ApiKey {CANARY}",
        f'{{"Authorization": "Token {CANARY}"}}',
        f"resumed sessionid={CANARY}",
        f"session_id: {CANARY}",
    ],
)
def test_header_and_session_secrets_are_removed(text):
    once = redact_text(text)
    assert CANARY not in once
    assert redact_text(once) == once


def test_header_redaction_keeps_the_rest_readable():
    assert redact_text("Authorization: Bearer abcdefgh12345") == f"Authorization: Bearer {REDACTED}"
    assert redact_text("Cookie: a=1\nnext line") == f"Cookie: {REDACTED}\nnext line"


@pytest.mark.parametrize("key", ["auth_token", "session_token", "x-auth-token", "api_token", "sessionId"])
def test_token_named_keys_are_redacted(key):
    assert redact({key: CANARY}) == {key: REDACTED}


@pytest.mark.parametrize("key", ["next_token", "pageToken", "token_count", "continuation_token"])
def test_pagination_style_keys_are_kept(key):
    assert redact({key: "5"}) == {key: "5"}


@pytest.mark.parametrize(
    "hostile",
    [
        "cookie: " * 25_000,
        "authorization" + " " * 200_000,
        "authorization: " * 14_000,
        "authorization: " + "a" * 200_000,
        "cookie" + "\\" * 200_000,
        "set-cookie:" + " " * 200_000,
    ],
    ids=["cookies", "auth-spaces", "auths", "auth-long", "cookie-slashes", "cookie-spaces"],
)
def test_header_patterns_are_linear(hostile):
    started = time.perf_counter()
    redact_text(hostile)
    assert time.perf_counter() - started < 1.0
