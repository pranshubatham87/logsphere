"""Secret redaction. Defense in depth, not permission to log secrets."""

from __future__ import annotations

import re
from collections.abc import Iterable
from typing import Any

REDACTED = "[REDACTED]"
TOO_DEEP = "[TRUNCATED]"
MAX_DEPTH = 32

# Compared after lower-casing and removing separators: "Access-Token" == "accesstoken".
DEFAULT_SENSITIVE_KEYS = frozenset(
    {
        "password", "passwd", "pwd", "secret", "clientsecret", "token", "accesstoken",
        "refreshtoken", "idtoken", "apikey", "xapikey", "authorization", "proxyauthorization",
        "cookie", "setcookie", "sessionid", "privatekey", "creditcard", "cardnumber", "cvv",
        "ssn", "secretkey", "passwordhash",
    }
)

# Longer names that embed these are treated as secrets too, e.g. "user_password".
_SENSITIVE_SUFFIXES = (
    "password", "passwd", "secret", "apikey", "token", "privatekey", "cookie", "sessionid",
    "authorization",
)

# Any key ending in "token" or these is a secret, except pagination style tokens.
_PUBLIC_TOKEN_KEYS = frozenset(
    {"nexttoken", "pagetoken", "nextpagetoken", "continuationtoken", "synctoken"}
)

# Every pattern must stay linear on hostile input: redaction runs on customer data.
_VALUE_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 " + REDACTED),
    (re.compile(r"\bls_(?:ingest|mgmt|pat)_[A-Za-z0-9_-]{8,}"), REDACTED),
    # credentials in connection URLs: scheme://user:pass@host
    # The scheme length is bounded so a long word is not rescanned from every position.
    (re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]{0,31}://[^/\s:@]+:)[^/\s@]+(@)"), r"\1" + REDACTED + r"\2"),
)

# key=value or key: value inside free text, JSON fragments, URLs and exception messages.
_ASSIGNMENT = re.compile(
    r"(?i)(?<![A-Za-z0-9])"
    r"(password|passwd|pwd|secret|client_secret|access_token|refresh_token|api[_-]?key|session[_-]?id|token)"
    r"""(\\{0,4}["']?\s*[=:]\s*)"""
    r"""(?!\\{0,4}["']?\[REDACTED\])"""
    r"(?:"
    r"""(?P<dq>")(?:\\.|[^"\\])*+"?"""
    r"""|(?P<sq>')(?:\\.|[^'\\])*+'?"""
    r"""|(?P<esc>\\{1,4}["'])[^"'\\]*+"""
    r"""|[^\s&,;"'}\\]+"""
    r")"
)

# HTTP headers as servers and clients print them. A cookie header is redacted to the
# end of the line; for authorization the scheme is kept and the credential removed.
_COOKIE_HEADER = re.compile(
    # Possessive: backtracking over the space would defeat the "already redacted" check.
    r"""(?i)\b((?:set-)?cookie)(\\{0,4}+["']?+\s*+:\s*+\\{0,4}+["']?+)"""
    r"""(?!\[REDACTED\])[^\s"'\\][^\r\n"'\\]*+"""
)
_AUTHORIZATION_HEADER = re.compile(
    r"""(?i)\b((?:proxy-)?authorization)(\\{0,4}["']?\s*[:=]\s*\\{0,4}["']?)"""
    r"""((?:[A-Za-z][A-Za-z0-9_-]{0,31}[ \t]+)?+)(?!\[REDACTED\])[^\s"',;\\]+"""
)

# A maximal run of token characters; JWTs are then located without backtracking.
_DOTTED_RUN = re.compile(r"[A-Za-z0-9_.-]+")


def _redact_assignment(match: re.Match[str]) -> str:
    quote = match["dq"] or match["sq"]
    if quote:
        value = quote + REDACTED + quote
    else:
        value = (match["esc"] or "") + REDACTED
    return match[1] + match[2] + value


def _redact_jwt_run(match: re.Match[str]) -> str:
    segments = match[0].split(".")
    out: list[str] = []
    index = 0
    while index < len(segments):
        segment = segments[index]
        start = segment.find("eyJ")
        if (
            start >= 0
            and len(segment) - start >= 8
            and index + 2 < len(segments)
            and len(segments[index + 1]) >= 5
            and len(segments[index + 2]) >= 5
        ):
            out.append(segment[:start] + REDACTED)
            index += 3
        else:
            out.append(segment)
            index += 1
    return ".".join(out)


def normalize_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]", "", key.lower())


def redact_text(text: str) -> str:
    for pattern, replacement in _VALUE_PATTERNS:
        text = pattern.sub(replacement, text)
    text = _COOKIE_HEADER.sub(r"\1\2" + REDACTED, text)
    text = _AUTHORIZATION_HEADER.sub(r"\1\2\3" + REDACTED, text)
    text = _ASSIGNMENT.sub(_redact_assignment, text)
    if "eyJ" in text:
        text = _DOTTED_RUN.sub(_redact_jwt_run, text)
    return text


def _is_sensitive(key: str, keys: frozenset[str]) -> bool:
    normalized = normalize_key(key)
    if normalized in keys:
        return True
    return normalized.endswith(_SENSITIVE_SUFFIXES) and normalized not in _PUBLIC_TOKEN_KEYS


def build_key_set(extra: Iterable[str] = ()) -> frozenset[str]:
    return DEFAULT_SENSITIVE_KEYS | {normalize_key(k) for k in extra if normalize_key(k)}


def redact(value: Any, keys: frozenset[str] = DEFAULT_SENSITIVE_KEYS, _depth: int = 0) -> Any:
    """Return a redacted copy. The input is never modified."""
    if _depth > MAX_DEPTH:
        return TOO_DEEP
    if isinstance(value, dict):
        return {
            (redact_text(k) if isinstance(k, str) else k): (
                REDACTED
                if isinstance(k, str) and _is_sensitive(k, keys)
                else redact(v, keys, _depth + 1)
            )
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(item, keys, _depth + 1) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value
