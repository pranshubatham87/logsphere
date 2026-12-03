"""TOTP (RFC 6238) on HOTP (RFC 4226), standard library only."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import struct
from urllib.parse import quote

DEFAULT_STEP_SECONDS = 30
DEFAULT_DIGITS = 6
SECRET_BYTES = 20  # 160 bits, the RFC 4226 recommendation for SHA-1
_ALGORITHMS = {"sha1": hashlib.sha1, "sha256": hashlib.sha256, "sha512": hashlib.sha512}
_CODE = re.compile(r"[0-9]{6}")


def new_secret() -> bytes:
    return secrets.token_bytes(SECRET_BYTES)


def encode_secret(secret: bytes) -> str:
    """Base32 without padding: what authenticator apps expect."""
    return base64.b32encode(secret).decode("ascii").rstrip("=")


def hotp(secret: bytes, counter: int, digits: int = DEFAULT_DIGITS, algorithm: str = "sha1") -> str:
    digest = hmac.new(secret, struct.pack(">Q", counter), _ALGORITHMS[algorithm]).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(value % 10**digits).zfill(digits)


def time_step(unix_time: float, step_seconds: int = DEFAULT_STEP_SECONDS) -> int:
    return int(unix_time // step_seconds)


def totp(
    secret: bytes,
    unix_time: float,
    *,
    step_seconds: int = DEFAULT_STEP_SECONDS,
    digits: int = DEFAULT_DIGITS,
    algorithm: str = "sha1",
) -> str:
    return hotp(secret, time_step(unix_time, step_seconds), digits, algorithm)


def looks_like_code(value: str) -> bool:
    return _CODE.fullmatch(value) is not None


def match_step(
    secret: bytes,
    code: str,
    unix_time: float,
    *,
    window: int = 1,
    after_step: int | None = None,
    step_seconds: int = DEFAULT_STEP_SECONDS,
) -> int | None:
    """The time step whose code equals ``code``, within +/- ``window`` steps, or None.

    Steps at or before ``after_step`` (the last accepted one) never match: that is how
    a used code cannot be replayed. Every candidate is compared in constant time and
    all of them are always checked.
    """
    if not looks_like_code(code):
        return None
    current = time_step(unix_time, step_seconds)
    found: int | None = None
    for step in range(current - window, current + window + 1):
        if step < 0:
            continue
        equal = hmac.compare_digest(hotp(secret, step), code)
        if equal and (after_step is None or step > after_step) and found is None:
            found = step
    return found


def provisioning_uri(secret: bytes, account: str, issuer: str) -> str:
    """An otpauth:// URI (the content of the enrollment QR code)."""
    label = f"{quote(issuer, safe='')}:{quote(account, safe='')}"
    return (
        f"otpauth://totp/{label}?secret={encode_secret(secret)}"
        f"&issuer={quote(issuer, safe='')}&algorithm=SHA1&digits={DEFAULT_DIGITS}"
        f"&period={DEFAULT_STEP_SECONDS}"
    )
