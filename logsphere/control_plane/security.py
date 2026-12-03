"""Credentials: token formats, keyed hashes and password hashing.

Only keyed hashes (HMAC-SHA256 under a key derived from LOGSPHERE_SECRET_KEY) of
tokens are stored. Changing the secret key invalidates every session, reset link,
invitation and ingestion key.

Every token starts with ``ls_ingest_``, ``ls_mgmt_`` or ``ls_pat_`` (personal access
token). The three families never parse as one another, so a credential presented to
the wrong API is rejected before any lookup.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import re
import secrets
from concurrent.futures import Future, ThreadPoolExecutor
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid4

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from logsphere.contracts.errors import Unavailable

INGEST_PREFIX = "ls_ingest_"
_SECRET = r"[A-Za-z0-9_-]{43}"  # secrets.token_urlsafe(32): 256 bits
_INGEST_RE = re.compile(rf"{INGEST_PREFIX}([0-9a-f]{{16}})_{_SECRET}")


class TokenKind(StrEnum):
    ACCESS = "ls_mgmt_a_"
    REFRESH = "ls_mgmt_r_"
    RESET = "ls_mgmt_p_"
    INVITATION = "ls_mgmt_i_"
    MFA_CHALLENGE = "ls_mgmt_c_"
    EMAIL_VERIFICATION = "ls_mgmt_v_"


def new_user_token(kind: TokenKind, token_id: UUID | None = None) -> tuple[UUID, str]:
    token_id = token_id or uuid4()
    return token_id, f"{kind.value}{token_id.hex}_{secrets.token_urlsafe(32)}"


def parse_user_token(kind: TokenKind, token: str) -> UUID | None:
    match = re.fullmatch(rf"{kind.value}([0-9a-f]{{32}})_{_SECRET}", token)
    return UUID(hex=match.group(1)) if match else None


PAT_PREFIX = "ls_pat_"


def new_pat() -> tuple[UUID, str]:
    token_id = uuid4()
    return token_id, f"{PAT_PREFIX}{token_id.hex}_{secrets.token_urlsafe(32)}"


def parse_pat(token: str) -> UUID | None:
    match = re.fullmatch(rf"{PAT_PREFIX}([0-9a-f]{{32}})_{_SECRET}", token)
    return UUID(hex=match.group(1)) if match else None


def new_ingest_key() -> tuple[str, str]:
    """Return (lookup prefix, full token)."""
    prefix = secrets.token_hex(8)
    return prefix, f"{INGEST_PREFIX}{prefix}_{secrets.token_urlsafe(32)}"


def parse_ingest_key(token: str) -> str | None:
    match = _INGEST_RE.fullmatch(token)
    return match.group(1) if match else None


class SecretHasher:
    def __init__(self, secret_key: str) -> None:
        self._master = secret_key.encode("utf-8")
        self._derived: dict[str, bytes] = {}

    def digest(self, purpose: str, value: str) -> str:
        key = self._derived.get(purpose)
        if key is None:
            key = hmac.new(self._master, f"logsphere:{purpose}".encode(), hashlib.sha256).digest()
            self._derived[purpose] = key
        return hmac.new(key, value.encode("utf-8", "surrogatepass"), hashlib.sha256).hexdigest()

    def matches(self, purpose: str, value: str, expected: str | None) -> bool:
        """Constant-time. A missing expected value costs the same and never matches."""
        actual = self.digest(purpose, value)
        equal = hmac.compare_digest(actual, expected if expected is not None else "0" * 64)
        return equal and expected is not None


class SecretBox:
    """Authenticated encryption (Fernet) of small secrets such as TOTP seeds.

    The key is derived with HKDF-SHA256 from the secret key under a fixed purpose, so it
    differs from the keys used for token hashes. Changing the secret key makes stored
    values undecryptable: ``decrypt`` then returns None and callers must fail closed.
    """

    def __init__(self, secret_key: str, purpose: str = "logsphere:fernet:v1") -> None:
        key = HKDF(
            algorithm=hashes.SHA256(), length=32, salt=None, info=purpose.encode()
        ).derive(secret_key.encode("utf-8"))
        self._fernet = Fernet(base64.urlsafe_b64encode(key))

    def encrypt(self, plaintext: bytes) -> str:
        return self._fernet.encrypt(plaintext).decode("ascii")

    def decrypt(self, token: str) -> bytes | None:
        try:
            return self._fernet.decrypt(token.encode("ascii"))
        except (InvalidToken, UnicodeEncodeError):
            return None


class PasswordService:
    """argon2id on a small dedicated thread pool with a bounded backlog.

    The pool size bounds memory use (memory_cost KiB per running hash).
    """

    def __init__(
        self,
        *,
        time_cost: int = 3,
        memory_cost: int = 65_536,
        parallelism: int = 4,
        workers: int = 2,
        max_pending: int = 32,
    ) -> None:
        self._hasher = PasswordHasher(
            time_cost=time_cost, memory_cost=memory_cost, parallelism=parallelism
        )
        self._executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="argon2")
        self._max_pending = max_pending
        self._pending = 0
        # Verified against when the account does not exist, so timing is the same.
        self._dummy: Future[str] = self._executor.submit(self._hasher.hash, secrets.token_hex(16))

    async def _run(self, function: Any, *args: Any) -> Any:
        if self._pending >= self._max_pending:
            raise Unavailable("Authentication is busy, try again", retry_after=1)
        loop = asyncio.get_running_loop()
        self._pending += 1
        future = loop.run_in_executor(self._executor, function, *args)

        def _done(_: Any) -> None:
            self._pending -= 1

        future.add_done_callback(_done)
        # Shielded: a cancelled request must not free its slot while the thread still runs.
        return await asyncio.shield(future)

    async def hash(self, password: str) -> str:
        return await self._run(self._hasher.hash, password)

    def _verify(self, stored: str, password: str) -> bool:
        try:
            return self._hasher.verify(stored, password)
        except (VerificationError, InvalidHashError):
            return False

    async def verify(self, stored: str | None, password: str) -> bool:
        if stored is None:
            # Shielded: cancelling one waiter would cancel the hash everyone shares.
            dummy = await asyncio.shield(asyncio.wrap_future(self._dummy))
            await self._run(self._verify, dummy, password)
            return False
        return await self._run(self._verify, stored, password)

    def close(self) -> None:
        self._executor.shutdown(wait=False, cancel_futures=True)
