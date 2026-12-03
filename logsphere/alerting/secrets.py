"""Encryption of destination secrets at rest.

Fernet (AES-128-CBC + HMAC-SHA256) with a key derived by HKDF-SHA256 from settings.secret_key.
The destination id is sealed inside the plaintext and checked on decryption, so a ciphertext
copied to another destination row is rejected. Rotating secret_key makes stored secrets
undecryptable (delivery then fails permanently with "secret_unreadable"); there is no
multi-key support yet.

Secrets are never logged: exceptions here carry no plaintext and no ciphertext.
"""

from __future__ import annotations

import base64
import json
from uuid import UUID

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from logsphere.common.config import Settings

_INFO = b"logsphere.alerting.destination-secrets.v1"


class SecretUnreadable(Exception):
    """The stored secret cannot be decrypted (wrong key, tampering or wrong row)."""


class SecretBox:
    def __init__(self, secret_key: str) -> None:
        raw = secret_key.encode("utf-8")
        if len(raw) < 32:
            raise ValueError("secret key too short")
        derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=_INFO).derive(raw)
        self._fernet = Fernet(base64.urlsafe_b64encode(derived))

    @classmethod
    def from_settings(cls, settings: Settings) -> SecretBox:
        return cls(settings.secret_key.get_secret_value())

    def encrypt(self, destination_id: UUID, secret: str) -> str:
        sealed = json.dumps({"d": str(destination_id), "s": secret}).encode("utf-8")
        return self._fernet.encrypt(sealed).decode("ascii")

    def decrypt(self, destination_id: UUID, token: str) -> str:
        try:
            sealed = json.loads(self._fernet.decrypt(token.encode("ascii")))
            if sealed["d"] != str(destination_id):
                raise SecretUnreadable("secret belongs to another destination")
            return str(sealed["s"])
        except SecretUnreadable:
            raise
        except (InvalidToken, ValueError, KeyError, TypeError):
            raise SecretUnreadable("secret cannot be decrypted") from None
