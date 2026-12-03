"""Input types shared by the request models."""

from __future__ import annotations

import unicodedata
from typing import Annotated

from email_validator import EmailNotValidError, validate_email
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, SecretStr

MIN_PASSWORD_LENGTH = 10
MAX_PASSWORD_LENGTH = 128
PageLimit = Annotated[int, Field(ge=1, le=200)]
PageOffset = Annotated[int, Field(ge=0, le=100_000)]


class RequestModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


def has_control_characters(value: str) -> bool:
    # Cc: control, Cs: lone surrogates (not storable as UTF-8).
    return any(unicodedata.category(char) in ("Cc", "Cs") for char in value)


def _name(value: str) -> str:
    value = value.strip()
    if not 1 <= len(value) <= 100 or has_control_characters(value):
        raise ValueError("must be 1 to 100 printable characters")
    return value


def _email(value: str) -> str:
    if len(value) > 254:
        raise ValueError("invalid email address")
    try:
        result = validate_email(value, check_deliverability=False)
    except EmailNotValidError:
        raise ValueError("invalid email address") from None
    return result.normalized.lower()


def _encodable(value: SecretStr) -> None:
    try:
        value.get_secret_value().encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("contains invalid characters") from None


def _new_password(value: SecretStr) -> SecretStr:
    _encodable(value)
    if not MIN_PASSWORD_LENGTH <= len(value.get_secret_value()) <= MAX_PASSWORD_LENGTH:
        raise ValueError(
            f"password must be {MIN_PASSWORD_LENGTH} to {MAX_PASSWORD_LENGTH} characters"
        )
    return value


def _given_password(value: SecretStr) -> SecretStr:
    _encodable(value)
    if not 1 <= len(value.get_secret_value()) <= MAX_PASSWORD_LENGTH:
        raise ValueError("invalid password length")
    return value


def _token(value: SecretStr) -> SecretStr:
    if not 1 <= len(value.get_secret_value()) <= 256:
        raise ValueError("invalid token length")
    return value


Name = Annotated[str, AfterValidator(_name)]
Email = Annotated[str, AfterValidator(_email)]
NewPassword = Annotated[SecretStr, AfterValidator(_new_password)]
GivenPassword = Annotated[SecretStr, AfterValidator(_given_password)]
Token = Annotated[SecretStr, AfterValidator(_token)]
