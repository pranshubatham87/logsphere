"""Request models of the alerting API."""

from __future__ import annotations

from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field, StringConstraints, model_validator

from logsphere.contracts.query import Filter

MIN_WINDOW_SECONDS = 60
MAX_COOLDOWN_SECONDS = 7 * 86_400
MAX_FOR_SECONDS = 86_400
MAX_DESTINATIONS_PER_RULE = 10
MAX_DESTINATIONS_PER_PROJECT = 20
MAX_THRESHOLD = 1e12

Name = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
Service = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
ThresholdOperator = Literal[
    "greater_than", "greater_than_or_equal", "less_than", "less_than_or_equal", "equals"
]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Threshold(Strict):
    operator: ThresholdOperator
    value: float = Field(ge=0, le=MAX_THRESHOLD, allow_inf_nan=False)


class RuleCreate(Strict):
    name: Name
    kind: Literal["threshold", "no_logs"] = "threshold"
    enabled: bool = True
    window_seconds: int = Field(ge=MIN_WINDOW_SECONDS)
    condition: Filter | None = None
    threshold: Threshold | None = None
    service: Service | None = None
    severity: Literal["warning", "critical"] = "warning"
    cooldown_seconds: int = Field(default=300, ge=0, le=MAX_COOLDOWN_SECONDS)
    for_seconds: int = Field(default=0, ge=0, le=MAX_FOR_SECONDS)
    destination_ids: list[UUID] = Field(default_factory=list, max_length=MAX_DESTINATIONS_PER_RULE)

    @model_validator(mode="after")
    def _kind_fields(self) -> RuleCreate:
        if self.kind == "threshold":
            if self.condition is None or self.threshold is None:
                raise ValueError("threshold rules need condition and threshold")
            if self.service is not None:
                raise ValueError("service belongs to no_logs rules")
        else:
            if self.service is None:
                raise ValueError("no_logs rules need service")
            if self.condition is not None or self.threshold is not None:
                raise ValueError("no_logs rules take service only")
        if len(set(self.destination_ids)) != len(self.destination_ids):
            raise ValueError("duplicate destination ids")
        return self


class RulePatch(Strict):
    name: Name | None = None
    enabled: bool | None = None
    window_seconds: int | None = Field(default=None, ge=MIN_WINDOW_SECONDS)
    condition: Filter | None = None
    threshold: Threshold | None = None
    service: Service | None = None
    severity: Literal["warning", "critical"] | None = None
    cooldown_seconds: int | None = Field(default=None, ge=0, le=MAX_COOLDOWN_SECONDS)
    for_seconds: int | None = Field(default=None, ge=0, le=MAX_FOR_SECONDS)
    destination_ids: list[UUID] | None = Field(default=None, max_length=MAX_DESTINATIONS_PER_RULE)

    @model_validator(mode="after")
    def _no_duplicates(self) -> RulePatch:
        ids = self.destination_ids
        if ids is not None and len(set(ids)) != len(ids):
            raise ValueError("duplicate destination ids")
        return self


class EmailConfig(Strict):
    to: list[EmailStr] = Field(min_length=1, max_length=10)


class WebhookConfig(Strict):
    url: str = Field(min_length=1, max_length=2048)
    secret: str = Field(min_length=16, max_length=256)


class DestinationCreate(Strict):
    type: Literal["email", "webhook"]
    name: Name
    config: dict
