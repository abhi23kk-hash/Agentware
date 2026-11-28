"""Pydantic v2 contracts and shared state enums."""

from __future__ import annotations

from datetime import date, datetime, timezone
from enum import StrEnum
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, field_validator


class ItemState(StrEnum):
    RECEIVED = "RECEIVED"
    EXTRACTED = "EXTRACTED"
    REVIEW_REQUIRED = "REVIEW_REQUIRED"
    READY = "READY"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    COMPLETED = "COMPLETED"
    QUARANTINED = "QUARANTINED"
    FAILED = "FAILED"


class EffectState(StrEnum):
    PENDING = "PENDING"
    PREPARED = "PREPARED"
    EXECUTING = "EXECUTING"
    SUCCEEDED = "SUCCEEDED"
    FAILED = "FAILED"
    UNKNOWN = "UNKNOWN"
    CANCELLED = "CANCELLED"


class ExtractionMode(StrEnum):
    LIVE_LLM = "LIVE_LLM"
    REPLAY = "REPLAY"
    RULES_ONLY = "RULES_ONLY"
    NONE = "NONE"


class ControlState(StrEnum):
    RUNNING = "RUNNING"
    HALT_REQUESTED = "HALT_REQUESTED"
    HALTED = "HALTED"


class CurrencyAmount(BaseModel):
    """An exact monetary amount in minor units and an ISO 4217 currency."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    minor_units: Annotated[int, Field(ge=0)]
    currency: Annotated[str, Field(pattern=r"^[A-Z]{3}$")]


class UtcTimestamp(BaseModel):
    """Marker contract for UTC timestamps; validators are also on persisted models."""

    model_config = ConfigDict(extra="forbid", frozen=True)
    value: datetime

    @field_validator("value")
    @classmethod
    def normalize_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value.astimezone(timezone.utc)


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ItemRecord(Contract):
    id: Annotated[str, Field(min_length=1, max_length=128)]
    source_sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    state: ItemState = ItemState.RECEIVED
    received_at: datetime
    source_name: Annotated[str, Field(min_length=1, max_length=512)]

    @field_validator("received_at")
    @classmethod
    def received_at_is_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("received_at must include a timezone")
        return value.astimezone(timezone.utc)


class ExtractionRecord(Contract):
    id: Annotated[str, Field(min_length=1, max_length=128)]
    item_id: Annotated[str, Field(min_length=1, max_length=128)]
    mode: ExtractionMode
    prompt_version: Annotated[str, Field(min_length=1, max_length=64)]
    result_json: str
    created_at: datetime

    @field_validator("created_at")
    @classmethod
    def created_at_is_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("created_at must include a timezone")
        return value.astimezone(timezone.utc)


class BillRecord(Contract):
    id: Annotated[str, Field(min_length=1, max_length=128)]
    item_id: Annotated[str, Field(min_length=1, max_length=128)]
    payee_id: Annotated[str, Field(min_length=1, max_length=128)]
    amount: CurrencyAmount
    due_date: date | None = None
    user_timezone: str = "Asia/Kolkata"

