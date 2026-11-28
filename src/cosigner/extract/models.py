"""Typed extraction output. Values remain candidates until evidence validation."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, field_validator

from cosigner.contracts.models import ExtractionMode


class CandidateFields(BaseModel):
    """Unresolved literal candidates; extraction alone never establishes truth."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    payee_candidates: Annotated[list[str], Field(max_length=20)] = Field(default_factory=list)
    invoice_number_candidates: Annotated[list[str], Field(max_length=20)] = Field(default_factory=list)
    amount_candidates: Annotated[list[str], Field(max_length=20)] = Field(default_factory=list)
    currency_candidates: Annotated[list[str], Field(max_length=20)] = Field(default_factory=list)
    due_date_candidates: Annotated[list[str], Field(max_length=20)] = Field(default_factory=list)
    account_reference_candidates: Annotated[list[str], Field(max_length=20)] = Field(default_factory=list)


class Usage(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    cost_microunits: int = Field(default=0, ge=0)


class ExtractionOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    item_id: str
    mode: ExtractionMode
    prompt_version: str
    fields: CandidateFields
    usage: Usage = Field(default_factory=Usage)
    source_sha256: str
    created_at: datetime

    @field_validator("created_at")
    @classmethod
    def created_at_is_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("created_at must include a timezone")
        return value.astimezone(timezone.utc)
