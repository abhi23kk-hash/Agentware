"""Typed input and read models for the trusted payee ledger."""

from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class LedgerModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class AmountRange(LedgerModel):
    minimum_minor: Annotated[int, Field(ge=0)]
    maximum_minor: Annotated[int, Field(ge=0)]
    currency: Annotated[str, Field(pattern=r"^[A-Z]{3}$")]

    @model_validator(mode="after")
    def minimum_not_above_maximum(self) -> "AmountRange":
        if self.minimum_minor > self.maximum_minor:
            raise ValueError("minimum amount cannot exceed maximum amount")
        return self


class PayeeAccount(LedgerModel):
    reference: Annotated[str, Field(min_length=1, max_length=200)]
    label: Annotated[str, Field(max_length=120)] = ""


class PayeeDefinition(LedgerModel):
    id: Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9._:-]+$")]
    canonical_name: Annotated[str, Field(min_length=1, max_length=200)]
    aliases: list[Annotated[str, Field(min_length=1, max_length=200)]] = Field(default_factory=list, max_length=50)
    known_domains: list[Annotated[str, Field(min_length=3, max_length=253)]] = Field(default_factory=list, max_length=50)
    accounts: list[PayeeAccount] = Field(default_factory=list, max_length=50)
    expected_amount: AmountRange | None = None

    @field_validator("known_domains")
    @classmethod
    def domains_are_ascii_dns_names(cls, values: list[str]) -> list[str]:
        import re

        pattern = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
        if any(value != value.lower() or pattern.fullmatch(value) is None for value in values):
            raise ValueError("domains must be lowercase ASCII DNS names")
        if len(set(values)) != len(values):
            raise ValueError("known domains must be unique")
        return values

    @model_validator(mode="after")
    def names_and_account_references_are_unambiguous(self) -> "PayeeDefinition":
        if len(set(self.aliases)) != len(self.aliases):
            raise ValueError("aliases must be unique")
        if self.canonical_name in self.aliases:
            raise ValueError("canonical name must not be repeated as an alias")
        refs = [account.reference for account in self.accounts]
        if len(set(refs)) != len(refs):
            raise ValueError("account references must be unique")
        return self


class TrustedPayee(LedgerModel):
    id: str
    canonical_name: str
    version: int = Field(ge=1)
    aliases: tuple[str, ...]
    known_domains: tuple[str, ...]
    accounts: tuple[PayeeAccount, ...]
    expected_amount: AmountRange | None = None
    active: bool

