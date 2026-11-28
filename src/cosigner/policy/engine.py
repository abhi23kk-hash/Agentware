"""Fail-closed baseline policy gates for trusted payee matching."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict

from cosigner.contracts.models import ItemState
from cosigner.ledger.store import TrustedPayeeLedger
from cosigner.validate.evidence import ValidationResult

BASELINE_POLICY_VERSION = "cosigner-ledger-gates-v1"


class PolicyCheck(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    passed: bool
    reason: str | None = None


class PolicyDecision(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    outcome: Literal["REVIEW_REQUIRED", "APPROVAL_REQUIRED"]
    policy_version: str
    payee_id: str | None = None
    ledger_version: int | None = None
    checks: tuple[PolicyCheck, ...]
    reasons: tuple[str, ...]


class PolicyEngine:
    """Apply only owner-imported ledger facts; never mutate the ledger."""

    def __init__(self, ledger: TrustedPayeeLedger) -> None:
        self.ledger = ledger

    def evaluate(self, validation: ValidationResult, *, sender_domain: str | None, item_id: str | None = None) -> PolicyDecision:
        checks: list[PolicyCheck] = []
        reasons: list[str] = []
        payee_id: str | None = None
        ledger_version: int | None = None

        def check(name: str, passed: bool, reason: str) -> None:
            checks.append(PolicyCheck(name=name, passed=passed, reason=None if passed else reason))
            if not passed:
                reasons.append(reason)

        evidence_ok = validation.state is ItemState.EXTRACTED and validation.bill is not None and not validation.reasons
        check("evidence_validation", evidence_ok, "evidence_validation_failed")
        if not evidence_ok or validation.bill is None:
            return self._decision(None, None, checks, reasons)

        match = self.ledger.match_name(validation.bill.payee)
        payee_matched = match.status == "MATCHED" and match.payee_id is not None
        check("trusted_payee", payee_matched, "unknown_or_ambiguous_payee")
        if payee_matched:
            payee_id = match.payee_id
            ledger_version = match.version
            payee = self.ledger.get_payee(payee_id)
            check("payee_active", payee.active, "trusted_payee_inactive")

            rule = payee.expected_amount
            amount_rule_exists = rule is not None
            check("expected_amount_range_configured", amount_rule_exists, "expected_amount_range_missing")
            if rule is not None:
                currency_matches = validation.bill.amount.currency == rule.currency
                check("expected_currency", currency_matches, "currency_mismatch")
                within_range = rule.minimum_minor <= validation.bill.amount.minor_units <= rule.maximum_minor
                check("expected_amount_range", within_range, "amount_outside_expected_range")

            account_ref = validation.bill.account_reference
            known_accounts_exist = bool(payee.accounts)
            check("trusted_account_configured", known_accounts_exist, "trusted_account_missing")
            account_matches = bool(account_ref) and self.ledger.has_account_reference(payee_id, account_ref)
            check("account_reference", account_matches, "account_reference_missing_or_mismatched")

            invoice_number = validation.bill.invoice_number
            if invoice_number:
                duplicate = self.ledger.conn.execute(
                    "SELECT 1 FROM bills WHERE payee_id=? AND lower(trim(invoice_number))=lower(trim(?)) "
                    "AND (? IS NULL OR item_id<>?) LIMIT 1",
                    (payee_id, invoice_number, item_id, item_id),
                ).fetchone()
            else:
                duplicate = None
            check("invoice_unique", duplicate is None, "duplicate_invoice")

            domain_known = bool(sender_domain) and self.ledger.has_known_domain(payee_id, sender_domain or "")
            check("known_sender_domain", domain_known, "sender_domain_missing_or_untrusted")

        return self._decision(payee_id, ledger_version, checks, reasons)

    @staticmethod
    def _decision(
        payee_id: str | None,
        ledger_version: int | None,
        checks: list[PolicyCheck],
        reasons: list[str],
    ) -> PolicyDecision:
        # REVIEW_REQUIRED is more restrictive than eligibility for owner approval.
        outcome = "REVIEW_REQUIRED" if any(not check.passed for check in checks) else "APPROVAL_REQUIRED"
        return PolicyDecision(
            outcome=outcome,
            policy_version=BASELINE_POLICY_VERSION,
            payee_id=payee_id,
            ledger_version=ledger_version,
            checks=tuple(checks),
            reasons=tuple(dict.fromkeys(reasons)),
        )
