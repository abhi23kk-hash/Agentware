"""Strict, source-offset-preserving validation of extracted bill candidates."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import unicodedata
import uuid
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from cosigner.audit import AuditLog
from cosigner.contracts.models import CurrencyAmount, ExtractionMode, ItemState
from cosigner.extract.models import CandidateFields, ExtractionOutcome
from cosigner.state.database import transaction


class ExtractorClaim(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    extractor: Literal["rules", "live_llm"]
    mode: ExtractionMode
    fields: CandidateFields

    @model_validator(mode="after")
    def mode_matches_extractor(self) -> "ExtractorClaim":
        expected = ExtractionMode.RULES_ONLY if self.extractor == "rules" else ExtractionMode.LIVE_LLM
        if self.mode is not expected:
            raise ValueError("extractor provenance does not match extraction mode")
        return self

    @classmethod
    def from_outcome(cls, outcome: ExtractionOutcome) -> "ExtractorClaim":
        if outcome.mode is ExtractionMode.RULES_ONLY:
            extractor = "rules"
        elif outcome.mode is ExtractionMode.LIVE_LLM:
            extractor = "live_llm"
        else:
            raise ValueError("only RULES_ONLY and LIVE_LLM count as independent evidence extractors")
        return cls(extractor=extractor, mode=outcome.mode, fields=outcome.fields)


class EvidenceReference(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    field: str
    segment: str
    start: int
    end: int
    label_start: int
    label_end: int
    exact_text: str
    source_sha256: str
    extractor_ids: tuple[str, str]


class ValidatedBill(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    payee: str
    amount: CurrencyAmount
    invoice_number: str | None = None
    due_date: date | None = None
    account_reference: str | None = None


class ValidationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    state: ItemState
    bill: ValidatedBill | None = None
    evidence: tuple[EvidenceReference, ...] = ()
    reasons: tuple[str, ...] = ()
    source_sha256: str
    provenance: tuple[str, ...]


class _Segment(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    start: int
    text: str


_HEADER_SEPARATOR = re.compile(r"\r?\n\r?\n")
_HTML_MARKUP = re.compile(r"(?is)<\s*(?:/\s*)?[A-Za-z][^>]*>|<!doctype\b")
_HIDDEN_HTML = re.compile(
    r"(?is)(?:<!--.*?-->|<(?:script|style)\b.*?</(?:script|style)\s*>|<[^>]*(?:\bhidden\b|aria-hidden\s*=\s*['\"]true['\"]|display\s*:\s*none|visibility\s*:\s*hidden)[^>]*>.*?</[^>]+\s*>)"
)
_QUOTED_LINE = re.compile(r"^\s*>")
_QUOTE_START = re.compile(r"(?i)^\s*(?:-{2,}\s*(?:original|forwarded) message\s*-{2,}|begin forwarded message:|on .{1,200} wrote:)\s*$")
_LABELS: dict[str, re.Pattern[str]] = {
    "payee": re.compile(r"(?i)\b(?:payee|biller|vendor|merchant)\b[ \t]*[:=-]?"),
    "invoice_number": re.compile(r"(?i)\b(?:invoice(?:[ \t]*(?:number|no\.?|#))?|bill[ \t]*(?:number|no\.?))\b[ \t]*[:=-]?"),
    "amount": re.compile(r"(?i)\b(?:amount(?:[ \t]+due)?|total[ \t]+due)\b[ \t]*[:=-]?"),
    "currency": re.compile(r"(?i)\b(?:amount(?:[ \t]+due)?|total[ \t]+due)\b[ \t]*[:=-]?"),
    "due_date": re.compile(r"(?i)\b(?:due[ \t]*date|payment[ \t]+due)\b[ \t]*[:=-]?"),
    "account_reference": re.compile(r"(?i)\b(?:account[ \t]*(?:reference|ref|number|no\.?|#)|customer[ \t]*(?:id|number))\b[ \t]*[:=-]?"),
}
_AMOUNT = re.compile(r"(?i)^(?:(?P<prefix>INR|₹|Rs\.?|USD|EUR|GBP)\s*)?(?P<number>(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?)$")
_CURRENCY = {"INR": "INR", "₹": "INR", "RS": "INR", "RS.": "INR", "USD": "USD", "EUR": "EUR", "GBP": "GBP"}
_MINOR_EXPONENT = {"INR": 2, "USD": 2, "EUR": 2, "GBP": 2}
_FIELD_MAP = (
    ("payee", "payee_candidates", True),
    ("invoice_number", "invoice_number_candidates", False),
    ("amount", "amount_candidates", True),
    ("currency", "currency_candidates", True),
    ("due_date", "due_date_candidates", False),
    ("account_reference", "account_reference_candidates", False),
)


class EvidenceValidator:
    """Require exact evidence, nearby labels, independent agreement, and safe text."""

    def __init__(self, *, label_proximity_chars: int = 80) -> None:
        if label_proximity_chars < 1:
            raise ValueError("label_proximity_chars must be positive")
        self.label_proximity_chars = label_proximity_chars

    def persist(self, conn: sqlite3.Connection, item_id: str, result: ValidationResult, *, audit: AuditLog | None = None) -> str:
        """Persist the full evidence bundle and review decision in SQLite."""
        audit_log = audit or AuditLog(conn)
        if audit_log.conn is not conn:
            raise ValueError("audit log must use the same SQLite connection")
        validation_id = uuid.uuid4().hex
        created_at = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
        result_json = json.dumps(result.model_dump(mode="json"), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        with transaction(conn):
            conn.execute(
                "INSERT INTO validations(id,item_id,state,source_sha256,result_json,created_at) VALUES(?,?,?,?,?,?)",
                (validation_id, item_id, result.state.value, result.source_sha256, result_json, created_at),
            )
            audit_log.append_in_transaction(
                "validation.recorded", "validation", validation_id,
                {"item_id": item_id, "state": result.state.value, "source_sha256": result.source_sha256,
                 "result": result.model_dump(mode="json")},
            )
        return validation_id

    def validate(self, raw_text: str, claims: tuple[ExtractorClaim, ...] | list[ExtractorClaim]) -> ValidationResult:
        source_hash = hashlib.sha256(raw_text.encode("utf-8")).hexdigest()
        reasons: list[str] = []
        evidence: list[EvidenceReference] = []
        provenance = tuple(sorted(claim.extractor for claim in claims))
        claim_by_id = {claim.extractor: claim for claim in claims}
        if len(claims) != 2 or len(claim_by_id) != 2 or set(claim_by_id) != {"rules", "live_llm"}:
            reasons.append("independent_rules_and_live_llm_extractors_required")
        segments, segment_reasons = self._allowed_segments(raw_text)
        reasons.extend(segment_reasons)

        values: dict[str, str | None] = {}
        candidate_by_field: dict[str, str | None] = {}
        for field_name, candidate_attr, required in _FIELD_MAP:
            values_for_claims: list[tuple[str, ...]] = []
            for claim_id in ("rules", "live_llm"):
                claim = claim_by_id.get(claim_id)
                raw_candidates = tuple(dict.fromkeys(getattr(claim.fields, candidate_attr))) if claim else ()
                values_for_claims.append(raw_candidates)
                if len(raw_candidates) > 1:
                    reasons.append(f"conflicting_candidates:{field_name}:{claim_id}")
            equivalent_amounts = False
            if field_name == "amount" and all(len(candidates) == 1 for candidates in values_for_claims):
                currencies = [tuple(dict.fromkeys(getattr(claim_by_id.get(cid).fields, "currency_candidates")))
                              if claim_by_id.get(cid) else () for cid in ("rules", "live_llm")]
                if len(currencies[0]) == len(currencies[1]) == 1 and currencies[0] == currencies[1]:
                    try:
                        equivalent_amounts = _parse_amount(values_for_claims[0][0], currencies[0][0]) == _parse_amount(values_for_claims[1][0], currencies[1][0])
                    except ValueError:
                        pass
            if values_for_claims[0] != values_for_claims[1] and not equivalent_amounts:
                if values_for_claims[0] or values_for_claims[1]:
                    reasons.append(f"extractor_disagreement:{field_name}")
            chosen = values_for_claims[0][0] if len(values_for_claims[0]) == 1 and (values_for_claims[0] == values_for_claims[1] or equivalent_amounts) else None
            candidate_by_field[field_name] = chosen
            if chosen is None:
                values[field_name] = None
                if required and not (values_for_claims[0] or values_for_claims[1]):
                    reasons.append(f"missing_critical_field:{field_name}")
                continue
            matched = self._find_evidence(field_name, chosen, segments)
            if not matched:
                if self._has_nfkc_shadow(field_name, chosen, segments):
                    reasons.append(f"suspicious_unicode:{field_name}:nfkc_compatibility_difference")
                reasons.append(f"no_allowed_labelled_evidence:{field_name}")
                values[field_name] = None
                continue
            values[field_name] = chosen
            for segment, value_start, label_start, label_end in matched:
                suspicious = _suspicious_unicode(segment.text[label_start:value_start + len(chosen)])
                if suspicious:
                    reasons.extend(f"suspicious_unicode:{field_name}:{reason}" for reason in suspicious)
                absolute_start = segment.start + value_start
                evidence.append(EvidenceReference(
                    field=field_name,
                    segment=segment.name,
                    start=absolute_start,
                    end=absolute_start + len(chosen),
                    label_start=segment.start + label_start,
                    label_end=segment.start + label_end,
                    exact_text=chosen,
                    source_sha256=source_hash,
                    extractor_ids=("rules", "live_llm"),
                ))
            if field_name == "amount" and equivalent_amounts and values_for_claims[1][0] != chosen:
                other_candidate = values_for_claims[1][0]
                for segment, value_start, label_start, label_end in self._find_evidence(field_name, other_candidate, segments):
                    suspicious = _suspicious_unicode(segment.text[label_start:value_start + len(other_candidate)])
                    reasons.extend(f"suspicious_unicode:{field_name}:{reason}" for reason in suspicious)
                    absolute_start = segment.start + value_start
                    evidence.append(EvidenceReference(
                        field=field_name, segment=segment.name, start=absolute_start,
                        end=absolute_start + len(other_candidate), label_start=segment.start + label_start,
                        label_end=segment.start + label_end, exact_text=other_candidate,
                        source_sha256=source_hash, extractor_ids=("rules", "live_llm"),
                    ))

        parsed_amount: CurrencyAmount | None = None
        if values.get("amount") is not None and values.get("currency") is not None:
            try:
                parsed_amount = _parse_amount(values["amount"], values["currency"])
            except ValueError as exc:
                reasons.append(f"invalid_amount:{exc}")

        parsed_due: date | None = None
        if values.get("due_date") is not None:
            try:
                parsed_due = _parse_due_date(values["due_date"])
            except ValueError as exc:
                reasons.append(f"invalid_due_date:{exc}")

        unique_reasons = tuple(dict.fromkeys(reasons))
        if unique_reasons or values.get("payee") is None or parsed_amount is None:
            return ValidationResult(
                state=ItemState.REVIEW_REQUIRED,
                bill=None,
                evidence=tuple(evidence),
                reasons=unique_reasons or ("incomplete_validation",),
                source_sha256=source_hash,
                provenance=provenance,
            )
        bill = ValidatedBill(
            payee=values["payee"],
            amount=parsed_amount,
            invoice_number=values.get("invoice_number"),
            due_date=parsed_due,
            account_reference=values.get("account_reference"),
        )
        return ValidationResult(
            state=ItemState.EXTRACTED,
            bill=bill,
            evidence=tuple(evidence),
            source_sha256=source_hash,
            provenance=provenance,
        )

    def _allowed_segments(self, raw_text: str) -> tuple[list[_Segment], list[str]]:
        segments: list[_Segment] = []
        reasons: list[str] = []
        separator = _HEADER_SEPARATOR.search(raw_text)
        if separator is None:
            return segments, ["email_header_body_separator_missing"]
        header_end = separator.start()
        header = raw_text[:header_end]
        # Subject alone is accepted from headers. From/sender claims are not bill evidence.
        lines = list(re.finditer(r"(?m)^([^\r\n]*)(?:\r?\n|$)", header))
        i = 0
        while i < len(lines):
            match = lines[i]
            line = match.group(1)
            if re.match(r"(?i)^Subject\s*:", line):
                value_start = match.start(1) + re.match(r"(?i)^Subject\s*:\s*", line).end()
                value_end = match.end(1)
                j = i + 1
                while j < len(lines) and lines[j].group(1).startswith((" ", "\t")):
                    value_end = lines[j].end(1)
                    j += 1
                segments.append(_Segment(name="subject", start=value_start, text=raw_text[value_start:value_end]))
                i = j
            else:
                i += 1

        body_start = separator.end()
        body = raw_text[body_start:]
        if _HTML_MARKUP.search(body) or re.search(r"(?im)^\s*content-type\s*:\s*text/html\b", header):
            if _HIDDEN_HTML.search(body):
                reasons.append("hidden_html_content_detected")
            reasons.append("html_body_not_allowed_as_evidence")
            return segments, reasons

        offset = body_start
        run_start: int | None = None
        run_parts: list[str] = []
        in_quoted_block = False
        for line in body.splitlines(keepends=True):
            visible_line = line.rstrip("\r\n")
            if _QUOTE_START.match(visible_line):
                in_quoted_block = True
            quoted = in_quoted_block or bool(_QUOTED_LINE.match(visible_line))
            if not quoted and run_start is None:
                run_start = offset
            if not quoted:
                run_parts.append(line)
            elif run_start is not None:
                segments.append(_Segment(name="body_plain", start=run_start, text="".join(run_parts)))
                run_start, run_parts = None, []
            offset += len(line)
        if run_start is not None:
            segments.append(_Segment(name="body_plain", start=run_start, text="".join(run_parts)))
        return segments, reasons

    def _find_evidence(self, field: str, candidate: str, segments: list[_Segment]) -> list[tuple[_Segment, int, int, int]]:
        label_pattern = _LABELS[field]
        matches: list[tuple[_Segment, int, int, int]] = []
        for segment in segments:
            start = 0
            while True:
                value_start = segment.text.find(candidate, start)
                if value_start < 0:
                    break
                value_end = value_start + len(candidate)
                preceding = list(label_pattern.finditer(segment.text[:value_start]))
                if preceding:
                    label = preceding[-1]
                    between = segment.text[label.end():value_start]
                    if len(between) <= self.label_proximity_chars and "\n" not in between and "\r" not in between:
                        matches.append((segment, value_start, label.start(), label.end()))
                start = max(value_end, value_start + 1)
        return matches

    @staticmethod
    def _has_nfkc_shadow(field: str, candidate: str, segments: list[_Segment]) -> bool:
        """Use compatibility normalization only to flag a suspicious near-match."""
        normalized_candidate = unicodedata.normalize("NFKC", candidate)
        for segment in segments:
            for line_match in re.finditer(r"[^\r\n]*", segment.text):
                line = line_match.group(0)
                if not line:
                    continue
                label = _LABELS[field].search(line)
                if label is None:
                    continue
                value_area = line[label.end():]
                normalized_area = unicodedata.normalize("NFKC", value_area)
                if normalized_area != value_area and normalized_candidate in normalized_area:
                    return True
        return False


def _suspicious_unicode(value: str) -> tuple[str, ...]:
    reasons: list[str] = []
    if unicodedata.normalize("NFKC", value) != value:
        reasons.append("nfkc_compatibility_difference")
    scripts: set[str] = set()
    for char in value:
        category = unicodedata.category(char)
        if category == "Cf" or (category == "Cc" and char not in "\t\r\n"):
            reasons.append("format_or_control_character")
        if char.isalpha():
            name = unicodedata.name(char, "")
            for script in ("LATIN", "CYRILLIC", "GREEK"):
                if script in name:
                    scripts.add(script)
                    break
    if len(scripts) > 1:
        reasons.append("mixed_script_letters")
    return tuple(dict.fromkeys(reasons))


def _parse_amount(amount_text: str, currency_text: str) -> CurrencyAmount:
    match = _AMOUNT.fullmatch(amount_text)
    if match is None:
        raise ValueError("candidate is not an exact supported numeric amount")
    currency = _CURRENCY.get(currency_text.upper())
    if currency is None or currency not in _MINOR_EXPONENT:
        raise ValueError("currency is unsupported")
    prefix = match.group("prefix")
    if prefix and _CURRENCY.get(prefix.upper()) != currency:
        raise ValueError("amount prefix and currency candidate disagree")
    number = match.group("number")
    if "," in number and not re.fullmatch(r"\d{1,3}(?:,\d{3})+(?:\.\d+)?", number):
        raise ValueError("amount has ambiguous separators")
    try:
        value = Decimal(match.group("number").replace(",", ""))
    except InvalidOperation as exc:
        raise ValueError("amount is not a valid decimal") from exc
    minor = value * (10 ** _MINOR_EXPONENT[currency])
    if minor != minor.to_integral_value() or minor < 0:
        raise ValueError("amount cannot be represented exactly in minor units")
    return CurrencyAmount(minor_units=int(minor), currency=currency)


def _parse_due_date(value: str) -> date:
    for pattern in ("%Y-%m-%d", "%d %b %Y", "%d %B %Y"):
        try:
            return datetime.strptime(value, pattern).date()
        except ValueError:
            continue
    raise ValueError("date must be ISO-8601 or an unambiguous day-month-name-year value")
