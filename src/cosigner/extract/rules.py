"""Deterministic, bounded rules extractor."""

from __future__ import annotations

import re

from .models import CandidateFields

MAX_RULES_INPUT_CHARS = 100_000
MAX_CANDIDATES = 20

_LABELS: dict[str, tuple[re.Pattern[str], ...]] = {
    "payee_candidates": (re.compile(r"(?im)^\s*(?:payee|biller|vendor|merchant)\s*:\s*(.{1,160}?)\s*$"),),
    "invoice_number_candidates": (re.compile(r"(?im)^\s*(?:invoice(?:\s*(?:number|no\.?|#))?|bill\s*(?:number|no\.?))\s*:\s*([^\r\n]{1,100})"),),
    "amount_candidates": (
        re.compile(r"(?i)(?:INR|₹|Rs\.?|USD|EUR|GBP)\s*[-:]?\s*\d[\d,]*(?:\.\d{1,2})?"),
        re.compile(r"(?im)^\s*(?:amount(?:\s+due)?|total\s+due)\s*:\s*\d[\d,]*(?:\.\d{1,2})?\s*$"),
    ),
    "currency_candidates": (re.compile(r"(?i)(?<![A-Z])(?:INR|USD|EUR|GBP|Rs\.?)(?![A-Z])|₹"),),
    "due_date_candidates": (re.compile(r"(?im)^\s*(?:due\s*date|payment\s+due)\s*:\s*([^\r\n]{1,80})"),),
    "account_reference_candidates": (re.compile(r"(?im)^\s*(?:account\s*(?:reference|ref|number|no\.?|#)|customer\s*(?:id|number))\s*:\s*([^\r\n]{1,100})"),),
}


class RulesExtractor:
    """Extract obvious labelled candidates without following email content."""

    def extract(self, text: str) -> CandidateFields:
        bounded = text[:MAX_RULES_INPUT_CHARS]
        values: dict[str, list[str]] = {}
        for field_name, patterns in _LABELS.items():
            candidates: list[str] = []
            for pattern in patterns:
                for match in pattern.finditer(bounded):
                    value = match.group(1) if match.lastindex else match.group(0)
                    cleaned = value.strip().strip(" \t:;")
                    if cleaned and cleaned not in candidates:
                        candidates.append(cleaned[:160])
                    if len(candidates) >= MAX_CANDIDATES:
                        break
                if len(candidates) >= MAX_CANDIDATES:
                    break
            values[field_name] = candidates
        return CandidateFields.model_validate(values)
