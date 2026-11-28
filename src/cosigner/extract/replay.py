"""Exact-input deterministic replay using integrity-checked fixtures."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from .models import CandidateFields

_PINNED_FIXTURE_HASHES = {
    "sample.json": "b2bf4de105b6013254f8aefcba8467d8e12bca1a22ef89f376169c7a238aa674",
}


def _canonical_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


class ReplayFixtureError(ValueError):
    """A replay fixture is malformed or fails its recorded digest checks."""


class ReplayExtractor:
    def __init__(self, fixture_dir: str | Path | None = None) -> None:
        self.fixture_dir = Path(fixture_dir) if fixture_dir else Path(__file__).parents[3] / "fixtures" / "replay"
        self._fixtures: dict[str, CandidateFields] = {}
        self._load()

    def extract(self, text: str) -> CandidateFields:
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        try:
            return self._fixtures[digest].model_copy(deep=True)
        except KeyError as exc:
            raise ReplayFixtureError("no verified replay fixture matches this exact input") from exc

    def _load(self) -> None:
        self._fixtures.clear()
        for path in sorted(self.fixture_dir.glob("*.json")):
            try:
                raw = path.read_bytes()
                pinned_hash = _PINNED_FIXTURE_HASHES.get(path.name)
                if pinned_hash is not None and hashlib.sha256(raw).hexdigest() != pinned_hash:
                    raise ValueError("fixture file does not match its pinned SHA-256")
                record = json.loads(raw.decode("utf-8"))
                source, expected = record["source_text"], record["expected_fields"]
                if not isinstance(source, str) or not isinstance(expected, dict):
                    raise ValueError("source_text must be a string and expected_fields an object")
                source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
                expected_hash = hashlib.sha256(_canonical_json(expected)).hexdigest()
                if source_hash != record["source_sha256"] or expected_hash != record["expected_sha256"]:
                    raise ValueError("fixture digest mismatch")
                fields = CandidateFields.model_validate(expected)
                if source_hash in self._fixtures:
                    raise ValueError("duplicate source digest")
                self._fixtures[source_hash] = fields
            except (OSError, KeyError, TypeError, json.JSONDecodeError, ValueError) as exc:
                raise ReplayFixtureError(f"invalid replay fixture {path.name}: {exc}") from exc
