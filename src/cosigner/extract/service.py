"""Explicit extraction-mode orchestration and durable stage-3 records."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cosigner.audit import AuditLog
from cosigner.contracts.models import ExtractionMode
from cosigner.state.database import default_home, transaction

from .llm import LLMExtractor, PROMPT_VERSION
from .models import CandidateFields, ExtractionOutcome, Usage
from .replay import ReplayExtractor
from .rules import RulesExtractor

RULES_VERSION = "cosigner-rules-v1"
REPLAY_VERSION = "cosigner-replay-v1"
NONE_VERSION = "cosigner-none-v1"


class ExtractionService:
    def __init__(
        self,
        *,
        rules: RulesExtractor | None = None,
        replay: ReplayExtractor | None = None,
        llm: LLMExtractor | None = None,
        trace_path: str | Path | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        self.rules = rules or RulesExtractor()
        self.replay = replay or ReplayExtractor()
        self.llm = llm
        self.trace_path = Path(trace_path) if trace_path else default_home() / "traces" / "extractions.jsonl"
        self.audit = audit

    def extract(self, item_id: str, source_text: str, mode: ExtractionMode | str) -> ExtractionOutcome:
        """Extract fields under the selected mode and record that exact mode."""
        actual_mode = ExtractionMode(mode)
        source_sha256 = hashlib.sha256(source_text.encode("utf-8")).hexdigest()
        usage = Usage()
        if actual_mode is ExtractionMode.NONE:
            fields, prompt_version = CandidateFields(), NONE_VERSION
        elif actual_mode is ExtractionMode.RULES_ONLY:
            fields, prompt_version = self.rules.extract(source_text), RULES_VERSION
        elif actual_mode is ExtractionMode.REPLAY:
            fields, prompt_version = self.replay.extract(source_text), REPLAY_VERSION
        else:
            if self.llm is None:
                raise RuntimeError("LIVE_LLM requested but no LLM extractor is configured")
            response = self.llm.extract(source_text)
            fields, usage, prompt_version = response.fields, response.usage, PROMPT_VERSION
        return ExtractionOutcome(
            item_id=item_id,
            mode=actual_mode,
            prompt_version=prompt_version,
            fields=fields,
            usage=usage,
            source_sha256=source_sha256,
            created_at=datetime.now(timezone.utc),
        )

    def persist(self, conn: sqlite3.Connection, outcome: ExtractionOutcome) -> str:
        """Write a mode-labelled extraction and usage row, then append its trace."""
        audit = self.audit or AuditLog(conn)
        if audit.conn is not conn:
            raise ValueError("audit log must use the same SQLite connection")
        extraction_id = uuid.uuid4().hex
        payload = {
            "mode": outcome.mode.value,
            "prompt_version": outcome.prompt_version,
            "source_sha256": outcome.source_sha256,
            "fields": outcome.fields.model_dump(mode="json"),
            "usage": outcome.usage.model_dump(mode="json"),
        }
        payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        created_at = outcome.created_at.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
        with transaction(conn):
            conn.execute(
                "INSERT INTO extractions(id,item_id,mode,prompt_version,result_json,created_at) VALUES(?,?,?,?,?,?)",
                (extraction_id, outcome.item_id, outcome.mode.value, outcome.prompt_version, payload_json, created_at),
            )
            conn.execute(
                "INSERT INTO usage(item_id,mode,input_tokens,output_tokens,cost_microunits,created_at) VALUES(?,?,?,?,?,?)",
                (
                    outcome.item_id,
                    outcome.mode.value,
                    outcome.usage.input_tokens,
                    outcome.usage.output_tokens,
                    outcome.usage.cost_microunits,
                    created_at,
                ),
            )
            audit.append_in_transaction(
                "extraction.recorded", "extraction", extraction_id,
                {"item_id": outcome.item_id, "mode": outcome.mode.value,
                 "prompt_version": outcome.prompt_version, "source_sha256": outcome.source_sha256,
                 "usage": outcome.usage.model_dump(mode="json")},
            )

        trace = {
            "extraction_id": extraction_id,
            "item_id": outcome.item_id,
            "mode": outcome.mode.value,
            "prompt_version": outcome.prompt_version,
            "source_sha256": outcome.source_sha256,
            "usage": outcome.usage.model_dump(mode="json"),
            "created_at": created_at,
        }
        self._append_trace(trace)
        return extraction_id

    def _append_trace(self, trace: dict[str, object]) -> None:
        self.trace_path.parent.mkdir(parents=True, exist_ok=True)
        line = (json.dumps(trace, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        flags = os.O_APPEND | os.O_CREAT | os.O_WRONLY
        fd = os.open(self.trace_path, flags, 0o600)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)

