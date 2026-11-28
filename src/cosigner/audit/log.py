"""Append-only SQLite audit log with SHA-256 chaining and HMAC-SHA256."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from cosigner.state.database import default_home, transaction

GENESIS_HASH = "0" * 64


class AuditIntegrityError(RuntimeError):
    pass


@dataclass(frozen=True)
class AuditVerification:
    valid: bool
    event_count: int
    head_hash: str
    errors: tuple[str, ...]


class AuditLog:
    def __init__(self, conn: sqlite3.Connection, *, key_path: str | Path | None = None) -> None:
        self.conn = conn
        self.key_path = Path(key_path) if key_path else default_home() / "keys" / "audit.key"
        self.key = self._load_or_create_key()

    def append(
        self,
        event_type: str,
        entity_type: str,
        entity_id: str,
        payload: Mapping[str, Any],
        *,
        event_id: str | None = None,
    ) -> int:
        with transaction(self.conn):
            return self.append_in_transaction(event_type, entity_type, entity_id, payload, event_id=event_id)

    def append_in_transaction(
        self,
        event_type: str,
        entity_type: str,
        entity_id: str,
        payload: Mapping[str, Any],
        *,
        event_id: str | None = None,
    ) -> int:
        if not self.conn.in_transaction:
            raise RuntimeError("audit events must be appended inside a SQLite transaction")
        if not event_type or not entity_type or not entity_id:
            raise ValueError("audit event and entity identifiers are required")
        payload_json = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        row = self.conn.execute("SELECT sequence,event_hash FROM audit_log ORDER BY sequence DESC LIMIT 1").fetchone()
        sequence = 1 if row is None else row["sequence"] + 1
        previous_hash = GENESIS_HASH if row is None else row["event_hash"]
        created_at = _utc_now()
        event_id = event_id or uuid.uuid4().hex
        fields = {
            "sequence": sequence,
            "event_id": event_id,
            "event_type": event_type,
            "entity_type": entity_type,
            "entity_id": entity_id,
            "payload_json": payload_json,
            "previous_hash": previous_hash,
            "created_at": created_at,
        }
        event_hash = hashlib.sha256(_canonical(fields)).hexdigest()
        signature = hmac.new(self.key, bytes.fromhex(event_hash), hashlib.sha256).hexdigest()
        self.conn.execute(
            "INSERT INTO audit_log(sequence,event_id,event_type,entity_type,entity_id,payload_json,previous_hash,event_hash,hmac_sha256,created_at) "
            "VALUES(:sequence,:event_id,:event_type,:entity_type,:entity_id,:payload_json,:previous_hash,:event_hash,:hmac_sha256,:created_at)",
            {**fields, "event_hash": event_hash, "hmac_sha256": signature},
        )
        return sequence

    def verify(self) -> AuditVerification:
        errors: list[str] = []
        rows = self.conn.execute("SELECT * FROM audit_log ORDER BY sequence").fetchall()
        previous_hash = GENESIS_HASH
        for expected_sequence, row in enumerate(rows, start=1):
            if row["sequence"] != expected_sequence:
                errors.append(f"sequence_gap:{expected_sequence}")
            if not hmac.compare_digest(row["previous_hash"], previous_hash):
                errors.append(f"previous_hash_mismatch:{row['sequence']}")
            fields = {name: row[name] for name in (
                "sequence", "event_id", "event_type", "entity_type", "entity_id", "payload_json", "previous_hash", "created_at"
            )}
            calculated_hash = hashlib.sha256(_canonical(fields)).hexdigest()
            if not hmac.compare_digest(row["event_hash"], calculated_hash):
                errors.append(f"event_hash_mismatch:{row['sequence']}")
            expected_hmac = hmac.new(self.key, bytes.fromhex(calculated_hash), hashlib.sha256).hexdigest()
            if not hmac.compare_digest(row["hmac_sha256"], expected_hmac):
                errors.append(f"hmac_mismatch:{row['sequence']}")
            previous_hash = row["event_hash"]

        for checkpoint in self.conn.execute("SELECT * FROM audit_checkpoints ORDER BY sequence"):
            event = self.conn.execute("SELECT event_hash FROM audit_log WHERE sequence=?", (checkpoint["sequence"],)).fetchone()
            if event is None or not hmac.compare_digest(event["event_hash"], checkpoint["event_hash"]):
                errors.append(f"checkpoint_head_mismatch:{checkpoint['sequence']}")
                continue
            expected = _checkpoint_hmac(self.key, checkpoint["sequence"], checkpoint["event_hash"])
            if not hmac.compare_digest(checkpoint["hmac_sha256"], expected):
                errors.append(f"checkpoint_hmac_mismatch:{checkpoint['sequence']}")
        return AuditVerification(not errors, len(rows), previous_hash, tuple(errors))

    def verify_startup(self) -> AuditVerification:
        """Fail startup closed when the database chain or a checkpoint is invalid."""
        result = self.verify()
        if not result.valid:
            raise AuditIntegrityError("audit verification failed: " + ", ".join(result.errors))
        return result

    def create_checkpoint(self) -> int:
        """Append a checkpoint event and signed head reference atomically."""
        checkpoint_event_id = uuid.uuid4().hex
        with transaction(self.conn):
            prior = self.conn.execute("SELECT sequence,event_hash FROM audit_log ORDER BY sequence DESC LIMIT 1").fetchone()
            prior_sequence = 0 if prior is None else prior["sequence"]
            prior_hash = GENESIS_HASH if prior is None else prior["event_hash"]
            self.append_in_transaction(
                "audit.checkpoint_created",
                "audit_checkpoint",
                checkpoint_event_id,
                {"prior_sequence": prior_sequence, "prior_hash": prior_hash},
                event_id=checkpoint_event_id,
            )
            event = self.conn.execute("SELECT sequence,event_hash FROM audit_log WHERE event_id=?", (checkpoint_event_id,)).fetchone()
            signature = _checkpoint_hmac(self.key, event["sequence"], event["event_hash"])
            self.conn.execute(
                "INSERT INTO audit_checkpoints(sequence,event_hash,hmac_sha256,created_at) VALUES(?,?,?,?)",
                (event["sequence"], event["event_hash"], signature, _utc_now()),
            )
            return event["sequence"]

    def export_jsonl(self, destination: str | Path) -> Path:
        """Atomically write a derived JSONL export; SQLite remains authoritative."""
        target = Path(destination)
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, temporary = tempfile.mkstemp(prefix=f".{target.name}-", suffix=".tmp", dir=target.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
                for row in self.conn.execute("SELECT * FROM audit_log ORDER BY sequence"):
                    event = {key: row[key] for key in row.keys()}
                    event["payload"] = json.loads(event.pop("payload_json"))
                    stream.write(json.dumps(event, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        except BaseException:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise
        return target

    def _load_or_create_key(self) -> bytes:
        self.key_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            return _read_key(self.key_path)
        except FileNotFoundError:
            key = secrets.token_bytes(32)
            flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
            if hasattr(os, "O_BINARY"):
                flags |= os.O_BINARY
            try:
                fd = os.open(self.key_path, flags, 0o600)
            except FileExistsError:
                return _read_key(self.key_path)
            with os.fdopen(fd, "wb") as stream:
                stream.write(key)
                stream.flush()
                os.fsync(stream.fileno())
            if os.name != "nt":
                os.chmod(self.key_path, 0o600)
            return key


def _read_key(path: Path) -> bytes:
    key = path.read_bytes()
    if len(key) != 32:
        raise AuditIntegrityError(f"audit key at {path} must be exactly 32 bytes")
    return key


def _canonical(fields: Mapping[str, Any]) -> bytes:
    return json.dumps(fields, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _checkpoint_hmac(key: bytes, sequence: int, event_hash: str) -> str:
    message = f"checkpoint:{sequence}:{event_hash}".encode("ascii")
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
