"""Safe ingestion of plain RFC 5322 ``.eml`` files.

Messages are handled as opaque bytes. Their content is untrusted input and is
never executed or interpreted as instructions by this module.
"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import tempfile
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cosigner.audit import AuditLog
from cosigner.state.database import default_home, transaction


@dataclass(frozen=True)
class IngestResult:
    source_name: str
    status: str
    item_id: str | None = None
    sha256: str | None = None
    path: Path | None = None
    reason: str | None = None


@dataclass(frozen=True)
class ReconciliationReport:
    results: tuple[IngestResult, ...]
    missing_archives: tuple[str, ...]
    orphan_archives: tuple[str, ...]


class EmailIngestor:
    """Ingest `.eml` files into SQLite and a durable raw archive."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        home: str | Path | None = None,
        *,
        max_bytes: int = 10 * 1024 * 1024,
        audit: AuditLog | None = None,
    ) -> None:
        if max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.conn = conn
        self.home = Path(home) if home is not None else default_home()
        self.inbox = self.home / "inbox"
        self.raw = self.home / "raw"
        self.processed = self.home / "processed"
        self.quarantine = self.home / "quarantine"
        self.max_bytes = max_bytes
        self.audit = audit or AuditLog(conn, key_path=self.home / "keys" / "audit.key")
        for folder in (self.inbox, self.raw, self.processed, self.quarantine):
            folder.mkdir(parents=True, exist_ok=True)

    def ingest_pending(self) -> tuple[IngestResult, ...]:
        """Process top-level `.eml` files in the plain inbox directory."""
        results: list[IngestResult] = []
        for source in sorted(self.inbox.iterdir(), key=lambda path: path.name.casefold()):
            if source.suffix.casefold() != ".eml":
                continue
            results.append(self._ingest_one(source))
        return tuple(results)

    def reconcile(self) -> ReconciliationReport:
        """Repair interrupted moves and then ingest new inbox files.

        Item rows are committed before the two file moves. On restart, an item
        with a missing archive can be recovered from a matching inbox file;
        an archive whose item row is absent is retained in quarantine.
        """
        repaired: list[IngestResult] = []
        rows = self.conn.execute("SELECT id, source_sha256, source_name FROM items").fetchall()
        known_ids = {row["id"] for row in rows}
        for row in rows:
            item_id, digest, source_name = row["id"], row["source_sha256"], row["source_name"]
            raw_path = self.raw / f"{item_id}.eml"
            if not raw_path.exists():
                candidate = self._find_inbox_digest(digest)
                if candidate is not None:
                    content = self._read_bounded(candidate)
                    if content is not None and hashlib.sha256(content).hexdigest() == digest:
                        self._write_raw_archive(item_id, content)
                        processed_path = self._processed_path(item_id, source_name)
                        if candidate.exists():
                            os.replace(candidate, processed_path)
                        repaired.append(IngestResult(source_name, "recovered", item_id, digest, processed_path))
            else:
                candidate = self._find_inbox_digest(digest)
                if candidate is not None:
                    processed_path = self._processed_path(item_id, source_name)
                    os.replace(candidate, processed_path)
                    repaired.append(IngestResult(source_name, "recovered", item_id, digest, processed_path))

        indexed_raw = {f"{item_id}.eml" for item_id in known_ids}
        orphans: list[str] = []
        for raw_path in self.raw.glob("*.eml"):
            if raw_path.name in indexed_raw:
                continue
            target = self._quarantine_path(raw_path.name)
            os.replace(raw_path, target)
            orphans.append(raw_path.name)

        missing = tuple(
            row["id"] for row in self.conn.execute("SELECT id FROM items")
            if not (self.raw / f"{row['id']}.eml").is_file()
        )
        return ReconciliationReport(tuple(repaired) + self.ingest_pending(), missing, tuple(orphans))

    def _ingest_one(self, source: Path) -> IngestResult:
        if source.is_symlink() or not source.is_file():
            return self._quarantine(source, "not a regular file")
        try:
            stat = source.stat()
        except OSError as exc:
            return self._quarantine(source, f"cannot inspect file: {exc}")
        if stat.st_size > self.max_bytes:
            return self._quarantine(source, f"file exceeds {self.max_bytes} byte limit")
        try:
            content = self._read_bounded(source)
        except OSError as exc:
            return self._quarantine(source, f"cannot read file: {exc}")
        if content is None:
            return self._quarantine(source, f"file exceeds {self.max_bytes} byte limit")

        digest = hashlib.sha256(content).hexdigest()
        existing = self.conn.execute(
            "SELECT id, source_name FROM items WHERE source_sha256 = ?", (digest,)
        ).fetchone()
        if existing is not None:
            raw_path = self.raw / f"{existing['id']}.eml"
            if not raw_path.exists():
                # Complete an interrupted ingestion instead of misclassifying
                # the matching inbox file as a duplicate.
                self._write_raw_archive(existing["id"], content)
                target = self._processed_path(existing["id"], existing["source_name"])
                os.replace(source, target)
                return IngestResult(source.name, "recovered", existing["id"], digest, target)
            return self._quarantine(source, "duplicate SHA-256", digest)

        item_id = uuid.uuid4().hex
        now = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
        with transaction(self.conn):
            self.conn.execute(
                "INSERT INTO items(id, source_sha256, source_name, state, received_at, created_at, updated_at) "
                "VALUES(?, ?, ?, 'RECEIVED', ?, ?, ?)",
                (item_id, digest, source.name, now, now, now),
            )
            self.audit.append_in_transaction(
                "email.ingested", "item", item_id,
                {"source_sha256": digest, "source_name": source.name, "size_bytes": len(content)},
            )

        # Both directories live under COSIGNER_HOME. Archive first so the exact
        # original bytes survive even if moving the inbox entry is interrupted.
        self._write_raw_archive(item_id, content)
        destination = self._processed_path(item_id, source.name)
        os.replace(source, destination)
        return IngestResult(source.name, "ingested", item_id, digest, destination)

    def _read_bounded(self, path: Path) -> bytes | None:
        with path.open("rb") as stream:
            content = stream.read(self.max_bytes + 1)
        if len(content) > self.max_bytes:
            return None
        return content

    def _write_raw_archive(self, item_id: str, content: bytes) -> Path:
        destination = self.raw / f"{item_id}.eml"
        if destination.exists():
            return destination
        fd, temporary_name = tempfile.mkstemp(prefix=f".{item_id}-", suffix=".tmp", dir=self.raw)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary_name, destination)
        except BaseException:
            try:
                os.unlink(temporary_name)
            except FileNotFoundError:
                pass
            raise
        return destination

    def _processed_path(self, item_id: str, source_name: str) -> Path:
        return self.processed / f"{item_id}__{self._safe_name(source_name)}"

    def _quarantine_path(self, source_name: str) -> Path:
        return self.quarantine / f"{uuid.uuid4().hex}__{self._safe_name(source_name)}"

    @staticmethod
    def _safe_name(name: str) -> str:
        cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(name).name).strip("._")
        return (cleaned or "message.eml")[:160]

    def _quarantine(self, source: Path, reason: str, digest: str | None = None) -> IngestResult:
        target = self._quarantine_path(source.name)
        os.replace(source, target)
        return IngestResult(source.name, "quarantined", sha256=digest, path=target, reason=reason)

    def _find_inbox_digest(self, expected: str) -> Path | None:
        for candidate in self.inbox.glob("*.eml"):
            try:
                content = self._read_bounded(candidate)
            except OSError:
                continue
            if content is not None and hashlib.sha256(content).hexdigest() == expected:
                return candidate
        return None

