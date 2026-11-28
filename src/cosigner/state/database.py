"""SQLite connection, migration, and transaction helpers."""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .schema import MIGRATIONS


def default_home() -> Path:
    """Return a non-repository runtime directory, honoring COSIGNER_HOME."""
    configured = os.environ.get("COSIGNER_HOME")
    if configured:
        return Path(configured).expanduser().resolve()
    local_app_data = os.environ.get("LOCALAPPDATA")
    if os.name == "nt" and local_app_data:
        return Path(local_app_data) / "cosigner"
    return Path.home() / ".local" / "share" / "cosigner"


def default_database_path() -> Path:
    return default_home() / "cosigner.sqlite3"


def open_verified_database(
    path: str | Path | None = None,
    *,
    audit_key_path: str | Path | None = None,
) -> tuple[sqlite3.Connection, object]:
    """Initialize schema, then verify the audit chain before exposing the DB."""
    from cosigner.audit import AuditLog

    conn = connect(path)
    try:
        initialize(conn)
        audit = AuditLog(conn, key_path=audit_key_path)
        audit.verify_startup()
        return conn, audit
    except BaseException:
        conn.close()
        raise


def connect(path: str | Path | None = None) -> sqlite3.Connection:
    """Open a SQLite connection with foreign keys and explicit transaction control."""
    db_path = default_database_path() if path is None else Path(path)
    if str(db_path) != ":memory:":
        db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), isolation_level=None, timeout=10.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    if str(db_path) != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")
    return conn


def initialize(conn: sqlite3.Connection) -> None:
    """Apply unapplied schema migrations atomically and idempotently."""
    conn.execute("CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)")
    applied = {row[0] for row in conn.execute("SELECT version FROM schema_migrations")}
    for version, sql in MIGRATIONS:
        if version in applied:
            continue
        # executescript owns its transaction boundary, so keep the migration
        # marker in the same script as the DDL.
        try:
            conn.executescript(
                "BEGIN IMMEDIATE;\n"
                + sql
                + "\nINSERT INTO schema_migrations(version, applied_at) VALUES("
                + str(version)
                + ", strftime('%Y-%m-%dT%H:%M:%fZ','now'));\nCOMMIT;"
            )
        except BaseException:
            if conn.in_transaction:
                conn.rollback()
            raise


@contextmanager
def transaction(conn: sqlite3.Connection, *, immediate: bool = True) -> Iterator[sqlite3.Connection]:
    """Run an all-or-nothing transaction; nested transactions are deliberately rejected."""
    if conn.in_transaction:
        raise RuntimeError("nested transactions are not supported")
    conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
    try:
        yield conn
    except BaseException:
        conn.rollback()
        raise
    else:
        conn.commit()

