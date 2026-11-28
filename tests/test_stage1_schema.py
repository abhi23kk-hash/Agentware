from datetime import datetime, timezone
import sqlite3

import pytest
from pydantic import ValidationError

from cosigner.contracts.models import CurrencyAmount, ExtractionMode, ItemRecord
from cosigner.state.database import connect, initialize, transaction


@pytest.fixture
def db():
    conn = connect(":memory:")
    initialize(conn)
    yield conn
    conn.close()


def add_item(conn, item_id="item-1", source_hash="a" * 64):
    conn.execute(
        "INSERT INTO items(id, source_sha256, source_name, state, received_at, created_at, updated_at) "
        "VALUES(?, ?, ?, ?, ?, ?, ?)",
        (item_id, source_hash, "message.eml", "RECEIVED", "2026-11-28T00:00:00Z", "2026-11-28T00:00:00Z", "2026-11-28T00:00:00Z"),
    )


def test_schema_migration_is_versioned_and_idempotent(db):
    initialize(db)
    assert [row[0] for row in db.execute("SELECT version FROM schema_migrations")] == [1, 2, 3, 4, 5, 6, 7, 8]
    assert db.execute("SELECT state FROM control WHERE id = 1").fetchone()[0] == "RUNNING"


def test_foreign_keys_are_enforced(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "INSERT INTO extractions(id,item_id,mode,prompt_version,result_json,created_at) VALUES(?,?,?,?,?,?)",
            ("e1", "missing", "REPLAY", "v1", "{}", "2026-11-28T00:00:00Z"),
        )


def test_schema_rejects_invalid_values_and_duplicate_source_hash(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "INSERT INTO items(id,source_sha256,source_name,state,received_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
            ("bad", "short", "x", "NOPE", "t", "t", "t"),
        )
    add_item(db)
    with pytest.raises(sqlite3.IntegrityError):
        add_item(db, "item-2")


def test_schema_requires_utc_timestamp_suffix(db):
    with pytest.raises(sqlite3.IntegrityError):
        db.execute(
            "INSERT INTO items(id, source_sha256, source_name, state, received_at, created_at, updated_at) "
            "VALUES(?,?,?,?,?,?,?)",
            ("bad-time", "c" * 64, "mail.eml", "RECEIVED", "2026-11-28T00:00:00+05:30", "2026-11-28T00:00:00Z", "2026-11-28T00:00:00Z"),
        )


def test_monetary_and_model_contracts():
    assert CurrencyAmount(minor_units=12345, currency="INR").minor_units == 12345
    with pytest.raises(ValidationError):
        CurrencyAmount(minor_units=12.5, currency="INR")
    with pytest.raises(ValidationError):
        CurrencyAmount(minor_units=100, currency="inr")
    record = ItemRecord(
        id="i1", source_sha256="b" * 64, source_name="mail.eml",
        received_at=datetime(2026, 11, 28, tzinfo=timezone.utc),
    )
    assert record.state.value == "RECEIVED"
    with pytest.raises(ValidationError):
        ItemRecord(id="i2", source_sha256="bad", source_name="mail.eml", received_at=datetime(2026, 11, 28))


def test_transaction_rolls_back_and_rejects_nesting(db):
    with pytest.raises(RuntimeError):
        with transaction(db):
            add_item(db)
            with transaction(db):
                pass
    assert db.execute("SELECT count(*) FROM items").fetchone()[0] == 0
    with pytest.raises(ValueError):
        with transaction(db):
            add_item(db)
            raise ValueError("rollback")
    assert db.execute("SELECT count(*) FROM items").fetchone()[0] == 0


def test_extraction_modes_are_explicit():
    assert {mode.value for mode in ExtractionMode} == {"LIVE_LLM", "REPLAY", "RULES_ONLY", "NONE"}
