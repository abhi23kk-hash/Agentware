import json
import sqlite3

import pytest

from cosigner.audit import AuditIntegrityError, AuditLog
from cosigner.contracts.models import EffectState, ItemState
from cosigner.state.database import connect, initialize, open_verified_database
from cosigner.state.machine import StateConflict, StateStore


@pytest.fixture
def audited_db(tmp_path):
    conn = connect(tmp_path / "state.sqlite3")
    initialize(conn)
    audit = AuditLog(conn, key_path=tmp_path / "keys" / "audit.key")
    yield conn, audit, tmp_path
    conn.close()


def add_item(conn, item_id="item-1"):
    conn.execute(
        "INSERT INTO items(id,source_sha256,source_name,state,received_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
        (item_id, ("a" if item_id == "item-1" else "b") * 64, "mail.eml", "RECEIVED", "2026-11-28T00:00:00Z", "2026-11-28T00:00:00Z", "2026-11-28T00:00:00Z"),
    )


def test_audit_chain_hmac_and_key_persist_across_log_instances(audited_db):
    conn, audit, tmp_path = audited_db
    assert len((tmp_path / "keys" / "audit.key").read_bytes()) == 32
    audit.append("test.event", "test", "one", {"v": 1})
    audit.append("test.event", "test", "two", {"v": 2})

    reopened = AuditLog(conn, key_path=tmp_path / "keys" / "audit.key")
    verified = reopened.verify_startup()
    assert verified.valid
    assert verified.event_count == 2
    assert verified.head_hash == conn.execute("SELECT event_hash FROM audit_log ORDER BY sequence DESC LIMIT 1").fetchone()[0]


def test_open_verified_database_runs_startup_check(tmp_path):
    db_path = tmp_path / "startup.sqlite3"
    key_path = tmp_path / "audit.key"
    conn, audit = open_verified_database(db_path, audit_key_path=key_path)
    audit.append("startup.test", "item", "one", {})
    assert audit.verify_startup().valid
    conn.close()

    raw = sqlite3.connect(db_path)
    raw.execute("DROP TRIGGER trg_audit_log_no_update")
    raw.execute("UPDATE audit_log SET payload_json=? WHERE sequence=1", ('{"tampered":true}',))
    raw.commit()
    raw.close()
    with pytest.raises(AuditIntegrityError, match="verification failed"):
        open_verified_database(db_path, audit_key_path=key_path)


def test_audit_events_are_append_only(audited_db):
    conn, audit, _ = audited_db
    audit.append("test.event", "test", "one", {})

    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("UPDATE audit_log SET payload_json='{}' WHERE sequence=1")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        conn.execute("DELETE FROM audit_log WHERE sequence=1")


def test_verifier_detects_tampering_and_startup_fails_closed(audited_db):
    conn, audit, _ = audited_db
    audit.append("test.event", "test", "one", {"safe": True})
    conn.execute("DROP TRIGGER trg_audit_log_no_update")
    conn.execute("UPDATE audit_log SET payload_json='{}' WHERE sequence=1")

    report = audit.verify()
    assert not report.valid
    assert "event_hash_mismatch:1" in report.errors
    with pytest.raises(AuditIntegrityError, match="verification failed"):
        audit.verify_startup()


def test_checkpoint_is_hmac_bound_to_an_existing_event(audited_db):
    conn, audit, _ = audited_db
    audit.append("test.event", "test", "one", {})

    checkpoint_sequence = audit.create_checkpoint()

    assert checkpoint_sequence == 2
    assert audit.verify().valid
    conn.execute("DROP TRIGGER trg_audit_checkpoints_no_update")
    conn.execute("UPDATE audit_checkpoints SET event_hash=? WHERE sequence=?", ("f" * 64, checkpoint_sequence))
    assert "checkpoint_head_mismatch:2" in audit.verify().errors


def test_jsonl_export_is_derived_from_sqlite(audited_db):
    conn, audit, tmp_path = audited_db
    audit.append("sample", "item", "item-1", {"mode": "REPLAY", "x": 1})

    target = audit.export_jsonl(tmp_path / "export" / "audit.jsonl")

    records = [json.loads(line) for line in target.read_text(encoding="utf-8").splitlines()]
    assert records[0]["payload"] == {"mode": "REPLAY", "x": 1}
    assert records[0]["event_hash"] == conn.execute("SELECT event_hash FROM audit_log").fetchone()[0]


def test_item_transition_is_compare_and_set_audited_and_enqueues_atomically(audited_db):
    conn, audit, _ = audited_db
    add_item(conn)
    store = StateStore(conn, audit)

    result = store.transition_item(
        "item-1", ItemState.EXTRACTED, expected_state=ItemState.RECEIVED, expected_version=1,
        reason="evidence extraction completed", actor="worker",
        outbox={"topic": "item.extracted", "idempotency_key": "item-1-v2", "payload": {"item_id": "item-1"}},
    )

    assert (result.state, result.version) == ("EXTRACTED", 2)
    assert conn.execute("SELECT state,version FROM items WHERE id='item-1'").fetchone()[0:2] == ("EXTRACTED", 2)
    assert conn.execute("SELECT count(*) FROM transitions WHERE item_id='item-1'").fetchone()[0] == 1
    assert conn.execute("SELECT state FROM outbox WHERE idempotency_key='item-1-v2'").fetchone()[0] == "PENDING"
    assert conn.execute("SELECT event_type FROM audit_log ORDER BY sequence DESC LIMIT 1").fetchone()[0] == "item.state_changed"
    assert audit.verify().valid


def test_invalid_or_stale_item_transition_has_no_partial_writes(audited_db):
    conn, audit, _ = audited_db
    add_item(conn)
    store = StateStore(conn, audit)
    with pytest.raises(StateConflict, match="not allowed"):
        store.transition_item("item-1", ItemState.COMPLETED, expected_state=ItemState.RECEIVED, expected_version=1, reason="skip")
    with pytest.raises(StateConflict, match="state or version changed"):
        store.transition_item("item-1", ItemState.EXTRACTED, expected_state=ItemState.RECEIVED, expected_version=9, reason="stale")
    assert conn.execute("SELECT state,version FROM items WHERE id='item-1'").fetchone()[0:2] == ("RECEIVED", 1)
    assert conn.execute("SELECT count(*) FROM transitions").fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM audit_log").fetchone()[0] == 0
    assert audit.verify().valid


def test_audit_insert_failure_rolls_back_the_state_transition(audited_db):
    conn, audit, _ = audited_db
    add_item(conn)
    conn.execute("CREATE TRIGGER fail_audit_insert BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'audit down'); END")
    store = StateStore(conn, audit)

    with pytest.raises(sqlite3.IntegrityError, match="audit down"):
        store.transition_item("item-1", ItemState.EXTRACTED, expected_state=ItemState.RECEIVED, expected_version=1, reason="test")

    item = conn.execute("SELECT state,version FROM items WHERE id='item-1'").fetchone()
    assert tuple(item) == ("RECEIVED", 1)
    assert conn.execute("SELECT count(*) FROM transitions").fetchone()[0] == 0


def test_effect_idempotency_state_graph_and_audit(audited_db):
    conn, audit, _ = audited_db
    add_item(conn)
    store = StateStore(conn, audit)
    created = store.create_effect(item_id="item-1", kind="ledger_record", idempotency_key="effect-one", request={"bill_id": "b1"})
    replayed = store.create_effect(item_id="item-1", kind="ledger_record", idempotency_key="effect-one", request={"bill_id": "b1"})
    assert replayed == created
    prepared = store.transition_effect(created.entity_id, EffectState.PREPARED, expected_state=EffectState.PENDING, expected_version=1, reason="payload ready")
    executing = store.transition_effect(created.entity_id, EffectState.EXECUTING, expected_state=EffectState.PREPARED, expected_version=2, reason="dispatch")
    unknown = store.transition_effect(created.entity_id, EffectState.UNKNOWN, expected_state=EffectState.EXECUTING, expected_version=3, reason="outcome uncertain")
    assert (prepared.version, executing.version, unknown.state, unknown.version) == (2, 3, "UNKNOWN", 4)
    with pytest.raises(StateConflict, match="not allowed"):
        store.transition_effect(created.entity_id, EffectState.PENDING, expected_state=EffectState.UNKNOWN, expected_version=4, reason="unsafe retry")
    assert conn.execute("SELECT count(*) FROM effect_transitions").fetchone()[0] == 4
    assert audit.verify().valid


def test_outbox_idempotency_conflict_rolls_back_item_transition(audited_db):
    conn, audit, _ = audited_db
    add_item(conn)
    store = StateStore(conn, audit)
    store.transition_item(
        "item-1", ItemState.EXTRACTED, expected_state=ItemState.RECEIVED, expected_version=1, reason="first",
        outbox={"topic": "x", "idempotency_key": "same-key", "payload": {"n": 1}},
    )
    add_item(conn, "item-2")

    with pytest.raises(sqlite3.IntegrityError):
        store.transition_item(
            "item-2", ItemState.EXTRACTED, expected_state=ItemState.RECEIVED, expected_version=1, reason="second",
            outbox={"topic": "x", "idempotency_key": "same-key", "payload": {"n": 2}},
        )

    assert conn.execute("SELECT state FROM items WHERE id='item-2'").fetchone()[0] == "RECEIVED"
    assert conn.execute("SELECT count(*) FROM transitions WHERE item_id='item-2'").fetchone()[0] == 0
    assert audit.verify().valid
