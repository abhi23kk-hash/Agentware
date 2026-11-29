import pytest

from cosigner.audit import AuditLog
from cosigner.auth import OwnerAuthenticator, OwnerTokenError
from cosigner.state.database import connect, initialize


@pytest.fixture
def owner_env(tmp_path):
    conn = connect(tmp_path / "owner.sqlite3")
    initialize(conn)
    audit = AuditLog(conn, key_path=tmp_path / "audit.key")
    auth = OwnerAuthenticator(conn, audit)
    original = auth.create_initial_owner("Test Owner")
    yield conn, audit, auth, original
    conn.close()


def test_rotation_preserves_owner_and_replaces_token_with_audited_hash(owner_env):
    conn, audit, auth, original = owner_env
    before = dict(conn.execute("SELECT * FROM approvers WHERE id=?", (original.owner.id,)).fetchone())

    rotated = auth.rotate_owner_token()

    after = dict(conn.execute("SELECT * FROM approvers WHERE id=?", (original.owner.id,)).fetchone())
    assert rotated.token != original.token
    assert rotated.owner == original.owner
    assert after["id"] == before["id"]
    assert after["display_name"] == before["display_name"]
    assert after["token_scrypt_hash"] != before["token_scrypt_hash"]
    with pytest.raises(OwnerTokenError, match="invalid"):
        auth.authenticate(original.token)
    assert auth.authenticate(rotated.token) == original.owner

    events = conn.execute("SELECT event_type,entity_id,payload_json FROM audit_log ORDER BY sequence").fetchall()
    rotation_event = events[-1]
    assert rotation_event["event_type"] == "owner.token_rotated"
    assert rotation_event["entity_id"] == original.owner.id
    assert rotated.token not in rotation_event["payload_json"]
    assert audit.verify().valid


def test_rotation_rolls_back_token_and_audit_when_audit_append_fails(owner_env, monkeypatch):
    conn, audit, auth, original = owner_env
    old_hash = conn.execute("SELECT token_scrypt_hash FROM approvers WHERE id=?", (original.owner.id,)).fetchone()[0]
    old_count = conn.execute("SELECT count(*) FROM audit_log").fetchone()[0]

    def fail_append(*args, **kwargs):
        raise RuntimeError("injected audit failure")

    monkeypatch.setattr(audit, "append_in_transaction", fail_append)
    with pytest.raises(RuntimeError, match="injected audit failure"):
        auth.rotate_owner_token()

    assert conn.execute("SELECT token_scrypt_hash FROM approvers WHERE id=?", (original.owner.id,)).fetchone()[0] == old_hash
    assert conn.execute("SELECT count(*) FROM audit_log").fetchone()[0] == old_count
    assert auth.authenticate(original.token) == original.owner
    assert audit.verify().valid


def test_rotation_fails_closed_without_exactly_one_active_owner(owner_env):
    conn, audit, auth, original = owner_env
    conn.execute("UPDATE approvers SET active=0 WHERE id=?", (original.owner.id,))
    with pytest.raises(OwnerTokenError, match="no active owner"):
        auth.rotate_owner_token()
    conn.execute("UPDATE approvers SET active=1 WHERE id=?", (original.owner.id,))
    conn.execute(
        "INSERT INTO approvers(id,display_name,token_scrypt_hash,active,created_at) "
        "SELECT 'owner-second','Second',token_scrypt_hash,1,created_at FROM approvers WHERE id=?",
        (original.owner.id,),
    )
    with pytest.raises(OwnerTokenError, match="multiple active owners"):
        auth.rotate_owner_token()
    assert audit.verify().valid
