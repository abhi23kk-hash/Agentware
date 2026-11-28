import json
import sqlite3

import pytest

from cosigner.approvals import ApprovalError, ApprovalService
from cosigner.audit import AuditLog
from cosigner.auth import OwnerAuthenticator, OwnerTokenError
from cosigner.ledger import AmountRange, PayeeAccount, PayeeDefinition, TrustedPayeeLedger
from cosigner.state.database import connect, initialize, transaction


@pytest.fixture
def approval_env(tmp_path):
    conn = connect(tmp_path / "approvals.sqlite3")
    initialize(conn)
    audit = AuditLog(conn, key_path=tmp_path / "audit.key")
    auth = OwnerAuthenticator(conn, audit)
    credential = auth.create_initial_owner()
    ledger = TrustedPayeeLedger(conn, audit)
    ledger.import_payee(PayeeDefinition(
        id="northstar", canonical_name="Northstar Utilities", known_domains=["northstar.example"],
        accounts=[PayeeAccount(reference="44-8831")],
        expected_amount=AmountRange(minimum_minor=100, maximum_minor=999_999, currency="INR"),
    ))
    conn.execute(
        "INSERT INTO items(id,source_sha256,source_name,state,received_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
        ("item-1", "a" * 64, "invoice.eml", "APPROVAL_REQUIRED", "2026-11-28T00:00:00Z", "2026-11-28T00:00:00Z", "2026-11-28T00:00:00Z"),
    )
    conn.execute(
        "INSERT INTO bills(id,item_id,payee_id,amount_minor,currency,due_date,user_timezone,status,ledger_version,created_at,updated_at,invoice_number,account_reference) "
        "VALUES(?,?,?,?,?,?,?,'APPROVAL_REQUIRED',?,?,?,?,?)",
        ("bill-1", "item-1", "northstar", 125000, "INR", "2026-12-15", "Asia/Kolkata", 1,
         "2026-11-28T00:00:00Z", "2026-11-28T00:00:00Z", "INV-2048", "44-8831"),
    )
    service = ApprovalService(conn, audit)
    yield conn, audit, auth, credential, ledger, service, tmp_path
    conn.close()


def test_first_run_owner_token_is_random_and_only_scrypt_hash_is_persisted(approval_env):
    conn, audit, auth, credential, _, _, _ = approval_env
    row = conn.execute("SELECT token_scrypt_hash FROM approvers WHERE id=?", (credential.owner.id,)).fetchone()
    assert credential.token
    assert row[0].startswith("scrypt$16384$8$1$")
    assert credential.token not in row[0]
    assert auth.authenticate(credential.token) == credential.owner
    with pytest.raises(OwnerTokenError, match="invalid owner token"):
        auth.authenticate("incorrect")
    with pytest.raises(OwnerTokenError, match="already been initialized"):
        auth.create_initial_owner()
    assert audit.verify().valid


def test_approval_is_hash_bound_consumed_once_and_requires_explicit_cli_action(approval_env):
    conn, audit, _, credential, _, service, _ = approval_env

    grant = service.create("bill-1", credential.token, expires_in_seconds=600)
    assert grant.payload_sha256 == conn.execute("SELECT payload_sha256 FROM approvals WHERE id=?", (grant.approval_id,)).fetchone()[0]
    assert conn.execute("SELECT status FROM bills WHERE id='bill-1'").fetchone()[0] == "APPROVAL_REQUIRED"
    assert conn.execute("SELECT count(*) FROM effects").fetchone()[0] == 0

    consumed = service.consume(grant.approval_id, credential.token)

    assert consumed.consumed_at is not None
    assert conn.execute("SELECT status FROM bills WHERE id='bill-1'").fetchone()[0] == "APPROVED"
    with pytest.raises(ApprovalError, match="already been consumed"):
        service.consume(grant.approval_id, credential.token)
    checked = service.revalidate_for_execution(grant.approval_id)
    assert checked.payload_sha256 == grant.payload_sha256
    assert conn.execute("SELECT count(*) FROM effects").fetchone()[0] == 0
    assert audit.verify().valid


def test_owner_authentication_is_required_to_create_and_consume_approval(approval_env):
    _, _, _, _, _, service, _ = approval_env
    with pytest.raises(OwnerTokenError):
        service.create("bill-1", "bad-token")
    with pytest.raises(OwnerTokenError):
        service.consume("missing", "bad-token")


def test_expired_approval_cannot_be_consumed(approval_env):
    conn, audit, _, credential, _, service, _ = approval_env
    grant = service.create("bill-1", credential.token, expires_in_seconds=60)
    with transaction(conn):
        conn.execute("UPDATE approvals SET expires_at='2020-01-01T00:00:00Z' WHERE id=?", (grant.approval_id,))
        audit.append_in_transaction("approval.expiry_test", "approval", grant.approval_id, {"expired": True})

    with pytest.raises(ApprovalError, match="expired"):
        service.consume(grant.approval_id, credential.token)
    assert conn.execute("SELECT consumed_at FROM approvals WHERE id=?", (grant.approval_id,)).fetchone()[0] is None


def test_bill_payload_change_invalidates_and_rejects_approval(approval_env):
    conn, audit, _, credential, _, service, _ = approval_env
    grant = service.create("bill-1", credential.token)
    with transaction(conn):
        conn.execute("UPDATE bills SET amount_minor=126000 WHERE id='bill-1'")
        audit.append_in_transaction("bill.corrected", "bill", "bill-1", {"amount_minor": 126000})

    invalidation = conn.execute("SELECT invalidated_at,invalidation_reason FROM approvals WHERE id=?", (grant.approval_id,)).fetchone()
    assert invalidation[0] is not None
    assert invalidation[1] == "bill_payload_changed"
    with pytest.raises(ApprovalError, match="invalidated"):
        service.consume(grant.approval_id, credential.token)
    assert audit.verify().valid


def test_trusted_ledger_version_change_invalidates_approval(approval_env):
    conn, audit, _, credential, ledger, service, _ = approval_env
    grant = service.create("bill-1", credential.token)
    existing = ledger.get_payee("northstar")
    ledger.import_payee(PayeeDefinition(
        id="northstar", canonical_name="Northstar Utilities", aliases=["Northstar Power"],
        known_domains=["northstar.example"], accounts=[PayeeAccount(reference="44-8831")],
        expected_amount=AmountRange(minimum_minor=100, maximum_minor=999_999, currency="INR"),
    ), expected_version=existing.version)

    row = conn.execute("SELECT invalidation_reason FROM approvals WHERE id=?", (grant.approval_id,)).fetchone()
    assert row[0] == "trusted_payee_changed"
    with pytest.raises(ApprovalError, match="invalidated"):
        service.revalidate_for_execution(grant.approval_id)
    assert audit.verify().valid


def test_stale_ledger_version_cannot_create_approval(approval_env):
    conn, _, _, credential, ledger, service, _ = approval_env
    current = ledger.get_payee("northstar")
    ledger.import_payee(PayeeDefinition(
        id="northstar", canonical_name="Northstar Updated", accounts=[PayeeAccount(reference="new-ref")],
        expected_amount=AmountRange(minimum_minor=100, maximum_minor=999_999, currency="INR"),
    ), expected_version=current.version)

    with pytest.raises(ApprovalError, match="ledger changed"):
        service.create("bill-1", credential.token)
    assert conn.execute("SELECT count(*) FROM approvals").fetchone()[0] == 0


def test_only_latest_unconsumed_request_remains_valid(approval_env):
    conn, _, _, credential, _, service, _ = approval_env
    first = service.create("bill-1", credential.token)
    second = service.create("bill-1", credential.token)
    old = conn.execute("SELECT invalidation_reason FROM approvals WHERE id=?", (first.approval_id,)).fetchone()[0]
    assert old == "superseded_by_new_approval"
    with pytest.raises(ApprovalError, match="invalidated"):
        service.consume(first.approval_id, credential.token)
    assert service.consume(second.approval_id, credential.token).consumed_at is not None


def test_audit_failure_rolls_back_atomic_approval_consumption(approval_env):
    conn, _, _, credential, _, service, _ = approval_env
    grant = service.create("bill-1", credential.token)
    conn.execute(
        "CREATE TRIGGER fail_approval_audit BEFORE INSERT ON audit_log "
        "WHEN NEW.event_type='approval.consumed' BEGIN SELECT RAISE(ABORT,'audit unavailable'); END"
    )

    with pytest.raises(sqlite3.IntegrityError, match="audit unavailable"):
        service.consume(grant.approval_id, credential.token)

    assert conn.execute("SELECT consumed_at FROM approvals WHERE id=?", (grant.approval_id,)).fetchone()[0] is None
    assert conn.execute("SELECT status FROM bills WHERE id='bill-1'").fetchone()[0] == "APPROVAL_REQUIRED"
