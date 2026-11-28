import pytest

from cosigner.approvals import ApprovalService
from cosigner.audit import AuditLog
from cosigner.auth import OwnerAuthenticator
from cosigner.ledger import PayeeAccount, PayeeDefinition, TrustedPayeeLedger
from cosigner.payments import PaymentExecutionError, PaymentExecutor, PaymentSandbox
from cosigner.state.control import ControlConflict, ControlService
from cosigner.state.database import connect, initialize


@pytest.fixture
def payment_env(tmp_path):
    path = tmp_path / "payments.sqlite3"
    conn = connect(path)
    initialize(conn)
    audit = AuditLog(conn, key_path=tmp_path / "audit.key")
    credential = OwnerAuthenticator(conn, audit).create_initial_owner()
    TrustedPayeeLedger(conn, audit).import_payee(PayeeDefinition(
        id="northstar", canonical_name="Northstar Utilities", known_domains=["northstar.example"],
        accounts=[PayeeAccount(reference="44-8831")],
    ))
    stamp = "2026-11-28T00:00:00Z"
    conn.execute(
        "INSERT INTO items(id,source_sha256,source_name,state,received_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
        ("item-1", "a" * 64, "invoice.eml", "APPROVAL_REQUIRED", stamp, stamp, stamp),
    )
    conn.execute(
        "INSERT INTO bills(id,item_id,payee_id,amount_minor,currency,due_date,user_timezone,status,ledger_version,created_at,updated_at,account_reference) "
        "VALUES('bill-1','item-1','northstar',125000,'INR','2026-12-15','Asia/Kolkata','APPROVAL_REQUIRED',1,?,?,?)",
        (stamp, stamp, "44-8831"),
    )
    grant = ApprovalService(conn, audit).create("bill-1", credential.token)
    ApprovalService(conn, audit).consume(grant.approval_id, credential.token)
    yield conn, audit, path, grant
    conn.close()


def test_local_payment_is_approval_gated_idempotent_and_readback_verified(payment_env):
    conn, audit, path, grant = payment_env
    with PaymentSandbox(path, port=0) as sandbox:
        executor = PaymentExecutor(conn, audit, sandbox.base_url)
        first = executor.execute(grant.approval_id)
        second = executor.execute(grant.approval_id)
    assert first == second
    assert first["state"] == "SUCCEEDED"
    assert first["payment_id"].startswith("fake-")
    assert conn.execute("SELECT count(*) FROM sandbox_payments").fetchone()[0] == 1
    row = conn.execute("SELECT state,request_sha256,sandbox_payment_id FROM payment_transactions").fetchone()
    assert (row["state"], len(row["request_sha256"]), row["sandbox_payment_id"]) == ("SUCCEEDED", 64, first["payment_id"])
    assert audit.verify().valid

    ControlService(conn, audit).request_halt("operator stop after completion")
    assert PaymentExecutor(conn, audit, "http://127.0.0.1:1").execute(grant.approval_id) == first
    assert conn.execute("SELECT count(*) FROM sandbox_payments").fetchone()[0] == 1


def test_kill_switch_blocks_new_payment_effect(payment_env):
    conn, audit, path, grant = payment_env
    report = ControlService(conn, audit).request_halt("operator stop")
    assert report.control_state.value == "HALT_REQUESTED"
    with PaymentSandbox(path, port=0) as sandbox:
        with pytest.raises(ControlConflict, match="kill switch"):
            PaymentExecutor(conn, audit, sandbox.base_url).execute(grant.approval_id)
    assert conn.execute("SELECT count(*) FROM effects").fetchone()[0] == 0
    halted = ControlService(conn, audit).finalize_halt()
    assert halted.control_state.value == "HALTED"
    resumed = ControlService(conn, audit).resume("operator review completed")
    assert resumed.control_state.value == "RUNNING"


def test_unknown_payment_outcome_retries_same_key_and_reconciles_by_readback(payment_env):
    conn, audit, path, grant = payment_env
    with PaymentSandbox(path, port=0) as unavailable:
        unavailable_url = unavailable.base_url
    with pytest.raises(PaymentExecutionError, match="UNKNOWN"):
        PaymentExecutor(conn, audit, unavailable_url).execute(grant.approval_id)
    transaction = conn.execute("SELECT state,idempotency_key FROM payment_transactions").fetchone()
    assert transaction["state"] == "UNKNOWN"
    assert transaction["idempotency_key"] == f"cosigner-payment-{grant.approval_id}"
    assert audit.verify().valid

    with PaymentSandbox(path, port=0) as sandbox:
        reconciled = PaymentExecutor(conn, audit, sandbox.base_url).execute(grant.approval_id)
    assert reconciled["state"] == "SUCCEEDED"
    assert conn.execute("SELECT count(*) FROM sandbox_payments").fetchone()[0] == 1
    assert conn.execute("SELECT state FROM payment_transactions").fetchone()[0] == "SUCCEEDED"
    assert audit.verify().valid
