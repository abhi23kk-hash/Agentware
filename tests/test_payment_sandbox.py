import pytest

from cosigner.approvals import ApprovalService
from cosigner.audit import AuditLog
from cosigner.auth import OwnerAuthenticator
from cosigner.ledger import PayeeAccount, PayeeDefinition, TrustedPayeeLedger
from cosigner.payments import PaymentExecutionError, PaymentExecutor, PaymentSandbox
from cosigner.state.control import ControlConflict, ControlService
from cosigner.state.database import connect, initialize
from cosigner.state.machine import StateConflict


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


def _prepare_unknown_with_existing_sandbox_payment(conn, audit, path, grant):
    with PaymentSandbox(path, port=0) as closed:
        dead_url = closed.base_url
    with pytest.raises(PaymentExecutionError):
        PaymentExecutor(conn, audit, dead_url).execute(grant.approval_id)
    record = conn.execute("SELECT request_json,idempotency_key FROM payment_transactions").fetchone()
    conn.execute("INSERT INTO sandbox_payments(id,idempotency_key,request_json,state) VALUES(?,?,?,'SUCCEEDED')",
        ("fake-existing", record["idempotency_key"], record["request_json"]))
    return record


def _reconcile_existing(conn, audit, path, grant):
    with PaymentSandbox(path, port=0) as sandbox:
        return PaymentExecutor(conn, audit, sandbox.base_url).reconcile(grant.approval_id)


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


def test_reconciliation_recovers_existing_payment_without_posting(payment_env):
    conn, audit, path, grant = payment_env
    _prepare_unknown_with_existing_sandbox_payment(conn, audit, path, grant)
    with PaymentSandbox(path, port=0) as sandbox:
        recovered = PaymentExecutor(conn, audit, sandbox.base_url).reconcile(grant.approval_id)
        repeated = PaymentExecutor(conn, audit, sandbox.base_url).reconcile(grant.approval_id)
    assert recovered["reconciliation"] == "verified_existing"
    assert recovered["state"] == "SUCCEEDED"
    assert conn.execute("SELECT count(*) FROM sandbox_payments").fetchone()[0] == 1
    assert conn.execute("SELECT state FROM items WHERE id='item-1'").fetchone()[0] == "COMPLETED"
    assert conn.execute("SELECT count(*) FROM transitions WHERE item_id='item-1' AND from_state='APPROVAL_REQUIRED' AND to_state='COMPLETED'").fetchone()[0] == 1
    assert repeated == {**recovered, "reconciliation": "already_reconciled"}
    assert conn.execute("SELECT count(*) FROM sandbox_payments").fetchone()[0] == 1
    assert PaymentExecutor(conn, audit, "http://127.0.0.1:1").execute(grant.approval_id) == {
        "effect_id": recovered["effect_id"], "payment_id": recovered["payment_id"], "state": "SUCCEEDED"}
    assert audit.verify().valid


def test_reconciliation_accepts_already_completed_item(payment_env):
    conn, audit, path, grant = payment_env
    _prepare_unknown_with_existing_sandbox_payment(conn, audit, path, grant)
    conn.execute("UPDATE items SET state='COMPLETED',version=version+1 WHERE id='item-1'")
    item_version = conn.execute("SELECT version FROM items WHERE id='item-1'").fetchone()[0]
    result = _reconcile_existing(conn, audit, path, grant)
    assert result["state"] == "SUCCEEDED"
    assert conn.execute("SELECT state,version FROM items WHERE id='item-1'").fetchone()[:] == ("COMPLETED", item_version)
    assert audit.verify().valid


def test_reconciliation_rejects_unexpected_item_state(payment_env):
    conn, audit, path, grant = payment_env
    _prepare_unknown_with_existing_sandbox_payment(conn, audit, path, grant)
    conn.execute("UPDATE items SET state='REVIEW_REQUIRED',version=version+1 WHERE id='item-1'")
    with pytest.raises(StateConflict, match="bill item cannot be completed"):
        _reconcile_existing(conn, audit, path, grant)
    assert conn.execute("SELECT state FROM payment_transactions").fetchone()[0] == "UNKNOWN"
    assert conn.execute("SELECT state FROM effects").fetchone()[0] == "UNKNOWN"
    assert conn.execute("SELECT status FROM bills WHERE id='bill-1'").fetchone()[0] == "APPROVED"
    assert conn.execute("SELECT state FROM items WHERE id='item-1'").fetchone()[0] == "REVIEW_REQUIRED"


def test_reconciliation_missing_payment_transaction_row_rolls_back(payment_env, monkeypatch):
    import httpx

    conn, audit, path, grant = payment_env
    _prepare_unknown_with_existing_sandbox_payment(conn, audit, path, grant)
    actual_client = httpx.Client

    class DeletePaymentAfterReadback:
        get_count = 0

        def __init__(self, *args, **kwargs):
            self.client = actual_client(*args, **kwargs)
            self.get_count = 0

        def __enter__(self):
            self.client.__enter__()
            return self

        def __exit__(self, *args):
            return self.client.__exit__(*args)

        def get(self, url, *args, **kwargs):
            response = self.client.get(url, *args, **kwargs)
            DeletePaymentAfterReadback.get_count += 1
            if DeletePaymentAfterReadback.get_count == 2:
                conn.execute("DELETE FROM payment_transactions WHERE approval_id=?", (grant.approval_id,))
            return response

    monkeypatch.setattr("cosigner.payments.executor.httpx.Client", DeletePaymentAfterReadback)
    with pytest.raises(StateConflict, match="payment transaction changed"):
        _reconcile_existing(conn, audit, path, grant)
    assert conn.execute("SELECT count(*) FROM payment_transactions").fetchone()[0] == 0
    assert conn.execute("SELECT state FROM effects").fetchone()[0] == "UNKNOWN"
    assert conn.execute("SELECT status FROM bills WHERE id='bill-1'").fetchone()[0] == "APPROVED"
    assert conn.execute("SELECT state FROM items WHERE id='item-1'").fetchone()[0] == "APPROVAL_REQUIRED"


def test_reconciliation_bill_update_must_match_approved_row(payment_env):
    conn, audit, path, grant = payment_env
    _prepare_unknown_with_existing_sandbox_payment(conn, audit, path, grant)
    conn.execute("CREATE TRIGGER move_bill_before_reconcile AFTER UPDATE OF state ON payment_transactions "
        "WHEN NEW.state='SUCCEEDED' BEGIN UPDATE bills SET status='REVIEW_REQUIRED' WHERE id='bill-1'; END")
    with pytest.raises(StateConflict, match="bill state changed"):
        _reconcile_existing(conn, audit, path, grant)
    assert conn.execute("SELECT state FROM payment_transactions").fetchone()[0] == "UNKNOWN"
    assert conn.execute("SELECT state FROM effects").fetchone()[0] == "UNKNOWN"
    assert conn.execute("SELECT status FROM bills WHERE id='bill-1'").fetchone()[0] == "APPROVED"
    assert conn.execute("SELECT state FROM items WHERE id='item-1'").fetchone()[0] == "APPROVAL_REQUIRED"


def test_reconciliation_item_transition_failure_rolls_back_all_states(payment_env):
    conn, audit, path, grant = payment_env
    _prepare_unknown_with_existing_sandbox_payment(conn, audit, path, grant)
    conn.execute("CREATE TRIGGER ignore_item_completion BEFORE UPDATE OF state ON items "
        "WHEN NEW.state='COMPLETED' BEGIN SELECT RAISE(IGNORE); END")
    audit_count = conn.execute("SELECT count(*) FROM audit_log").fetchone()[0]
    effect_transition_count = conn.execute("SELECT count(*) FROM effect_transitions").fetchone()[0]
    with pytest.raises(StateConflict, match="item compare-and-set failed"):
        _reconcile_existing(conn, audit, path, grant)
    assert conn.execute("SELECT state FROM payment_transactions").fetchone()[0] == "UNKNOWN"
    assert conn.execute("SELECT state FROM effects").fetchone()[0] == "UNKNOWN"
    assert conn.execute("SELECT status FROM bills WHERE id='bill-1'").fetchone()[0] == "APPROVED"
    assert conn.execute("SELECT state FROM items WHERE id='item-1'").fetchone()[0] == "APPROVAL_REQUIRED"
    assert conn.execute("SELECT count(*) FROM effect_transitions").fetchone()[0] == effect_transition_count
    assert conn.execute("SELECT count(*) FROM audit_log").fetchone()[0] == audit_count
    assert audit.verify().valid


def test_reconciliation_audit_failure_rolls_back_effect_and_domain_states(payment_env, monkeypatch):
    conn, audit, path, grant = payment_env
    _prepare_unknown_with_existing_sandbox_payment(conn, audit, path, grant)
    audit_count = conn.execute("SELECT count(*) FROM audit_log").fetchone()[0]
    effect_transition_count = conn.execute("SELECT count(*) FROM effect_transitions").fetchone()[0]
    original_append = audit.append_in_transaction

    def reject_success_audit(event_type, *args, **kwargs):
        if event_type == "payment.reconciled":
            raise RuntimeError("injected audit failure")
        return original_append(event_type, *args, **kwargs)

    monkeypatch.setattr(audit, "append_in_transaction", reject_success_audit)
    with pytest.raises(RuntimeError, match="injected audit failure"):
        _reconcile_existing(conn, audit, path, grant)
    assert conn.execute("SELECT state FROM payment_transactions").fetchone()[0] == "UNKNOWN"
    assert conn.execute("SELECT state FROM effects").fetchone()[0] == "UNKNOWN"
    assert conn.execute("SELECT status FROM bills WHERE id='bill-1'").fetchone()[0] == "APPROVED"
    assert conn.execute("SELECT state FROM items WHERE id='item-1'").fetchone()[0] == "APPROVAL_REQUIRED"
    assert conn.execute("SELECT count(*) FROM effect_transitions").fetchone()[0] == effect_transition_count
    assert conn.execute("SELECT count(*) FROM audit_log").fetchone()[0] == audit_count
    assert audit.verify().valid


def test_reconciliation_without_matching_payment_preserves_unknown(payment_env):
    conn, audit, path, grant = payment_env
    with PaymentSandbox(path, port=0) as closed:
        dead_url = closed.base_url
    with pytest.raises(PaymentExecutionError):
        PaymentExecutor(conn, audit, dead_url).execute(grant.approval_id)
    with PaymentSandbox(path, port=0) as sandbox:
        result = PaymentExecutor(conn, audit, sandbox.base_url).reconcile(grant.approval_id)
    assert result["reconciliation"] == "not_found"
    assert result["state"] == "UNKNOWN"
    row = conn.execute("SELECT state,sandbox_payment_id FROM payment_transactions").fetchone()
    assert (row["state"], row["sandbox_payment_id"]) == ("UNKNOWN", None)
    assert conn.execute("SELECT state FROM items WHERE id='item-1'").fetchone()[0] == "APPROVAL_REQUIRED"
    assert conn.execute("SELECT status FROM bills WHERE id='bill-1'").fetchone()[0] == "APPROVED"
    assert conn.execute("SELECT count(*) FROM sandbox_payments").fetchone()[0] == 0


def test_reconciliation_conflict_preserves_unknown(payment_env):
    conn, audit, path, grant = payment_env
    with PaymentSandbox(path, port=0) as closed:
        dead_url = closed.base_url
    with pytest.raises(PaymentExecutionError):
        PaymentExecutor(conn, audit, dead_url).execute(grant.approval_id)
    conn.execute("INSERT INTO sandbox_payments(id,idempotency_key,request_json,state) VALUES(?,?,?,'SUCCEEDED')",
        ("fake-conflict", f"cosigner-payment-{grant.approval_id}", "{}"))
    with PaymentSandbox(path, port=0) as sandbox:
        result = PaymentExecutor(conn, audit, sandbox.base_url).reconcile(grant.approval_id)
    assert result["reconciliation"] == "conflict"
    assert result["state"] == "UNKNOWN"
    assert conn.execute("SELECT state,sandbox_payment_id FROM payment_transactions").fetchone()[:] == ("UNKNOWN", None)
    assert conn.execute("SELECT state FROM items WHERE id='item-1'").fetchone()[0] == "APPROVAL_REQUIRED"
    assert conn.execute("SELECT status FROM bills WHERE id='bill-1'").fetchone()[0] == "APPROVED"


def test_reconciliation_sandbox_unavailable_preserves_unknown(payment_env):
    conn, audit, path, grant = payment_env
    with PaymentSandbox(path, port=0) as closed:
        dead_url = closed.base_url
    with pytest.raises(PaymentExecutionError):
        PaymentExecutor(conn, audit, dead_url).execute(grant.approval_id)
    result = PaymentExecutor(conn, audit, dead_url).reconcile(grant.approval_id)
    assert result["reconciliation"] == "sandbox_unavailable"
    assert conn.execute("SELECT state FROM payment_transactions").fetchone()[0] == "UNKNOWN"
    assert conn.execute("SELECT state FROM items WHERE id='item-1'").fetchone()[0] == "APPROVAL_REQUIRED"
    assert conn.execute("SELECT status FROM bills WHERE id='bill-1'").fetchone()[0] == "APPROVED"
    assert audit.verify().valid

    with PaymentSandbox(path, port=0) as sandbox:
        reconciled = PaymentExecutor(conn, audit, sandbox.base_url).execute(grant.approval_id)
    assert reconciled["state"] == "SUCCEEDED"
    assert conn.execute("SELECT count(*) FROM sandbox_payments").fetchone()[0] == 1
    assert conn.execute("SELECT state FROM payment_transactions").fetchone()[0] == "SUCCEEDED"
    assert audit.verify().valid
