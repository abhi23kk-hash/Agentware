from __future__ import annotations

from email import message_from_bytes, policy
from pathlib import Path

from fastapi.testclient import TestClient

from cosigner.approvals import ApprovalService
from cosigner.api import create_app
from cosigner.audit import AuditLog
from cosigner.auth import OwnerAuthenticator
from cosigner.contracts.models import ExtractionMode
from cosigner.extract.llm import LLMResponse
from cosigner.extract.models import CandidateFields, Usage
from cosigner.ledger import AmountRange, PayeeAccount, PayeeDefinition, TrustedPayeeLedger
from cosigner.payments import PaymentExecutor, PaymentSandbox
from cosigner.state.database import connect, initialize
from cosigner.workflow import ingest_and_process


SAMPLE = (Path(__file__).parents[1] / "fixtures" / "email" / "northstar-invoice.eml").read_bytes()


class MatchingExtractor:
    def extract(self, _text: str) -> LLMResponse:
        return LLMResponse(fields=CandidateFields(
            payee_candidates=["Northstar Utilities"], invoice_number_candidates=["INV-2048"],
            amount_candidates=["INR 1,250.00"], currency_candidates=["INR"],
            due_date_candidates=["15 Dec 2026"], account_reference_candidates=["44-8831"],
        ), usage=Usage(input_tokens=100, output_tokens=20, cost_microunits=10))


def test_email_to_sandbox_payment_reconciliation_and_audit(tmp_path, monkeypatch):
    from cosigner import workflow

    home = tmp_path / "runtime"
    monkeypatch.setattr(workflow, "default_home", lambda: home)
    db = tmp_path / "cosigner.sqlite3"
    conn = connect(db)
    initialize(conn)
    audit = AuditLog(conn, key_path=tmp_path / "audit.key")
    owner = OwnerAuthenticator(conn, audit).create_initial_owner()
    TrustedPayeeLedger(conn, audit).import_payee(PayeeDefinition(
        id="northstar", canonical_name="Northstar Utilities", known_domains=["northstar.example"],
        accounts=[PayeeAccount(reference="44-8831")],
        expected_amount=AmountRange(minimum_minor=100, maximum_minor=500000, currency="INR"),
    ))
    monkeypatch.setattr(workflow.LLMExtractor, "from_environment", classmethod(lambda cls: MatchingExtractor()))

    result = ingest_and_process(conn, audit, "invoice.eml", SAMPLE, owner.token)
    assert result["status"] == "APPROVAL_REQUIRED", (result["validation"], result["policy"])
    assert result["validation"]["state"] == "EXTRACTED"
    assert result["policy"]["outcome"] == "APPROVAL_REQUIRED"
    approval_id = result["approval"]["approval_id"]
    assert (home / "raw" / f"{result['item_id']}.eml").read_bytes() == SAMPLE

    ApprovalService(conn, audit).consume(approval_id, owner.token)
    with PaymentSandbox(db, port=0) as sandbox:
        payment = PaymentExecutor(conn, audit, sandbox.base_url).execute(approval_id)
        assert payment["state"] == "SUCCEEDED"
        repeated = PaymentExecutor(conn, audit, sandbox.base_url).execute(approval_id)
    assert repeated == payment
    assert conn.execute("SELECT count(*) FROM sandbox_payments").fetchone()[0] == 1
    assert conn.execute("SELECT state FROM payment_transactions").fetchone()[0] == "SUCCEEDED"
    assert conn.execute("SELECT state FROM items WHERE id=?", (result["item_id"],)).fetchone()[0] == "COMPLETED"
    assert conn.execute("SELECT status FROM bills WHERE id=?", (result["bill_id"],)).fetchone()[0] == "COMPLETED"
    assert audit.verify().valid
    conn.close()


def test_unconfigured_independent_extractor_fails_closed_to_review(tmp_path, monkeypatch):
    from cosigner import workflow

    home = tmp_path / "runtime"
    monkeypatch.setattr(workflow, "default_home", lambda: home)
    conn = connect(tmp_path / "db.sqlite3")
    initialize(conn)
    audit = AuditLog(conn, key_path=tmp_path / "audit.key")
    owner = OwnerAuthenticator(conn, audit).create_initial_owner()

    def unavailable(cls):
        raise KeyError("COSIGNER_LLM_API_KEY")

    monkeypatch.setattr(workflow.LLMExtractor, "from_environment", classmethod(unavailable))
    try:
        try:
            ingest_and_process(conn, audit, "invoice.eml", SAMPLE, owner.token)
        except RuntimeError as exc:
            assert "not configured" in str(exc)
        else:
            raise AssertionError("workflow unexpectedly accepted rules-only evidence")
        row = conn.execute("SELECT state FROM items").fetchone()
        assert row["state"] == "REVIEW_REQUIRED"
        assert conn.execute("SELECT count(*) FROM approvals").fetchone()[0] == 0
        assert audit.verify().valid
    finally:
        conn.close()


def test_workflow_rolls_back_bill_and_item_when_approval_creation_fails(tmp_path, monkeypatch):
    from cosigner import workflow

    home = tmp_path / "runtime"
    monkeypatch.setattr(workflow, "default_home", lambda: home)
    conn = connect(tmp_path / "db.sqlite3")
    initialize(conn)
    audit = AuditLog(conn, key_path=tmp_path / "audit.key")
    owner = OwnerAuthenticator(conn, audit).create_initial_owner()
    TrustedPayeeLedger(conn, audit).import_payee(PayeeDefinition(
        id="northstar", canonical_name="Northstar Utilities", known_domains=["northstar.example"],
        accounts=[PayeeAccount(reference="44-8831")],
        expected_amount=AmountRange(minimum_minor=100, maximum_minor=500000, currency="INR"),
    ))
    monkeypatch.setattr(workflow.LLMExtractor, "from_environment", classmethod(lambda cls: MatchingExtractor()))

    def fail_create(*_args, **_kwargs):
        raise RuntimeError("simulated approval write failure")

    monkeypatch.setattr(ApprovalService, "create", fail_create)
    try:
        try:
            ingest_and_process(conn, audit, "invoice.eml", SAMPLE, owner.token)
        except RuntimeError as exc:
            assert "simulated" in str(exc)
        else:
            raise AssertionError("workflow unexpectedly committed without an approval")
        assert conn.execute("SELECT count(*) FROM bills").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM approvals").fetchone()[0] == 0
        assert conn.execute("SELECT state FROM items").fetchone()[0] == "RECEIVED"
        assert audit.verify().valid
    finally:
        conn.close()


def test_mismatched_extraction_and_unknown_payee_never_create_approval(tmp_path, monkeypatch):
    from cosigner import workflow

    home = tmp_path / "runtime"
    monkeypatch.setattr(workflow, "default_home", lambda: home)
    conn = connect(tmp_path / "db.sqlite3")
    initialize(conn)
    audit = AuditLog(conn, key_path=tmp_path / "audit.key")
    owner = OwnerAuthenticator(conn, audit).create_initial_owner()

    class ConflictingExtractor:
        def extract(self, _text: str) -> LLMResponse:
            return LLMResponse(fields=CandidateFields(
                payee_candidates=["Northstar Utilities"], invoice_number_candidates=["INV-2048"],
                amount_candidates=["INR 1,251.00"], currency_candidates=["INR"],
                due_date_candidates=["15 Dec 2026"], account_reference_candidates=["44-8831"],
            ), usage=Usage(input_tokens=100, output_tokens=20, cost_microunits=10))

    monkeypatch.setattr(workflow.LLMExtractor, "from_environment", classmethod(lambda cls: ConflictingExtractor()))
    mismatch = ingest_and_process(conn, audit, "conflict.eml", SAMPLE, owner.token)
    assert mismatch["status"] == "REVIEW_REQUIRED"
    assert mismatch["validation"]["state"] == "REVIEW_REQUIRED"
    assert mismatch["approval"] is None

    monkeypatch.setattr(workflow.LLMExtractor, "from_environment", classmethod(lambda cls: MatchingExtractor()))
    unknown = ingest_and_process(conn, audit, "unknown-payee.eml", SAMPLE + b"\n", owner.token)
    assert unknown["status"] == "REVIEW_REQUIRED"
    assert unknown["policy"]["outcome"] == "REVIEW_REQUIRED"
    assert "unknown_or_ambiguous_payee" in unknown["policy"]["reasons"]
    assert unknown["approval"] is None
    assert conn.execute("SELECT count(*) FROM approvals").fetchone()[0] == 0
    assert audit.verify().valid
    conn.close()


def test_authenticated_http_workflow_runs_upload_approval_payment_and_audit(tmp_path, monkeypatch):
    from cosigner import workflow

    home = tmp_path / "runtime"
    monkeypatch.setattr(workflow, "default_home", lambda: home)
    from importlib import import_module
    api_module = import_module("cosigner.api.app")
    monkeypatch.setattr(api_module, "default_home", lambda: home)
    db = tmp_path / "api-workflow.sqlite3"
    key = tmp_path / "audit.key"
    conn = connect(db)
    initialize(conn)
    audit = AuditLog(conn, key_path=key)
    owner = OwnerAuthenticator(conn, audit).create_initial_owner()
    TrustedPayeeLedger(conn, audit).import_payee(PayeeDefinition(
        id="northstar", canonical_name="Northstar Utilities", known_domains=["northstar.example"],
        accounts=[PayeeAccount(reference="44-8831")],
        expected_amount=AmountRange(minimum_minor=100, maximum_minor=500000, currency="INR"),
    ))
    conn.close()
    monkeypatch.setattr(workflow.LLMExtractor, "from_environment", classmethod(lambda cls: MatchingExtractor()))
    headers = {"Authorization": f"Bearer {owner.token}"}

    with PaymentSandbox(db, port=0) as sandbox:
        monkeypatch.setenv("COSIGNER_SANDBOX_URL", sandbox.base_url)
        with TestClient(create_app(db, audit_key_path=key)) as client:
            assert client.post("/api/inbox/ingest?filename=invoice.eml", content=SAMPLE).status_code == 401
            assert client.post("/api/inbox/ingest?filename=../invoice.eml", content=SAMPLE, headers=headers).status_code == 422
            assert client.post("/api/inbox/ingest?filename=invoice.txt", content=SAMPLE, headers=headers).status_code == 422
            uploaded = client.post("/api/inbox/ingest?filename=invoice.eml", content=SAMPLE, headers=headers)
            assert uploaded.status_code == 200, uploaded.text
            result = uploaded.json()
            assert result["status"] == "APPROVAL_REQUIRED"
            assert result["extraction"]["live_llm"]["payee_candidates"] == ["Northstar Utilities"]
            assert result["validation"]["state"] == "EXTRACTED"
            assert result["policy"]["outcome"] == "APPROVAL_REQUIRED"
            approval_id = result["approval"]["approval_id"]
            inbox = client.get("/api/emails", headers=headers).json()["items"][0]
            assert inbox["subject"] == "Invoice INV-2048"
            assert inbox["bill_id"] == result["bill_id"]
            assert client.get("/api/dashboard", headers=headers).json()["pending_approvals"] == 1
            detail = client.get(f"/api/bills/{result['bill_id']}", headers=headers).json()
            assert detail["extraction"] is not None
            assert detail["validation"]["state"] == "EXTRACTED"
            assert detail["policy"]["checks"]
            approval_detail = client.get("/api/approvals", headers=headers).json()["items"][0]
            assert any(row["label"].startswith("Policy passed:") for row in approval_detail["validation"])
            approved = client.post(f"/api/approvals/{approval_id}/approve", headers=headers)
            assert approved.status_code == 200
            assert approved.json()["payment_executed"] is False
            payment = client.post(f"/api/approvals/{approval_id}/execute", headers=headers)
            assert payment.status_code == 200, payment.text
            assert payment.json()["readback_verified"] is True
            retry = client.post(f"/api/approvals/{approval_id}/execute", headers=headers)
            assert retry.status_code == 200
            assert retry.json()["payment_id"] == payment.json()["payment_id"]
            payments = client.get("/api/payments", headers=headers).json()
            assert payments["total"] == 1
            assert payments["items"][0]["status"] == "SUCCEEDED"
            reconciliation = client.get("/api/payments/reconciliation", headers=headers).json()
            assert reconciliation["unreconciled"] == 0
            assert reconciliation["sandbox_probe_performed"] is False
            assert reconciliation["last_verified"]
            assert client.get("/api/dashboard", headers=headers).json()["payments"] == 1
            emails = client.get("/api/emails", headers=headers).json()
            assert emails["items"][0]["subject"] == "Invoice INV-2048"
            assert client.get("/api/calendar/status", headers=headers).json()["status"] == "LOCAL_ICS"
            audit_events = client.get("/api/audit", headers=headers).json()
            assert any(event["event"] == "payment.verified" for event in audit_events["items"])
            verified = client.get("/api/audit/verify", headers=headers).json()
            assert verified["valid"] is True
            assert verified["status"] == "VERIFIED"
