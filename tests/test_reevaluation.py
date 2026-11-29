from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from cosigner.api import create_app
from cosigner.audit import AuditLog
from cosigner.auth import OwnerAuthenticator
from cosigner.extract.llm import LLMResponse
from cosigner.extract.models import CandidateFields, Usage
from cosigner.ledger import AmountRange, PayeeAccount, PayeeDefinition, TrustedPayeeLedger
from cosigner.state.database import connect, initialize
from cosigner.workflow import WorkflowError, ingest_and_process, reevaluate_invoice


EMAIL = (Path(__file__).parents[1] / "fixtures" / "email" / "northstar-invoice-2050.eml").read_bytes()


class InvoiceExtractor:
    def extract(self, _text: str) -> LLMResponse:
        return LLMResponse(fields=CandidateFields(
            payee_candidates=["Northstar Utilities"], invoice_number_candidates=["INV-2050"],
            amount_candidates=["INR 1,375.00"], currency_candidates=["INR"],
            due_date_candidates=["21 Dec 2026"], account_reference_candidates=["44-8831"],
        ), usage=Usage())


def make_review(tmp_path, monkeypatch):
    from cosigner import workflow

    home = tmp_path / "runtime"
    monkeypatch.setattr(workflow, "default_home", lambda: home)
    monkeypatch.setattr(workflow.LLMExtractor, "from_environment", classmethod(lambda cls: InvoiceExtractor()))
    conn = connect(tmp_path / "db.sqlite3")
    initialize(conn)
    audit = AuditLog(conn, key_path=tmp_path / "audit.key")
    owner = OwnerAuthenticator(conn, audit).create_initial_owner()
    imported = ingest_and_process(conn, audit, "invoice-2050.eml", EMAIL, owner.token)
    assert imported["status"] == "REVIEW_REQUIRED"
    return home, conn, audit, owner, imported


def add_payee(conn, audit, *, account="44-8831", minimum=100, maximum=500000, domain="northstar.example"):
    return TrustedPayeeLedger(conn, audit).import_payee(PayeeDefinition(
        id="northstar", canonical_name="Northstar Utilities", known_domains=[domain],
        accounts=[PayeeAccount(reference=account)],
        expected_amount=AmountRange(minimum_minor=minimum, maximum_minor=maximum, currency="INR"),
    ))


def test_successful_reevaluation_after_registering_payee_is_approval_only(tmp_path, monkeypatch):
    home, conn, audit, owner, imported = make_review(tmp_path, monkeypatch)
    add_payee(conn, audit)
    result = reevaluate_invoice(conn, audit, imported["bill_id"], owner.token)
    bill = conn.execute("SELECT * FROM bills WHERE id=?", (imported["bill_id"],)).fetchone()
    item = conn.execute("SELECT state FROM items WHERE id=?", (imported["item_id"],)).fetchone()
    assert result["status"] == bill["status"] == "APPROVAL_REQUIRED"
    assert result["source_sha256"] == imported["validation"]["source_sha256"]
    assert bill["payee_id"] == "northstar" and bill["ledger_version"] == 1
    assert (bill["amount_minor"], bill["currency"], bill["invoice_number"], bill["account_reference"]) == (137500, "INR", "INV-2050", "44-8831")
    assert item["state"] == "APPROVAL_REQUIRED"
    assert result["approval"]["approval_id"]
    assert conn.execute("SELECT count(*) FROM approvals WHERE bill_id=?", (imported["bill_id"],)).fetchone()[0] == 1
    assert conn.execute("SELECT count(*) FROM effects WHERE kind LIKE '%payment%' ").fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM payment_transactions").fetchone()[0] == 0
    event = conn.execute("SELECT payload_json FROM audit_log WHERE event_type='invoice.reevaluated' ORDER BY sequence DESC LIMIT 1").fetchone()
    assert '"outcome":"APPROVAL_REQUIRED"' in event["payload_json"]
    assert audit.verify().valid
    assert (home / "raw" / f"{imported['item_id']}.eml").read_bytes() == EMAIL


@pytest.mark.parametrize(("case", "failure"), [
    ("unregistered", "unknown_or_ambiguous_payee"),
    ("account", "account_reference_missing_or_mismatched"),
    ("amount", "amount_outside_expected_range"),
    ("domain", "sender_domain_missing_or_untrusted"),
])
def test_policy_failures_remain_under_review_and_are_audited(tmp_path, monkeypatch, case, failure):
    _, conn, audit, owner, imported = make_review(tmp_path, monkeypatch)
    if case != "unregistered":
        add_payee(conn, audit,
                  account="wrong-account" if case == "account" else "44-8831",
                  minimum=1 if case == "amount" else 100,
                  maximum=100000 if case == "amount" else 500000,
                  domain="elsewhere.example" if case == "domain" else "northstar.example")
    result = reevaluate_invoice(conn, audit, imported["bill_id"], owner.token)
    assert result["status"] == "REVIEW_REQUIRED"
    assert failure in result["policy"]["reasons"]
    assert conn.execute("SELECT state FROM items WHERE id=?", (imported["item_id"],)).fetchone()[0] == "REVIEW_REQUIRED"
    assert conn.execute("SELECT status FROM bills WHERE id=?", (imported["bill_id"],)).fetchone()[0] == "REVIEW_REQUIRED"
    assert conn.execute("SELECT count(*) FROM approvals WHERE bill_id=?", (imported["bill_id"],)).fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM audit_log WHERE event_type='invoice.reevaluated'").fetchone()[0] == 1
    assert audit.verify().valid


def test_duplicate_invoice_and_invalid_evidence_remain_under_review(tmp_path, monkeypatch):
    _, conn, audit, owner, imported = make_review(tmp_path, monkeypatch)
    add_payee(conn, audit)
    stamp = "2026-11-29T00:00:00Z"
    conn.execute("INSERT INTO items(id,source_sha256,source_name,state,received_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
                 ("other-item", "f" * 64, "other.eml", "REVIEW_REQUIRED", stamp, stamp, stamp))
    conn.execute("INSERT INTO bills(id,item_id,payee_id,amount_minor,currency,status,ledger_version,created_at,updated_at,invoice_number) VALUES(?,?,?,?,?,?,?,?,?,?)",
                 ("other-bill", "other-item", "northstar", 137500, "INR", "REVIEW_REQUIRED", 1, stamp, stamp, "INV-2050"))
    duplicate = reevaluate_invoice(conn, audit, imported["bill_id"], owner.token)
    assert "duplicate_invoice" in duplicate["policy"]["reasons"]
    assert duplicate["status"] == "REVIEW_REQUIRED"

    # Replace the persisted LLM claim with a conflicting amount; evidence must fail closed.
    conn.execute("UPDATE extractions SET result_json=replace(result_json,'INR 1,375.00','INR 9,999.00') WHERE item_id=? AND mode='LIVE_LLM'",
                 (imported["item_id"],))
    invalid = reevaluate_invoice(conn, audit, imported["bill_id"], owner.token)
    assert invalid["status"] == "REVIEW_REQUIRED"
    assert invalid["validation"]["state"] == "REVIEW_REQUIRED"
    assert invalid["validation"]["reasons"]
    assert conn.execute("SELECT count(*) FROM approvals WHERE bill_id=?", (imported["bill_id"],)).fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM audit_log WHERE event_type='invoice.reevaluated'").fetchone()[0] == 2
    assert audit.verify().valid


def test_authenticated_endpoint_rejects_unauthorized_and_repeat_without_second_grant(tmp_path, monkeypatch):
    from importlib import import_module
    home, conn, audit, owner, imported = make_review(tmp_path, monkeypatch)
    add_payee(conn, audit)
    conn.close()
    api_module = import_module("cosigner.api.app")
    monkeypatch.setattr(api_module, "default_home", lambda: home)
    headers = {"Authorization": f"Bearer {owner.token}"}
    with TestClient(create_app(tmp_path / "db.sqlite3", audit_key_path=tmp_path / "audit.key")) as client:
        url = f"/api/bills/{imported['bill_id']}/reevaluate"
        assert client.post(url).status_code == 401
        success = client.post(url, headers=headers)
        assert success.status_code == 200, success.text
        assert success.json()["status"] == "APPROVAL_REQUIRED"
        repeated = client.post(url, headers=headers)
        assert repeated.status_code == 409
        assert client.get("/api/payments", headers=headers).json()["total"] == 0
    check = connect(tmp_path / "db.sqlite3")
    assert check.execute("SELECT count(*) FROM approvals WHERE bill_id=?", (imported["bill_id"],)).fetchone()[0] == 1
    check.close()


def test_concurrent_reevaluation_has_one_winner_and_one_grant(tmp_path, monkeypatch):
    _, conn, audit, owner, imported = make_review(tmp_path, monkeypatch)
    add_payee(conn, audit)
    db_path = tmp_path / "db.sqlite3"
    key_path = tmp_path / "audit.key"
    conn.close()

    def attempt():
        local = connect(db_path)
        local_audit = AuditLog(local, key_path=key_path)
        try:
            return reevaluate_invoice(local, local_audit, imported["bill_id"], owner.token)["status"]
        except WorkflowError:
            return "CONFLICT"
        finally:
            local.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(lambda _: attempt(), range(2)))
    assert outcomes.count("APPROVAL_REQUIRED") == 1
    assert outcomes.count("CONFLICT") == 1
    check = connect(db_path)
    assert check.execute("SELECT count(*) FROM approvals WHERE bill_id=?", (imported["bill_id"],)).fetchone()[0] == 1
    assert check.execute("SELECT count(*) FROM audit_log WHERE event_type='invoice.reevaluated'").fetchone()[0] == 2
    check.close()
