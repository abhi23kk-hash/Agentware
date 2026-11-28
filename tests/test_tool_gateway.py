import hashlib
import json
from pathlib import Path

import pytest

from cosigner.audit import AuditLog
from cosigner.contracts.models import ExtractionMode, EffectState, ItemState
from cosigner.extract.rules import RulesExtractor
from cosigner.ledger import AmountRange, PayeeAccount, PayeeDefinition
from cosigner.state.database import connect, initialize, transaction
from cosigner.state.machine import StateConflict, StateStore
from cosigner.validate import EvidenceValidator, ExtractorClaim
from cosigner.gateway import ToolGateway


EMAIL = (
    "From: billing@northstar.example\r\nSubject: Invoice INV-2048\r\n\r\n"
    "Payee: Northstar Utilities\r\nInvoice Number: INV-2048\r\n"
    "Amount Due: INR 1,250.00\r\nDue Date: 15 Dec 2026\r\n"
    "Account Reference: 44-8831\r\n"
)


@pytest.fixture
def gateway(tmp_path):
    conn = connect(tmp_path / "gateway.sqlite3")
    initialize(conn)
    audit = AuditLog(conn, key_path=tmp_path / "audit.key")
    tool_gateway = ToolGateway(conn, home=tmp_path / "runtime", audit=audit)
    yield conn, audit, tool_gateway, tmp_path
    conn.close()


def add_item(conn, audit, item_id):
    conn.execute(
        "INSERT INTO items(id,source_sha256,source_name,state,received_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
        (item_id, hashlib.sha256(item_id.encode("utf-8")).hexdigest(), "invoice.eml", "RECEIVED", "2026-11-28T00:00:00Z", "2026-11-28T00:00:00Z", "2026-11-28T00:00:00Z"),
    )
    StateStore(conn, audit).transition_item(
        item_id, ItemState.EXTRACTED,
        expected_state=ItemState.RECEIVED,
        expected_version=1, reason="validated extraction test setup",
    )


def validated(text=EMAIL):
    fields = RulesExtractor().extract(text)
    claims = (
        ExtractorClaim(extractor="rules", mode=ExtractionMode.RULES_ONLY, fields=fields),
        ExtractorClaim(extractor="live_llm", mode=ExtractionMode.LIVE_LLM, fields=fields),
    )
    return EvidenceValidator().validate(text, claims)


def import_payee(gateway):
    gateway.ledger.import_payee(PayeeDefinition(
        id="northstar", canonical_name="Northstar Utilities", aliases=["Northstar Power"],
        known_domains=["northstar.example"],
        accounts=[PayeeAccount(reference="44-8831", label="customer reference")],
        expected_amount=AmountRange(minimum_minor=100_000, maximum_minor=200_000, currency="INR"),
    ))


def test_ledger_tool_effect_is_gated_idempotent_and_readback_verified(gateway):
    conn, audit, tools, _ = gateway
    add_item(conn, audit, "item-bill")
    import_payee(tools)

    result = tools.create_ledger_record(
        "item-bill", validated(), sender_domain="northstar.example", idempotency_key="ledger-item-bill-v1"
    )
    repeated = tools.create_ledger_record(
        "item-bill", validated(), sender_domain="northstar.example", idempotency_key="ledger-item-bill-v1"
    )

    assert result == repeated
    assert result.provider == "SQLITE" and result.verified
    assert result.policy_decision.outcome == "APPROVAL_REQUIRED"
    bill = conn.execute("SELECT * FROM bills WHERE id=?", (result.entity_id,)).fetchone()
    assert bill["amount_minor"] == 125_000
    assert bill["currency"] == "INR"
    assert bill["status"] == "APPROVAL_REQUIRED"
    assert bill["invoice_number"] == "INV-2048"
    assert bill["account_reference"] == "44-8831"
    assert conn.execute("SELECT count(*) FROM bills").fetchone()[0] == 1
    assert conn.execute("SELECT state FROM effects WHERE id=?", (result.effect_id,)).fetchone()[0] == "SUCCEEDED"
    assert audit.verify().valid


def test_ledger_effect_refuses_review_or_unknown_payee_without_writing(gateway):
    conn, audit, tools, _ = gateway
    add_item(conn, audit, "item-review")

    with pytest.raises(StateConflict, match="policy requires review"):
        tools.create_ledger_record(
            "item-review", validated(), sender_domain="northstar.example", idempotency_key="blocked"
        )
    assert conn.execute("SELECT count(*) FROM effects").fetchone()[0] == 0
    assert conn.execute("SELECT count(*) FROM bills").fetchone()[0] == 0


def test_ledger_effect_rejects_idempotency_key_reuse_for_changed_payload(gateway):
    conn, audit, tools, _ = gateway
    add_item(conn, audit, "item-changed")
    import_payee(tools)
    tools.create_ledger_record("item-changed", validated(), sender_domain="northstar.example", idempotency_key="same")
    changed = validated(EMAIL.replace("1,250.00", "1,300.00"))

    with pytest.raises(StateConflict, match="already bound"):
        tools.create_ledger_record("item-changed", changed, sender_domain="northstar.example", idempotency_key="same")
    assert conn.execute("SELECT count(*) FROM bills").fetchone()[0] == 1


def test_calendar_creates_readback_verified_honestly_labelled_ics_fallback(gateway):
    conn, audit, tools, _ = gateway
    add_item(conn, audit, "item-calendar")

    result = tools.create_calendar_reminder("item-calendar", validated(), idempotency_key="calendar-item-calendar")
    Path(result.artifact_path).unlink()
    repeated = tools.create_calendar_reminder("item-calendar", validated(), idempotency_key="calendar-item-calendar")

    assert result == repeated
    assert result.provider == "ICS_FALLBACK"
    assert result.verified is True
    content = open(result.artifact_path, "rb").read()
    assert b"BEGIN:VCALENDAR\r\n" in content
    assert b"DTSTART;VALUE=DATE:20261215" in content
    assert b"DTEND;VALUE=DATE:20261216" in content
    assert b"TRIGGER:-P1D" in content
    assert conn.execute("SELECT count(*) FROM effects WHERE kind='calendar_reminder'").fetchone()[0] == 1
    audit_event = conn.execute("SELECT payload_json FROM audit_log WHERE event_type='effect.state_changed' ORDER BY sequence DESC LIMIT 1").fetchone()
    assert json.loads(audit_event[0])["details"]["provider"] == "ICS_FALLBACK"
    assert audit.verify().valid


def test_calendar_requires_validated_due_date_before_creating_effect(gateway):
    conn, audit, tools, _ = gateway
    add_item(conn, audit, "item-no-date")
    no_date = validated(EMAIL.replace("Due Date: 15 Dec 2026\r\n", ""))

    with pytest.raises(StateConflict, match="requires an evidenced due date"):
        tools.create_calendar_reminder("item-no-date", no_date, idempotency_key="no-date")
    assert conn.execute("SELECT count(*) FROM effects").fetchone()[0] == 0


def test_ics_file_io_is_rejected_inside_database_transaction(gateway):
    _, _, tools, tmp_path = gateway
    path = tmp_path / "runtime" / "calendar" / "ics" / "blocked.ics"
    with pytest.raises(RuntimeError, match="must not run inside"):
        with transaction(tools.conn):
            tools._write_ics(path, b"BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n")
    assert not path.exists()
