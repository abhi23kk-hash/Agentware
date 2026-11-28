import sqlite3

import pytest
from pydantic import ValidationError

from cosigner.audit import AuditLog
from cosigner.ledger import AmountRange, LedgerConflict, PayeeAccount, PayeeDefinition, TrustedPayeeLedger
from cosigner.state.database import connect, initialize


@pytest.fixture
def ledger(tmp_path):
    conn = connect(tmp_path / "ledger.sqlite3")
    initialize(conn)
    yield conn, TrustedPayeeLedger(conn, AuditLog(conn, key_path=tmp_path / "audit.key"))
    conn.close()


def payee(**overrides):
    data = {
        "id": "northstar",
        "canonical_name": "Northstar Utilities",
        "aliases": ["Northstar Power", "NS Utilities"],
        "known_domains": ["billing.northstar.example", "northstar.example"],
        "accounts": [PayeeAccount(reference="ACCT-774", label="invoice account")],
        "expected_amount": AmountRange(minimum_minor=5000, maximum_minor=500000, currency="INR"),
    }
    data.update(overrides)
    return PayeeDefinition(**data)


def test_owner_import_persists_payee_aliases_domains_accounts_and_amount_range(ledger):
    conn, store = ledger

    result = store.import_payee(payee())

    assert result.version == 1
    assert result.active is True
    assert result.canonical_name == "Northstar Utilities"
    assert result.aliases == ("NS Utilities", "Northstar Power")
    assert result.known_domains == ("billing.northstar.example", "northstar.example")
    assert result.accounts[0].reference == "ACCT-774"
    assert result.expected_amount.minimum_minor == 5000
    assert conn.execute("SELECT version FROM payees WHERE id='northstar'").fetchone()[0] == 1


def test_exact_name_alias_and_domain_matching_are_trust_ledger_lookups(ledger):
    _, store = ledger
    store.import_payee(payee())

    assert store.match_name("Northstar Utilities").status == "MATCHED"
    assert store.match_name("NS Utilities").payee_id == "northstar"
    assert store.match_name("northstar utilities").status == "NOT_FOUND"
    assert store.match_name("Unknown Biller").status == "NOT_FOUND"
    assert store.has_known_domain("northstar", "BILLING.NORTHSTAR.EXAMPLE")
    assert not store.has_known_domain("northstar", "spoof.northstar.example")
    assert store.has_account_reference("northstar", "ACCT-774")
    assert not store.has_account_reference("northstar", "acct-774")


def test_import_increments_version_and_replaces_active_children_atomically(ledger):
    _, store = ledger
    store.import_payee(payee())
    updated = payee(
        aliases=["Northstar Services"],
        known_domains=["pay.northstar.example"],
        accounts=[PayeeAccount(reference="ACCT-775", label="new account")],
    )

    result = store.import_payee(updated, expected_version=1)

    assert result.version == 2
    assert result.aliases == ("Northstar Services",)
    assert not store.match_name("Northstar Power").payee_id
    assert store.match_name("Northstar Services").payee_id == "northstar"
    assert not store.has_known_domain("northstar", "northstar.example")
    assert store.has_known_domain("northstar", "pay.northstar.example")
    assert not store.has_account_reference("northstar", "ACCT-774")
    assert store.has_account_reference("northstar", "ACCT-775")


def test_compare_and_set_rejects_stale_or_missing_expected_version(ledger):
    _, store = ledger
    store.import_payee(payee())
    with pytest.raises(LedgerConflict, match="ledger version changed"):
        store.import_payee(payee(canonical_name="Changed Name"), expected_version=0)
    with pytest.raises(LedgerConflict, match="reload and retry"):
        store.import_payee(payee(canonical_name="Changed Name"))
    store.import_payee(payee(canonical_name="Changed Name"), expected_version=1)
    with pytest.raises(LedgerConflict, match="different ledger version"):
        store.deactivate_payee("northstar", expected_version=1)


def test_alias_collision_rolls_back_entire_owner_import(ledger):
    conn, store = ledger
    store.import_payee(payee())
    competing = PayeeDefinition(id="other", canonical_name="Other Power", aliases=["Shared Alias"])
    store.import_payee(competing)
    collision = PayeeDefinition(id="third", canonical_name="Third Power", aliases=["Shared Alias"])

    with pytest.raises(LedgerConflict, match="existing ledger constraint"):
        store.import_payee(collision)
    assert conn.execute("SELECT count(*) FROM payees WHERE id='third'").fetchone()[0] == 0
    assert store.match_name("Shared Alias").payee_id == "other"


def test_deactivation_revokes_all_active_match_data(ledger):
    _, store = ledger
    store.import_payee(payee())

    result = store.deactivate_payee("northstar", expected_version=1)

    assert result.active is False
    assert result.version == 2
    assert result.aliases == ()
    assert result.known_domains == ()
    assert result.accounts == ()
    assert store.match_name("Northstar Utilities").status == "NOT_FOUND"
    assert not store.has_known_domain("northstar", "northstar.example")


def test_validation_rejects_bad_ranges_domains_and_duplicate_refs():
    with pytest.raises(ValidationError):
        AmountRange(minimum_minor=20, maximum_minor=10, currency="INR")
    with pytest.raises(ValidationError):
        PayeeDefinition(id="p1", canonical_name="Vendor", known_domains=["Vendor.COM"])
    with pytest.raises(ValidationError):
        PayeeDefinition(id="p1", canonical_name="Vendor", accounts=[PayeeAccount(reference="x"), PayeeAccount(reference="x")])


def test_database_constraint_requires_complete_amount_range(ledger):
    conn, _ = ledger
    with pytest.raises(sqlite3.IntegrityError, match="amount range"):
        conn.execute(
            "INSERT INTO payees(id,canonical_name,version,expected_min_minor,expected_max_minor,currency,active,created_at,updated_at) "
            "VALUES('invalid','Invalid',1,100,NULL,'INR',1,'2026-11-28T00:00:00Z','2026-11-28T00:00:00Z')"
        )
