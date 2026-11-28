import pytest

from cosigner.contracts.models import ExtractionMode, ItemState
from cosigner.audit import AuditLog
from cosigner.extract.rules import RulesExtractor
from cosigner.ledger import AmountRange, PayeeAccount, PayeeDefinition, TrustedPayeeLedger
from cosigner.policy import PolicyEngine
from cosigner.state.database import connect, initialize
from cosigner.validate import EvidenceValidator, ExtractorClaim


EMAIL = (
    "From: billing@northstar.example\r\nSubject: Invoice INV-2048\r\n\r\n"
    "Payee: Northstar Utilities\r\nInvoice Number: INV-2048\r\n"
    "Amount Due: INR 1,250.00\r\nDue Date: 15 Dec 2026\r\n"
    "Account Reference: 44-8831\r\n"
)


@pytest.fixture
def setup(tmp_path):
    conn = connect(tmp_path / "policy.sqlite3")
    initialize(conn)
    ledger = TrustedPayeeLedger(conn, AuditLog(conn, key_path=tmp_path / "audit.key"))
    yield conn, ledger
    conn.close()


def validated(text=EMAIL):
    fields = RulesExtractor().extract(text)
    claims = (
        ExtractorClaim(extractor="rules", mode=ExtractionMode.RULES_ONLY, fields=fields),
        ExtractorClaim(extractor="live_llm", mode=ExtractionMode.LIVE_LLM, fields=fields),
    )
    return EvidenceValidator().validate(text, claims)


def import_trusted(ledger, **overrides):
    definition = {
        "id": "northstar",
        "canonical_name": "Northstar Utilities",
        "aliases": ["Northstar Power"],
        "known_domains": ["northstar.example"],
        "accounts": [PayeeAccount(reference="44-8831", label="customer reference")],
        "expected_amount": AmountRange(minimum_minor=100_000, maximum_minor=200_000, currency="INR"),
    }
    definition.update(overrides)
    return ledger.import_payee(PayeeDefinition(**definition))


def test_all_explicit_ledger_gates_pass_only_to_owner_approval(setup):
    _, ledger = setup
    payee = import_trusted(ledger)
    before_version = payee.version

    decision = PolicyEngine(ledger).evaluate(validated(), sender_domain="northstar.example")

    assert decision.outcome == "APPROVAL_REQUIRED"
    assert decision.payee_id == "northstar"
    assert decision.ledger_version == before_version == 1
    assert all(check.passed for check in decision.checks)
    assert decision.reasons == ()
    assert ledger.get_payee("northstar").version == before_version


def test_unknown_payee_goes_to_review(setup):
    _, ledger = setup
    decision = PolicyEngine(ledger).evaluate(validated(), sender_domain="northstar.example")

    assert decision.outcome == "REVIEW_REQUIRED"
    assert "unknown_or_ambiguous_payee" in decision.reasons


@pytest.mark.parametrize(
    ("domain", "overrides", "reason"),
    [
        ("attacker.example", {}, "sender_domain_missing_or_untrusted"),
        ("northstar.example", {"accounts": []}, "trusted_account_missing"),
        ("northstar.example", {"expected_amount": None}, "expected_amount_range_missing"),
    ],
)
def test_missing_or_mismatched_trusted_constraints_require_review(setup, domain, overrides, reason):
    _, ledger = setup
    import_trusted(ledger, **overrides)

    decision = PolicyEngine(ledger).evaluate(validated(), sender_domain=domain)

    assert decision.outcome == "REVIEW_REQUIRED"
    assert reason in decision.reasons


def test_account_mismatch_and_amount_outside_range_are_review_required(setup):
    _, ledger = setup
    import_trusted(ledger, accounts=[PayeeAccount(reference="different-ref")], expected_amount=AmountRange(minimum_minor=1, maximum_minor=100, currency="INR"))

    decision = PolicyEngine(ledger).evaluate(validated(), sender_domain="northstar.example")

    assert decision.outcome == "REVIEW_REQUIRED"
    assert "account_reference_missing_or_mismatched" in decision.reasons
    assert "amount_outside_expected_range" in decision.reasons


def test_failed_evidence_validation_is_most_restrictive(setup):
    _, ledger = setup
    import_trusted(ledger)
    invalid = validated().model_copy(update={"state": ItemState.REVIEW_REQUIRED, "bill": None, "reasons": ("conflicting_amounts",)})

    decision = PolicyEngine(ledger).evaluate(invalid, sender_domain="northstar.example")

    assert decision.outcome == "REVIEW_REQUIRED"
    assert decision.reasons == ("evidence_validation_failed",)


def test_sender_domain_and_amount_checks_do_not_update_trusted_ledger(setup):
    conn, ledger = setup
    import_trusted(ledger)
    initial = conn.execute("SELECT version,expected_max_minor FROM payees WHERE id='northstar'").fetchone()

    PolicyEngine(ledger).evaluate(validated(), sender_domain="spoof.northstar.example")

    after = conn.execute("SELECT version,expected_max_minor FROM payees WHERE id='northstar'").fetchone()
    assert tuple(after) == tuple(initial)
