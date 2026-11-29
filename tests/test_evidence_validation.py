from datetime import date
import json

from cosigner.contracts.models import ExtractionMode, ItemState
from cosigner.audit import AuditLog
from cosigner.extract.models import CandidateFields
from cosigner.extract.rules import RulesExtractor
from cosigner.state.database import connect, initialize
from cosigner.validate import EvidenceValidator, ExtractorClaim


VALID_EMAIL = (
    "From: billing@example.test\r\n"
    "Subject: Invoice INV-2048\r\n"
    "Content-Type: text/plain; charset=utf-8\r\n"
    "\r\n"
    "Payee: Northstar Utilities\r\n"
    "Invoice Number: INV-2048\r\n"
    "Amount Due: INR 1,250.00\r\n"
    "Due Date: 15 Dec 2026\r\n"
    "Account Reference: 44-8831\r\n"
)


def claims_for(fields):
    return (
        ExtractorClaim(extractor="rules", mode=ExtractionMode.RULES_ONLY, fields=fields),
        ExtractorClaim(extractor="live_llm", mode=ExtractionMode.LIVE_LLM, fields=fields),
    )


def extracted_fields(text):
    return RulesExtractor().extract(text)


def test_valid_bill_requires_exact_labelled_evidence_and_returns_offsets():
    result = EvidenceValidator().validate(VALID_EMAIL, claims_for(extracted_fields(VALID_EMAIL)))

    assert result.state is ItemState.EXTRACTED
    assert result.bill is not None
    assert result.bill.payee == "Northstar Utilities"
    assert result.bill.amount.minor_units == 125_000
    assert result.bill.amount.currency == "INR"
    assert result.bill.due_date == date(2026, 12, 15)
    assert result.bill.account_reference == "44-8831"
    payee_evidence = next(e for e in result.evidence if e.field == "payee")
    assert VALID_EMAIL[payee_evidence.start:payee_evidence.end] == "Northstar Utilities"
    assert VALID_EMAIL[payee_evidence.label_start:payee_evidence.label_end].strip().lower().startswith("payee")
    assert payee_evidence.extractor_ids == ("rules", "live_llm")
    assert not result.reasons


def test_independent_extractors_must_agree_on_critical_fields():
    rules = extracted_fields(VALID_EMAIL)
    llm = rules.model_copy(update={"amount_candidates": ["INR 1,300.00"]})
    result = EvidenceValidator().validate(VALID_EMAIL, claims_for(rules)[:1] + (
        ExtractorClaim(extractor="live_llm", mode=ExtractionMode.LIVE_LLM, fields=llm),
    ))

    assert result.state is ItemState.REVIEW_REQUIRED
    assert "extractor_disagreement:amount" in result.reasons
    assert result.bill is None


def test_amount_formatting_equivalence_requires_exact_evidence_for_both_candidates():
    raw = VALID_EMAIL + "Amount Due: 1250.00\r\n"
    rules = extracted_fields(raw).model_copy(update={"amount_candidates": ["INR 1,250.00"]})
    llm = rules.model_copy(update={"amount_candidates": ["1250.00"]})
    claims = (
        ExtractorClaim(extractor="rules", mode=ExtractionMode.RULES_ONLY, fields=rules),
        ExtractorClaim(extractor="live_llm", mode=ExtractionMode.LIVE_LLM, fields=llm),
    )

    result = EvidenceValidator().validate(raw, claims)

    assert result.state is ItemState.EXTRACTED
    assert result.bill is not None and result.bill.amount.minor_units == 125_000
    amount_evidence = [item for item in result.evidence if item.field == "amount"]
    assert {item.exact_text for item in amount_evidence} == {"INR 1,250.00", "1250.00"}
    assert all(raw[item.start:item.end] == item.exact_text for item in amount_evidence)


def test_amount_formatting_does_not_hide_a_genuine_numeric_conflict():
    rules = extracted_fields(VALID_EMAIL)
    llm = rules.model_copy(update={"amount_candidates": ["1251.00"]})
    claims = (
        ExtractorClaim(extractor="rules", mode=ExtractionMode.RULES_ONLY, fields=rules),
        ExtractorClaim(extractor="live_llm", mode=ExtractionMode.LIVE_LLM, fields=llm),
    )

    result = EvidenceValidator().validate(VALID_EMAIL, claims)

    assert result.state is ItemState.REVIEW_REQUIRED
    assert "extractor_disagreement:amount" in result.reasons


def test_multiple_candidates_are_a_conflict_even_when_both_extractors_agree():
    fields = extracted_fields(VALID_EMAIL).model_copy(update={"amount_candidates": ["INR 1,250.00", "INR 1,300.00"]})

    result = EvidenceValidator().validate(VALID_EMAIL, claims_for(fields))

    assert result.state is ItemState.REVIEW_REQUIRED
    assert "conflicting_candidates:amount:rules" in result.reasons
    assert "conflicting_candidates:amount:live_llm" in result.reasons


def test_one_extractor_or_replay_is_not_independent_agreement():
    rules = ExtractorClaim(extractor="rules", mode=ExtractionMode.RULES_ONLY, fields=extracted_fields(VALID_EMAIL))

    result = EvidenceValidator().validate(VALID_EMAIL, (rules,))

    assert result.state is ItemState.REVIEW_REQUIRED
    assert "independent_rules_and_live_llm_extractors_required" in result.reasons


def test_quoted_text_is_not_allowed_as_evidence():
    quoted = "From: x@example.test\nSubject: Bill\n\n> Payee: Acme\n> Amount Due: INR 10.00\n"
    fields = CandidateFields(payee_candidates=["Acme"], amount_candidates=["INR 10.00"], currency_candidates=["INR"])

    result = EvidenceValidator().validate(quoted, claims_for(fields))

    assert result.state is ItemState.REVIEW_REQUIRED
    assert "no_allowed_labelled_evidence:payee" in result.reasons
    assert "no_allowed_labelled_evidence:amount" in result.reasons


def test_html_and_hidden_text_are_not_allowed_as_evidence():
    html_mail = (
        "From: x@example.test\r\nSubject: Invoice INV-9\r\nContent-Type: text/html\r\n\r\n"
        "<div style=\"display:none\">Payee: Acme<br>Amount Due: INR 10.00</div>"
    )
    fields = CandidateFields(
        payee_candidates=["Acme"], amount_candidates=["INR 10.00"], currency_candidates=["INR"]
    )

    result = EvidenceValidator().validate(html_mail, claims_for(fields))

    assert result.state is ItemState.REVIEW_REQUIRED
    assert "hidden_html_content_detected" in result.reasons
    assert "html_body_not_allowed_as_evidence" in result.reasons


def test_unicode_mixed_script_value_is_flagged_without_normalizing_it():
    spoofed = VALID_EMAIL.replace("Northstar Utilities", "Northstar Utilitiеs")  # Cyrillic small ie
    fields = extracted_fields(spoofed)

    result = EvidenceValidator().validate(spoofed, claims_for(fields))

    assert result.state is ItemState.REVIEW_REQUIRED
    assert any(reason.startswith("suspicious_unicode:payee:mixed_script_letters") for reason in result.reasons)
    assert result.evidence[0].exact_text == "Northstar Utilitiеs"


def test_nfkc_is_detection_only_and_never_makes_nonmatching_evidence_pass():
    raw = VALID_EMAIL.replace("Northstar Utilities", "Ｎorthstar Utilities")
    fields = extracted_fields(raw).model_copy(update={"payee_candidates": ["Northstar Utilities"]})

    result = EvidenceValidator().validate(raw, claims_for(fields))

    assert result.state is ItemState.REVIEW_REQUIRED
    assert "no_allowed_labelled_evidence:payee" in result.reasons
    assert "suspicious_unicode:payee:nfkc_compatibility_difference" in result.reasons
    assert result.bill is None


def test_nfkc_difference_in_exact_evidence_is_flagged():
    raw = VALID_EMAIL.replace("Northstar Utilities", "Ｎorthstar Utilities")
    fields = extracted_fields(raw)

    result = EvidenceValidator().validate(raw, claims_for(fields))

    assert result.state is ItemState.REVIEW_REQUIRED
    assert "suspicious_unicode:payee:nfkc_compatibility_difference" in result.reasons


def test_unlabelled_occurrence_is_not_evidence():
    raw = "From: x@example.test\nSubject: Invoice\n\nPayee: Different Vendor\nThe bill is for Acme.\nAmount Due: INR 10.00\n"
    fields = CandidateFields(payee_candidates=["Acme"], amount_candidates=["INR 10.00"], currency_candidates=["INR"])

    result = EvidenceValidator().validate(raw, claims_for(fields))

    assert result.state is ItemState.REVIEW_REQUIRED
    assert "no_allowed_labelled_evidence:payee" in result.reasons


def test_money_must_parse_exactly_to_minor_units():
    raw = VALID_EMAIL.replace("INR 1,250.00", "INR 1,250.001")
    fields = CandidateFields(
        payee_candidates=["Northstar Utilities"], amount_candidates=["INR 1,250.001"], currency_candidates=["INR"],
        invoice_number_candidates=["INV-2048"], due_date_candidates=["15 Dec 2026"], account_reference_candidates=["44-8831"],
    )

    result = EvidenceValidator().validate(raw, claims_for(fields))

    assert result.state is ItemState.REVIEW_REQUIRED
    assert any(reason.startswith("invalid_amount:") for reason in result.reasons)


def test_validation_offsets_provenance_and_decision_are_persisted(tmp_path):
    conn = connect(tmp_path / "state.sqlite3")
    initialize(conn)
    conn.execute(
        "INSERT INTO items(id,source_sha256,source_name,state,received_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
        ("item-evidence", "a" * 64, "bill.eml", "RECEIVED", "2026-11-28T00:00:00Z", "2026-11-28T00:00:00Z", "2026-11-28T00:00:00Z"),
    )
    validator = EvidenceValidator()
    result = validator.validate(VALID_EMAIL, claims_for(extracted_fields(VALID_EMAIL)))

    validation_id = validator.persist(conn, "item-evidence", result, audit=AuditLog(conn, key_path=tmp_path / "audit.key"))

    row = conn.execute("SELECT state,source_sha256,result_json FROM validations WHERE id=?", (validation_id,)).fetchone()
    payload = json.loads(row["result_json"])
    assert row["state"] == "EXTRACTED"
    assert payload["provenance"] == ["live_llm", "rules"]
    payee_ref = next(e for e in payload["evidence"] if e["field"] == "payee")
    assert VALID_EMAIL[payee_ref["start"]:payee_ref["end"]] == payee_ref["exact_text"] == "Northstar Utilities"
    conn.close()
