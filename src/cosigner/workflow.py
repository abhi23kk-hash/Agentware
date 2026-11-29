"""Authenticated, fail-closed email-to-approval workflow orchestration."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from datetime import datetime, timezone
from email import message_from_bytes, policy
from email.utils import parseaddr
from pathlib import Path

from cosigner.approvals import ApprovalGrant, ApprovalService
from cosigner.auth import OwnerAuthenticator
from cosigner.audit import AuditLog
from cosigner.contracts.models import ExtractionMode, ItemState
from cosigner.extract import ExtractionService
from cosigner.extract.llm import LLMExtractor
from cosigner.extract.models import CandidateFields
from cosigner.ingest import EmailIngestor
from cosigner.ledger import TrustedPayeeLedger
from cosigner.policy import PolicyDecision, PolicyEngine
from cosigner.state.database import default_home, transaction
from cosigner.state.machine import StateStore
from cosigner.validate import EvidenceValidator, ExtractorClaim, ValidationResult


class WorkflowError(RuntimeError):
    pass


def ingest_and_process(conn: sqlite3.Connection, audit: AuditLog, filename: str, content: bytes, owner_token: str) -> dict:
    """Store one raw message, run both extractors, validate, apply policy, and request approval."""
    if not filename.lower().endswith(".eml") or Path(filename).name != filename:
        raise ValueError("filename must be a plain .eml filename")
    if not content or len(content) > 10 * 1024 * 1024:
        raise ValueError("email must be between 1 byte and 10 MiB")

    home = default_home()
    inbox = home / "inbox"
    inbox.mkdir(parents=True, exist_ok=True)
    safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", filename)[:160]
    staged = inbox / f"{uuid.uuid4().hex}__{safe_name}"
    staged.write_bytes(content)
    result = EmailIngestor(conn, home, audit=audit).ingest_pending()
    ingested = next((row for row in result if row.source_name == staged.name and row.status == "ingested"), None)
    if ingested is None or ingested.item_id is None:
        raise WorkflowError("email was not ingested; it may be a duplicate or invalid")

    item_id = ingested.item_id
    raw_message = message_from_bytes(content, policy=policy.default)
    # Keep offsets and hashes tied to the archived message bytes. MIME encoded
    # or non-UTF-8 content will not silently become evidence; it can go to review.
    source_text = content.decode("utf-8", errors="replace")
    if source_text.encode("utf-8") != content:
        _mark_review(conn, audit, item_id, "email encoding is not UTF-8; evidence offsets cannot be safely mapped")
        raise WorkflowError("email encoding is unsupported for exact evidence validation")
    sender = parseaddr(str(raw_message.get("From", "")))[1]
    sender_domain = sender.rsplit("@", 1)[1].lower() if "@" in sender else None

    try:
        llm = LLMExtractor.from_environment()
    except (KeyError, ValueError) as exc:
        _mark_review(conn, audit, item_id, "LIVE_LLM is not configured; independent extraction was not available")
        raise WorkflowError("live independent extraction is not configured") from exc

    extraction = ExtractionService(llm=llm, audit=audit, trace_path=home / "traces" / "extractions.jsonl")
    try:
        rules_outcome = extraction.extract(item_id, source_text, ExtractionMode.RULES_ONLY)
        llm_outcome = extraction.extract(item_id, source_text, ExtractionMode.LIVE_LLM)
    except Exception as exc:
        _mark_review(conn, audit, item_id, "independent extraction failed; evidence requires owner review")
        raise WorkflowError("independent extraction failed; email requires review") from exc
    extraction.persist(conn, rules_outcome)
    extraction.persist(conn, llm_outcome)
    validation = EvidenceValidator().validate(source_text, [ExtractorClaim.from_outcome(rules_outcome), ExtractorClaim.from_outcome(llm_outcome)])
    EvidenceValidator().persist(conn, item_id, validation, audit=audit)
    decision = PolicyEngine(TrustedPayeeLedger(conn, audit)).evaluate(validation, sender_domain=sender_domain, item_id=item_id)
    bill_id = uuid.uuid4().hex
    now = _now()
    policy_eligible = decision.outcome == "APPROVAL_REQUIRED" and validation.bill is not None
    status = "APPROVAL_REQUIRED" if policy_eligible else "REVIEW_REQUIRED"
    validated = validation.bill
    grant: ApprovalGrant | None = None
    state_store = StateStore(conn, audit)
    with transaction(conn):
        conn.execute(
            "INSERT INTO bills(id,item_id,payee_id,amount_minor,currency,due_date,user_timezone,status,ledger_version,created_at,updated_at,invoice_number,account_reference) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (bill_id, item_id, decision.payee_id if policy_eligible else None,
             validated.amount.minor_units if validated else None, validated.amount.currency if validated else None,
             validated.due_date.isoformat() if validated and validated.due_date else None, "Asia/Kolkata", status,
             decision.ledger_version if policy_eligible else None, now, now,
             validated.invoice_number if validated else None, validated.account_reference if validated else None),
        )
        audit.append_in_transaction("bill.workflow_created", "bill", bill_id, {
            "item_id": item_id, "status": status, "policy_version": decision.policy_version,
            "policy_checks": [check.model_dump(mode="json") for check in decision.checks],
            "policy_reasons": list(decision.reasons), "source_sha256": hashlib.sha256(content).hexdigest(),
        })
        current = conn.execute("SELECT state,version FROM items WHERE id=?", (item_id,)).fetchone()
        if policy_eligible:
            state_store.transition_item_in_transaction(item_id, ItemState.EXTRACTED, expected_state=ItemState.RECEIVED, expected_version=current["version"], reason="independent extraction and evidence validation passed")
            current = conn.execute("SELECT state,version FROM items WHERE id=?", (item_id,)).fetchone()
            state_store.transition_item_in_transaction(item_id, ItemState.READY, expected_state=ItemState.EXTRACTED, expected_version=current["version"], reason="trusted payee policy gates passed")
            current = conn.execute("SELECT state,version FROM items WHERE id=?", (item_id,)).fetchone()
            state_store.transition_item_in_transaction(item_id, ItemState.APPROVAL_REQUIRED, expected_state=ItemState.READY, expected_version=current["version"], reason="owner approval required before sandbox payment")
            grant = ApprovalService(conn, audit).create(bill_id, owner_token, in_transaction=True)
        else:
            target = ItemState.EXTRACTED if validation.state is ItemState.EXTRACTED else ItemState.REVIEW_REQUIRED
            if target is ItemState.EXTRACTED:
                state_store.transition_item_in_transaction(item_id, target, expected_state=ItemState.RECEIVED, expected_version=current["version"], reason="evidence validated; policy requires owner review")
                current = conn.execute("SELECT state,version FROM items WHERE id=?", (item_id,)).fetchone()
                state_store.transition_item_in_transaction(item_id, ItemState.REVIEW_REQUIRED, expected_state=ItemState.EXTRACTED, expected_version=current["version"], reason="trusted payee policy did not pass")
            else:
                state_store.transition_item_in_transaction(item_id, target, expected_state=ItemState.RECEIVED, expected_version=current["version"], reason="evidence validation requires review")
    return {
        "item_id": item_id, "bill_id": bill_id, "status": status,
        "extraction": {"rules": rules_outcome.fields.model_dump(mode="json"), "live_llm": llm_outcome.fields.model_dump(mode="json")},
        "validation": validation.model_dump(mode="json"),
        "policy": decision.model_dump(mode="json"),
        "approval": grant.model_dump(mode="json") if grant else None,
    }


def reevaluate_invoice(conn: sqlite3.Connection, audit: AuditLog, bill_id: str, owner_token: str) -> dict:
    """Re-run evidence and current-ledger checks for a review-only invoice."""
    snapshot = conn.execute(
        "SELECT b.*,i.state AS item_state,i.version AS item_version,i.source_sha256 "
        "FROM bills b JOIN items i ON i.id=b.item_id WHERE b.id=?", (bill_id,),
    ).fetchone()
    if snapshot is None:
        raise WorkflowError("bill not found")
    if snapshot["status"] != "REVIEW_REQUIRED" or snapshot["item_state"] != ItemState.REVIEW_REQUIRED.value:
        raise WorkflowError("bill is not eligible for re-evaluation")

    source_path = default_home() / "raw" / f"{snapshot['item_id']}.eml"
    try:
        content = source_path.read_bytes()
    except OSError as exc:
        _audit_reevaluation_failure(conn, audit, bill_id, snapshot["item_id"], "source_email_unavailable")
        raise WorkflowError("archived source email is unavailable") from exc
    source_hash = hashlib.sha256(content).hexdigest()
    if source_hash != snapshot["source_sha256"]:
        _audit_reevaluation_failure(conn, audit, bill_id, snapshot["item_id"], "source_hash_mismatch")
        raise WorkflowError("archived source email hash does not match the original")
    try:
        source_text = content.decode("utf-8")
    except UnicodeDecodeError as exc:
        _audit_reevaluation_failure(conn, audit, bill_id, snapshot["item_id"], "unsupported_source_encoding")
        raise WorkflowError("archived source email encoding is unsupported") from exc

    rows = conn.execute(
        "SELECT mode,result_json FROM extractions WHERE item_id=? ORDER BY created_at DESC",
        (snapshot["item_id"],),
    ).fetchall()
    claims_by_mode: dict[str, ExtractorClaim] = {}
    for row in rows:
        if row["mode"] not in ("RULES_ONLY", "LIVE_LLM") or row["mode"] in claims_by_mode:
            continue
        try:
            extraction = json.loads(row["result_json"])
            if extraction.get("source_sha256") != source_hash:
                continue
            fields = CandidateFields.model_validate(extraction["fields"])
            mode = ExtractionMode(row["mode"])
            claims_by_mode[row["mode"]] = ExtractorClaim(
                extractor="rules" if mode is ExtractionMode.RULES_ONLY else "live_llm",
                mode=mode, fields=fields,
            )
        except (KeyError, TypeError, ValueError, json.JSONDecodeError):
            continue
    validation = EvidenceValidator().validate(source_text, list(claims_by_mode.values()))
    message = message_from_bytes(content, policy=policy.default)
    sender = parseaddr(str(message.get("From", "")))[1]
    sender_domain = sender.rsplit("@", 1)[1].lower() if "@" in sender else None
    decision = PolicyEngine(TrustedPayeeLedger(conn, audit)).evaluate(
        validation, sender_domain=sender_domain, item_id=snapshot["item_id"],
    )
    eligible = decision.outcome == "APPROVAL_REQUIRED" and validation.bill is not None
    now = _now()
    validation_id = uuid.uuid4().hex
    result_json = json.dumps(validation.model_dump(mode="json"), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    grant: ApprovalGrant | None = None
    try:
        with transaction(conn):
            current = conn.execute(
                "SELECT b.status,i.state,i.version,i.source_sha256 FROM bills b JOIN items i ON i.id=b.item_id WHERE b.id=?",
                (bill_id,),
            ).fetchone()
            if (current is None or current["status"] != "REVIEW_REQUIRED"
                    or current["state"] != ItemState.REVIEW_REQUIRED.value
                    or current["version"] != snapshot["item_version"]
                    or current["source_sha256"] != source_hash):
                raise WorkflowError("invoice changed during re-evaluation")
            conn.execute(
                "INSERT INTO validations(id,item_id,state,source_sha256,result_json,created_at) VALUES(?,?,?,?,?,?)",
                (validation_id, snapshot["item_id"], validation.state.value, source_hash, result_json, now),
            )
            audit.append_in_transaction("validation.recorded", "validation", validation_id,
                {"item_id": snapshot["item_id"], "state": validation.state.value,
                 "source_sha256": source_hash, "result": validation.model_dump(mode="json"),
                 "reason": "invoice re-evaluation"})
            if eligible:
                state_store = StateStore(conn, audit)
                state_store.transition_item_in_transaction(
                    snapshot["item_id"], ItemState.READY, expected_state=ItemState.REVIEW_REQUIRED,
                    expected_version=snapshot["item_version"], reason="re-evaluation evidence and trusted-payee policy passed",
                    actor="owner",
                )
                ready = conn.execute("SELECT version FROM items WHERE id=?", (snapshot["item_id"],)).fetchone()
                state_store.transition_item_in_transaction(
                    snapshot["item_id"], ItemState.APPROVAL_REQUIRED, expected_state=ItemState.READY,
                    expected_version=ready["version"], reason="fresh owner approval required after re-evaluation",
                    actor="owner",
                )
                bill = validation.bill
                changed = conn.execute(
                    "UPDATE bills SET payee_id=?,amount_minor=?,currency=?,due_date=?,invoice_number=?,account_reference=?,"
                    "ledger_version=?,status='APPROVAL_REQUIRED',updated_at=? WHERE id=? AND status='REVIEW_REQUIRED'",
                    (decision.payee_id, bill.amount.minor_units, bill.amount.currency,
                     bill.due_date.isoformat() if bill.due_date else None, bill.invoice_number,
                     bill.account_reference, decision.ledger_version, now, bill_id),
                ).rowcount
                if changed != 1:
                    raise WorkflowError("bill changed during re-evaluation")
                grant = ApprovalService(conn, audit).create(bill_id, owner_token, in_transaction=True)
            audit.append_in_transaction("invoice.reevaluated", "bill", bill_id, {
                "item_id": snapshot["item_id"], "owner_id": OwnerAuthenticator(conn, audit).authenticate(owner_token).id,
                "source_sha256": source_hash, "outcome": "APPROVAL_REQUIRED" if eligible else "REVIEW_REQUIRED",
                "validation_id": validation_id, "validation_reasons": list(validation.reasons),
                "policy_version": decision.policy_version, "policy_checks": [c.model_dump(mode="json") for c in decision.checks],
                "policy_reasons": list(decision.reasons), "approval_id": grant.approval_id if grant else None,
            })
    except WorkflowError:
        _audit_reevaluation_failure(conn, audit, bill_id, snapshot["item_id"], "concurrent_or_state_conflict")
        raise
    return {"bill_id": bill_id, "item_id": snapshot["item_id"],
            "status": "APPROVAL_REQUIRED" if eligible else "REVIEW_REQUIRED",
            "source_sha256": source_hash, "validation": validation.model_dump(mode="json"),
            "policy": decision.model_dump(mode="json"),
            "approval": grant.model_dump(mode="json") if grant else None}


def _audit_reevaluation_failure(conn: sqlite3.Connection, audit: AuditLog, bill_id: str, item_id: str, reason: str) -> None:
    with transaction(conn):
        audit.append_in_transaction("invoice.reevaluated", "bill", bill_id,
            {"item_id": item_id, "outcome": "REVIEW_REQUIRED", "failure": reason})


def _mark_review(conn: sqlite3.Connection, audit: AuditLog, item_id: str, reason: str) -> None:
    row = conn.execute("SELECT state,version FROM items WHERE id=?", (item_id,)).fetchone()
    if row is None or row["state"] != ItemState.RECEIVED.value:
        return
    StateStore(conn, audit).transition_item(item_id, ItemState.REVIEW_REQUIRED, expected_state=ItemState.RECEIVED,
        expected_version=row["version"], reason=reason)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
