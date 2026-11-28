"""Safe SQLite ledger and local ICS tool effects with idempotent read-back."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import tempfile
import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from pydantic import BaseModel, ConfigDict, Field

from cosigner.audit import AuditLog
from cosigner.contracts.models import EffectState, ItemState
from cosigner.ledger import TrustedPayeeLedger
from cosigner.policy import PolicyDecision, PolicyEngine
from cosigner.state.database import default_home, transaction
from cosigner.state.machine import StateConflict, StateStore
from cosigner.validate.evidence import ValidationResult


class ToolVerificationError(RuntimeError):
    pass


class ToolResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    effect_id: str
    entity_id: str
    state: str
    provider: str
    verified: bool
    artifact_path: str | None = None
    policy_decision: PolicyDecision | None = None


class _BillRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    item_id: str
    payee_id: str
    amount_minor: int = Field(ge=0)
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    due_date: date | None = None
    invoice_number: str | None = None
    account_reference: str | None = None
    user_timezone: str
    ledger_version: int = Field(ge=1)


class ToolGateway:
    """Run only local, idempotent effects; no network call is made in a DB transaction."""

    def __init__(
        self,
        conn: sqlite3.Connection,
        *,
        home: str | Path | None = None,
        audit: AuditLog | None = None,
    ) -> None:
        self.conn = conn
        self.home = Path(home) if home is not None else default_home()
        self.audit = audit or AuditLog(conn, key_path=self.home / "keys" / "audit.key")
        if self.audit.conn is not conn:
            raise ValueError("audit log must use the same SQLite connection")
        self.state = StateStore(conn, self.audit)
        self.ledger = TrustedPayeeLedger(conn, self.audit)
        self.policy = PolicyEngine(self.ledger)
        self.ics_dir = self.home / "calendar" / "ics"

    def create_ledger_record(
        self,
        item_id: str,
        validation: ValidationResult,
        *,
        sender_domain: str | None,
        idempotency_key: str,
        user_timezone: str = "Asia/Kolkata",
    ) -> ToolResult:
        if validation.state is not ItemState.EXTRACTED or validation.bill is None:
            raise StateConflict("cannot create a ledger record without validated evidence")
        self._require_extracted_item(item_id)
        decision = self.policy.evaluate(validation, sender_domain=sender_domain, item_id=item_id)
        if decision.outcome != "APPROVAL_REQUIRED" or not decision.payee_id or not decision.ledger_version:
            raise StateConflict("ledger policy requires review; no ledger effect was created")
        try:
            ZoneInfo(user_timezone)
        except ZoneInfoNotFoundError as exc:
            raise ValueError("unknown user timezone") from exc

        request = _BillRequest(
            item_id=item_id,
            payee_id=decision.payee_id,
            amount_minor=validation.bill.amount.minor_units,
            currency=validation.bill.amount.currency,
            due_date=validation.bill.due_date,
            invoice_number=validation.bill.invoice_number,
            account_reference=validation.bill.account_reference,
            user_timezone=user_timezone,
            ledger_version=decision.ledger_version,
        )
        effect = self.state.create_effect(
            item_id=item_id,
            kind="ledger_record",
            idempotency_key=idempotency_key,
            request=request.model_dump(mode="json"),
        )
        bill_id = f"bill-{effect.entity_id}"
        effect = self._advance_to_executing(effect, "ledger record prepared")
        if effect.state == EffectState.EXECUTING.value:
            self._insert_or_verify_bill(effect.entity_id, bill_id, request)
            row = self._read_bill(bill_id)
            if not _bill_matches(row, request):
                raise ToolVerificationError("ledger record read-back did not match the request")
            effect = self.state.transition_effect(
                effect.entity_id,
                EffectState.SUCCEEDED,
                expected_state=EffectState.EXECUTING,
                expected_version=effect.version,
                reason="ledger record verified by read-back",
                audit_details={"provider": "SQLITE", "bill_id": bill_id, "verified": True},
            )
        elif effect.state != EffectState.SUCCEEDED.value:
            raise StateConflict(f"ledger effect is not executable from state {effect.state}")
        row = self._read_bill(bill_id)
        if not _bill_matches(row, request):
            raise ToolVerificationError("completed ledger record failed read-back verification")
        self._ensure_approval_required(item_id)
        return ToolResult(
            effect_id=effect.entity_id,
            entity_id=bill_id,
            state=EffectState.SUCCEEDED.value,
            provider="SQLITE",
            verified=True,
            policy_decision=decision,
        )

    def create_calendar_reminder(
        self,
        item_id: str,
        validation: ValidationResult,
        *,
        idempotency_key: str,
    ) -> ToolResult:
        if validation.state is not ItemState.EXTRACTED or validation.bill is None:
            raise StateConflict("calendar reminder requires validated bill evidence")
        self._require_extracted_item(item_id)
        bill = validation.bill
        if bill.due_date is None:
            raise StateConflict("calendar reminder requires an evidenced due date")
        semantic_request = {
            "item_id": item_id,
            "payee": bill.payee,
            "invoice_number": bill.invoice_number,
            "due_date": bill.due_date.isoformat(),
            "source_sha256": validation.source_sha256,
        }
        effect = self.state.create_effect(
            item_id=item_id,
            kind="calendar_reminder",
            idempotency_key=idempotency_key,
            request=semantic_request,
        )
        effect = self._advance_to_executing(effect, "calendar reminder prepared")
        artifact: Path | None = None
        if effect.state == EffectState.EXECUTING.value:
            self.ics_dir.mkdir(parents=True, exist_ok=True)
            artifact = self.ics_dir / f"{hashlib.sha256(idempotency_key.encode('utf-8')).hexdigest()}.ics"
            created = self.conn.execute("SELECT created_at FROM effects WHERE id=?", (effect.entity_id,)).fetchone()
            expected = _render_ics(effect.entity_id, created["created_at"], bill.payee, bill.invoice_number, bill.due_date)
            self._write_ics(artifact, expected)
            readback = artifact.read_bytes()
            if readback != expected or f"UID:{effect.entity_id}@cosigner.local".encode() not in readback:
                raise ToolVerificationError("ICS fallback read-back did not match the requested reminder")
            effect = self.state.transition_effect(
                effect.entity_id,
                EffectState.SUCCEEDED,
                expected_state=EffectState.EXECUTING,
                expected_version=effect.version,
                reason="ICS fallback reminder verified by read-back",
                audit_details={
                    "provider": "ICS_FALLBACK",
                    "artifact_name": artifact.name,
                    "artifact_sha256": hashlib.sha256(readback).hexdigest(),
                    "verified": True,
                },
            )
        elif effect.state != EffectState.SUCCEEDED.value:
            raise StateConflict(f"calendar effect is not executable from state {effect.state}")
        if artifact is None:
            artifact = self.ics_dir / f"{hashlib.sha256(idempotency_key.encode('utf-8')).hexdigest()}.ics"
        if not artifact.is_file():
            stored = self.conn.execute("SELECT created_at,request_json FROM effects WHERE id=?", (effect.entity_id,)).fetchone()
            stored_request = json.loads(stored["request_json"])
            repaired_content = _render_ics(
                effect.entity_id, stored["created_at"], stored_request["payee"],
                stored_request["invoice_number"], date.fromisoformat(stored_request["due_date"]),
            )
            self._write_ics(artifact, repaired_content)
            self.audit.append(
                "calendar.artifact_repaired", "effect", effect.entity_id,
                {"provider": "ICS_FALLBACK", "artifact_name": artifact.name,
                 "artifact_sha256": hashlib.sha256(repaired_content).hexdigest()},
            )
        stored = self.conn.execute("SELECT created_at,request_json FROM effects WHERE id=?", (effect.entity_id,)).fetchone()
        stored_request = json.loads(stored["request_json"])
        expected_content = _render_ics(
            effect.entity_id, stored["created_at"], stored_request["payee"],
            stored_request["invoice_number"], date.fromisoformat(stored_request["due_date"]),
        )
        if artifact.read_bytes() != expected_content:
            raise ToolVerificationError("completed calendar effect failed read-back verification")
        return ToolResult(
            effect_id=effect.entity_id,
            entity_id=effect.entity_id,
            state=EffectState.SUCCEEDED.value,
            provider="ICS_FALLBACK",
            verified=True,
            artifact_path=str(artifact),
        )

    def _advance_to_executing(self, effect, reason: str):
        if effect.state == EffectState.PENDING.value:
            effect = self.state.transition_effect(
                effect.entity_id, EffectState.PREPARED,
                expected_state=EffectState.PENDING, expected_version=effect.version,
                reason=reason,
            )
        if effect.state == EffectState.PREPARED.value:
            effect = self.state.transition_effect(
                effect.entity_id, EffectState.EXECUTING,
                expected_state=EffectState.PREPARED, expected_version=effect.version,
                reason="dispatch local tool effect",
            )
        return effect

    def _require_extracted_item(self, item_id: str) -> None:
        row = self.conn.execute("SELECT state FROM items WHERE id=?", (item_id,)).fetchone()
        if row is None or ItemState(row["state"]) not in {
            ItemState.EXTRACTED, ItemState.READY, ItemState.APPROVAL_REQUIRED,
        }:
            raise StateConflict("tool effect requires an item with validated extraction state")

    def _ensure_approval_required(self, item_id: str) -> None:
        row = self.conn.execute("SELECT state,version FROM items WHERE id=?", (item_id,)).fetchone()
        if row is None:
            raise StateConflict("bill item disappeared before approval state transition")
        state = ItemState(row["state"])
        version = row["version"]
        if state is ItemState.EXTRACTED:
            result = self.state.transition_item(
                item_id, ItemState.READY, expected_state=state, expected_version=version,
                reason="trusted ledger effect verified",
            )
            state, version = ItemState(result.state), result.version
        if state is ItemState.READY:
            self.state.transition_item(
                item_id, ItemState.APPROVAL_REQUIRED, expected_state=state, expected_version=version,
                reason="bill record is ready for owner approval",
            )
        elif state is not ItemState.APPROVAL_REQUIRED:
            raise StateConflict(f"item cannot enter approval from state {state.value}")

    def _insert_or_verify_bill(self, effect_id: str, bill_id: str, request: _BillRequest) -> None:
        self._assert_no_transaction()
        now = _utc_now()
        with transaction(self.conn):
            existing = self.conn.execute("SELECT * FROM bills WHERE id=? OR item_id=?", (bill_id, request.item_id)).fetchone()
            if existing is not None:
                if existing["id"] != bill_id or not _bill_matches(existing, request):
                    raise StateConflict("item already has a conflicting ledger bill")
                effect = self.conn.execute("SELECT bill_id FROM effects WHERE id=?", (effect_id,)).fetchone()
                if effect["bill_id"] != bill_id:
                    raise StateConflict("effect and existing bill linkage disagree")
                return
            self.conn.execute(
                "INSERT INTO bills(id,item_id,payee_id,amount_minor,currency,due_date,user_timezone,status,ledger_version,created_at,updated_at,invoice_number,account_reference) "
                "VALUES(?,?,?,?,?,?,?,'APPROVAL_REQUIRED',?,?,?,?,?)",
                (bill_id, request.item_id, request.payee_id, request.amount_minor, request.currency,
                 request.due_date.isoformat() if request.due_date else None, request.user_timezone,
                 request.ledger_version, now, now, request.invoice_number, request.account_reference),
            )
            linked = self.conn.execute(
                "UPDATE effects SET bill_id=?,updated_at=? WHERE id=? AND bill_id IS NULL",
                (bill_id, now, effect_id),
            ).rowcount
            if linked != 1:
                raise StateConflict("could not bind ledger bill to effect")
            self.audit.append_in_transaction(
                "ledger.bill_recorded", "bill", bill_id,
                {"item_id": request.item_id, "payee_id": request.payee_id,
                 "amount_minor": request.amount_minor, "currency": request.currency,
                 "ledger_version": request.ledger_version, "effect_id": effect_id},
            )

    def _read_bill(self, bill_id: str):
        return self.conn.execute("SELECT * FROM bills WHERE id=?", (bill_id,)).fetchone()

    def _write_ics(self, path: Path, content: bytes) -> None:
        self._assert_no_transaction()
        if path.exists():
            if path.read_bytes() != content:
                raise StateConflict("calendar idempotency key is already bound to a different artifact")
            return
        fd, temporary = tempfile.mkstemp(prefix=f".{path.name}-", suffix=".tmp", dir=path.parent)
        try:
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise

    def _assert_no_transaction(self) -> None:
        if self.conn.in_transaction:
            raise RuntimeError("tool execution must not run inside a SQLite transaction")


def _bill_matches(row, request: _BillRequest) -> bool:
    if row is None:
        return False
    return (
        row["item_id"] == request.item_id
        and row["payee_id"] == request.payee_id
        and row["amount_minor"] == request.amount_minor
        and row["currency"] == request.currency
        and row["due_date"] == (request.due_date.isoformat() if request.due_date else None)
        and row["user_timezone"] == request.user_timezone
        and row["ledger_version"] == request.ledger_version
        and row["invoice_number"] == request.invoice_number
        and row["account_reference"] == request.account_reference
    )


def _render_ics(effect_id: str, created_at: str, payee: str, invoice_number: str | None, due_date: date) -> bytes:
    stamp = datetime.fromisoformat(created_at.replace("Z", "+00:00")).astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    summary = _ics_escape(f"Payment due: {payee}")
    description = _ics_escape(f"Invoice {invoice_number}" if invoice_number else "Bill payment reminder")
    lines = [
        "BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Cosigner//Local ICS Fallback//EN", "CALSCALE:GREGORIAN",
        "BEGIN:VEVENT", f"UID:{effect_id}@cosigner.local", f"DTSTAMP:{stamp}",
        f"DTSTART;VALUE=DATE:{due_date.strftime('%Y%m%d')}",
        f"DTEND;VALUE=DATE:{(due_date + timedelta(days=1)).strftime('%Y%m%d')}",
        f"SUMMARY:{summary}", f"DESCRIPTION:{description}",
        "BEGIN:VALARM", "TRIGGER:-P1D", "ACTION:DISPLAY", f"DESCRIPTION:{summary}", "END:VALARM",
        "END:VEVENT", "END:VCALENDAR",
    ]
    return ("\r\n".join(_fold_ics_line(line) for line in lines) + "\r\n").encode("utf-8")


def _ics_escape(value: str) -> str:
    return value.replace("\\", "\\\\").replace("\r\n", "\\n").replace("\n", "\\n").replace(";", "\\;").replace(",", "\\,")


def _fold_ics_line(line: str, max_octets: int = 75) -> str:
    chunks: list[str] = []
    current = ""
    current_bytes = 0
    for char in line:
        size = len(char.encode("utf-8"))
        if current and current_bytes + size > max_octets:
            chunks.append(current)
            current = " "
            current_bytes = 1
        current += char
        current_bytes += size
    chunks.append(current)
    return "\r\n".join(chunks)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
