"""Authenticated, expiring, hash-bound approvals with atomic consumption."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import nullcontext
from datetime import datetime, timedelta, timezone

from pydantic import BaseModel, ConfigDict

from cosigner.audit import AuditLog
from cosigner.auth import AuthenticatedOwner, OwnerAuthenticator
from cosigner.state.database import transaction


class ApprovalError(RuntimeError):
    pass


class ApprovalGrant(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    approval_id: str
    bill_id: str
    payload_sha256: str
    ledger_version: int
    expires_at: str
    consumed_at: str | None = None
    approver_id: str


class ApprovalService:
    def __init__(self, conn: sqlite3.Connection, audit: AuditLog) -> None:
        if audit.conn is not conn:
            raise ValueError("audit log must use the same SQLite connection")
        self.conn = conn
        self.audit = audit
        self.auth = OwnerAuthenticator(conn, audit)

    def create(self, bill_id: str, owner_token: str, *, expires_in_seconds: int = 900,
               in_transaction: bool = False) -> ApprovalGrant:
        if not 60 <= expires_in_seconds <= 86_400:
            raise ValueError("approval lifetime must be between 60 seconds and 24 hours")
        owner = self.auth.authenticate(owner_token)
        now_dt = datetime.now(timezone.utc)
        now = _format_utc(now_dt)
        expires_at = _format_utc(now_dt + timedelta(seconds=expires_in_seconds))
        approval_id = uuid.uuid4().hex
        with (nullcontext() if in_transaction else transaction(self.conn)):
            row = self._bill_snapshot(bill_id)
            if row is None:
                raise ApprovalError("bill does not exist")
            if row["status"] != "APPROVAL_REQUIRED":
                raise ApprovalError("bill is not awaiting owner approval")
            if not row["payee_active"] or row["payee_version"] != row["ledger_version"]:
                raise ApprovalError("trusted payee ledger changed; bill requires review")
            payload = _approval_payload(row)
            payload_hash = hashlib.sha256(_canonical_json(payload)).hexdigest()
            invalidated = self.conn.execute(
                "UPDATE approvals SET invalidated_at=?,invalidation_reason='superseded_by_new_approval' "
                "WHERE bill_id=? AND consumed_at IS NULL AND invalidated_at IS NULL",
                (now, bill_id),
            ).rowcount
            if invalidated:
                self.audit.append_in_transaction(
                    "approval.superseded", "bill", bill_id,
                    {"invalidated_count": invalidated, "replacement_approval_id": approval_id},
                )
            self.conn.execute(
                "INSERT INTO approvals(id,bill_id,approver_id,payload_sha256,ledger_version,expires_at,created_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (approval_id, bill_id, owner.id, payload_hash, row["ledger_version"], expires_at, now),
            )
            self.audit.append_in_transaction(
                "approval.created", "approval", approval_id,
                {"bill_id": bill_id, "payload_sha256": payload_hash, "ledger_version": row["ledger_version"],
                 "expires_at": expires_at, "approver_id": owner.id},
            )
        return ApprovalGrant(
            approval_id=approval_id, bill_id=bill_id, payload_sha256=payload_hash,
            ledger_version=row["ledger_version"], expires_at=expires_at, approver_id=owner.id,
        )

    def consume(self, approval_id: str, owner_token: str) -> ApprovalGrant:
        owner = self.auth.authenticate(owner_token)
        now_dt = datetime.now(timezone.utc)
        now = _format_utc(now_dt)
        with transaction(self.conn):
            row = self._approval_snapshot(approval_id)
            self._validate_current(row, owner=owner, now=now_dt, require_consumed=False)
            changed = self.conn.execute(
                "UPDATE approvals SET consumed_at=?,approver_id=? "
                "WHERE id=? AND consumed_at IS NULL AND invalidated_at IS NULL AND expires_at>?",
                (now, owner.id, approval_id, now),
            ).rowcount
            if changed != 1:
                raise ApprovalError("approval was consumed or invalidated concurrently")
            bill_changed = self.conn.execute(
                "UPDATE bills SET status='APPROVED',updated_at=? WHERE id=? AND status='APPROVAL_REQUIRED'",
                (now, row["bill_id"]),
            ).rowcount
            if bill_changed != 1:
                raise ApprovalError("bill changed while consuming approval")
            self.audit.append_in_transaction(
                "approval.consumed", "approval", approval_id,
                {"bill_id": row["bill_id"], "payload_sha256": row["payload_sha256"],
                 "ledger_version": row["ledger_version"], "approver_id": owner.id, "consumed_at": now},
            )
            return ApprovalGrant(
                approval_id=approval_id, bill_id=row["bill_id"], payload_sha256=row["payload_sha256"],
                ledger_version=row["ledger_version"], expires_at=row["expires_at"],
                consumed_at=now, approver_id=owner.id,
            )

    def revalidate_for_execution(self, approval_id: str) -> ApprovalGrant:
        """Recheck the consumed grant immediately before a later payment effect."""
        row = self._approval_snapshot(approval_id)
        self._validate_current(row, owner=None, now=datetime.now(timezone.utc), require_consumed=True)
        return ApprovalGrant(
            approval_id=approval_id, bill_id=row["bill_id"], payload_sha256=row["payload_sha256"],
            ledger_version=row["ledger_version"], expires_at=row["expires_at"],
            consumed_at=row["consumed_at"], approver_id=row["approver_id"],
        )

    def revalidate_for_reconciliation(self, approval_id: str, *, completed_bill: bool = False) -> ApprovalGrant:
        """Validate an existing consumed grant for read-only recovery after expiry."""
        row = self._approval_snapshot(approval_id)
        self._validate_current(row, owner=None, now=datetime.now(timezone.utc), require_consumed=True,
            allow_expired=True, expected_bill_status="COMPLETED" if completed_bill else "APPROVED")
        return ApprovalGrant(
            approval_id=approval_id, bill_id=row["bill_id"], payload_sha256=row["payload_sha256"],
            ledger_version=row["ledger_version"], expires_at=row["expires_at"],
            consumed_at=row["consumed_at"], approver_id=row["approver_id"],
        )

    def _bill_snapshot(self, bill_id: str):
        return self.conn.execute(
            "SELECT b.*,p.canonical_name,p.version AS payee_version,p.active AS payee_active "
            "FROM bills b LEFT JOIN payees p ON p.id=b.payee_id WHERE b.id=?",
            (bill_id,),
        ).fetchone()

    def _approval_snapshot(self, approval_id: str):
        row = self.conn.execute(
            "SELECT a.*,b.id AS bill_id,b.item_id,b.payee_id,b.amount_minor,b.currency,b.due_date,b.user_timezone,b.status AS bill_status,"
            "b.ledger_version AS bill_ledger_version,b.invoice_number,b.account_reference,"
            "p.canonical_name,p.version AS payee_version,p.active AS payee_active,ap.active AS approver_active "
            "FROM approvals a JOIN bills b ON b.id=a.bill_id "
            "LEFT JOIN payees p ON p.id=b.payee_id "
            "LEFT JOIN approvers ap ON ap.id=a.approver_id WHERE a.id=?",
            (approval_id,),
        ).fetchone()
        if row is None:
            raise ApprovalError("approval does not exist")
        return row

    def _validate_current(self, row, *, owner: AuthenticatedOwner | None, now: datetime, require_consumed: bool,
                          allow_expired: bool = False, expected_bill_status: str | None = None) -> None:
        if row["invalidated_at"] is not None:
            raise ApprovalError(f"approval was invalidated: {row['invalidation_reason'] or 'underlying data changed'}")
        if row["consumed_at"] is not None and not require_consumed:
            raise ApprovalError("approval has already been consumed")
        if require_consumed and row["consumed_at"] is None:
            raise ApprovalError("approval has not been explicitly consumed by the owner")
        if not allow_expired and _parse_utc(row["expires_at"]) <= now:
            raise ApprovalError("approval has expired")
        if not row["approver_active"]:
            raise ApprovalError("approval owner is inactive")
        if owner is not None and row["approver_id"] != owner.id:
            raise ApprovalError("approval is assigned to another or inactive owner")
        if not row["payee_active"] or row["payee_version"] != row["ledger_version"] or row["bill_ledger_version"] != row["ledger_version"]:
            raise ApprovalError("trusted payee ledger version changed")
        expected_status = expected_bill_status or ("APPROVED" if require_consumed else "APPROVAL_REQUIRED")
        if row["bill_status"] != expected_status:
            raise ApprovalError("bill state changed since approval was requested")
        current_hash = hashlib.sha256(_canonical_json(_approval_payload(row))).hexdigest()
        if not hmac_compare(current_hash, row["payload_sha256"]):
            raise ApprovalError("bill payload no longer matches the approval hash")


def _approval_payload(row) -> dict[str, object]:
    return {
        "bill_id": row["bill_id"] if "bill_id" in row.keys() else row["id"],
        "item_id": row["item_id"],
        "payee_id": row["payee_id"],
        "payee_name": row["canonical_name"],
        "amount_minor": row["amount_minor"],
        "currency": row["currency"],
        "due_date": row["due_date"],
        "user_timezone": row["user_timezone"],
        "invoice_number": row["invoice_number"],
        "account_reference": row["account_reference"],
        "ledger_version": row["ledger_version"],
        "payee_version": row["payee_version"],
    }


def _canonical_json(value: dict[str, object]) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _format_utc(value: datetime) -> str:
    return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def _parse_utc(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)


def hmac_compare(first: str, second: str) -> bool:
    import hmac

    return hmac.compare_digest(first, second)
