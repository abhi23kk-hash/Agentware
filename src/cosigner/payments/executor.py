"""Approval-gated orchestration for the loopback fake-money sandbox."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timezone

import httpx

from cosigner.approvals import ApprovalService
from cosigner.audit import AuditLog
from cosigner.contracts.models import EffectState
from cosigner.state.database import transaction
from cosigner.state.control import ControlService
from cosigner.state.machine import StateConflict, StateStore


class PaymentExecutionError(RuntimeError):
    pass


class PaymentExecutor:
    def __init__(self, conn: sqlite3.Connection, audit: AuditLog, sandbox_url: str, *, timeout: float = 4.0):
        if audit.conn is not conn:
            raise ValueError("audit log must use the same SQLite connection")
        if not sandbox_url.startswith(("http://127.0.0.1:", "http://localhost:", "http://[::1]:")):
            raise ValueError("fake payment sandbox URL must be loopback HTTP")
        self.conn, self.audit, self.sandbox_url, self.timeout = conn, audit, sandbox_url.rstrip("/"), timeout
        self.approvals = ApprovalService(conn, audit)
        self.state = StateStore(conn, audit)
        self.control = ControlService(conn, audit)

    def execute(self, approval_id: str) -> dict[str, str]:
        # A completed idempotent retry is a read of the saved result, not a new
        # payment attempt; the bill may already have advanced to COMPLETED.
        completed = self.conn.execute(
            "SELECT effect_id,sandbox_payment_id,state FROM payment_transactions WHERE approval_id=? AND state='SUCCEEDED'",
            (approval_id,),
        ).fetchone()
        if completed is not None:
            return {"effect_id": completed["effect_id"], "payment_id": completed["sandbox_payment_id"], "state": completed["state"]}
        # Revalidate immediately before preparing the effect. The consumed approval is one-use.
        grant = self.approvals.revalidate_for_execution(approval_id)
        self.control.assert_running()
        row = self.conn.execute(
            "SELECT b.*,p.canonical_name FROM bills b JOIN payees p ON p.id=b.payee_id WHERE b.id=?",
            (grant.bill_id,),
        ).fetchone()
        if row is None:
            raise PaymentExecutionError("approved bill no longer exists")
        request = {
            "bill_id": grant.bill_id, "payee_id": row["payee_id"], "payee_name": row["canonical_name"],
            "account_reference": row["account_reference"], "amount_minor": row["amount_minor"],
            "currency": row["currency"], "approval_id": approval_id,
        }
        request_json = json.dumps(request, sort_keys=True, separators=(",", ":"))
        request_hash = hashlib.sha256(request_json.encode()).hexdigest()
        key = f"cosigner-payment-{approval_id}"
        effect = self.state.create_effect(
            item_id=row["item_id"], bill_id=grant.bill_id, kind="fake_payment",
            idempotency_key=key, request=request,
        )
        if effect.state == EffectState.SUCCEEDED.value:
            saved = self.conn.execute("SELECT sandbox_payment_id,state FROM payment_transactions WHERE effect_id=?", (effect.entity_id,)).fetchone()
            return {"effect_id": effect.entity_id, "payment_id": saved["sandbox_payment_id"], "state": saved["state"]}
        if effect.state not in (EffectState.PENDING.value, EffectState.PREPARED.value, EffectState.UNKNOWN.value):
            raise StateConflict(f"payment effect cannot be executed from {effect.state}")
        now = _now()
        with transaction(self.conn):
            record = self.conn.execute("SELECT * FROM payment_transactions WHERE effect_id=?", (effect.entity_id,)).fetchone()
            if record is None:
                self.conn.execute(
                    "INSERT INTO payment_transactions(effect_id,approval_id,idempotency_key,request_json,request_sha256,state,created_at,updated_at) VALUES(?,?,?,?,?,'PREPARED',?,?)",
                    (effect.entity_id, approval_id, key, request_json, request_hash, now, now),
                )
            elif record["request_sha256"] != request_hash or record["approval_id"] != approval_id:
                raise StateConflict("payment idempotency key is bound to another request")
            self.audit.append_in_transaction("payment.prepared", "effect", effect.entity_id,
                {"approval_id": approval_id, "request_sha256": request_hash, "provider": "LOCAL_FAKE_SANDBOX"})
        if effect.state == EffectState.PENDING.value:
            effect = self.state.transition_effect(effect.entity_id, EffectState.PREPARED, expected_state=EffectState.PENDING,
                expected_version=effect.version, reason="fake payment request persisted", audit_details={"approval_id": approval_id})
        if effect.state in (EffectState.PREPARED.value, EffectState.UNKNOWN.value):
            # Recheck after local preparation and immediately before any provider call.
            self.approvals.revalidate_for_execution(approval_id)
            self.control.assert_running()
            if effect.state == EffectState.PREPARED.value:
                effect = self.state.transition_effect(effect.entity_id, EffectState.EXECUTING, expected_state=EffectState.PREPARED,
                    expected_version=effect.version, reason="calling loopback fake-money sandbox")
        try:
            with httpx.Client(timeout=self.timeout) as client:
                created = client.post(f"{self.sandbox_url}/payments", json=request, headers={"Idempotency-Key": key})
                created.raise_for_status()
                body = created.json()
                payment_id = body["id"]
                verified = client.get(f"{self.sandbox_url}/payments/{payment_id}")
                verified.raise_for_status()
                readback = verified.json()
            if readback.get("id") != payment_id or readback.get("idempotency_key") != key or readback.get("request_json") != request_json or readback.get("state") != "SUCCEEDED":
                raise PaymentExecutionError("sandbox read-back did not match the approved request")
        except (httpx.HTTPError, KeyError, ValueError, PaymentExecutionError) as exc:
            latest = self.conn.execute("SELECT state,version FROM effects WHERE id=?", (effect.entity_id,)).fetchone()
            if latest and latest["state"] == EffectState.EXECUTING.value:
                self.state.transition_effect(effect.entity_id, EffectState.UNKNOWN, expected_state=EffectState.EXECUTING,
                    expected_version=latest["version"], reason="sandbox outcome requires idempotent reconciliation",
                    audit_details={"error_type": type(exc).__name__})
            with transaction(self.conn):
                self.conn.execute("UPDATE payment_transactions SET state='UNKNOWN',updated_at=? WHERE effect_id=?", (_now(), effect.entity_id))
                self.audit.append_in_transaction("payment.outcome_unknown", "effect", effect.entity_id,
                    {"approval_id": approval_id, "error_type": type(exc).__name__})
            raise PaymentExecutionError("payment outcome is UNKNOWN; retry with the same approval and idempotency key to reconcile") from exc
        latest = self.conn.execute("SELECT state,version FROM effects WHERE id=?", (effect.entity_id,)).fetchone()
        target = EffectState.SUCCEEDED
        if latest["state"] in (EffectState.EXECUTING.value, EffectState.UNKNOWN.value):
            self.state.transition_effect(effect.entity_id, target, expected_state=EffectState(latest["state"]),
                expected_version=latest["version"], reason="sandbox payment verified by read-back",
                audit_details={"provider": "LOCAL_FAKE_SANDBOX", "payment_id": payment_id, "verified": True})
        response_json = json.dumps(readback, sort_keys=True, separators=(",", ":"))
        with transaction(self.conn):
            self.conn.execute("UPDATE payment_transactions SET state='SUCCEEDED',sandbox_payment_id=?,provider_response_json=?,updated_at=? WHERE effect_id=?",
                (payment_id, response_json, _now(), effect.entity_id))
            self.conn.execute("UPDATE bills SET status='COMPLETED',updated_at=? WHERE id=? AND status='APPROVED'", (_now(), grant.bill_id))
            item = self.conn.execute("SELECT i.id,i.state,i.version FROM items i JOIN bills b ON b.item_id=i.id WHERE b.id=?", (grant.bill_id,)).fetchone()
            if item is not None and item["state"] == "APPROVAL_REQUIRED":
                now = _now()
                changed = self.conn.execute("UPDATE items SET state='COMPLETED',version=version+1,updated_at=? WHERE id=? AND state='APPROVAL_REQUIRED' AND version=?",
                    (now, item["id"], item["version"])).rowcount
                if changed != 1:
                    raise StateConflict("bill item state changed before payment completion")
                self.conn.execute("INSERT INTO transitions(item_id,from_state,to_state,reason,created_at,item_version) VALUES(?,?,?,?,?,?)",
                    (item["id"], "APPROVAL_REQUIRED", "COMPLETED", "sandbox payment verified by read-back", now, item["version"] + 1))
                self.audit.append_in_transaction("item.state_changed", "item", item["id"],
                    {"from_state": "APPROVAL_REQUIRED", "to_state": "COMPLETED", "from_version": item["version"],
                     "to_version": item["version"] + 1, "reason": "sandbox payment verified by read-back", "actor": "payment_executor", "outbox_id": None})
            self.audit.append_in_transaction("bill.payment_completed", "bill", grant.bill_id,
                {"item_id": item["id"] if item else None, "approval_id": approval_id, "payment_id": payment_id, "readback_verified": True})
            self.audit.append_in_transaction("payment.verified", "effect", effect.entity_id,
                {"approval_id": approval_id, "payment_id": payment_id, "request_sha256": request_hash,
                 "provider": "LOCAL_FAKE_SANDBOX", "readback_verified": True})
        return {"effect_id": effect.entity_id, "payment_id": payment_id, "state": "SUCCEEDED"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
