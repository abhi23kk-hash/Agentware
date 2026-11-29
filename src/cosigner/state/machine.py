"""Compare-and-set item/effect state machines and transactional outbox."""

from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Mapping

from pydantic import BaseModel, ConfigDict

from cosigner.audit import AuditLog
from cosigner.contracts.models import EffectState, ItemState
from .database import transaction


class StateConflict(RuntimeError):
    """Requested state change conflicts with the current state or transition graph."""


class TransitionResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    entity_id: str
    state: str
    version: int


ITEM_TRANSITIONS: dict[ItemState, frozenset[ItemState]] = {
    ItemState.RECEIVED: frozenset({ItemState.EXTRACTED, ItemState.REVIEW_REQUIRED, ItemState.QUARANTINED, ItemState.FAILED}),
    ItemState.EXTRACTED: frozenset({ItemState.READY, ItemState.REVIEW_REQUIRED, ItemState.FAILED}),
    ItemState.REVIEW_REQUIRED: frozenset({ItemState.READY, ItemState.QUARANTINED, ItemState.FAILED}),
    ItemState.READY: frozenset({ItemState.APPROVAL_REQUIRED, ItemState.REVIEW_REQUIRED, ItemState.FAILED}),
    ItemState.APPROVAL_REQUIRED: frozenset({ItemState.COMPLETED, ItemState.REVIEW_REQUIRED, ItemState.FAILED}),
    ItemState.COMPLETED: frozenset(),
    ItemState.QUARANTINED: frozenset(),
    ItemState.FAILED: frozenset(),
}

EFFECT_TRANSITIONS: dict[EffectState, frozenset[EffectState]] = {
    EffectState.PENDING: frozenset({EffectState.PREPARED, EffectState.CANCELLED, EffectState.FAILED}),
    EffectState.PREPARED: frozenset({EffectState.EXECUTING, EffectState.CANCELLED, EffectState.FAILED}),
    EffectState.EXECUTING: frozenset({EffectState.SUCCEEDED, EffectState.FAILED, EffectState.UNKNOWN, EffectState.CANCELLED}),
    EffectState.UNKNOWN: frozenset({EffectState.SUCCEEDED, EffectState.FAILED, EffectState.CANCELLED}),
    EffectState.SUCCEEDED: frozenset(),
    EffectState.FAILED: frozenset(),
    EffectState.CANCELLED: frozenset(),
}


class StateStore:
    def __init__(self, conn: sqlite3.Connection, audit: AuditLog | None = None) -> None:
        self.conn = conn
        self.audit = audit or AuditLog(conn)

    def transition_item(
        self,
        item_id: str,
        to_state: ItemState,
        *,
        expected_state: ItemState,
        expected_version: int,
        reason: str,
        actor: str = "system",
        outbox: Mapping[str, Any] | None = None,
    ) -> TransitionResult:
        with transaction(self.conn):
            result = self.transition_item_in_transaction(
                item_id, to_state, expected_state=expected_state, expected_version=expected_version,
                reason=reason, actor=actor, outbox=outbox,
            )
        return result

    def transition_item_in_transaction(
        self, item_id: str, to_state: ItemState, *, expected_state: ItemState,
        expected_version: int, reason: str, actor: str = "system",
        outbox: Mapping[str, Any] | None = None,
    ) -> TransitionResult:
        """Apply a compare-and-set transition inside a caller-owned transaction."""
        if not reason.strip() or not actor.strip():
            raise ValueError("transition reason and actor are required")
        row = self.conn.execute("SELECT state,version FROM items WHERE id=?", (item_id,)).fetchone()
        if row is None:
            raise StateConflict("item does not exist")
        current = ItemState(row["state"])
        version = row["version"]
        if current is not expected_state or version != expected_version:
            raise StateConflict("item state or version changed")
        if to_state not in ITEM_TRANSITIONS[current]:
            raise StateConflict(f"item transition {current.value} -> {to_state.value} is not allowed")
        now = _utc_now()
        changed = self.conn.execute(
            "UPDATE items SET state=?,version=version+1,updated_at=? WHERE id=? AND state=? AND version=?",
            (to_state.value, now, item_id, current.value, version),
        ).rowcount
        if changed != 1:
            raise StateConflict("item compare-and-set failed")
        next_version = version + 1
        self.conn.execute(
            "INSERT INTO transitions(item_id,from_state,to_state,reason,created_at,item_version) VALUES(?,?,?,?,?,?)",
            (item_id, current.value, to_state.value, reason, now, next_version),
        )
        outbox_id = self._enqueue_in_transaction(outbox, now) if outbox is not None else None
        self.audit.append_in_transaction(
            "item.state_changed", "item", item_id,
            {"from_state": current.value, "to_state": to_state.value, "from_version": version,
             "to_version": next_version, "reason": reason, "actor": actor, "outbox_id": outbox_id},
        )
        return TransitionResult(entity_id=item_id, state=to_state.value, version=next_version)

    def create_effect(
        self,
        *,
        item_id: str,
        kind: str,
        idempotency_key: str,
        request: Mapping[str, Any],
        bill_id: str | None = None,
        effect_id: str | None = None,
    ) -> TransitionResult:
        request_json = _canonical_json(request)
        if not kind or not idempotency_key:
            raise ValueError("effect kind and idempotency key are required")
        effect_id = effect_id or uuid.uuid4().hex
        now = _utc_now()
        with transaction(self.conn):
            existing = self.conn.execute(
                "SELECT id,item_id,bill_id,kind,request_json,state,version FROM effects WHERE idempotency_key=?",
                (idempotency_key,),
            ).fetchone()
            if existing is not None:
                linked_bill_conflict = bill_id is not None and existing["bill_id"] not in (None, bill_id)
                if (existing["item_id"], existing["kind"], existing["request_json"]) != (item_id, kind, request_json) or linked_bill_conflict:
                    raise StateConflict("idempotency key is already bound to a different effect")
                return TransitionResult(entity_id=existing["id"], state=existing["state"], version=existing["version"])
            try:
                self.conn.execute(
                    "INSERT INTO effects(id,item_id,bill_id,kind,state,idempotency_key,request_json,created_at,updated_at,version) "
                    "VALUES(?,?,?,?,?,?,?,?,?,1)",
                    (effect_id, item_id, bill_id, kind, EffectState.PENDING.value, idempotency_key, request_json, now, now),
                )
            except sqlite3.IntegrityError as exc:
                raise StateConflict("effect creation conflicted with existing state") from exc
            self.conn.execute(
                "INSERT INTO effect_transitions(effect_id,from_state,to_state,effect_version,reason,created_at) VALUES(?,NULL,?,?,?,?)",
                (effect_id, EffectState.PENDING.value, 1, "effect created", now),
            )
            self.audit.append_in_transaction(
                "effect.created", "effect", effect_id,
                {"item_id": item_id, "bill_id": bill_id, "kind": kind, "idempotency_key": idempotency_key, "request": request},
            )
        return TransitionResult(entity_id=effect_id, state=EffectState.PENDING.value, version=1)

    def transition_effect(
        self,
        effect_id: str,
        to_state: EffectState,
        *,
        expected_state: EffectState,
        expected_version: int,
        reason: str,
        actor: str = "system",
        outbox: Mapping[str, Any] | None = None,
        audit_details: Mapping[str, Any] | None = None,
    ) -> TransitionResult:
        with transaction(self.conn):
            result = self.transition_effect_in_transaction(
                effect_id, to_state, expected_state=expected_state, expected_version=expected_version,
                reason=reason, actor=actor, outbox=outbox, audit_details=audit_details,
            )
        return result

    def transition_effect_in_transaction(
        self, effect_id: str, to_state: EffectState, *, expected_state: EffectState,
        expected_version: int, reason: str, actor: str = "system",
        outbox: Mapping[str, Any] | None = None, audit_details: Mapping[str, Any] | None = None,
    ) -> TransitionResult:
        """Apply a compare-and-set effect transition inside a caller-owned transaction."""
        if not reason.strip() or not actor.strip():
            raise ValueError("transition reason and actor are required")
        row = self.conn.execute("SELECT state,version FROM effects WHERE id=?", (effect_id,)).fetchone()
        if row is None:
            raise StateConflict("effect does not exist")
        current = EffectState(row["state"])
        version = row["version"]
        if current is not expected_state or version != expected_version:
            raise StateConflict("effect state or version changed")
        if to_state not in EFFECT_TRANSITIONS[current]:
            raise StateConflict(f"effect transition {current.value} -> {to_state.value} is not allowed")
        now = _utc_now()
        changed = self.conn.execute(
            "UPDATE effects SET state=?,version=version+1,updated_at=? WHERE id=? AND state=? AND version=?",
            (to_state.value, now, effect_id, current.value, version),
        ).rowcount
        if changed != 1:
            raise StateConflict("effect compare-and-set failed")
        next_version = version + 1
        self.conn.execute(
            "INSERT INTO effect_transitions(effect_id,from_state,to_state,effect_version,reason,created_at) VALUES(?,?,?,?,?,?)",
            (effect_id, current.value, to_state.value, next_version, reason, now),
        )
        outbox_id = self._enqueue_in_transaction(outbox, now) if outbox is not None else None
        audit_payload = {
            "from_state": current.value, "to_state": to_state.value, "from_version": version,
            "to_version": next_version, "reason": reason, "actor": actor, "outbox_id": outbox_id,
        }
        if audit_details:
            audit_payload["details"] = dict(audit_details)
        self.audit.append_in_transaction("effect.state_changed", "effect", effect_id, audit_payload)
        return TransitionResult(entity_id=effect_id, state=to_state.value, version=next_version)

    def _enqueue_in_transaction(self, message: Mapping[str, Any], now: str) -> str:
        topic = message.get("topic")
        idempotency_key = message.get("idempotency_key")
        payload = message.get("payload")
        if not isinstance(topic, str) or not topic or not isinstance(idempotency_key, str) or not idempotency_key or not isinstance(payload, Mapping):
            raise ValueError("outbox requires topic, idempotency_key, and object payload")
        outbox_id = uuid.uuid4().hex
        self.conn.execute(
            "INSERT INTO outbox(id,topic,idempotency_key,payload_json,state,created_at,updated_at) VALUES(?,?,?,?,?,?,?)",
            (outbox_id, topic, idempotency_key, _canonical_json(payload), "PENDING", now, now),
        )
        return outbox_id


def _canonical_json(value: Mapping[str, Any]) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
