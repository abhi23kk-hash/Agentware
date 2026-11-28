"""Persistent kill switch and effect-state snapshot for safe shutdown."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict

from cosigner.audit import AuditLog
from cosigner.contracts.models import ControlState
from .database import transaction


class ControlConflict(RuntimeError):
    pass


class StopReport(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    control_state: ControlState
    control_version: int
    reason: str
    generated_at: str
    effects_pending: int
    effects_prepared: int
    effects_executing: int
    effects_unknown: int
    effects_succeeded: int
    effects_failed: int
    effects_cancelled: int
    can_finalize_halt: bool


class ControlService:
    def __init__(self, conn: sqlite3.Connection, audit: AuditLog):
        if audit.conn is not conn:
            raise ValueError("audit log must use the same SQLite connection")
        self.conn, self.audit = conn, audit

    def assert_running(self) -> None:
        row = self.conn.execute("SELECT state FROM control WHERE id=1").fetchone()
        if row is None or row["state"] != ControlState.RUNNING.value:
            raise ControlConflict("kill switch is active; new effects are stopped")

    def request_halt(self, reason: str) -> StopReport:
        reason = reason.strip()
        if not reason:
            raise ValueError("halt reason is required")
        now = _now()
        with transaction(self.conn):
            row = self.conn.execute("SELECT state,version FROM control WHERE id=1").fetchone()
            if row["state"] == ControlState.RUNNING.value:
                changed = self.conn.execute(
                    "UPDATE control SET state='HALT_REQUESTED',reason=?,updated_at=?,version=version+1 WHERE id=1 AND state='RUNNING' AND version=?",
                    (reason, now, row["version"]),
                ).rowcount
                if changed != 1:
                    raise ControlConflict("kill switch changed concurrently")
                self.audit.append_in_transaction("control.halt_requested", "control", "1", {"reason": reason, "from_version": row["version"]})
            elif row["state"] == ControlState.HALT_REQUESTED.value:
                pass
            else:
                raise ControlConflict("system is already halted")
        return self.report()

    def finalize_halt(self) -> StopReport:
        now = _now()
        with transaction(self.conn):
            row = self.conn.execute("SELECT state,version,reason FROM control WHERE id=1").fetchone()
            if row["state"] == ControlState.HALTED.value:
                return self.report()
            if row["state"] != ControlState.HALT_REQUESTED.value:
                raise ControlConflict("halt must be requested before finalization")
            active = self.conn.execute("SELECT count(*) FROM effects WHERE state='EXECUTING'").fetchone()[0]
            if active:
                raise ControlConflict(f"cannot finalize halt while {active} effect(s) are executing")
            changed = self.conn.execute(
                "UPDATE control SET state='HALTED',updated_at=?,version=version+1 WHERE id=1 AND state='HALT_REQUESTED' AND version=?",
                (now, row["version"]),
            ).rowcount
            if changed != 1:
                raise ControlConflict("kill switch changed concurrently")
            self.audit.append_in_transaction("control.halted", "control", "1", {"reason": row["reason"], "from_version": row["version"]})
        return self.report()

    def resume(self, reason: str) -> StopReport:
        reason = reason.strip()
        if not reason:
            raise ValueError("resume reason is required")
        now = _now()
        with transaction(self.conn):
            row = self.conn.execute("SELECT state,version,reason FROM control WHERE id=1").fetchone()
            if row["state"] != ControlState.HALTED.value:
                raise ControlConflict("only a fully halted system can resume")
            changed = self.conn.execute(
                "UPDATE control SET state='RUNNING',reason=?,updated_at=?,version=version+1 WHERE id=1 AND state='HALTED' AND version=?",
                (reason, now, row["version"]),
            ).rowcount
            if changed != 1:
                raise ControlConflict("kill switch changed concurrently")
            self.audit.append_in_transaction("control.resumed", "control", "1", {"reason": reason, "previous_halt_reason": row["reason"], "from_version": row["version"]})
        return self.report()

    def report(self) -> StopReport:
        control = self.conn.execute("SELECT state,version,reason FROM control WHERE id=1").fetchone()
        counts = {row["state"]: row["count"] for row in self.conn.execute("SELECT state,count(*) AS count FROM effects GROUP BY state")}
        return StopReport(
            control_state=ControlState(control["state"]), control_version=control["version"], reason=control["reason"],
            generated_at=_now(), effects_pending=counts.get("PENDING", 0), effects_prepared=counts.get("PREPARED", 0),
            effects_executing=counts.get("EXECUTING", 0), effects_unknown=counts.get("UNKNOWN", 0),
            effects_succeeded=counts.get("SUCCEEDED", 0), effects_failed=counts.get("FAILED", 0),
            effects_cancelled=counts.get("CANCELLED", 0), can_finalize_halt=counts.get("EXECUTING", 0) == 0,
        )


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
