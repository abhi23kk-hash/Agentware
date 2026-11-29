"""FastAPI adapter exposing actual Cosigner database state to the frontend."""

import json
import os
import re
import sqlite3
import uuid
from email import message_from_bytes, policy as email_policy
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from cosigner.approvals import ApprovalError, ApprovalService
from cosigner.audit import AuditIntegrityError, AuditLog
from cosigner.auth import OwnerAuthenticator, OwnerTokenError
from cosigner.contracts.models import ControlState, ItemState
from cosigner.gateway import ToolGateway
from cosigner.ledger import AmountRange, PayeeAccount, PayeeDefinition, TrustedPayeeLedger
from cosigner.payments import PaymentExecutionError, PaymentExecutor
from cosigner.state.control import ControlConflict, ControlService
from cosigner.state.database import default_home, default_database_path, open_verified_database, transaction
from cosigner.state.machine import StateConflict, StateStore
from cosigner.workflow import WorkflowError, ingest_and_process, reevaluate_invoice


class PayeeInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: str = Field(min_length=1, max_length=200)
    aliases: list[str] = Field(default_factory=list, max_length=50)
    known_domains: list[str] = Field(default_factory=list, max_length=50)
    account_reference: str = Field(min_length=1, max_length=200)
    account_label: str = Field(default="", max_length=120)
    expected_min_minor: int = Field(ge=0)
    expected_max_minor: int = Field(ge=0)
    currency: str = Field(pattern=r"^[A-Z]{3}$")
    expected_version: int | None = Field(default=None, ge=1)


class RejectInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: str = Field(default="owner_rejected", min_length=1, max_length=500)


class ErrorEnvelope(BaseModel):
    error: dict[str, str]


bearer = HTTPBearer(auto_error=False)


def create_app(
    db_path: str | Path | None = None,
    *,
    audit_key_path: str | Path | None = None,
    cors_origins: tuple[str, ...] = ("http://localhost:5173", "http://127.0.0.1:5173"),
) -> FastAPI:
    configured_db_path = Path(db_path) if db_path is not None else default_database_path()
    @asynccontextmanager
    async def lifespan(app: FastAPI):
        conn, audit = open_verified_database(db_path, audit_key_path=audit_key_path)
        app.state.conn, app.state.audit = conn, audit
        try:
            yield
        finally:
            conn.close()

    application = FastAPI(
        title="Cosigner Local API", version="0.1.0",
        description="Authenticated, local-first API. SQLite is the source of truth; unavailable integrations are reported explicitly.",
        lifespan=lifespan,
    )
    application.add_middleware(
        CORSMiddleware, allow_origins=list(cors_origins), allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @application.exception_handler(HTTPException)
    async def http_error(_request: Request, exc: HTTPException):
        code = {401: "unauthorized", 403: "forbidden", 404: "not_found", 409: "conflict", 422: "validation_error", 501: "unavailable"}.get(exc.status_code, "request_error")
        return Response(
            content=json.dumps({"error": {"code": code, "message": str(exc.detail)}, "detail": str(exc.detail)}),
            status_code=exc.status_code, media_type="application/json",
            headers=exc.headers,
        )

    @application.exception_handler(RequestValidationError)
    async def request_validation_error(_request: Request, exc: RequestValidationError):
        return Response(
            content=json.dumps(jsonable_encoder({"error": {"code": "validation_error", "message": "request validation failed"}, "detail": exc.errors()})),
            status_code=422, media_type="application/json",
        )

    @application.exception_handler(ValidationError)
    async def validation_error(_request: Request, exc: ValidationError):
        return Response(
            content=json.dumps({"error": {"code": "validation_error", "message": "request validation failed"}, "detail": exc.errors(include_url=False)}),
            status_code=422, media_type="application/json",
        )

    async def connection(request: Request) -> sqlite3.Connection:
        return request.app.state.conn

    async def audit_log(request: Request) -> AuditLog:
        return request.app.state.audit

    async def owner(
        credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
        conn: Annotated[sqlite3.Connection, Depends(connection)],
        audit: Annotated[AuditLog, Depends(audit_log)],
    ):
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(401, "owner bearer token is required", headers={"WWW-Authenticate": "Bearer"})
        try:
            return OwnerAuthenticator(conn, audit).authenticate(credentials.credentials)
        except OwnerTokenError as exc:
            raise HTTPException(401, "invalid owner bearer token", headers={"WWW-Authenticate": "Bearer"}) from exc

    Owner = Annotated[Any, Depends(owner)]
    Conn = Annotated[sqlite3.Connection, Depends(connection)]
    Audit = Annotated[AuditLog, Depends(audit_log)]

    def paginated(rows: list[dict[str, Any]], total: int, limit: int, offset: int) -> dict[str, Any]:
        return {"items": rows, "total": total, "limit": limit, "offset": offset}

    def page_window(sql: str, params: tuple[Any, ...], limit: int, offset: int, count_sql: str, count_params: tuple[Any, ...] | None = None):
        conn = application.state.conn
        total = conn.execute(count_sql, count_params if count_params is not None else params).fetchone()[0]
        return conn.execute(sql, (*params, limit, offset)).fetchall(), total

    @application.get("/api/health", tags=["system"])
    async def health(conn: Conn, audit: Audit):
        verification = audit.verify()
        control = conn.execute("SELECT state,version,updated_at FROM control WHERE id=1").fetchone()
        return {
            "status": "healthy" if verification.valid else "unhealthy",
            "agent_state": control["state"], "control_version": control["version"],
            "components": {
                "database": {"status": "ok", "journal_mode": conn.execute("PRAGMA journal_mode").fetchone()[0]},
                "audit": {"status": "ok" if verification.valid else "failed", "event_count": verification.event_count, "errors": list(verification.errors)},
                "payment_sandbox": {"status": "local_only", "configured_url": os.environ.get("COSIGNER_SANDBOX_URL", "http://127.0.0.1:8788")},
                "caldav": {"status": "unavailable", "reason": "Radicale integration is not configured"},
            },
            "updated_at": control["updated_at"],
        }

    @application.get("/api/me", tags=["owner"])
    async def me(current_owner: Owner):
        return {"id": current_owner.id, "name": current_owner.display_name, "role": "owner"}

    @application.get("/api/settings", tags=["system"])
    async def settings(current_owner: Owner, conn: Conn):
        last = conn.execute("SELECT mode,prompt_version,created_at FROM extractions ORDER BY created_at DESC LIMIT 1").fetchone()
        control = conn.execute("SELECT state FROM control WHERE id=1").fetchone()[0]
        return {
            "owner": current_owner.display_name,
            "agent_state": control,
            "extraction_mode": last["mode"] if last else "NONE",
            "last_extraction_at": last["created_at"] if last else None,
            "last_prompt_version": last["prompt_version"] if last else None,
            "default_timezone": "Asia/Kolkata",
            "home": str(default_home()),
            "features": {"live_llm": "configuration-dependent", "caldav": "unavailable", "payment": "local fake-money sandbox only"},
        }

    @application.get("/api/storage", tags=["system"])
    async def storage(current_owner: Owner, conn: Conn):
        counts = {table: conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0] for table in ("items", "bills", "effects", "audit_log", "payees")}
        home = default_home()
        return {"database_path": str(configured_db_path), "database_bytes": configured_db_path.stat().st_size if str(configured_db_path) != ":memory:" and configured_db_path.exists() else 0,
                "runtime_home": str(home), "counts": counts,
                "raw_archives": len(list((home / "raw").glob("*.eml"))) if (home / "raw").exists() else 0,
                "calendar_ics": len(list((home / "calendar" / "ics").glob("*.ics"))) if (home / "calendar" / "ics").exists() else 0}

    @application.get("/api/dashboard", tags=["system"])
    async def dashboard(current_owner: Owner, conn: Conn):
        return {
            "new_bills": conn.execute("SELECT count(*) FROM bills WHERE status IN ('REVIEW_REQUIRED','READY','APPROVAL_REQUIRED')").fetchone()[0],
            "pending_approvals": conn.execute("SELECT count(*) FROM approvals WHERE consumed_at IS NULL AND invalidated_at IS NULL AND expires_at>?", (_utc_now(),)).fetchone()[0],
            "payments": conn.execute("SELECT count(*) FROM payment_transactions").fetchone()[0],
            "unreconciled": conn.execute("SELECT count(*) FROM payment_transactions WHERE state IN ('PREPARED','UNKNOWN')").fetchone()[0],
            "audit_events": conn.execute("SELECT count(*) FROM audit_log").fetchone()[0],
        }

    @application.get("/api/calendar/status", tags=["calendar"])
    async def calendar_status(current_owner: Owner, conn: Conn):
        count = conn.execute("SELECT count(*) FROM effects WHERE kind='calendar_reminder'").fetchone()[0]
        return {"status": "LOCAL_ICS", "backend": "local ICS files", "last_sync": None, "reminders": count,
                "sync_available": False, "reason": "CalDAV sync is not configured; reminders remain available as local ICS files"}

    @application.get("/api/bills", tags=["bills"])
    async def bills(current_owner: Owner, conn: Conn, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0), status: str | None = None):
        where, params = ("WHERE b.status=?", (status,)) if status else ("", ())
        total = conn.execute(f"SELECT count(*) FROM bills b {where}", params).fetchone()[0]
        rows = conn.execute(
            f"SELECT b.*,p.canonical_name AS payee_name FROM bills b LEFT JOIN payees p ON p.id=b.payee_id {where} ORDER BY b.created_at DESC,b.id LIMIT ? OFFSET ?",
            (*params, limit, offset),
        ).fetchall()
        return paginated([_bill_json(row) for row in rows], total, limit, offset)

    @application.get("/api/bills/{bill_id}", tags=["bills"])
    async def bill_detail(bill_id: str, current_owner: Owner, conn: Conn):
        row = conn.execute("SELECT b.*,p.canonical_name AS payee_name FROM bills b LEFT JOIN payees p ON p.id=b.payee_id WHERE b.id=?", (bill_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "bill not found")
        result = _bill_json(row)
        extraction = conn.execute("SELECT result_json,mode,prompt_version,created_at FROM extractions WHERE item_id=? ORDER BY created_at DESC LIMIT 1", (row["item_id"],)).fetchone()
        validation = conn.execute("SELECT result_json,state,created_at FROM validations WHERE item_id=? ORDER BY created_at DESC LIMIT 1", (row["item_id"],)).fetchone()
        result["extraction"] = _json_or_none(extraction["result_json"]) if extraction else None
        result["extraction_mode"] = extraction["mode"] if extraction else None
        result["prompt_version"] = extraction["prompt_version"] if extraction else None
        result["validation"] = _json_or_none(validation["result_json"]) if validation else None
        validation_data = result["validation"]
        result["evidence"] = validation_data.get("evidence", []) if isinstance(validation_data, dict) else []
        approval = conn.execute("SELECT id FROM approvals WHERE bill_id=? ORDER BY created_at DESC LIMIT 1", (bill_id,)).fetchone()
        result["approval_id"] = approval["id"] if approval else None
        result["audit"] = _bill_audit(conn, bill_id)
        result["policy"] = _bill_policy(conn, bill_id)
        raw_path = default_home() / "raw" / f"{row['item_id']}.eml"
        if raw_path.exists():
            result["raw_email"] = raw_path.read_bytes().decode("utf-8", errors="replace")
        return result

    @application.get("/api/emails", tags=["inbox"])
    async def emails(current_owner: Owner, conn: Conn, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        total = conn.execute("SELECT count(*) FROM items").fetchone()[0]
        rows = conn.execute("SELECT i.*,b.id AS bill_id,b.status AS bill_status,b.invoice_number,b.amount_minor,b.currency,p.canonical_name AS payee_name FROM items i LEFT JOIN bills b ON b.item_id=i.id LEFT JOIN payees p ON p.id=b.payee_id ORDER BY i.received_at DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        inbox_items = []
        for r in rows:
            email_path = default_home() / "raw" / f"{r['id']}.eml"
            message = message_from_bytes(email_path.read_bytes(), policy=email_policy.default) if email_path.exists() else None
            inbox_items.append({"id": r["id"], "source_name": r["source_name"], "source_sha256": r["source_sha256"], "state": r["state"], "status": r["state"], "received_at": r["received_at"], "bill_id": r["bill_id"], "bill_status": r["bill_status"], "invoice_number": r["invoice_number"], "amount_minor": r["amount_minor"], "currency": r["currency"], "payee": r["payee_name"], "sender": str(message.get("From")) if message else None, "subject": str(message.get("Subject")) if message else r["source_name"]})
        return paginated(inbox_items, total, limit, offset)

    @application.post("/api/inbox/ingest", tags=["inbox"])
    async def ingest_email(request: Request, filename: str, current_owner: Owner, conn: Conn, audit: Audit):
        if not filename.lower().endswith(".eml") or Path(filename).name != filename:
            raise HTTPException(422, "filename must be a plain .eml filename")
        content = await request.body()
        if not content or len(content) > 10 * 1024 * 1024:
            raise HTTPException(413, "email must be between 1 byte and 10 MiB")
        try:
            return ingest_and_process(conn, audit, filename, content, request.headers.get("Authorization", "").removeprefix("Bearer "))
        except WorkflowError as exc:
            message = str(exc)
            raise HTTPException(503 if "not configured" in message else 409, message) from exc
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc

    @application.post("/api/bills/{bill_id}/reevaluate", tags=["bills"])
    async def reevaluate_bill(bill_id: str, current_owner: Owner,
                              credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
                              conn: Conn, audit: Audit):
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(401, "owner bearer token is required", headers={"WWW-Authenticate": "Bearer"})
        try:
            return reevaluate_invoice(conn, audit, bill_id, credentials.credentials)
        except WorkflowError as exc:
            message = str(exc)
            raise HTTPException(404 if message == "bill not found" else 409, message) from exc

    @application.get("/api/approvals", tags=["approvals"])
    async def approvals(current_owner: Owner, conn: Conn, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        now = _utc_now()
        base = "FROM approvals a JOIN bills b ON b.id=a.bill_id LEFT JOIN payees p ON p.id=b.payee_id"
        total = conn.execute(f"SELECT count(*) {base}").fetchone()[0]
        rows = conn.execute(f"SELECT a.*,b.item_id,b.payee_id,b.amount_minor,b.currency,b.due_date,b.invoice_number,b.status AS bill_status,p.canonical_name AS payee_name {base} ORDER BY a.created_at DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        result = []
        for r in rows:
            status = ("REJECTED" if r["invalidation_reason"] == "owner_rejected" else "INVALIDATED") if r["invalidated_at"] else ("EXPIRED" if r["consumed_at"] is None and r["expires_at"] <= now else ("APPROVAL_REQUIRED" if r["consumed_at"] is None else "APPROVED"))
            validation_row = conn.execute("SELECT result_json FROM validations WHERE item_id=? ORDER BY created_at DESC LIMIT 1", (r["item_id"],)).fetchone()
            account_row = conn.execute("SELECT account_reference FROM bills WHERE id=?", (r["bill_id"],)).fetchone()
            policy = _bill_policy(conn, r["bill_id"])
            summary = _validation_summary(validation_row["result_json"] if validation_row else None)
            summary.extend([{"label": f"Policy passed: {check['name']}" if check.get("passed") else f"Policy requires review: {check.get('reason') or check.get('name')}"} for check in policy.get("checks", []) if isinstance(check, dict)])
            result.append({"id": r["id"], "approval_id": r["id"], "bill_id": r["bill_id"], "payee": r["payee_name"], "amount": _major_amount(r["amount_minor"]), "amount_minor": r["amount_minor"], "currency": r["currency"], "due_date": r["due_date"], "invoice_number": r["invoice_number"], "account_reference": account_row["account_reference"] if account_row else None, "validation": summary, "policy": policy, "status": status, "hash": r["payload_sha256"], "payload_sha256": r["payload_sha256"], "expires_at": r["expires_at"], "consumed_at": r["consumed_at"], "invalidated_at": r["invalidated_at"], "invalidation_reason": r["invalidation_reason"]})
        return paginated(result, total, limit, offset)

    @application.post("/api/approvals/{approval_id}/approve", tags=["approvals"])
    async def approve(approval_id: str, current_owner: Owner, conn: Conn, audit: Audit,
                      credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)], body: dict[str, Any] | None = None):
        if credentials is None or credentials.scheme.lower() != "bearer":
            raise HTTPException(401, "owner bearer token is required", headers={"WWW-Authenticate": "Bearer"})
        row = conn.execute("SELECT payload_sha256 FROM approvals WHERE id=?", (approval_id,)).fetchone()
        if row is None:
            raise HTTPException(404, "approval not found")
        claimed_hash = (body or {}).get("approval_hash")
        if claimed_hash is not None and claimed_hash != row["payload_sha256"]:
            raise HTTPException(409, "approval payload hash changed; reload before approving")
        try:
            grant = ApprovalService(conn, audit).consume(approval_id, credentials.credentials)
        except ApprovalError as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"approval_id": grant.approval_id, "bill_id": grant.bill_id, "status": "APPROVED", "payment_executed": False, "consumed_at": grant.consumed_at}

    @application.post("/api/approvals/{approval_id}/reject", tags=["approvals"])
    async def reject(approval_id: str, current_owner: Owner, conn: Conn, audit: Audit, body: RejectInput | None = None):
        body = body or RejectInput()
        now = _utc_now()
        with transaction(conn):
            approval = conn.execute("SELECT bill_id,consumed_at,invalidated_at FROM approvals WHERE id=?", (approval_id,)).fetchone()
            if approval is None:
                raise HTTPException(404, "approval not found")
            if approval["consumed_at"] or approval["invalidated_at"]:
                raise HTTPException(409, "approval is already consumed or invalidated")
            conn.execute("UPDATE approvals SET invalidated_at=?,invalidation_reason='owner_rejected' WHERE id=?", (now, approval_id))
            conn.execute("UPDATE bills SET status='REVIEW_REQUIRED',updated_at=? WHERE id=? AND status='APPROVAL_REQUIRED'", (now, approval["bill_id"]))
            bill = conn.execute("SELECT item_id FROM bills WHERE id=?", (approval["bill_id"],)).fetchone()
            item = conn.execute("SELECT state,version FROM items WHERE id=?", (bill["item_id"],)).fetchone()
            if item and item["state"] == ItemState.APPROVAL_REQUIRED.value:
                changed = conn.execute("UPDATE items SET state='REVIEW_REQUIRED',version=version+1,updated_at=? WHERE id=? AND state='APPROVAL_REQUIRED' AND version=?",
                    (now, bill["item_id"], item["version"])).rowcount
                if changed != 1:
                    raise HTTPException(409, "bill item state changed concurrently")
                conn.execute("INSERT INTO transitions(item_id,from_state,to_state,reason,created_at,item_version) VALUES(?,?,?,?,?,?)",
                    (bill["item_id"], "APPROVAL_REQUIRED", "REVIEW_REQUIRED", body.reason, now, item["version"] + 1))
                audit.append_in_transaction("item.state_changed", "item", bill["item_id"],
                    {"from_state": "APPROVAL_REQUIRED", "to_state": "REVIEW_REQUIRED", "from_version": item["version"],
                     "to_version": item["version"] + 1, "reason": body.reason, "actor": current_owner.id, "outbox_id": None})
            audit.append_in_transaction("approval.rejected", "approval", approval_id, {"bill_id": approval["bill_id"], "owner_id": current_owner.id, "reason": body.reason})
        return {"approval_id": approval_id, "bill_id": approval["bill_id"], "status": "REVIEW_REQUIRED", "reason": body.reason}

    @application.post("/api/approvals/{approval_id}/execute", tags=["approvals", "payments"])
    async def execute_approved_payment(approval_id: str, current_owner: Owner, conn: Conn, audit: Audit):
        sandbox_url = os.environ.get("COSIGNER_SANDBOX_URL", "http://127.0.0.1:8788")
        try:
            result = PaymentExecutor(conn, audit, sandbox_url).execute(approval_id)
        except (PaymentExecutionError, ApprovalError, StateConflict, ControlConflict, ValueError) as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"approval_id": approval_id, **result, "provider": "LOCAL_FAKE_SANDBOX", "readback_verified": result["state"] == "SUCCEEDED"}

    @application.get("/api/payments", tags=["payments"])
    async def payments(current_owner: Owner, conn: Conn, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        where = "FROM payment_transactions pt JOIN effects e ON e.id=pt.effect_id LEFT JOIN bills b ON b.id=e.bill_id LEFT JOIN payees p ON p.id=b.payee_id"
        total = conn.execute(f"SELECT count(*) {where}").fetchone()[0]
        rows = conn.execute(f"SELECT pt.*,e.state AS effect_state,b.id AS bill_id,b.amount_minor,b.currency,b.invoice_number,p.canonical_name AS payee_name {where} ORDER BY pt.created_at DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        items = [{"id": r["sandbox_payment_id"] or r["effect_id"], "txn_id": r["sandbox_payment_id"] or r["effect_id"], "effect_id": r["effect_id"], "approval_id": r["approval_id"], "bill_id": r["bill_id"], "payee": r["payee_name"], "amount": _major_amount(r["amount_minor"]), "amount_minor": r["amount_minor"], "currency": r["currency"], "invoice_number": r["invoice_number"], "status": r["state"], "payment_id": r["sandbox_payment_id"], "executed_at": r["created_at"], "created_at": r["created_at"], "updated_at": r["updated_at"], "idempotency_key": r["idempotency_key"]} for r in rows]
        return paginated(items, total, limit, offset)

    @application.get("/api/payments/reconciliation", tags=["payments"])
    async def reconciliation(current_owner: Owner, conn: Conn, limit: int = Query(100, ge=1, le=200), offset: int = Query(0, ge=0)):
        total = conn.execute("SELECT count(*) FROM payment_transactions WHERE state IN ('UNKNOWN','PREPARED')").fetchone()[0]
        rows = conn.execute("SELECT effect_id,approval_id,idempotency_key,sandbox_payment_id,state,updated_at FROM payment_transactions WHERE state IN ('UNKNOWN','PREPARED') ORDER BY updated_at LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        verified = conn.execute("SELECT max(updated_at) FROM payment_transactions WHERE state='SUCCEEDED'").fetchone()[0]
        return {**paginated([{**dict(r), "id": r["effect_id"]} for r in rows], total, limit, offset), "source": "sqlite_pending_reconciliation", "sandbox_probe_performed": False, "unreconciled": total, "last_verified": verified}

    @application.post("/api/payments/reconciliation/{approval_id}", tags=["payments"])
    async def reconcile_payment(approval_id: str, current_owner: Owner, conn: Conn, audit: Audit):
        try:
            result = PaymentExecutor(conn, audit, os.environ.get("COSIGNER_SANDBOX_URL", "http://127.0.0.1:8788")).reconcile(approval_id)
        except (PaymentExecutionError, ApprovalError, StateConflict, ControlConflict, ValueError) as exc:
            raise HTTPException(409, str(exc)) from exc
        return {"approval_id": approval_id, **result, "sandbox_probe_performed": True}

    @application.get("/api/reminders", tags=["calendar"])
    async def reminders(current_owner: Owner, conn: Conn, limit: int = Query(100, ge=1, le=200), offset: int = Query(0, ge=0)):
        rows = conn.execute("SELECT id,item_id,request_json,state,created_at FROM effects WHERE kind='calendar_reminder' ORDER BY created_at DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        total = conn.execute("SELECT count(*) FROM effects WHERE kind='calendar_reminder'").fetchone()[0]
        result = []
        for row in rows:
            req = json.loads(row["request_json"])
            result.append({"id": row["id"], "item_id": row["item_id"], "payee": req.get("payee"), "invoice_number": req.get("invoice_number"), "due_date": req.get("due_date"), "status": row["state"], "provider": "ICS_FALLBACK", "created_at": row["created_at"]})
        return paginated(result, total, limit, offset)

    @application.get("/api/calendar/export.ics", tags=["calendar"], response_class=Response)
    async def calendar_export(current_owner: Owner):
        folder = default_home() / "calendar" / "ics"
        files = sorted(folder.glob("*.ics")) if folder.exists() else []
        content = "\r\n".join(path.read_text(encoding="utf-8").strip() for path in files)
        return Response(content=content, media_type="text/calendar; charset=utf-8", headers={"Content-Disposition": "attachment; filename=cosigner-reminders.ics"})

    @application.post("/api/calendar/sync", tags=["calendar"])
    async def calendar_sync(current_owner: Owner):
        raise HTTPException(501, "CalDAV sync is unavailable; reminders are stored as local ICS files")

    @application.get("/api/payees", tags=["payees"])
    async def payees(current_owner: Owner, conn: Conn, audit: Audit, limit: int = Query(100, ge=1, le=200), offset: int = Query(0, ge=0)):
        total = conn.execute("SELECT count(*) FROM payees WHERE active=1").fetchone()[0]
        rows = conn.execute("SELECT id FROM payees WHERE active=1 ORDER BY canonical_name LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        ledger = TrustedPayeeLedger(conn, audit)
        return paginated([_payee_json(ledger.get_payee(row["id"])) for row in rows], total, limit, offset)

    @application.post("/api/payees", tags=["payees"], status_code=201)
    async def create_payee(data: PayeeInput, current_owner: Owner, conn: Conn, audit: Audit):
        payee_id = f"payee-{uuid.uuid4().hex}"
        definition = _payee_definition(payee_id, data)
        try:
            result = TrustedPayeeLedger(conn, audit).import_payee(definition)
        except (ValueError, ValidationError) as exc:
            raise HTTPException(422, str(exc)) from exc
        audit.append("api.payee_created", "payee", payee_id, {"owner_id": current_owner.id, "version": result.version})
        return _payee_json(result)

    @application.put("/api/payees/{payee_id}", tags=["payees"])
    async def update_payee(payee_id: str, data: PayeeInput, current_owner: Owner, conn: Conn, audit: Audit):
        if data.expected_version is None:
            raise HTTPException(422, "expected_version is required for payee updates")
        try:
            result = TrustedPayeeLedger(conn, audit).import_payee(_payee_definition(payee_id, data), expected_version=data.expected_version)
        except Exception as exc:
            if isinstance(exc, HTTPException):
                raise
            raise HTTPException(409, str(exc)) from exc
        audit.append("api.payee_updated", "payee", payee_id, {"owner_id": current_owner.id, "version": result.version})
        return _payee_json(result)

    @application.delete("/api/payees/{payee_id}", tags=["payees"])
    async def deactivate_payee(payee_id: str, current_owner: Owner, conn: Conn, audit: Audit):
        now = _utc_now()
        with transaction(conn):
            row = conn.execute("SELECT version,active FROM payees WHERE id=?", (payee_id,)).fetchone()
            if row is None:
                raise HTTPException(404, "payee not found")
            if row["active"]:
                conn.execute("UPDATE payees SET active=0,version=version+1,updated_at=? WHERE id=? AND version=?", (now, payee_id, row["version"]))
                audit.append_in_transaction("api.payee_deactivated", "payee", payee_id, {"owner_id": current_owner.id, "version": row["version"] + 1})
        return Response(status_code=204)

    @application.get("/api/audit", tags=["audit"])
    async def audit_events(current_owner: Owner, conn: Conn, limit: int = Query(50, ge=1, le=200), offset: int = Query(0, ge=0)):
        total = conn.execute("SELECT count(*) FROM audit_log").fetchone()[0]
        rows = conn.execute("SELECT * FROM audit_log ORDER BY sequence DESC LIMIT ? OFFSET ?", (limit, offset)).fetchall()
        items = [{"id": r["event_id"], "event_id": r["event_id"], "sequence": r["sequence"], "event": r["event_type"], "event_type": r["event_type"], "entity_type": r["entity_type"], "entity_id": r["entity_id"], "timestamp": r["created_at"], "created_at": r["created_at"], "details": json.dumps(json.loads(r["payload_json"]), ensure_ascii=False, sort_keys=True), "hash": r["event_hash"], "status": "recorded"} for r in rows]
        return paginated(items, total, limit, offset)

    @application.get("/api/audit/verify", tags=["audit"])
    async def verify_audit(current_owner: Owner, audit: Audit):
        result = audit.verify()
        return {"valid": result.valid, "event_count": result.event_count, "checked": result.event_count, "head_hash": result.head_hash, "errors": list(result.errors), "status": "VERIFIED" if result.valid else "FAILED"}

    @application.post("/api/agent/stop", tags=["control"])
    async def stop_agent(current_owner: Owner, conn: Conn, audit: Audit):
        service = ControlService(conn, audit)
        try:
            report = service.request_halt(f"owner stop via API ({current_owner.id})")
            if report.can_finalize_halt:
                report = service.finalize_halt()
        except ControlConflict as exc:
            raise HTTPException(409, str(exc)) from exc
        if report.control_state is not ControlState.HALTED:
            raise HTTPException(409, {"message": "halt requested; in-flight work remains", "stop_report": report.model_dump(mode="json")})
        return {"agent_state": report.control_state.value, "stopped": True, "stop_report": report.model_dump(mode="json")}

    @application.post("/api/agent/start", tags=["control"])
    async def start_agent(current_owner: Owner):
        raise HTTPException(501, "background worker orchestration is not configured; no work has been started")

    @application.post("/api/agent/restart", tags=["control"])
    async def restart_agent(current_owner: Owner):
        raise HTTPException(501, "background worker orchestration is not configured; no restart was performed")

    return application


def _bill_json(row: sqlite3.Row) -> dict[str, Any]:
    amount_minor = row["amount_minor"]
    major = _major_amount(amount_minor)
    return {"id": row["id"], "bill_id": row["id"], "item_id": row["item_id"], "payee_id": row["payee_id"], "payee": row["payee_name"],
            "amount": major, "amount_minor": amount_minor, "currency": row["currency"], "due_date": row["due_date"],
            "user_timezone": row["user_timezone"], "status": row["status"], "invoice_number": row["invoice_number"],
            "account_reference": row["account_reference"], "ledger_version": row["ledger_version"], "created_at": row["created_at"], "updated_at": row["updated_at"]}


def _major_amount(amount_minor: int | None) -> str | None:
    return None if amount_minor is None else f"{amount_minor // 100}.{amount_minor % 100:02d}"


def _payee_json(payee) -> dict[str, Any]:
    expected = payee.expected_amount
    first_account = payee.accounts[0] if payee.accounts else None
    return {"id": payee.id, "name": payee.canonical_name, "payee": payee.canonical_name, "canonical_name": payee.canonical_name,
            "version": payee.version, "active": payee.active, "trust_status": "TRUSTED" if payee.active else "INACTIVE",
            "aliases": list(payee.aliases), "known_domains": list(payee.known_domains),
            "accounts": [account.model_dump(mode="json") for account in payee.accounts],
            "account_reference": first_account.reference if first_account else None,
            "account_label": first_account.label if first_account else None,
            "expected_min_minor": expected.minimum_minor if expected else None,
            "expected_max_minor": expected.maximum_minor if expected else None,
            "currency": expected.currency if expected else None,
            "payment_limit_minor": expected.maximum_minor if expected else None,
            "payment_limit": _major_amount(expected.maximum_minor) if expected else None,
            "payment_rule": f"{expected.minimum_minor}–{expected.maximum_minor} {expected.currency}" if expected else None,
            "category": None}


def _payee_definition(payee_id: str, data: PayeeInput) -> PayeeDefinition:
    return PayeeDefinition(
        id=payee_id, canonical_name=data.name, aliases=data.aliases, known_domains=data.known_domains,
        accounts=[PayeeAccount(reference=data.account_reference, label=data.account_label)],
        expected_amount=AmountRange(minimum_minor=data.expected_min_minor, maximum_minor=data.expected_max_minor, currency=data.currency),
    )


def _json_or_none(value: str | None):
    if value is None:
        return None
    try:
        return json.loads(value)
    except json.JSONDecodeError:
        return None


def _validation_summary(value: str | None) -> list[dict[str, str]]:
    result = _json_or_none(value)
    if not isinstance(result, dict):
        return []
    reasons = result.get("reasons") or []
    evidence = result.get("evidence") or []
    summary = [{"label": f"Verified {row.get('field')} from labelled email evidence"} for row in evidence if isinstance(row, dict) and row.get("field")]
    summary.extend({"label": f"Review required: {reason}"} for reason in reasons)
    return summary


def _bill_policy(conn: sqlite3.Connection, bill_id: str) -> dict[str, Any]:
    row = conn.execute(
        "SELECT payload_json FROM audit_log WHERE entity_type='bill' AND entity_id=? AND event_type='bill.workflow_created' ORDER BY sequence DESC LIMIT 1",
        (bill_id,),
    ).fetchone()
    if row is None:
        return {}
    try:
        payload = json.loads(row["payload_json"])
    except json.JSONDecodeError:
        return {}
    return {"policy_version": payload.get("policy_version"), "checks": payload.get("policy_checks", []), "reasons": payload.get("policy_reasons", [])}


def _bill_audit(conn: sqlite3.Connection, bill_id: str) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT event_id,event_type,created_at,payload_json FROM audit_log WHERE entity_id=? ORDER BY sequence", (bill_id,)).fetchall()
    return [{"id": r["event_id"], "event": r["event_type"], "timestamp": r["created_at"], "time": r["created_at"], "details": json.dumps(json.loads(r["payload_json"]), ensure_ascii=False, sort_keys=True)} for r in rows]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
