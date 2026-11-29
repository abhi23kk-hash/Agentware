"""Loopback-only fake-money payment sandbox used for development and demos."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from cosigner.state.database import transaction


class _SandboxServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], database: str):
        if address[0] not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError("payment sandbox must bind to loopback only")
        self.database = database
        super().__init__(address, _Handler)


class _Handler(BaseHTTPRequestHandler):
    server: _SandboxServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _db(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.server.database, isolation_level=None, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        return conn

    def _reply(self, status: int, value: dict[str, Any]) -> None:
        body = json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        if self.path != "/payments":
            self._reply(404, {"error": "not_found"})
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= 16_384:
                raise ValueError("invalid body length")
            payload = json.loads(self.rfile.read(length))
            key = self.headers.get("Idempotency-Key", "")
            if not key or not isinstance(payload, dict) or payload.get("currency") is None:
                raise ValueError("invalid payment request")
            conn = self._db()
            try:
                row = conn.execute("SELECT * FROM sandbox_payments WHERE idempotency_key=?", (key,)).fetchone()
                request_json = json.dumps(payload, sort_keys=True, separators=(",", ":"))
                if row:
                    if row["request_json"] != request_json:
                        self._reply(409, {"error": "idempotency_conflict"})
                        return
                    self._reply(200, dict(row))
                    return
                payment_id = "fake-" + uuid.uuid4().hex
                with transaction(conn):
                    conn.execute(
                        "INSERT INTO sandbox_payments(id,idempotency_key,request_json,state) VALUES(?,?,?,'SUCCEEDED')",
                        (payment_id, key, request_json),
                    )
                self._reply(201, {"id": payment_id, "idempotency_key": key, "request_json": request_json, "state": "SUCCEEDED"})
            finally:
                conn.close()
        except (ValueError, json.JSONDecodeError, sqlite3.Error):
            self._reply(400, {"error": "invalid_request"})

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path.startswith("/payments/by-idempotency-key/"):
            key = parsed.path.removeprefix("/payments/by-idempotency-key/")
            conn = self._db()
            try:
                row = conn.execute("SELECT * FROM sandbox_payments WHERE idempotency_key=?", (key,)).fetchone()
                self._reply(200 if row else 404, dict(row) if row else {"error": "not_found"})
            finally:
                conn.close()
            return
        payment_id = parsed.path.removeprefix("/payments/")
        if not payment_id or "/" in payment_id:
            self._reply(404, {"error": "not_found"})
            return
        conn = self._db()
        try:
            row = conn.execute("SELECT * FROM sandbox_payments WHERE id=?", (payment_id,)).fetchone()
            self._reply(200, dict(row) if row else {"error": "not_found"})
        finally:
            conn.close()


class PaymentSandbox:
    """Own a local fake-payment HTTP endpoint; it can never contact a bank."""

    def __init__(self, database: str | Path, host: str = "127.0.0.1", port: int = 8788):
        self.server = _SandboxServer((host, port), str(database))
        self.thread = threading.Thread(target=self.server.serve_forever, name="cosigner-fake-payment-sandbox", daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self.server.server_address[:2]
        return f"http://{host}:{port}"

    def start(self) -> "PaymentSandbox":
        self.thread.start()
        return self

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def __enter__(self) -> "PaymentSandbox":
        return self.start()

    def __exit__(self, *_: object) -> None:
        self.close()
