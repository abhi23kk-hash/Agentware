"""SQLite-backed owner-imported trusted payee ledger."""

from __future__ import annotations

import sqlite3
import uuid
import hashlib
from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, ConfigDict

from cosigner.audit import AuditLog
from cosigner.state.database import transaction

from .models import AmountRange, PayeeDefinition, TrustedPayee


class LedgerConflict(RuntimeError):
    """The imported ledger change conflicts with current trusted data."""


class LedgerPayeeNotFound(LookupError):
    pass


class LedgerMatch(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    status: Literal["MATCHED", "NOT_FOUND", "AMBIGUOUS"]
    payee_id: str | None = None
    version: int | None = None


class TrustedPayeeLedger:
    """Owner-invoked import and lookup operations; email input cannot mutate this store."""

    def __init__(self, conn: sqlite3.Connection, audit: AuditLog | None = None) -> None:
        self.conn = conn
        self.audit = audit or AuditLog(conn)
        if self.audit.conn is not conn:
            raise ValueError("audit log must use the same SQLite connection")

    def import_payee(self, definition: PayeeDefinition, *, expected_version: int | None = None) -> TrustedPayee:
        """Import or replace a trusted payee using compare-and-set versioning."""
        now = _utc_now()
        current = self.conn.execute("SELECT version FROM payees WHERE id=?", (definition.id,)).fetchone()
        if current is None and expected_version is not None:
            raise LedgerConflict("payee does not exist at the expected version")
        if current is not None and (expected_version is None or current["version"] != expected_version):
            raise LedgerConflict("ledger version changed; reload and retry the owner import")
        next_version = 1 if current is None else current["version"] + 1
        amount = definition.expected_amount
        minimum = amount.minimum_minor if amount else None
        maximum = amount.maximum_minor if amount else None
        currency = amount.currency if amount else None
        try:
            with transaction(self.conn):
                if current is None:
                    self.conn.execute(
                        "INSERT INTO payees(id,canonical_name,version,expected_min_minor,expected_max_minor,currency,active,created_at,updated_at) "
                        "VALUES(?,?,?,?,?,?,1,?,?)",
                        (definition.id, definition.canonical_name, next_version, minimum, maximum, currency, now, now),
                    )
                else:
                    changed = self.conn.execute(
                        "UPDATE payees SET canonical_name=?,version=?,expected_min_minor=?,expected_max_minor=?,currency=?,active=1,updated_at=? "
                        "WHERE id=? AND version=?",
                        (definition.canonical_name, next_version, minimum, maximum, currency, now, definition.id, expected_version),
                    ).rowcount
                    if changed != 1:
                        raise LedgerConflict("ledger version changed during owner import")

                self.conn.execute("UPDATE payee_aliases SET active=0 WHERE payee_id=?", (definition.id,))
                self.conn.execute("UPDATE payee_domains SET active=0 WHERE payee_id=?", (definition.id,))
                self.conn.execute("UPDATE payee_accounts SET active=0 WHERE payee_id=?", (definition.id,))
                for alias in definition.aliases:
                    self.conn.execute(
                        "INSERT INTO payee_aliases(id,payee_id,alias,active,created_at) VALUES(?,?,?,1,?) "
                        "ON CONFLICT(payee_id,alias) DO UPDATE SET active=1,created_at=excluded.created_at",
                        (uuid.uuid4().hex, definition.id, alias, now),
                    )
                for domain in definition.known_domains:
                    self.conn.execute(
                        "INSERT INTO payee_domains(id,payee_id,domain,active,created_at) VALUES(?,?,?,1,?) "
                        "ON CONFLICT(payee_id,domain) DO UPDATE SET active=1,created_at=excluded.created_at",
                        (uuid.uuid4().hex, definition.id, domain, now),
                    )
                for account in definition.accounts:
                    self.conn.execute(
                        "INSERT INTO payee_accounts(id,payee_id,account_ref,label,active) VALUES(?,?,?,?,1) "
                        "ON CONFLICT(payee_id,account_ref) DO UPDATE SET label=excluded.label,active=1",
                        (uuid.uuid4().hex, definition.id, account.reference, account.label),
                    )
                self.audit.append_in_transaction(
                    "payee.imported", "payee", definition.id,
                    {
                        "previous_version": None if current is None else current["version"],
                        "version": next_version,
                        "canonical_name": definition.canonical_name,
                        "aliases": definition.aliases,
                        "known_domains": definition.known_domains,
                        "expected_amount": amount.model_dump(mode="json") if amount else None,
                        "accounts": [
                            {"reference_sha256": hashlib.sha256(account.reference.encode("utf-8")).hexdigest(), "label": account.label}
                            for account in definition.accounts
                        ],
                    },
                )
        except sqlite3.IntegrityError as exc:
            raise LedgerConflict("trusted payee conflicts with an existing ledger constraint") from exc
        return self.get_payee(definition.id)

    def deactivate_payee(self, payee_id: str, *, expected_version: int) -> TrustedPayee:
        now = _utc_now()
        try:
            with transaction(self.conn):
                changed = self.conn.execute(
                    "UPDATE payees SET active=0,version=version+1,updated_at=? WHERE id=? AND version=? AND active=1",
                    (now, payee_id, expected_version),
                ).rowcount
                if changed != 1:
                    raise LedgerConflict("payee missing, inactive, or at a different ledger version")
                self.conn.execute("UPDATE payee_aliases SET active=0 WHERE payee_id=?", (payee_id,))
                self.conn.execute("UPDATE payee_domains SET active=0 WHERE payee_id=?", (payee_id,))
                self.conn.execute("UPDATE payee_accounts SET active=0 WHERE payee_id=?", (payee_id,))
                self.audit.append_in_transaction(
                    "payee.deactivated", "payee", payee_id,
                    {"previous_version": expected_version, "version": expected_version + 1},
                )
        except sqlite3.IntegrityError as exc:
            raise LedgerConflict("could not deactivate trusted payee") from exc
        return self.get_payee(payee_id)

    def get_payee(self, payee_id: str) -> TrustedPayee:
        row = self.conn.execute("SELECT * FROM payees WHERE id=?", (payee_id,)).fetchone()
        if row is None:
            raise LedgerPayeeNotFound(payee_id)
        aliases = tuple(r[0] for r in self.conn.execute(
            "SELECT alias FROM payee_aliases WHERE payee_id=? AND active=1 ORDER BY alias", (payee_id,)
        ))
        domains = tuple(r[0] for r in self.conn.execute(
            "SELECT domain FROM payee_domains WHERE payee_id=? AND active=1 ORDER BY domain", (payee_id,)
        ))
        accounts = tuple({"reference": r[0], "label": r[1]} for r in self.conn.execute(
            "SELECT account_ref,label FROM payee_accounts WHERE payee_id=? AND active=1 ORDER BY account_ref", (payee_id,)
        ))
        expected = None
        if row["expected_min_minor"] is not None:
            expected = AmountRange(
                minimum_minor=row["expected_min_minor"],
                maximum_minor=row["expected_max_minor"],
                currency=row["currency"],
            )
        return TrustedPayee(
            id=row["id"], canonical_name=row["canonical_name"], version=row["version"],
            aliases=aliases, known_domains=domains, accounts=accounts,
            expected_amount=expected, active=bool(row["active"]),
        )

    def list_payees(self, *, include_inactive: bool = False) -> tuple[TrustedPayee, ...]:
        clause = "" if include_inactive else "WHERE active=1"
        rows = self.conn.execute(f"SELECT id FROM payees {clause} ORDER BY canonical_name,id").fetchall()
        return tuple(self.get_payee(row[0]) for row in rows)

    def match_name(self, exact_name: str) -> LedgerMatch:
        """Match exact canonical/alias text; no Unicode normalization is performed."""
        rows = self.conn.execute(
            "SELECT DISTINCT p.id,p.version FROM payees p "
            "LEFT JOIN payee_aliases a ON a.payee_id=p.id AND a.active=1 "
            "WHERE p.active=1 AND (p.canonical_name=? OR a.alias=?) ORDER BY p.id",
            (exact_name, exact_name),
        ).fetchall()
        if not rows:
            return LedgerMatch(status="NOT_FOUND")
        if len(rows) > 1:
            return LedgerMatch(status="AMBIGUOUS")
        return LedgerMatch(status="MATCHED", payee_id=rows[0]["id"], version=rows[0]["version"])

    def has_known_domain(self, payee_id: str, domain: str) -> bool:
        """DNS names are case-insensitive; email local-part is outside this lookup."""
        row = self.conn.execute(
            "SELECT 1 FROM payee_domains d JOIN payees p ON p.id=d.payee_id "
            "WHERE d.payee_id=? AND d.domain=? AND d.active=1 AND p.active=1",
            (payee_id, domain.lower()),
        ).fetchone()
        return row is not None

    def has_account_reference(self, payee_id: str, exact_reference: str) -> bool:
        row = self.conn.execute(
            "SELECT 1 FROM payee_accounts a JOIN payees p ON p.id=a.payee_id "
            "WHERE a.payee_id=? AND a.account_ref=? AND a.active=1 AND p.active=1",
            (payee_id, exact_reference),
        ).fetchone()
        return row is not None


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
