"""Single-owner random token with salted scrypt storage."""

from __future__ import annotations

import hashlib
import hmac
import secrets
import sqlite3
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone

from cosigner.audit import AuditLog
from cosigner.state.database import transaction

SCRYPT_N = 2**14
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_KEY_BYTES = 32


class OwnerTokenError(PermissionError):
    pass


@dataclass(frozen=True)
class AuthenticatedOwner:
    id: str
    display_name: str


@dataclass(frozen=True, repr=False)
class OwnerCredential:
    owner: AuthenticatedOwner
    token: str = field(repr=False)

    def __repr__(self) -> str:
        return f"OwnerCredential(owner={self.owner!r}, token=<redacted>)"


class OwnerAuthenticator:
    def __init__(self, conn: sqlite3.Connection, audit: AuditLog) -> None:
        if audit.conn is not conn:
            raise ValueError("audit log must use the same SQLite connection")
        self.conn = conn
        self.audit = audit

    def create_initial_owner(self, display_name: str = "Owner") -> OwnerCredential:
        token = secrets.token_urlsafe(32)
        encoded_hash = _hash_token(token)
        owner_id = f"owner-{uuid.uuid4().hex}"
        created_at = _utc_now()
        with transaction(self.conn):
            if self.conn.execute("SELECT 1 FROM approvers LIMIT 1").fetchone() is not None:
                raise OwnerTokenError("an owner token has already been initialized")
            self.conn.execute(
                "INSERT INTO approvers(id,display_name,token_scrypt_hash,active,created_at) VALUES(?,?,?,1,?)",
                (owner_id, display_name.strip() or "Owner", encoded_hash, created_at),
            )
            self.audit.append_in_transaction(
                "owner.initialized", "approver", owner_id,
                {"display_name": display_name.strip() or "Owner", "token_storage": "salted_scrypt"},
            )
        return OwnerCredential(AuthenticatedOwner(owner_id, display_name.strip() or "Owner"), token)

    def rotate_owner_token(self) -> OwnerCredential:
        """Replace the sole active owner's token and audit the change atomically."""
        token = secrets.token_urlsafe(32)
        encoded_hash = _hash_token(token)
        with transaction(self.conn):
            owners = self.conn.execute(
                "SELECT id,display_name FROM approvers WHERE active=1"
            ).fetchall()
            if not owners:
                raise OwnerTokenError("no active owner is available to rotate")
            if len(owners) != 1:
                raise OwnerTokenError("multiple active owners found; refusing token rotation")
            owner = owners[0]
            self.conn.execute(
                "UPDATE approvers SET token_scrypt_hash=? WHERE id=? AND active=1",
                (encoded_hash, owner["id"]),
            )
            self.audit.append_in_transaction(
                "owner.token_rotated", "approver", owner["id"],
                {"token_storage": "salted_scrypt"},
            )
        return OwnerCredential(AuthenticatedOwner(owner["id"], owner["display_name"]), token)

    def authenticate(self, token: str) -> AuthenticatedOwner:
        if not token:
            raise OwnerTokenError("owner token is required")
        for row in self.conn.execute("SELECT id,display_name,token_scrypt_hash FROM approvers WHERE active=1"):
            if _verify_token(token, row["token_scrypt_hash"]):
                return AuthenticatedOwner(row["id"], row["display_name"])
        raise OwnerTokenError("invalid owner token")


def _hash_token(token: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(token.encode("utf-8"), salt=salt, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P, dklen=SCRYPT_KEY_BYTES)
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${digest.hex()}"


def _verify_token(token: str, encoded: str) -> bool:
    try:
        algorithm, n, r, p, salt_hex, digest_hex = encoded.split("$")
        if algorithm != "scrypt":
            return False
        salt, expected = bytes.fromhex(salt_hex), bytes.fromhex(digest_hex)
        actual = hashlib.scrypt(
            token.encode("utf-8"), salt=salt, n=int(n), r=int(r), p=int(p), dklen=len(expected)
        )
        return hmac.compare_digest(actual, expected)
    except (ValueError, TypeError):
        return False


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
