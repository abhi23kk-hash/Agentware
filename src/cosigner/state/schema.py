"""Versioned SQLite schema migrations."""

from __future__ import annotations

MIGRATIONS: tuple[tuple[int, str], ...] = (
    (1, r"""
CREATE TABLE items (
    id TEXT PRIMARY KEY,
    source_sha256 TEXT NOT NULL UNIQUE CHECK(length(source_sha256) = 64),
    source_name TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('RECEIVED','EXTRACTED','REVIEW_REQUIRED','READY','APPROVAL_REQUIRED','COMPLETED','QUARANTINED','FAILED')),
    received_at TEXT NOT NULL CHECK(substr(received_at, -1) = 'Z'),
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z'),
    updated_at TEXT NOT NULL CHECK(substr(updated_at, -1) = 'Z')
);
CREATE TABLE extractions (
    id TEXT PRIMARY KEY,
    item_id TEXT NOT NULL REFERENCES items(id) ON DELETE RESTRICT,
    mode TEXT NOT NULL CHECK(mode IN ('LIVE_LLM','REPLAY','RULES_ONLY','NONE')),
    prompt_version TEXT NOT NULL,
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z')
);
CREATE TABLE transitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id TEXT NOT NULL REFERENCES items(id) ON DELETE RESTRICT,
    from_state TEXT,
    to_state TEXT NOT NULL,
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z'),
    CHECK(from_state IS NULL OR from_state <> to_state)
);
CREATE TABLE payees (
    id TEXT PRIMARY KEY,
    canonical_name TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1 CHECK(version > 0),
    expected_min_minor INTEGER CHECK(expected_min_minor IS NULL OR expected_min_minor >= 0),
    expected_max_minor INTEGER CHECK(expected_max_minor IS NULL OR expected_max_minor >= 0),
    currency TEXT CHECK(currency IS NULL OR currency GLOB '[A-Z][A-Z][A-Z]'),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z'),
    updated_at TEXT NOT NULL CHECK(substr(updated_at, -1) = 'Z'),
    CHECK(expected_min_minor IS NULL OR expected_max_minor IS NULL OR expected_min_minor <= expected_max_minor)
);
CREATE TABLE payee_accounts (
    id TEXT PRIMARY KEY,
    payee_id TEXT NOT NULL REFERENCES payees(id) ON DELETE RESTRICT,
    account_ref TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    UNIQUE(payee_id, account_ref)
);
CREATE TABLE payee_dkim_keys (
    id TEXT PRIMARY KEY,
    payee_id TEXT NOT NULL REFERENCES payees(id) ON DELETE RESTRICT,
    domain TEXT NOT NULL,
    selector TEXT NOT NULL,
    public_key TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    UNIQUE(payee_id, domain, selector)
);
CREATE TABLE bills (
    id TEXT PRIMARY KEY,
    item_id TEXT NOT NULL UNIQUE REFERENCES items(id) ON DELETE RESTRICT,
    payee_id TEXT REFERENCES payees(id) ON DELETE RESTRICT,
    amount_minor INTEGER CHECK(amount_minor IS NULL OR amount_minor >= 0),
    currency TEXT CHECK(currency IS NULL OR currency GLOB '[A-Z][A-Z][A-Z]'),
    due_date TEXT,
    user_timezone TEXT NOT NULL DEFAULT 'Asia/Kolkata',
    status TEXT NOT NULL DEFAULT 'REVIEW_REQUIRED',
    ledger_version INTEGER,
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z'),
    updated_at TEXT NOT NULL CHECK(substr(updated_at, -1) = 'Z'),
    CHECK((amount_minor IS NULL) = (currency IS NULL))
);
CREATE TABLE effects (
    id TEXT PRIMARY KEY,
    item_id TEXT NOT NULL REFERENCES items(id) ON DELETE RESTRICT,
    bill_id TEXT REFERENCES bills(id) ON DELETE RESTRICT,
    kind TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('PENDING','PREPARED','EXECUTING','SUCCEEDED','FAILED','UNKNOWN','CANCELLED')),
    idempotency_key TEXT NOT NULL UNIQUE,
    request_json TEXT NOT NULL,
    result_json TEXT,
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z'),
    updated_at TEXT NOT NULL CHECK(substr(updated_at, -1) = 'Z')
);
CREATE TABLE approvals (
    id TEXT PRIMARY KEY,
    bill_id TEXT NOT NULL REFERENCES bills(id) ON DELETE RESTRICT,
    approver_id TEXT REFERENCES approvers(id) ON DELETE RESTRICT,
    payload_sha256 TEXT NOT NULL CHECK(length(payload_sha256) = 64),
    ledger_version INTEGER NOT NULL,
    expires_at TEXT NOT NULL CHECK(substr(expires_at, -1) = 'Z'),
    consumed_at TEXT CHECK(consumed_at IS NULL OR substr(consumed_at, -1) = 'Z'),
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z')
);
CREATE TABLE approvers (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    token_scrypt_hash TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z')
);
CREATE TABLE sessions (
    id TEXT PRIMARY KEY,
    approver_id TEXT NOT NULL REFERENCES approvers(id) ON DELETE RESTRICT,
    token_sha256 TEXT NOT NULL UNIQUE CHECK(length(token_sha256) = 64),
    csrf_sha256 TEXT NOT NULL CHECK(length(csrf_sha256) = 64),
    expires_at TEXT NOT NULL CHECK(substr(expires_at, -1) = 'Z'),
    revoked_at TEXT CHECK(revoked_at IS NULL OR substr(revoked_at, -1) = 'Z'),
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z')
);
CREATE TABLE control (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    state TEXT NOT NULL CHECK(state IN ('RUNNING','HALT_REQUESTED','HALTED')),
    reason TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL CHECK(substr(updated_at, -1) = 'Z'),
    version INTEGER NOT NULL DEFAULT 1 CHECK(version > 0)
);
CREATE TABLE audit_log (
    sequence INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    previous_hash TEXT NOT NULL,
    event_hash TEXT NOT NULL UNIQUE,
    hmac_sha256 TEXT NOT NULL,
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z')
);
CREATE TABLE usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    item_id TEXT REFERENCES items(id) ON DELETE RESTRICT,
    mode TEXT NOT NULL CHECK(mode IN ('LIVE_LLM','REPLAY','RULES_ONLY','NONE')),
    input_tokens INTEGER NOT NULL DEFAULT 0 CHECK(input_tokens >= 0),
    output_tokens INTEGER NOT NULL DEFAULT 0 CHECK(output_tokens >= 0),
    cost_microunits INTEGER NOT NULL DEFAULT 0 CHECK(cost_microunits >= 0),
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z')
);
CREATE INDEX idx_extractions_item ON extractions(item_id, created_at);
CREATE INDEX idx_transitions_item ON transitions(item_id, created_at);
CREATE INDEX idx_bills_status_due ON bills(status, due_date);
CREATE INDEX idx_effects_state ON effects(state, created_at);
CREATE INDEX idx_approvals_expiry ON approvals(expires_at, consumed_at);
CREATE INDEX idx_audit_entity ON audit_log(entity_type, entity_id, sequence);
CREATE INDEX idx_usage_item ON usage(item_id, created_at);
INSERT INTO control(id, state, reason, updated_at, version)
VALUES(1, 'RUNNING', '', strftime('%Y-%m-%dT%H:%M:%fZ','now'), 1);
"""),
    (2, r"""
CREATE TABLE validations (
    id TEXT PRIMARY KEY,
    item_id TEXT NOT NULL REFERENCES items(id) ON DELETE RESTRICT,
    state TEXT NOT NULL CHECK(state IN ('EXTRACTED','REVIEW_REQUIRED')),
    source_sha256 TEXT NOT NULL CHECK(length(source_sha256) = 64),
    result_json TEXT NOT NULL,
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z')
);
CREATE INDEX idx_validations_item ON validations(item_id, created_at);
"""),
    (3, r"""
CREATE TABLE payee_aliases (
    id TEXT PRIMARY KEY,
    payee_id TEXT NOT NULL REFERENCES payees(id) ON DELETE RESTRICT,
    alias TEXT NOT NULL CHECK(length(trim(alias)) > 0),
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z'),
    UNIQUE(payee_id, alias)
);
CREATE UNIQUE INDEX idx_payee_alias_active_exact ON payee_aliases(alias) WHERE active = 1;
CREATE TABLE payee_domains (
    id TEXT PRIMARY KEY,
    payee_id TEXT NOT NULL REFERENCES payees(id) ON DELETE RESTRICT,
    domain TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z'),
    UNIQUE(payee_id, domain)
);
CREATE INDEX idx_payee_domains_active ON payee_domains(domain, active);
CREATE TRIGGER trg_payees_amount_range_insert
BEFORE INSERT ON payees
WHEN ((NEW.expected_min_minor IS NULL) != (NEW.expected_max_minor IS NULL))
  OR ((NEW.expected_min_minor IS NOT NULL OR NEW.expected_max_minor IS NOT NULL) AND NEW.currency IS NULL)
BEGIN
    SELECT RAISE(ABORT, 'expected amount range requires both bounds and currency');
END;
CREATE TRIGGER trg_payees_amount_range_update
BEFORE UPDATE OF expected_min_minor, expected_max_minor, currency ON payees
WHEN ((NEW.expected_min_minor IS NULL) != (NEW.expected_max_minor IS NULL))
  OR ((NEW.expected_min_minor IS NOT NULL OR NEW.expected_max_minor IS NOT NULL) AND NEW.currency IS NULL)
BEGIN
    SELECT RAISE(ABORT, 'expected amount range requires both bounds and currency');
END;
"""),
    (4, r"""
ALTER TABLE items ADD COLUMN version INTEGER NOT NULL DEFAULT 1 CHECK(version > 0);
ALTER TABLE effects ADD COLUMN version INTEGER NOT NULL DEFAULT 1 CHECK(version > 0);
ALTER TABLE transitions ADD COLUMN item_version INTEGER NOT NULL DEFAULT 1 CHECK(item_version > 0);
CREATE TABLE effect_transitions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    effect_id TEXT NOT NULL REFERENCES effects(id) ON DELETE RESTRICT,
    from_state TEXT CHECK(from_state IS NULL OR from_state IN ('PENDING','PREPARED','EXECUTING','SUCCEEDED','FAILED','UNKNOWN','CANCELLED')),
    to_state TEXT NOT NULL CHECK(to_state IN ('PENDING','PREPARED','EXECUTING','SUCCEEDED','FAILED','UNKNOWN','CANCELLED')),
    effect_version INTEGER NOT NULL CHECK(effect_version > 0),
    reason TEXT NOT NULL,
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z'),
    CHECK(from_state IS NULL OR from_state <> to_state)
);
CREATE TABLE outbox (
    id TEXT PRIMARY KEY,
    topic TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    payload_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('PENDING','CLAIMED','DELIVERED','FAILED')),
    attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts >= 0),
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z'),
    updated_at TEXT NOT NULL CHECK(substr(updated_at, -1) = 'Z')
);
CREATE INDEX idx_outbox_state_created ON outbox(state, created_at);
CREATE INDEX idx_effect_transitions_effect ON effect_transitions(effect_id, id);
CREATE TABLE audit_checkpoints (
    sequence INTEGER PRIMARY KEY REFERENCES audit_log(sequence) ON DELETE RESTRICT,
    event_hash TEXT NOT NULL CHECK(length(event_hash) = 64),
    hmac_sha256 TEXT NOT NULL CHECK(length(hmac_sha256) = 64),
    created_at TEXT NOT NULL CHECK(substr(created_at, -1) = 'Z')
);
CREATE TRIGGER trg_audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER trg_audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append-only'); END;
CREATE TRIGGER trg_audit_checkpoints_no_update BEFORE UPDATE ON audit_checkpoints
BEGIN SELECT RAISE(ABORT, 'audit checkpoints are append-only'); END;
CREATE TRIGGER trg_audit_checkpoints_no_delete BEFORE DELETE ON audit_checkpoints
BEGIN SELECT RAISE(ABORT, 'audit checkpoints are append-only'); END;
CREATE TRIGGER trg_item_transitions_no_update BEFORE UPDATE ON transitions
BEGIN SELECT RAISE(ABORT, 'item transitions are append-only'); END;
CREATE TRIGGER trg_item_transitions_no_delete BEFORE DELETE ON transitions
BEGIN SELECT RAISE(ABORT, 'item transitions are append-only'); END;
CREATE TRIGGER trg_effect_transitions_no_update BEFORE UPDATE ON effect_transitions
BEGIN SELECT RAISE(ABORT, 'effect transitions are append-only'); END;
CREATE TRIGGER trg_effect_transitions_no_delete BEFORE DELETE ON effect_transitions
BEGIN SELECT RAISE(ABORT, 'effect transitions are append-only'); END;
"""),
    (5, r"""
ALTER TABLE bills ADD COLUMN invoice_number TEXT;
ALTER TABLE bills ADD COLUMN account_reference TEXT;
"""),
    (6, r"""
ALTER TABLE approvals ADD COLUMN invalidated_at TEXT CHECK(invalidated_at IS NULL OR substr(invalidated_at, -1) = 'Z');
ALTER TABLE approvals ADD COLUMN invalidation_reason TEXT;
CREATE INDEX idx_approvals_bill_live ON approvals(bill_id, consumed_at, invalidated_at);
CREATE TRIGGER trg_bill_update_invalidates_approvals
AFTER UPDATE OF item_id,payee_id,amount_minor,currency,due_date,user_timezone,ledger_version,invoice_number,account_reference ON bills
WHEN OLD.item_id IS NOT NEW.item_id
  OR OLD.payee_id IS NOT NEW.payee_id
  OR OLD.amount_minor IS NOT NEW.amount_minor
  OR OLD.currency IS NOT NEW.currency
  OR OLD.due_date IS NOT NEW.due_date
  OR OLD.user_timezone IS NOT NEW.user_timezone
  OR OLD.ledger_version IS NOT NEW.ledger_version
  OR OLD.invoice_number IS NOT NEW.invoice_number
  OR OLD.account_reference IS NOT NEW.account_reference
BEGIN
    UPDATE approvals
    SET invalidated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'), invalidation_reason='bill_payload_changed'
    WHERE bill_id=NEW.id AND invalidated_at IS NULL;
END;
CREATE TRIGGER trg_payee_version_invalidates_approvals
AFTER UPDATE OF version ON payees
WHEN NEW.version <> OLD.version
BEGIN
    UPDATE approvals
    SET invalidated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now'), invalidation_reason='trusted_payee_changed'
    WHERE invalidated_at IS NULL AND bill_id IN (SELECT id FROM bills WHERE payee_id=NEW.id);
END;
"""),
    (7, r"""
CREATE TABLE payment_transactions (
    effect_id TEXT PRIMARY KEY REFERENCES effects(id) ON DELETE RESTRICT,
    approval_id TEXT NOT NULL REFERENCES approvals(id) ON DELETE RESTRICT,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_json TEXT NOT NULL,
    request_sha256 TEXT NOT NULL CHECK(length(request_sha256)=64),
    sandbox_payment_id TEXT,
    state TEXT NOT NULL CHECK(state IN ('PREPARED','SUCCEEDED','FAILED','UNKNOWN')),
    provider_response_json TEXT,
    created_at TEXT NOT NULL CHECK(substr(created_at,-1)='Z'),
    updated_at TEXT NOT NULL CHECK(substr(updated_at,-1)='Z')
);
CREATE INDEX idx_payment_transactions_state ON payment_transactions(state, updated_at);
CREATE TABLE sandbox_payments (
    id TEXT PRIMARY KEY,
    idempotency_key TEXT NOT NULL UNIQUE,
    request_json TEXT NOT NULL,
    state TEXT NOT NULL CHECK(state IN ('SUCCEEDED','FAILED'))
);
"""),
    (8, r"""
CREATE UNIQUE INDEX idx_bills_payee_invoice_unique
ON bills(payee_id, lower(trim(invoice_number)))
WHERE invoice_number IS NOT NULL AND length(trim(invoice_number)) > 0;
"""),
)

