# Architecture

## Sources of truth

SQLite is authoritative for items, extracted and validated records, the trusted payee ledger, bills, approvals, effects, control state, and audit events. Raw `.eml` content and ICS fallback artifacts are durable files under `COSIGNER_HOME`. JSONL audit output and trap-harness output are derived records.

## Processing path

1. `ingest` archives an `.eml` byte-for-byte and records a SHA-256 identity.
2. `extract` runs deterministic, replay, or explicitly configured live-LLM extraction.
3. `validate` requires exact evidence and extractor agreement; invalid or uncertain fields go to review.
4. `ledger` and `policy` compare the validated bill with owner-imported payees, domains, accounts, amount ranges, and invoice uniqueness.
5. `gateway` creates local ledger/calendar effects idempotently and verifies them by read-back.
6. `approvals` binds a one-time owner action to a payload hash and trusted-ledger version.
7. `payments` sends fake-money requests to the separate loopback sandbox and persists reconciliation state.
8. `state.control` persists RUNNING/HALT_REQUESTED/HALTED and prevents new payment effects while stopped.
9. `api` exposes database-backed facts to the separate React frontend.

## Transaction boundaries

Each state mutation and its SQLite audit event share one transaction. Payment orchestration commits a prepared record before making any HTTP request, then performs create and lookup calls outside the SQLite transaction. A failed or ambiguous provider response is persisted as UNKNOWN and retried with the same idempotency key.

The API owns no business state outside the existing SQLite services. It returns explicit unavailable responses when a worker or external calendar integration does not exist.

## Local services

| Service | Default bind | Role |
| --- | --- | --- |
| FastAPI | `127.0.0.1:8787` | Authenticated frontend API |
| Fake payment sandbox | `127.0.0.1:8788` | Persistent fake-money provider |
| Radicale | `127.0.0.1:5232` | Not configured; ICS fallback is used |

## Package layout

`src/cosigner/` separates contracts, ingestion, extraction, validation, trusted ledger and policy, state/audit/control, safe gateway effects, authentication/approvals, payment sandbox, API, CLI, and trap harness. Tests use temporary databases and local HTTP services.
