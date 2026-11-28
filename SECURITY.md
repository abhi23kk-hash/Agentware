# Security

## Implemented controls

- Owner tokens are random, shown once at initialization, and stored only as salted scrypt hashes.
- API business routes require an owner bearer token. State-changing routes are authenticated; CORS permits only local frontend origins and does not enable credential cookies.
- API and sandbox default to loopback. The sandbox rejects non-loopback binds and has no real payment integration.
- Email is treated as untrusted data. Extraction and evidence validation do not execute email content or permit it to modify the trusted ledger.
- Approvals are expiring, one-time, hash-bound, and revalidated against the current bill and ledger before execution.
- Payment requests are idempotent, persisted, read back, and marked UNKNOWN when the outcome cannot be verified.
- SQLite audit entries are append-only, hash-chained, HMAC-signed, verified at startup, and committed with state changes.
- The persistent kill switch gates payment execution and records stop state across restarts.

## Operational handling

- Keep `COSIGNER_HOME` outside the checkout and synced folders.
- Do not commit `.env`, owner tokens, audit keys, runtime databases, or raw invoices.
- Keep the owner token private; it grants access to bills, raw email, payees, approvals, audit data, and state-changing actions.
- The API has no cookie authentication, so browser requests use the Authorization header. Never add wildcard CORS or expose the API outside loopback without a reviewed authentication and transport design.

## Current boundaries

No production payment provider is configured. Agent start/restart, CalDAV sync, automatic payment reconciliation probes, and session/CSRF login are not implemented. Those unavailable operations are returned as such instead of being simulated.
