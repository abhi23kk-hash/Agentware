# Backend API

FastAPI defaults to `http://127.0.0.1:8787`. OpenAPI is served at `/openapi.json` and Swagger UI at `/docs`. JSON list routes return `{ "items": [], "total": 0, "limit": 50, "offset": 0 }`; `limit` is 1–200 and `offset` is nonnegative. Errors use an `error` object and a compatibility `detail` field.

Except for the minimal health endpoint and OpenAPI documents, routes require `Authorization: Bearer <owner-token>`. The token is created once with `cosigner owner-init`; the API stores no copy of it.

## Routes

| Method | Path | Auth | Behavior |
| --- | --- | --- | --- |
| GET | `/api/health` | No | SQLite, audit, kill-switch, and integration health |
| GET | `/api/me` | Yes | Authenticated owner identity |
| GET | `/api/settings` | Yes | Actual last extraction mode, control state, and configured features |
| GET | `/api/storage` | Yes | Runtime path and actual record/artifact counts |
| GET | `/api/bills` | Yes | Paginated bills; optional `status` filter |
| GET | `/api/bills/{bill_id}` | Yes | Bill, latest extraction/validation, evidence, raw email when archived, audit, approval ID |
| GET | `/api/emails` | Yes | Paginated ingested items and parsed headers |
| POST | `/api/inbox/ingest?filename=<name>.eml` | Yes | Accept raw `.eml` bytes; ingest, independently extract, validate, apply payee policy, and create a request only when eligible |
| GET | `/api/dashboard` | Yes | Actual counts for bills needing attention, pending approvals, payments, unresolved reconciliation, and audit events |
| GET | `/api/approvals` | Yes | Persisted approval status, payload hash, expiry, invalidation |
| POST | `/api/approvals/{id}/approve` | Yes | Atomically consumes approval; does not execute payment |
| POST | `/api/approvals/{id}/reject` | Yes | Invalidates pending approval and moves bill/item to review |
| POST | `/api/approvals/{id}/execute` | Yes | Execute a consumed, revalidated approval in the loopback fake-money sandbox and verify by read-back |
| GET | `/api/payments` | Yes | Persisted sandbox transactions |
| GET | `/api/payments/reconciliation` | Yes | Prepared/unknown persisted records; does not probe provider |
| POST | `/api/payments/reconciliation/{approval_id}` | Yes | Read-only sandbox lookup and verification for an existing prepared/unknown payment; never creates a payment |
| GET | `/api/reminders` | Yes | Persisted local ICS reminder effects |
| GET | `/api/calendar/status` | Yes | Actual local ICS state and explicit CalDAV availability |
| GET | `/api/calendar/export.ics` | Yes | Authenticated merged ICS export |
| POST | `/api/calendar/sync` | Yes | `501`: CalDAV is unavailable; local ICS fallback remains |
| GET | `/api/payees` | Yes | Active trusted payees |
| POST | `/api/payees` | Yes | Owner-import a trusted payee |
| PUT | `/api/payees/{id}` | Yes | Compare-and-set payee update; requires `expected_version` |
| DELETE | `/api/payees/{id}` | Yes | Deactivate payee; does not erase bill/audit history |
| GET | `/api/audit` | Yes | Paginated audit events |
| GET | `/api/audit/verify` | Yes | Verify chain and HMACs |
| POST | `/api/agent/stop` | Yes | Persist kill switch; confirms halted only after active work drains |
| POST | `/api/agent/start`, `/api/agent/restart` | Yes | `501`: no worker orchestration is configured |

## Examples

```powershell
$headers = @{ Authorization = "Bearer $env:COSIGNER_OWNER_TOKEN" }
Invoke-RestMethod http://127.0.0.1:8787/api/bills -Headers $headers
Invoke-RestMethod http://127.0.0.1:8787/api/audit/verify -Headers $headers
```

Approve a request without initiating a payment:

```powershell
Invoke-RestMethod -Method Post `
  -Uri "http://127.0.0.1:8787/api/approvals/$approvalId/approve" `
  -Headers $headers -ContentType 'application/json' -Body '{}'
```

The response includes `payment_executed: false`. To execute through the dashboard, open Payments and use the local sandbox action for the consumed approval. The API revalidates the hash-bound approval before each attempt; repeated attempts use the same idempotency key. The CLI `cosigner payment-execute <approval-id>` remains available.

The upload route accepts the raw RFC 5322 message bytes as the request body (not multipart form data), with the original filename in the query string. It uses only explicitly configured `LIVE_LLM` plus deterministic rules for the validator's independent agreement requirement. See [configuration](CONFIGURATION.md). The response includes candidates, evidence validation, policy checks and reasons, and an approval ID only when the policy outcome permits owner approval.

## Payee request body

```json
{
  "name": "Northstar Utilities",
  "aliases": ["Northstar Power"],
  "known_domains": ["northstar.example"],
  "account_reference": "44-8831",
  "account_label": "customer reference",
  "expected_min_minor": 10000,
  "expected_max_minor": 500000,
  "currency": "INR"
}
```

Updates include the current `expected_version` for compare-and-set. Amounts in responses include `amount_minor` as the exact integer authority; the `amount` decimal string is a display convenience.

## Frontend integration

The dashboard is in `frontend/` and runs with Vite on `http://127.0.0.1:5173`. It sends the owner token in the Bearer header and defaults to the API at `http://127.0.0.1:8787`; use `?api=<API URL>` to point it elsewhere. Empty arrays are shown as empty states. `501` responses identify unavailable integrations such as CalDAV and worker orchestration.
