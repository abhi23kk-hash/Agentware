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
| GET | `/api/approvals` | Yes | Persisted approval status, payload hash, expiry, invalidation |
| POST | `/api/approvals/{id}/approve` | Yes | Atomically consumes approval; does not execute payment |
| POST | `/api/approvals/{id}/reject` | Yes | Invalidates pending approval and moves bill/item to review |
| GET | `/api/payments` | Yes | Persisted sandbox transactions |
| GET | `/api/payments/reconciliation` | Yes | Prepared/unknown persisted records; does not probe provider |
| GET | `/api/reminders` | Yes | Persisted local ICS reminder effects |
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

The response includes `payment_executed: false`. Sandbox payment execution is a separate CLI action and requires a consumed approval.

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

The React app is in `../frontend/frontend`. Set `VITE_API_URL=http://127.0.0.1:8787` in its local `.env`. The app sends the owner token in the Bearer header. It consumes the routes listed above; empty arrays are real empty states. `501` responses mean the related integration has not been implemented.
