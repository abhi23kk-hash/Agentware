# Progress

## Implemented

- Stages 1–10: contracts/database, ingestion, extraction, evidence validation, trusted ledger/policy, audit/state, safe effects, approvals, fake-money payment sandbox, persistent kill switch.
- Stage 11: deterministic hostile-input harness and duplicate-invoice policy gate.
- Stage 12: authenticated FastAPI backend and frontend integration.
- Stage 13: API, architecture, security, dependency, demo, and source-verification documentation.
- Continuation: authenticated `.eml`-to-sandbox workflow; dashboard and calendar status APIs; API-level email, approval, payment, reconciliation, and audit verification; frontend schema fixes.

## Verification

- Backend suite: 91 passed; one Starlette/httpx TestClient deprecation warning.
- Hostile-input harness: 9 of 9 scenarios matched expected outcomes.
- Frontend production build: `npm.cmd run build` passed from `frontend/`.
- Vite dev server: HTTP 200 at `http://127.0.0.1:5173/`.
- Authenticated API workflow test used a deterministic test extractor and the local fake-money sandbox; it verified idempotent retry, reconciliation state, and the audit hash chain.
- No real payment service was contacted.

## Boundaries

- The manual email-import demo requires an explicitly configured live LLM endpoint. No live provider or credential was configured for this verification; workflow tests inject a deterministic extractor.
- Background worker start/restart and CalDAV sync are unavailable and are reported by the API. Calendar reminders remain local ICS files.
- Reconciliation displays persisted unresolved records and the most recent successful verification; it does not probe the sandbox automatically.
- The original Revision 3 policy table and exact report/transaction labels were not supplied, so policy-dependent behavior remains conservative.

## Repository state

Existing Git history is preserved. The working tree contains uncommitted project changes; review them before committing. No commit, reset, or push was performed during continuation.
