# Local end-to-end demo

The demo uses `fixtures/email/northstar-invoice.eml` and the local fake-money payment service. A live LLM endpoint must be configured because evidence validation requires agreement between independent rules and live-LLM extraction. The workflow refuses to treat rules-only or replay output as independent confirmation.

1. Install Python 3.13 and dependencies as described in `README.md`; set `COSIGNER_HOME` outside the checkout and synced folders.
2. Configure `COSIGNER_LLM_ENDPOINT`, `COSIGNER_LLM_MODEL`, `COSIGNER_LLM_API_KEY`, and both LLM cost variables in the process environment. Never put the credential in the repository. Email contents are sent to this configured endpoint.
3. Run `cosigner owner-init` once and keep the displayed owner token private.
4. Start the local payment sandbox: `cosigner sandbox-serve --host 127.0.0.1 --port 8788`.
5. Start the API in another terminal: `cosigner-api --host 127.0.0.1 --port 8787`.
6. Run `npm.cmd run dev -- --port 5173` from `frontend/`, open `http://127.0.0.1:5173/`, and enter the owner token. Import the demo payee using the authenticated API (the Ledger screen is read-only):

   ```powershell
   $headers = @{ Authorization = "Bearer $env:COSIGNER_OWNER_TOKEN" }
   $payee = @{ name = "Northstar Utilities"; known_domains = @("northstar.example"); account_reference = "44-8831"; expected_min_minor = 100; expected_max_minor = 500000; currency = "INR" } | ConvertTo-Json
   Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:8787/api/payees" -Headers $headers -ContentType "application/json" -Body $payee
   ```
7. In Bills & Inbox, use **Import .eml and process** and select `fixtures/email/northstar-invoice.eml`. Review the live extractor candidates, labelled evidence, trusted-payee policy checks, and approval request. The candidate fields are not treated as trusted until independent evidence validation passes.
8. In Approvals, approve the one-time, expiring request. This only consumes the approval; it does not pay.
9. In Payments, execute the approved request in the local fake-money sandbox. The API reads the sandbox record back and checks that its idempotency key and request match.
10. Show the successful sandbox transaction, `/api/payments/reconciliation`, and `/api/audit/verify`. Run `python scripts/run_trap_harness.py` to show fail-closed hostile-input cases.

The automated end-to-end test injects a deterministic test extractor and exercises the authenticated upload, approval, sandbox execution, read-back, and audit routes. The manual demo uses the configured live provider. No real-money service is contacted. CalDAV and background worker start/restart remain unavailable and are shown as such.
