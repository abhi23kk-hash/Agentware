# Local demo

This demonstration uses only local fixture data and fake money.

1. Install Python 3.13 and the project dependencies as described in `README.md`.
2. Set `COSIGNER_HOME` to a local non-synced directory.
3. Run `cosigner owner-init` once and keep its displayed token private.
4. Start the payment sandbox: `cosigner sandbox-serve --host 127.0.0.1 --port 8788`.
5. Start the API in another terminal: `cosigner-api --host 127.0.0.1 --port 8787`.
6. Open the frontend at Vite’s local URL, set `VITE_API_URL` to port 8787, and enter the owner token.
7. Show `/api/health`, `/api/audit/verify`, the bill/inbox list, payee records, approvals, and stop/resume status.
8. Show the hostile-input matrix with `python scripts/run_trap_harness.py`.

The repository does not yet contain an end-to-end demo `.eml` with a fully configured extraction, ledger, approval, and payment record. Do not imply those records were created by the demo steps above. API and tool-level tests use isolated synthetic fixtures. No real-money service is contacted.

The approved payment sequence is: create an approval request through the service/CLI, consume it with the owner token, then call `cosigner payment-execute <approval-id>` while the loopback fake sandbox is running. Inspect `/api/payments` and `/api/audit/verify` afterward.
