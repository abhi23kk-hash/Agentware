# Cosigner

Cosigner is a local-first life-admin backend for processing invoice email, validating bill evidence, matching owner-managed payees, requesting explicit owner approval, and exercising payment flows against a fake-money sandbox.

## Requirements

- Python 3.13
- Windows or Linux
- A local `.eml` inbox and SQLite runtime database

The backend binds to `127.0.0.1` by default. Runtime data belongs outside the repository and OneDrive. On Windows the default is `%LOCALAPPDATA%\cosigner`; set `COSIGNER_HOME` to another local, non-synced path if needed.

## Install

From the `cosigner` directory in PowerShell:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
$env:COSIGNER_HOME = Join-Path $env:LOCALAPPDATA 'cosigner'
```

On Linux, create/activate `.venv` with Python 3.13 and set `COSIGNER_HOME` to a directory outside the checkout.

## First run

Initialize the owner once. Store the displayed token securely; only its salted scrypt hash is persisted.

```powershell
cosigner owner-init
cosigner status
cosigner-api --host 127.0.0.1 --port 8787
```

The API serves interactive documentation at `http://127.0.0.1:8787/docs` and OpenAPI JSON at `/openapi.json`. Protected routes require `Authorization: Bearer <owner-token>`.

The local fake-payment service runs separately on port 8788:

```powershell
cosigner sandbox-serve --host 127.0.0.1 --port 8788
```

Run the frontend from a second terminal:

```powershell
cd frontend
npm.cmd install
npm.cmd run dev -- --port 5173
```

Open `http://127.0.0.1:5173/` and enter the owner token. The dashboard calls the API at `http://127.0.0.1:8787` by default. To use another API URL, add `?api=http://127.0.0.1:8787` or set the `cosigner_api` browser local-storage value.

Payment APIs and commands support fake money only. Approval consumption does not itself execute a payment. See [docs/API.md](docs/API.md) for route contracts and examples.

## Tests and trap harness

```powershell
python -m pytest -q
python scripts/run_trap_harness.py
python scripts/run_trap_harness.py --output "$env:TEMP\cosigner-traps.jsonl"
```

`scripts/verify_fresh_clone.ps1` creates a clean source snapshot and isolated Python 3.13 environment, installs the package, runs the test suite, and probes the API health route. Build the frontend with `npm.cmd run build` from `frontend/`.

## Scope and known unavailable features

- The background agent worker is not configured. API start/restart return `501`; stop persists the kill switch and reports in-flight effects.
- CalDAV/Radicale sync is not configured. Calendar reminders use local ICS files.
- Reconciliation reports persisted unresolved transactions; automatic provider probing is not currently enabled.
- The payment adapter is local and fake-money only.
- The historical Revision 3 rule table and exact report/transaction labels were not supplied; policy-dependent behavior remains conservative.

See [ARCHITECTURE.md](ARCHITECTURE.md), [SECURITY.md](SECURITY.md), and [PROGRESS.md](PROGRESS.md).
