# Cosigner — Life Admin Agent

> **An owner-controlled AI agent for invoice administration: extract, verify, approve, and audit — without blindly trusting an email or silently moving money.**

Cosigner is a local-first AI-powered life administration application that transforms invoice emails into structured, verifiable workflows. It combines AI-assisted information extraction, deterministic evidence validation, a trusted-payee ledger, policy enforcement, explicit owner approval, a local fake-money payment sandbox, and a tamper-evident audit trail.

**Our core principle:** AI can help understand an invoice, but it cannot independently decide that a payment is safe. Cosigner separates extraction, verification, authorization, and payment execution. Uncertain or inconsistent cases are sent for review.

> **Project status:** Functional local prototype developed for the Agentware hackathon. Payment execution is restricted to a local fake-money sandbox. No production payment provider is configured.

---

## 1. The Problem

Managing invoices through email involves several repetitive and sensitive tasks:

- Identifying the actual payee.
- Extracting invoice numbers, amounts, and due dates.
- Verifying sender identity and account references.
- Checking whether the payee is trusted.
- Detecting duplicate invoices.
- Tracking approval and payment status.
- Maintaining a reliable history of financial actions.

Manual processes are time-consuming and vulnerable to mistakes. Blind AI automation introduces additional risks when extracted information is treated as verified financial authority.

## 2. Our Solution

**Cosigner — Life Admin Agent** provides an intelligent but controlled workflow for invoice administration.

It processes invoice emails, extracts relevant information using AI, verifies extracted claims against the original source, checks owner-managed trust policies, and requests explicit approval before allowing a sandbox payment.

Cosigner is designed around three principles:

1. **Intelligence:** AI-assisted invoice understanding and information extraction.
2. **Trust:** Evidence validation and deterministic policy enforcement.
3. **Control:** Explicit owner authorization and transparent audit records.

## 3. Key Features

| Feature | Description |
|---|---|
| Email ingestion | Accepts RFC 5322 `.eml` messages and archives original content |
| AI extraction | Uses a configured live LLM alongside deterministic extraction rules |
| Evidence validation | Verifies extracted fields against source text and independent extractor agreement |
| Trusted-payee ledger | Maintains owner-managed payee names, aliases, sender domains, accounts, and amount rules |
| Policy engine | Checks payee trust, account references, currency, amount limits, sender domain, and invoice uniqueness |
| Approval workflow | Creates expiring, one-time approvals bound to a payload hash and ledger version |
| Payment sandbox | Supports fake-money payment execution through a separate local service |
| Reconciliation | Preserves uncertain payment outcomes as `UNKNOWN` rather than assuming success |
| Audit log | Maintains append-only, hash-chained and HMAC-signed event records |
| Kill switch | Persists a stop control that prevents new payment effects |
| Calendar fallback | Generates local ICS reminder artifacts |

## 4. How Cosigner Works

1. **Invoice ingestion:** An authenticated request supplies an `.eml` invoice. The original message is archived and its SHA-256 identity is recorded.
2. **Information extraction:** Deterministic rules and the configured live LLM independently extract invoice fields.
3. **Evidence validation:** Extracted information must be supported by source evidence and meet independent-agreement requirements.
4. **Trusted-payee verification:** The extracted payee is matched against the owner-managed ledger.
5. **Policy evaluation:** Sender domain, account reference, currency, amount range, and invoice uniqueness are checked.
6. **Owner approval:** Eligible invoices receive a separate approval request. The owner explicitly authorizes or rejects it.
7. **Sandbox execution:** A consumed, valid approval can be executed through the local fake-money payment service.
8. **Reconciliation and auditing:** Payment outcomes are persisted, verified through read-back, and recorded in the audit history.

### Workflow Diagram

```mermaid
flowchart TD
    A[Invoice Email] --> B[Archive Original Email]
    B --> C[AI and Rules Extraction]
    C --> D{Evidence Valid?}
    D -- No --> R[Manual Review]
    D -- Yes --> E[Trusted Payee Verification]
    E --> F[Policy Checks]
    F --> G{All Checks Passed?}
    G -- No --> R
    G -- Yes --> H[Create Owner Approval]
    H --> I{Owner Approves?}
    I -- No --> R
    I -- Yes --> J[Revalidate Approval]
    J --> K[Local Fake-Money Sandbox]
    K --> L[Read-Back Verification]
    L --> M[Audit Log]
```

## 5. System Architecture

Cosigner uses SQLite as its authoritative workflow database. Original emails, local calendar artifacts, and key material are stored in the runtime directory outside the source repository.

```mermaid
flowchart TB
    UI[Frontend Dashboard] --> API[FastAPI Backend]
    API --> ING[Email Ingestion]
    ING --> EXT[AI and Rules Extraction]
    EXT --> VAL[Evidence Validator]
    VAL --> POL[Trusted Ledger and Policy Engine]
    POL --> APR[Approval Service]
    APR --> PAY[Payment Executor]
    PAY --> SAN[Fake-Money Sandbox]

    API --> DB[(SQLite Database)]
    ING --> DB
    EXT --> DB
    VAL --> DB
    POL --> DB
    APR --> DB
    PAY --> DB
    DB --> AUD[Hash-Chained Audit Log]
    API --> ICS[Local ICS Calendar]
```

### Main Components

- **Frontend:** Vite-powered dashboard for bills, inbox, approvals, payments, calendar, ledger, audit, and settings.
- **FastAPI backend:** Authenticated API and OpenAPI documentation.
- **Ingestion and extraction:** Email archiving and independent field extraction.
- **Evidence validator:** Source-level verification of extracted invoice information.
- **Trusted-payee ledger:** Owner-managed trust information and policy rules.
- **Approval service:** One-time, expiring, hash-bound owner approvals.
- **Payment executor:** Safe payment orchestration and reconciliation.
- **SQLite and audit:** Persistent state, transitions, and integrity-protected event history.

See [ARCHITECTURE.md](ARCHITECTURE.md) for further details.

## 6. Safety and Security

Cosigner treats incoming emails as untrusted input. An AI-generated extraction is not considered proof of payment authority.

Implemented safeguards include:

- Exact source evidence for extracted information.
- Owner-managed trusted payees.
- Sender-domain and account-reference verification.
- Configured currency and amount-range checks.
- Duplicate invoice detection.
- Explicit owner approval before execution.
- Approval expiry and payload-hash binding.
- Idempotency keys for payment attempts.
- `UNKNOWN` state for unverified payment outcomes.
- Append-only, hash-chained and HMAC-signed audit events.
- Persistent kill switch.
- Loopback-only API and fake-money sandbox defaults.

See [SECURITY.md](SECURITY.md).

## 7. Technology Stack

| Layer | Technology |
|---|---|
| Programming language | Python 3.13 |
| Backend | FastAPI, Uvicorn |
| Data validation | Pydantic |
| Database | SQLite |
| HTTP client | HTTPX |
| AI | Configurable OpenAI-compatible LLM endpoint |
| Extraction | LLM-assisted extraction and deterministic rules |
| Frontend | Vite and React-based dashboard |
| Calendar | Local ICS artifacts |
| Testing | Pytest and hostile-input trap harness |
| Integrity | SHA-256, salted scrypt hashing, HMAC |

## 8. Repository Structure

```text
Agentware/
├── docs/
│   ├── API.md
│   └── CONFIGURATION.md
├── fixtures/
│   └── Synthetic email fixtures
├── frontend/
│   └── Vite dashboard
├── scripts/
│   └── Verification and trap harness
├── src/
│   └── cosigner/
│       ├── api/
│       ├── approvals/
│       ├── audit/
│       ├── auth/
│       ├── extract/
│       ├── gateway/
│       ├── ingest/
│       ├── ledger/
│       ├── payments/
│       ├── policy/
│       ├── state/
│       └── validate/
├── tests/
├── .env.example
├── ARCHITECTURE.md
├── PROGRESS.md
├── README.md
├── SECURITY.md
└── THIRD_PARTY.md
```

## 9. Getting Started

### Prerequisites

- Python 3.13
- Node.js and npm
- Windows PowerShell or Linux

### Clone the Repository

```bash
git clone https://github.com/abhi23kk-hash/Agentware.git
cd Agentware
```

### Install Backend

**Windows PowerShell:**

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev]"
$env:COSIGNER_HOME = Join-Path $env:LOCALAPPDATA 'cosigner'
```

**Linux:**

```bash
python3.13 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev]"
export COSIGNER_HOME="$HOME/.local/share/cosigner"
```

Keep `COSIGNER_HOME` outside the repository and synced folders.

### Initialize the Owner

Run once for a fresh runtime:

```bash
cosigner owner-init
cosigner status
```

Store the displayed owner token securely. Only its salted scrypt hash is persisted. Never commit or expose the token.

### Configure AI Extraction

Email ingestion requires an explicitly configured live LLM endpoint and deterministic rules extraction.

Configure these environment variables:

```text
COSIGNER_LLM_ENDPOINT
COSIGNER_LLM_MODEL
COSIGNER_LLM_API_KEY
```

Optional timeout, retry, input/output limits, and cost-guard settings are documented in [docs/CONFIGURATION.md](docs/CONFIGURATION.md).

Cosigner does not automatically load `.env` files. Supply configuration through your shell or service manager. Email content is sent to the configured LLM endpoint, so choose an appropriate provider and retention policy.

### Start the Backend

```bash
cosigner-api --host 127.0.0.1 --port 8787
```

API health:

http://127.0.0.1:8787/api/health

Swagger documentation:

http://127.0.0.1:8787/docs

### Start the Fake-Money Sandbox

In another terminal:

```bash
cosigner sandbox-serve --host 127.0.0.1 --port 8788
```

This service handles fake money only. It is not a real payment gateway.

### Start the Frontend

In another terminal:

```bash
cd frontend
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```

Open:

http://127.0.0.1:5173

Authenticate using the owner token.

See [docs/API.md](docs/API.md) for API routes and examples.

## 10. Testing

Run backend tests:

```bash
python -m pytest -q
```

Run the hostile-input harness:

```bash
python scripts/run_trap_harness.py
```

Build the frontend:

```bash
cd frontend
npm install
npm run build
```

A Windows clean-clone verification script is available at:

`scripts/verify_fresh_clone.ps1`

Test results depend on the checkout and runtime environment. These tests do not imply that a production payment provider has been tested.

## 11. Demo Walkthrough

For a local demonstration:

1. Start the API, fake-money sandbox, and frontend.
2. Use a dedicated demo owner and clean demo runtime.
3. Add a synthetic trusted payee.
4. Import a synthetic `.eml` invoice.
5. Open **Bills & Inbox** and inspect the extracted details.
6. Open the **Evidence** view to show source-backed fields.
7. Open **Ledger** to demonstrate trusted-payee rules.
8. Review the policy outcome and owner approval.
9. Show that approval and payment execution are separate actions.
10. Finish with the **Audit Log** and verify its integrity.

Use synthetic data only. Never show real credentials or private financial information. Do not describe an `UNKNOWN` transaction as paid.

## 12. Current Limitations

Cosigner is a prototype, not a production financial service.

- No production payment provider is configured; execution is limited to the local fake-money sandbox.
- Background worker start/restart orchestration is unavailable.
- External CalDAV synchronization is unavailable; local ICS reminders are used.
- Automatic reconciliation probing is not enabled.
- Live LLM configuration is required for the email-ingestion workflow.
- Policy-dependent behavior remains conservative where the external Revision 3 policy table and exact report/transaction labels were not supplied.

These limitations are intentionally documented rather than hidden or simulated.

## 13. Documentation

- [Architecture](ARCHITECTURE.md)
- [Security](SECURITY.md)
- [API Reference](docs/API.md)
- [Configuration](docs/CONFIGURATION.md)
- [Progress](PROGRESS.md)
- [Third-party Notices](THIRD_PARTY.md)

## 14. Contributing

Suggestions and improvements are welcome.

- Explain the problem and expected behavior.
- Add or update tests for behavior changes.
- Run backend tests and the frontend production build.
- Never include secrets, runtime databases, private invoices, or owner tokens in commits.

## 15. License

No license file is currently included. Unless a license is added, this repository should not be assumed to grant broad permission to reuse, modify, or redistribute its code.

---

**Cosigner — Life Admin Agent**

*Intelligent automation. Verifiable evidence. Human control.*
