# Configuration

Cosigner reads process environment variables; it does not load `.env` files automatically.

| Variable | Default | Meaning |
| --- | --- | --- |
| `COSIGNER_HOME` | `%LOCALAPPDATA%\cosigner` on Windows; `~/.local/share/cosigner` elsewhere | Runtime database, inbox, raw mail, ICS, and key location |
| `COSIGNER_SANDBOX_URL` | `http://127.0.0.1:8788` | Displayed local fake-sandbox URL |
| `COSIGNER_LLM_ENDPOINT` | unset | Explicit HTTPS or loopback OpenAI-compatible endpoint used for live extraction |
| `COSIGNER_LLM_MODEL` | unset | Configured extraction model name |
| `COSIGNER_LLM_API_KEY` | unset | Credential for the configured extraction provider; never store it in the repository |
| `COSIGNER_LLM_INPUT_COST_PER_1K` | unset | Provider input price used by the request cost guard |
| `COSIGNER_LLM_OUTPUT_COST_PER_1K` | unset | Provider output price used by the request cost guard |
| `COSIGNER_LLM_TIMEOUT` | `12` | Request timeout in seconds |
| `COSIGNER_LLM_RETRIES` | `1` | Bounded retries (0–3) |
| `COSIGNER_LLM_MAX_INPUT_CHARS` | `40000` | Maximum email characters sent to the extractor |
| `COSIGNER_LLM_MAX_INPUT_TOKENS` | `16000` | Conservative input limit |
| `COSIGNER_LLM_MAX_OUTPUT_TOKENS` | `800` | Output token limit |
| `COSIGNER_LLM_MAX_COST_MICROUNITS` | `2000000` | Maximum estimated request cost |

Use a local folder outside OneDrive for `COSIGNER_HOME`. Example PowerShell setup:

```powershell
$env:COSIGNER_HOME = Join-Path $env:LOCALAPPDATA 'cosigner'
```

Use `.env.example` as a list of supported settings only; copy values into the environment using your shell or service manager.

The authenticated `POST /api/inbox/ingest?filename=invoice.eml` endpoint accepts the raw `.eml` bytes. It requires a configured live extractor as well as the deterministic rules extractor: the validator requires independent agreement and will not promote rules-only or replay output to trusted evidence. Email content is sent to the configured LLM endpoint, so choose a provider and retention policy appropriate for the data. Missing configuration, extraction errors, invalid evidence, and policy failures fail closed to review.
