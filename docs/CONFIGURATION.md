# Configuration

Cosigner reads process environment variables; it does not load `.env` files automatically.

| Variable | Default | Meaning |
| --- | --- | --- |
| `COSIGNER_HOME` | `%LOCALAPPDATA%\cosigner` on Windows; `~/.local/share/cosigner` elsewhere | Runtime database, inbox, raw mail, ICS, and key location |
| `COSIGNER_SANDBOX_URL` | `http://127.0.0.1:8788` | Displayed local fake-sandbox URL |

Use a local folder outside OneDrive for `COSIGNER_HOME`. Example PowerShell setup:

```powershell
$env:COSIGNER_HOME = Join-Path $env:LOCALAPPDATA 'cosigner'
```

Use `.env.example` as a list of supported settings only; copy values into the environment using your shell or service manager.
