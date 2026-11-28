# Third-party components

Runtime dependencies are declared in `pyproject.toml` and installed from the configured Python package index:

- Pydantic v2: validation and typed data contracts.
- HTTPX: local HTTP payment sandbox client.
- tzdata: IANA timezone database for Windows environments.
- FastAPI: API routing and OpenAPI generation.
- Uvicorn (without the standard extra): local ASGI server.

Development dependency:

- pytest: automated test runner.

The React frontend separately declares React, Vite, TypeScript, and Tailwind dependencies in `frontend/frontend/package.json`.

The payment sandbox and calendar fallback are project code. There is no real banking/payment integration, hosted service, or configured Radicale server. Package licenses should be rechecked against the lock/install metadata before distribution; no vendored third-party source is included.
