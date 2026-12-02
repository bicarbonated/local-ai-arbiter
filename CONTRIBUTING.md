# Contributing

Contributions may be submitted for consideration, but acceptance and response are discretionary. A pull request does not create a maintenance, review, or support obligation.

Keep changes narrowly scoped. Add tests for behavior changes. Preserve durable request identity, FIFO order, the single lifecycle slot, fail-closed release, loopback-only binding, credential separation, and bounded diagnostics. Do not add telemetry, cloud calls, model downloads, plaintext secrets, implicit retries, or machine-specific paths.

Run the complete local gate before submitting:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --disable-pip-version-check -e ".[dev]"
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m build
.\.venv\Scripts\python.exe -m twine check dist\*
```

For changes that affect packaging, also install the built wheel into a fresh virtual environment and run `local-ai-arbiter --help`. Do not commit build output, virtual environments, caches, credentials, model weights, local runtime state, or private evidence.

By contributing, you agree that your contribution is licensed under Apache License 2.0.
