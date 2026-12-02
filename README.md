# LocalAIArbiter

LocalAIArbiter is a Windows-first coordinator for local AI workloads that share scarce resources. It gives registered applications one durable FIFO queue, one lifecycle authority, and one contained worker tree at a time. A client submits a logical request once, keeps its request ID and ticket, and observes the same work across timeouts and reconnects.

The project exists to prevent a familiar local-AI failure mode: several agents independently decide that the GPU or a large RAM allocation is free, start heavyweight processes at the same time, and leave the machine in an ambiguous state. LocalAIArbiter serializes those starts and does not release its single execution slot until the worker tree is verified empty.

Version `0.1.0` is an alpha source release. It targets Windows 11 and Python 3.11 or newer. Worker containment uses Windows Job Objects. The public repository ships with an empty model and client catalog; it does not contain the author's models, paths, credentials, runtime state, or machine-specific acceptance records.

## What it does

LocalAIArbiter provides a persistent SQLite FIFO queue, per-client queue limits, idempotent request IDs, explicit cancellation, manual or automatic owner approval, resource-profile admission checks, bounded worker I/O, Windows Job Object containment, verified slot release, and loopback-only public and owner APIs.

It does not download models, decide whether a model is good, store application payloads in SQLite, provide a cloud service, or promise that an arbitrary worker is safe. The operator registers local workers and their exact file identities. Consumer applications remain responsible for their inputs, outputs, retention policy, and product-level validation.

## Quick start

Create a virtual environment and install the source tree:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
```

Create an empty installation. By default it is stored under `%LOCALAPPDATA%\LocalAIArbiter`; set `LOCAL_AI_ARBITER_HOME` to use another directory.

```powershell
.\.venv\Scripts\local-ai-arbiter.exe init
.\.venv\Scripts\local-ai-arbiter.exe validate
```

Register the included echo worker and a client:

```powershell
.\.venv\Scripts\local-ai-arbiter.exe model add .\examples\echo_model.json
.\.venv\Scripts\local-ai-arbiter.exe client add demo-client --display-name "Demo client" --model echo-model --operation echo
```

The client command creates a protected credential file and prints its path, not the bearer token. Restart the service after changing the local model or client catalog.

Start the service:

```powershell
.\.venv\Scripts\local-ai-arbiter.exe serve
```

In another terminal, set `LOCAL_AI_ARBITER_CREDENTIAL_FILE` to the credential file and run:

```powershell
.\.venv\Scripts\python.exe .\examples\client_example.py
```

Manual approval is the default. Inspect and approve the pending ticket from a local owner terminal:

```powershell
.\.venv\Scripts\local-ai-arbiter.exe owner status
.\.venv\Scripts\local-ai-arbiter.exe owner approve <ticket>
```

The example client then receives the worker result. A local wait timeout does not cancel or resubmit the request.

## Integration contract

Applications connect with an opaque credential reference and a resolver controlled by the application:

```python
client = Client.connect(
    credential_ref,
    credential_resolver=resolve_client_credential,
)
```

The request protocol is `client-queue/1`. Public admission accepts `admission_mode="queue"` only. Reusing the same client ID, request ID, model, operation, admission mode, and payload returns the existing ticket. Reusing the request ID with different work is rejected.

The public API binds to `127.0.0.1:43113`. The owner API binds separately to `127.0.0.1:43110`. Both values can be changed in the local installation config before the service starts. The service never listens on a non-loopback address.

## Documentation

Start with [Quick start](docs/QUICKSTART.md). The remaining documents cover [architecture](docs/ARCHITECTURE.md), [configuration and worker declarations](docs/CONFIGURATION.md), the [HTTP and SDK protocol](docs/PROTOCOL.md), the [security model](docs/SECURITY.md), and [release verification](docs/RELEASING.md).

## Project policy

This repository is published without a support commitment or service-level agreement. Pull requests may be reviewed, declined, or left unanswered at the maintainer's discretion. See [SUPPORT.md](SUPPORT.md), [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md), and the [CHANGELOG](CHANGELOG.md).

LocalAIArbiter is licensed under the Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Source repository: https://github.com/bicarbonated/local-ai-arbiter
