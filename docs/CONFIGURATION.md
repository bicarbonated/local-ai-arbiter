# Configuration and local worker registration

The installation root defaults to `%LOCALAPPDATA%\LocalAIArbiter`. Override it with `LOCAL_AI_ARBITER_HOME` or the CLI `--home` option. Source code and installation state must remain separate.

`config/runtime.json` contains loopback ports, queue bounds, approval mode, local model declarations, and client scopes. `config/secrets.json` contains the owner token and active client tokens. Never commit either installation file.

## Worker interface

Version 0.1 supports a `registered_python` worker. The worker file exports:

```python
def run(model: dict, payload: dict) -> dict:
    ...
```

The return value must be a JSON object. The file and every declared artifact are registered by absolute path, byte length, and SHA-256. A changed file is rejected before invocation. Symlinks are not accepted.

A model declaration file is input to `local-ai-arbiter model add`. Relative paths resolve from the declaration file. The smallest declaration is:

```json
{
  "model_id": "echo-model",
  "display_name": "Echo model",
  "device": "cpu",
  "operations": ["echo"],
  "worker_script": "echo_worker.py"
}
```

The CLI creates a conservative default resource profile. Production operators should supply explicit RAM, thread, execution-time, and optional VRAM values after measuring their own worker. The default profile remains marked unmeasured and does not claim product qualification.

A catalog change is loaded when the service starts. Stop and restart the service after adding a model, adding a client, disabling a client, changing ports, or changing approval mode.

## Credential files

`client add` creates a random bearer token and an opaque credential reference. It stores the active token in the private server secret file and writes one protected client credential file. Give that credential file only to the corresponding application. Do not place it in source control, command-line arguments, screenshots, or logs.
