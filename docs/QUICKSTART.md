# Quick start

## Requirements

Use Windows 11 and Python 3.11 or newer. The runtime uses Windows Job Objects to contain one worker process tree. Administrator rights are not required for the default per-user workflow, but the selected installation directory must be writable by the account that runs the service.

## Install from source

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
```

## Initialize an empty installation

```powershell
$env:LOCAL_AI_ARBITER_HOME = "$env:LOCALAPPDATA\LocalAIArbiter-Demo"
.\.venv\Scripts\local-ai-arbiter.exe init
.\.venv\Scripts\local-ai-arbiter.exe validate
```

Initialization creates `config/runtime.json`, `config/secrets.json`, `state`, and `credentials`. The secret file is restricted to the current Windows account. The initial model and client catalogs are empty.

## Register the example worker

```powershell
.\.venv\Scripts\local-ai-arbiter.exe model add .\examples\echo_model.json
.\.venv\Scripts\local-ai-arbiter.exe client add demo-client --display-name "Demo client" --model echo-model --operation echo
```

Save the credential-file path returned by the second command.

## Start and use the service

```powershell
.\.venv\Scripts\local-ai-arbiter.exe serve
```

Set the credential path in a second terminal and submit the example request:

```powershell
$env:LOCAL_AI_ARBITER_CREDENTIAL_FILE = "<path returned by client add>"
.\.venv\Scripts\python.exe .\examples\client_example.py
```

The client prints the pending ticket. In a third terminal:

```powershell
.\.venv\Scripts\local-ai-arbiter.exe owner status
.\.venv\Scripts\local-ai-arbiter.exe owner approve <ticket>
```

The client waits on the same ticket and prints the terminal result. Use `owner deny` to deny a pending request or `owner force-eject` to terminate the exact active worker tree.

## Change approval mode

Stop the service, edit the local `config/runtime.json`, and set `approval.mode` to `automatic` only when every registered request is trusted to start without a per-request owner decision. Restart the service after the change.

Automatic mode removes the approval pause; it does not weaken client authentication, FIFO ordering, resource gates, Job Object containment, timeout handling, or release verification.
