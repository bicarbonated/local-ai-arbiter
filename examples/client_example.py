from __future__ import annotations

import json
import os
import uuid
from pathlib import Path

from cai_runtime import Accepted, Client, ClientWaitTimeout

credential_path = Path(os.environ["LOCAL_AI_ARBITER_CREDENTIAL_FILE"]).resolve(strict=True)
credential = json.loads(credential_path.read_text(encoding="utf-8-sig"))
credential_ref = credential["credential_ref"]


def resolve(reference: str) -> dict[str, str]:
    if reference != credential_ref:
        raise KeyError(reference)
    return {
        "client_id": credential["client_id"],
        "token": credential["token"],
        "endpoint": credential["endpoint"],
    }


client = Client.connect(credential_ref, credential_resolver=resolve)
request_id = "echo-" + uuid.uuid4().hex
outcome = client.submit_outcome(request_id, "echo-model", "echo", {"message": "hello from LocalAIArbiter"})
if not isinstance(outcome, Accepted):
    raise SystemExit(f"submit failed: {outcome}")
print(json.dumps({"ticket": outcome.ticket, "request_id": request_id}, indent=2))
try:
    result = client.wait_result(outcome.ticket, timeout_seconds=300)
except ClientWaitTimeout as exc:
    print(json.dumps({"state": "still_pending", "ticket": exc.ticket}, indent=2))
else:
    print(json.dumps(result.status, ensure_ascii=False, indent=2))
