"""Generic request-, process-, parent- and Job-bound worker dispatch validation."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

WORKER_DISPATCH_POLICY_SCHEMA = "cai-worker-dispatch-binding-policy-v1"
RUNTIME_BINDING_ENVELOPE_FIELD = "_cai_runtime_binding"
RUNTIME_BINDING_ENVELOPE_SCHEMA = "cai-runtime-binding-v1"
WORKER_CONTEXT_SCHEMA = "cai-worker-dispatch-v1"
WORKER_START_SCHEMA = "cai-worker-start-binding-v1"
IDENTITY_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
GENERATION_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
CONTEXT_FIELDS = frozenset(
    {
        "schema_version",
        "approval_consumed",
        "client_id",
        "ticket",
        "request_id",
        "model_id",
        "operation",
        "contract_digest",
        "runtime_generation_id",
        "runtime_manifest_sha256",
        "runtime_package_tree_sha256",
        "payload_sha256",
    }
)
BINDING_FIELDS = frozenset(
    {
        "schema_version",
        "job_name",
        "worker_context_sha256",
        "payload_sha256",
        "worker_identity",
        "parent_identity",
    }
)


class WorkerDispatchBindingError(ValueError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def worker_dispatch_binding_required(model: Any) -> bool:
    if not isinstance(model, dict):
        raise WorkerDispatchBindingError("worker_dispatch_policy_invalid")
    policy = model.get("worker_dispatch_binding")
    if policy is None:
        return False
    if (
        not isinstance(policy, dict)
        or set(policy) != {"schema_version", "required"}
        or policy.get("schema_version") != WORKER_DISPATCH_POLICY_SCHEMA
        or policy.get("required") is not True
    ):
        raise WorkerDispatchBindingError("worker_dispatch_policy_invalid")
    return True


def _digest(value: Any) -> str:
    try:
        raw = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
    except (TypeError, ValueError):
        raise WorkerDispatchBindingError("worker_dispatch_context_invalid") from None
    return hashlib.sha256(raw).hexdigest()


def _identity_mapping(value: Any) -> dict[str, Any] | None:
    if hasattr(value, "to_dict") and callable(value.to_dict):
        value = value.to_dict()
    if not isinstance(value, dict) or set(value) != {
        "pid",
        "creation_time_100ns",
        "image_path",
    }:
        return None
    if (
        type(value.get("pid")) is not int
        or value["pid"] <= 0
        or type(value.get("creation_time_100ns")) is not int
        or value["creation_time_100ns"] <= 0
        or not isinstance(value.get("image_path"), str)
        or not value["image_path"]
    ):
        return None
    return dict(value)


def _valid_identity(value: Any) -> bool:
    return isinstance(value, str) and IDENTITY_RE.fullmatch(value) is not None


def _validated_context(
    model: Any, operation: Any, payload: Any, worker_context: Any
) -> tuple[dict[str, Any], str]:
    if not worker_dispatch_binding_required(model):
        raise WorkerDispatchBindingError("worker_dispatch_binding_not_required")
    model_id = model.get("model_id")
    operations = model.get("operations")
    if (
        not _valid_identity(model_id)
        or not _valid_identity(operation)
        or not isinstance(operations, list)
        or operation not in operations
        or not isinstance(payload, dict)
        or not isinstance(worker_context, dict)
        or set(worker_context) != CONTEXT_FIELDS
        or worker_context.get("schema_version") != WORKER_CONTEXT_SCHEMA
        or worker_context.get("approval_consumed") is not True
        or not _valid_identity(worker_context.get("client_id"))
        or not _valid_identity(worker_context.get("ticket"))
        or not _valid_identity(worker_context.get("request_id"))
        or worker_context.get("model_id") != model_id
        or worker_context.get("operation") != operation
        or not isinstance(worker_context.get("runtime_generation_id"), str)
        or GENERATION_RE.fullmatch(worker_context["runtime_generation_id"]) is None
    ):
        raise WorkerDispatchBindingError("worker_dispatch_context_invalid")
    for field in (
        "contract_digest",
        "runtime_manifest_sha256",
        "runtime_package_tree_sha256",
        "payload_sha256",
    ):
        if (
            not isinstance(worker_context.get(field), str)
            or SHA256_RE.fullmatch(worker_context[field]) is None
        ):
            raise WorkerDispatchBindingError("worker_dispatch_context_invalid")
    payload_digest = _digest(payload)
    if payload_digest != worker_context["payload_sha256"]:
        raise WorkerDispatchBindingError("worker_dispatch_payload_mismatch")
    return worker_context, payload_digest


def build_worker_start_binding(
    envelope: dict[str, Any],
    *,
    job_name: str,
    worker_identity: Any,
    parent_identity: Any,
    job_attached: bool,
) -> dict[str, Any] | None:
    model = envelope.get("model")
    if not worker_dispatch_binding_required(model):
        return None
    context, payload_digest = _validated_context(
        model,
        envelope.get("operation"),
        envelope.get("payload"),
        envelope.get("worker_context"),
    )
    expected_job = "Local\\LocalAIArbiter-" + context["ticket"]
    worker = _identity_mapping(worker_identity)
    parent = _identity_mapping(parent_identity)
    if (
        not job_attached
        or job_name != expected_job
        or worker is None
        or parent is None
    ):
        raise WorkerDispatchBindingError("worker_start_binding_unavailable")
    return {
        "schema_version": WORKER_START_SCHEMA,
        "job_name": job_name,
        "worker_context_sha256": _digest(context),
        "payload_sha256": payload_digest,
        "worker_identity": worker,
        "parent_identity": parent,
    }


def _load_recovery_module():
    alias = "_cai_worker_auth_recovery"
    existing = sys.modules.get(alias)
    if existing is not None:
        return existing
    path = Path(__file__).resolve().with_name("recovery.py")
    if not path.is_file():
        raise WorkerDispatchBindingError("worker_recovery_binding_unavailable")
    spec = importlib.util.spec_from_file_location(alias, path)
    if spec is None or spec.loader is None:
        raise WorkerDispatchBindingError("worker_recovery_binding_unavailable")
    module = importlib.util.module_from_spec(spec)
    sys.modules[alias] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        sys.modules.pop(alias, None)
        raise WorkerDispatchBindingError("worker_recovery_binding_unavailable") from None
    return module


def validate_worker_start_binding(
    model: Any,
    operation: Any,
    payload: Any,
    worker_context: Any,
    binding: Any,
    *,
    identity_reader: Callable[[int], Any] | None = None,
    parent_pid_reader: Callable[[], int] | None = None,
    job_membership_reader: Callable[[int, str], bool] | None = None,
) -> None:
    context, payload_digest = _validated_context(
        model, operation, payload, worker_context
    )
    if (
        not isinstance(binding, dict)
        or set(binding) != BINDING_FIELDS
        or binding.get("schema_version") != WORKER_START_SCHEMA
        or binding.get("job_name") != "Local\\LocalAIArbiter-" + context["ticket"]
        or binding.get("worker_context_sha256") != _digest(context)
        or binding.get("payload_sha256") != payload_digest
        or _identity_mapping(binding.get("worker_identity")) is None
        or _identity_mapping(binding.get("parent_identity")) is None
    ):
        raise WorkerDispatchBindingError("worker_start_binding_invalid")
    supplied = (identity_reader, parent_pid_reader, job_membership_reader)
    if all(item is None for item in supplied):
        if os.name != "nt":
            raise WorkerDispatchBindingError("worker_job_membership_unavailable")
        recovery = _load_recovery_module()
        identity_reader = recovery.capture_process_identity
        parent_pid_reader = os.getppid
        job_membership_reader = recovery.WindowsRecoveryObserver().process_in_named_job
    elif any(item is None for item in supplied):
        raise WorkerDispatchBindingError("worker_start_binding_probe_incomplete")
    worker_pid = os.getpid()
    try:
        observed_worker = _identity_mapping(identity_reader(worker_pid))
        if (
            observed_worker is None
            or binding["worker_identity"] != observed_worker
            or observed_worker.get("pid") != worker_pid
        ):
            raise WorkerDispatchBindingError("worker_identity_mismatch")
        parent_pid = parent_pid_reader()
        if type(parent_pid) is not int or parent_pid <= 0:
            raise WorkerDispatchBindingError("worker_parent_identity_mismatch")
        observed_parent = _identity_mapping(identity_reader(parent_pid))
        if (
            observed_parent is None
            or binding["parent_identity"] != observed_parent
            or observed_parent.get("pid") != parent_pid
        ):
            raise WorkerDispatchBindingError("worker_parent_identity_mismatch")
        if not job_membership_reader(worker_pid, binding["job_name"]):
            raise WorkerDispatchBindingError("worker_job_membership_missing")
    except WorkerDispatchBindingError:
        raise
    except Exception:
        raise WorkerDispatchBindingError("worker_start_binding_probe_failed") from None
