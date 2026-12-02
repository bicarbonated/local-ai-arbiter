"""Bounded, contract-driven resource admission for encoded request fields."""
from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Mapping
from typing import Any

REQUEST_LIMIT_SCHEMA = "local-ai-arbiter-inline-base64-request-limits-v1"
REQUEST_CAPACITY_POLICY_SCHEMA = "local-ai-arbiter-base64-fields-capacity-policy-v1"
INLINE_BASE64_TRANSPORT = "inline_base64_json"
MAX_HTTP_REQUEST_BODY_HARD_CEILING_BYTES = 3 * 1024 * 1024
MAX_WORKER_ENVELOPE_HARD_CEILING_BYTES = 3 * 1024 * 1024
MAX_INLINE_BASE64_CHARS_HARD_CEILING = 2_600_000
MAX_INLINE_AUDIO_BYTES_HARD_CEILING = 2_000_000
MAX_SINGLE_AUDIO_BYTES_HARD_CEILING = 1_400_000
_SAFE_IDENTITY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_SAFE_FIELD = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}\Z")
_SAFE_CODE = re.compile(r"[a-z0-9_]{1,96}\Z")

CAPACITY_REASON_CODES = frozenset({
    "request_too_large", "worker_envelope_too_large",
    "xvc_audio_base64_field_invalid", "xvc_audio_base64_invalid",
    "xvc_audio_base64_total_limit_exceeded", "xvc_audio_total_limit_exceeded",
    "xvc_single_audio_limit_exceeded", "xvc_request_limits_invalid",
})
_API_LIMIT_FIELDS = frozenset({"max_request_body_bytes", "max_rejected_body_drain_bytes"})
_REQUEST_LIMIT_FIELDS = frozenset({
    "schema_version", "operation", "transport", "maximum_request_body_bytes",
    "maximum_total_base64_chars", "maximum_total_audio_bytes",
    "maximum_single_audio_bytes", "maximum_worker_envelope_bytes",
    "validation_phase", "queue_payload_persistence",
})
_POLICY_FIELDS = frozenset({"schema_version", "encoded_fields", "error_codes"})
_ERROR_KEYS = frozenset({
    "field_invalid", "encoding_invalid", "total_chars_exceeded",
    "single_bytes_exceeded", "total_bytes_exceeded",
})
_DEFAULT_XVC_POLICY = {
    "schema_version": REQUEST_CAPACITY_POLICY_SCHEMA,
    "encoded_fields": ["source_audio_base64", "reference_audio_base64"],
    "error_codes": {
        "field_invalid": "xvc_audio_base64_field_invalid",
        "encoding_invalid": "xvc_audio_base64_invalid",
        "total_chars_exceeded": "xvc_audio_base64_total_limit_exceeded",
        "single_bytes_exceeded": "xvc_single_audio_limit_exceeded",
        "total_bytes_exceeded": "xvc_audio_total_limit_exceeded",
    },
}


class RequestCapacityError(ValueError):
    def __init__(self, code: str, *, details: Mapping[str, Any] | None = None):
        self.code = code
        self.details = dict(details or {})
        super().__init__(code)


def _positive_int(value: Any, code: str) -> int:
    if type(value) is not int or value <= 0:
        raise RequestCapacityError(code)
    return value


def serialize_json(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, allow_nan=False).encode("utf-8")


def validate_api_request_limits(api_policy: Mapping[str, Any]) -> dict[str, int]:
    if not isinstance(api_policy, Mapping) or not _API_LIMIT_FIELDS <= set(api_policy):
        raise RequestCapacityError("api_request_limits_invalid")
    maximum = _positive_int(api_policy.get("max_request_body_bytes"), "api_request_limits_invalid")
    drain = _positive_int(api_policy.get("max_rejected_body_drain_bytes"), "api_request_limits_invalid")
    if maximum > MAX_HTTP_REQUEST_BODY_HARD_CEILING_BYTES or drain < maximum or drain > MAX_HTTP_REQUEST_BODY_HARD_CEILING_BYTES:
        raise RequestCapacityError("api_request_limits_invalid")
    return {"max_request_body_bytes": maximum, "max_rejected_body_drain_bytes": drain}


def validate_model_request_limits(value: Any, *, api_max_request_body_bytes: int) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != _REQUEST_LIMIT_FIELDS:
        raise RequestCapacityError("xvc_request_limits_invalid")
    operation = value.get("operation")
    if (
        value.get("schema_version") != REQUEST_LIMIT_SCHEMA
        or not isinstance(operation, str)
        or _SAFE_IDENTITY.fullmatch(operation) is None
        or value.get("transport") != INLINE_BASE64_TRANSPORT
        or value.get("validation_phase") != "before_model_import"
        or value.get("queue_payload_persistence") != "digest_only"
    ):
        raise RequestCapacityError("xvc_request_limits_invalid")
    request_body = _positive_int(value.get("maximum_request_body_bytes"), "xvc_request_limits_invalid")
    total_base64 = _positive_int(value.get("maximum_total_base64_chars"), "xvc_request_limits_invalid")
    total_audio = _positive_int(value.get("maximum_total_audio_bytes"), "xvc_request_limits_invalid")
    single_audio = _positive_int(value.get("maximum_single_audio_bytes"), "xvc_request_limits_invalid")
    worker_envelope = _positive_int(value.get("maximum_worker_envelope_bytes"), "xvc_request_limits_invalid")
    if (
        request_body > api_max_request_body_bytes
        or request_body > MAX_HTTP_REQUEST_BODY_HARD_CEILING_BYTES
        or total_base64 > MAX_INLINE_BASE64_CHARS_HARD_CEILING
        or total_audio > MAX_INLINE_AUDIO_BYTES_HARD_CEILING
        or single_audio > MAX_SINGLE_AUDIO_BYTES_HARD_CEILING
        or single_audio > total_audio
        or worker_envelope > MAX_WORKER_ENVELOPE_HARD_CEILING_BYTES
        or worker_envelope < request_body
    ):
        raise RequestCapacityError("xvc_request_limits_invalid")
    return {
        "schema_version": REQUEST_LIMIT_SCHEMA, "operation": operation,
        "transport": INLINE_BASE64_TRANSPORT,
        "maximum_request_body_bytes": request_body,
        "maximum_total_base64_chars": total_base64,
        "maximum_total_audio_bytes": total_audio,
        "maximum_single_audio_bytes": single_audio,
        "maximum_worker_envelope_bytes": worker_envelope,
        "validation_phase": "before_model_import",
        "queue_payload_persistence": "digest_only",
    }


def validate_request_capacity_policy(value: Any) -> dict[str, Any]:
    if not isinstance(value, Mapping) or set(value) != _POLICY_FIELDS:
        raise RequestCapacityError("xvc_request_limits_invalid")
    fields = value.get("encoded_fields")
    codes = value.get("error_codes")
    if (
        value.get("schema_version") != REQUEST_CAPACITY_POLICY_SCHEMA
        or not isinstance(fields, list)
        or not 1 <= len(fields) <= 16
        or any(not isinstance(field, str) or _SAFE_FIELD.fullmatch(field) is None for field in fields)
        or len(set(fields)) != len(fields)
        or not isinstance(codes, Mapping)
        or set(codes) != _ERROR_KEYS
        or any(not isinstance(code, str) or _SAFE_CODE.fullmatch(code) is None for code in codes.values())
    ):
        raise RequestCapacityError("xvc_request_limits_invalid")
    return {"schema_version": REQUEST_CAPACITY_POLICY_SCHEMA, "encoded_fields": list(fields), "error_codes": dict(codes)}


def validate_contract_request_limits(contract: Mapping[str, Any]) -> None:
    if not isinstance(contract, Mapping):
        raise RequestCapacityError("api_request_limits_invalid")
    api_limits = validate_api_request_limits(contract.get("api", {}))
    models = contract.get("models")
    if not isinstance(models, Mapping):
        raise RequestCapacityError("xvc_request_limits_invalid")
    for model in models.values():
        if not isinstance(model, Mapping):
            raise RequestCapacityError("xvc_request_limits_invalid")
        limits = model.get("request_limits")
        policy = model.get("request_capacity_policy")
        if limits is None and policy is None:
            continue
        if limits is None or policy is None:
            raise RequestCapacityError("xvc_request_limits_invalid")
        normalized = validate_model_request_limits(limits, api_max_request_body_bytes=api_limits["max_request_body_bytes"])
        validate_request_capacity_policy(policy)
        operations = model.get("operations")
        if not isinstance(operations, list) or normalized["operation"] not in operations:
            raise RequestCapacityError("xvc_request_limits_invalid")


def request_body_size(request_id: str, model_id: str, operation: str, payload: Mapping[str, Any], *, admission_mode: str) -> int:
    return len(serialize_json({"request_id": request_id, "model_id": model_id, "operation": operation, "payload": payload, "admission_mode": admission_mode}))


def validate_http_request_body_size(length: int, *, maximum_request_body_bytes: int) -> None:
    if type(length) is not int or length <= 0 or length > maximum_request_body_bytes:
        details = {} if type(length) is not int else {"observed_request_body_bytes": length, "maximum_request_body_bytes": maximum_request_body_bytes}
        raise RequestCapacityError("request_too_large", details=details)


def validate_request_payload_capacity(payload: Any, limits: Mapping[str, Any], policy: Mapping[str, Any], *, operation: str, api_max_request_body_bytes: int) -> dict[str, int]:
    normalized_limits = validate_model_request_limits(limits, api_max_request_body_bytes=api_max_request_body_bytes)
    normalized_policy = validate_request_capacity_policy(policy)
    if normalized_limits["operation"] != operation:
        raise RequestCapacityError("xvc_request_limits_invalid")
    codes = normalized_policy["error_codes"]
    if not isinstance(payload, Mapping):
        raise RequestCapacityError(codes["field_invalid"])
    encoded_values = []
    for field in normalized_policy["encoded_fields"]:
        encoded = payload.get(field)
        if type(encoded) is not str:
            raise RequestCapacityError(codes["field_invalid"])
        encoded_values.append(encoded)
    total_chars = sum(len(value) for value in encoded_values)
    if total_chars > normalized_limits["maximum_total_base64_chars"]:
        raise RequestCapacityError(codes["total_chars_exceeded"], details={"observed_total_base64_chars": total_chars, "maximum_total_base64_chars": normalized_limits["maximum_total_base64_chars"]})
    decoded_sizes = []
    for encoded in encoded_values:
        try:
            decoded = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError):
            raise RequestCapacityError(codes["encoding_invalid"]) from None
        decoded_sizes.append(len(decoded))
    if any(size > normalized_limits["maximum_single_audio_bytes"] for size in decoded_sizes):
        raise RequestCapacityError(codes["single_bytes_exceeded"], details={"observed_largest_audio_bytes": max(decoded_sizes, default=0), "maximum_single_audio_bytes": normalized_limits["maximum_single_audio_bytes"]})
    total_audio = sum(decoded_sizes)
    if total_audio > normalized_limits["maximum_total_audio_bytes"]:
        raise RequestCapacityError(codes["total_bytes_exceeded"], details={"observed_total_audio_bytes": total_audio, "maximum_total_audio_bytes": normalized_limits["maximum_total_audio_bytes"]})
    return {"total_base64_chars": total_chars, "total_audio_bytes": total_audio, "largest_audio_bytes": max(decoded_sizes, default=0)}


def validate_xvc_payload_capacity(payload: Any, limits: Mapping[str, Any], *, api_max_request_body_bytes: int) -> dict[str, int]:
    """Backward-compatible test/API helper; scheduler code uses the contract policy."""
    return validate_request_payload_capacity(payload, limits, _DEFAULT_XVC_POLICY, operation="synthesize", api_max_request_body_bytes=api_max_request_body_bytes)


def validate_worker_envelope_size(envelope: Mapping[str, Any], limits: Mapping[str, Any], *, api_max_request_body_bytes: int) -> int:
    normalized_limits = validate_model_request_limits(limits, api_max_request_body_bytes=api_max_request_body_bytes)
    size = len(serialize_json(envelope))
    if size > normalized_limits["maximum_worker_envelope_bytes"]:
        raise RequestCapacityError("worker_envelope_too_large", details={"observed_worker_envelope_bytes": size, "maximum_worker_envelope_bytes": normalized_limits["maximum_worker_envelope_bytes"]})
    return size
