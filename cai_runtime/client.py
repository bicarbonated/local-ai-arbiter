"""Python clients for the LocalAIArbiter queue and owner API."""
from __future__ import annotations

import copy
import ipaddress
import json
import math
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

CLIENT_QUEUE_PROTOCOL = "client-queue/1"
TERMINAL_STATES = frozenset({"completed", "failed", "denied", "cancelled", "ejected", "expired", "interrupted"})


class ClientError(RuntimeError):
    def __init__(self, code: str, *, ticket: str | None = None):
        self.code = code
        self.ticket = ticket
        super().__init__(code)


class ClientWaitTimeout(TimeoutError):
    def __init__(self, ticket: str, last_status: dict[str, Any] | None):
        self.code = "wait_timeout"
        self.ticket = ticket
        self.last_status = copy.deepcopy(last_status)
        super().__init__(self.code)


class ClientCallbackError(ClientError):
    def __init__(self, ticket: str, last_status: dict[str, Any]):
        super().__init__("client_callback_failed", ticket=ticket)
        self.last_status = copy.deepcopy(last_status)


@dataclass(frozen=True)
class Accepted:
    ticket: str
    kind: str = "accepted"


@dataclass(frozen=True)
class RejectedWithoutTicket:
    reason_code: str
    kind: str = "rejected_without_ticket"


@dataclass(frozen=True)
class UnavailableOrUncertain:
    reason_code: str
    ticket: str | None = None
    kind: str = "unavailable_or_uncertain"


@dataclass(frozen=True)
class JobStatus:
    ticket: str
    status: dict[str, Any]
    kind: str = "job_status"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise RuntimeError("governed_endpoint_redirect_forbidden")


def _loopback_http_endpoint(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("endpoint_must_be_loopback_http")
    try:
        parsed = urllib.parse.urlsplit(value)
        host = parsed.hostname
        port = parsed.port
    except ValueError:
        raise ValueError("endpoint_must_be_loopback_http") from None
    if (
        parsed.scheme != "http"
        or parsed.username is not None
        or parsed.password is not None
        or host is None
        or port is None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError("endpoint_must_be_loopback_http")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise ValueError("endpoint_must_be_loopback_http") from None
    if not address.is_loopback:
        raise ValueError("endpoint_must_be_loopback_http")
    formatted_host = f"[{address.compressed}]" if address.version == 6 else address.compressed
    return f"http://{formatted_host}:{port}"


class _HTTP:
    def __init__(self, *, timeout_seconds: float = 15.0):
        timeout = float(timeout_seconds)
        if not 0.1 <= timeout <= 300.0:
            raise ValueError("invalid_http_timeout")
        self.timeout_seconds = timeout
        self._local = threading.local()
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    @property
    def last_retry_after_seconds(self):
        return getattr(self._local, "retry_after_seconds", None)

    def request(self, method: str, url: str, headers: dict[str, str], body: dict | None = None) -> dict[str, Any]:
        raw = None if body is None else json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
        request = urllib.request.Request(url, data=raw, method=method, headers=headers)
        try:
            with self.opener.open(request, timeout=self.timeout_seconds) as response:
                payload = response.read(4 * 1024 * 1024 + 1)
                status = response.status
                response_headers = response.headers
        except urllib.error.HTTPError as exc:
            payload = exc.read(4 * 1024 * 1024 + 1)
            status = exc.code
            response_headers = exc.headers
        self._local.retry_after_seconds = response_headers.get("Retry-After") if response_headers is not None else None
        if len(payload) > 4 * 1024 * 1024:
            raise RuntimeError("response_limit_exceeded")
        value = json.loads(payload)
        if not isinstance(value, dict):
            raise RuntimeError("invalid_runtime_response")
        value["http_status"] = status
        return value


class Client:
    def __init__(self, client_id: str, token: str, *, endpoint: str = "http://127.0.0.1:43113", http: _HTTP | None = None):
        self.client_id = client_id
        self.token = token
        self.endpoint = _loopback_http_endpoint(endpoint)
        self.http = http or _HTTP()

    @classmethod
    def connect(cls, credential_ref: str, *, credential_resolver: Callable[[str], dict[str, str]] | None = None) -> Client:
        if not isinstance(credential_ref, str) or not credential_ref.strip() or len(credential_ref) > 256:
            raise ValueError("invalid_credential_ref")
        if not callable(credential_resolver):
            raise ClientError("credential_resolver_required")
        try:
            credentials = credential_resolver(credential_ref)
        except Exception:
            raise ClientError("client_credentials_unavailable") from None
        if not isinstance(credentials, dict) or not {"client_id", "token"}.issubset(credentials):
            raise ClientError("client_credentials_unavailable")
        client_id = credentials.get("client_id")
        token = credentials.get("token")
        endpoint = credentials.get("endpoint", "http://127.0.0.1:43113")
        if not all(isinstance(x, str) and x for x in (client_id, token, endpoint)):
            raise ClientError("client_credentials_unavailable")
        client = cls(client_id, token, endpoint=endpoint)
        descriptor = client.onboarding_protocol()
        if descriptor.get("http_status") != 200:
            raise ClientError("client_connect_rejected")
        request_api = descriptor.get("request_api")
        if not isinstance(request_api, dict) or CLIENT_QUEUE_PROTOCOL not in request_api.get("supported_protocols", []):
            raise ClientError("modern_queue_protocol_required")
        return client

    def _request(self, method: str, route: str, body: dict | None = None) -> dict[str, Any]:
        headers = {
            "Content-Type": "application/json",
            "X-AI-Client": self.client_id,
            "X-AI-Protocol": CLIENT_QUEUE_PROTOCOL,
            "Authorization": "Bearer " + self.token,
        }
        return self.http.request(method, self.endpoint + route, headers, body)

    def submit(self, request_id: str, model_id: str, operation: str, payload: dict, *, admission_mode: str = "queue") -> dict[str, Any]:
        if admission_mode != "queue":
            raise ValueError("unsupported_admission_mode")
        return self._request("POST", "/v2/requests", {"request_id": request_id, "model_id": model_id, "operation": operation, "payload": payload, "admission_mode": admission_mode})

    def submit_outcome(self, request_id: str, model_id: str, operation: str, payload: dict, *, admission_mode: str = "queue"):
        try:
            response = self.submit(request_id, model_id, operation, payload, admission_mode=admission_mode)
        except (OSError, TimeoutError, urllib.error.URLError, RuntimeError):
            return UnavailableOrUncertain("transport_unavailable")
        ticket = response.get("ticket") if isinstance(response.get("ticket"), str) else None
        status = response.get("http_status")
        reason = response.get("reason_code") if isinstance(response.get("reason_code"), str) else "request_rejected"
        if status == 202 and ticket:
            return Accepted(ticket)
        if isinstance(status, int) and 200 <= status < 300 and ticket:
            return JobStatus(ticket, response)
        if isinstance(status, int) and status >= 500:
            return UnavailableOrUncertain(reason, ticket=ticket)
        return RejectedWithoutTicket(reason)

    def lookup_request(self, request_id: str) -> dict[str, Any]:
        return self._request("GET", "/v2/requests/by-id/" + urllib.parse.quote(request_id, safe=""))

    def lookup_outcome(self, request_id: str):
        try:
            response = self.lookup_request(request_id)
        except (OSError, TimeoutError, urllib.error.URLError, RuntimeError):
            return UnavailableOrUncertain("transport_unavailable")
        ticket = response.get("ticket") if isinstance(response.get("ticket"), str) else None
        status = response.get("http_status")
        reason = response.get("reason_code") if isinstance(response.get("reason_code"), str) else "request_lookup_failed"
        if isinstance(status, int) and 200 <= status < 300 and ticket:
            return JobStatus(ticket, response)
        if isinstance(status, int) and status >= 500:
            return UnavailableOrUncertain(reason)
        return RejectedWithoutTicket(reason)

    def status(self, ticket: str) -> dict[str, Any]:
        return self._request("GET", "/v2/requests/" + urllib.parse.quote(ticket, safe=""))

    def wait_result(self, ticket: str, *, timeout_seconds: float = 1800, on_status: Callable[[dict], None] | None = None) -> JobStatus:
        timeout = float(timeout_seconds)
        if not math.isfinite(timeout) or timeout < 0 or timeout > 86400:
            raise ValueError("invalid_wait_timeout")
        deadline = time.monotonic() + timeout
        last: dict[str, Any] | None = None
        last_revision: int | None = None
        transport_backoff_seconds = 0.1
        while True:
            remaining = deadline - time.monotonic()
            if remaining < 0:
                raise ClientWaitTimeout(ticket, last)
            query = "?after_revision=" + str(last_revision or 0) + "&timeout_seconds=" + f"{min(5.0, max(0.0, remaining)):.6f}"
            try:
                current = self._request("GET", "/v2/requests/" + urllib.parse.quote(ticket, safe="") + "/wait" + query)
            except (OSError, TimeoutError, urllib.error.URLError, RuntimeError):
                current = None
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ClientWaitTimeout(ticket, last)
                time.sleep(min(transport_backoff_seconds, remaining))
                transport_backoff_seconds = min(2.0, transport_backoff_seconds * 2.0)
                continue
            transport_backoff_seconds = 0.1
            if isinstance(current, dict):
                if current.get("http_status", 500) >= 400:
                    raise ClientError(str(current.get("reason_code") or "status_request_failed"), ticket=ticket)
                last = copy.deepcopy(current)
                revision = current.get("status_revision")
                if type(revision) is int:
                    last_revision = revision
                if on_status is not None:
                    try:
                        on_status(copy.deepcopy(current))
                    except Exception:
                        raise ClientCallbackError(ticket, current) from None
                if current.get("terminal") is True or current.get("state") in TERMINAL_STATES:
                    return JobStatus(ticket, current)
            if time.monotonic() >= deadline:
                raise ClientWaitTimeout(ticket, last)

    def wait(self, ticket: str, *, timeout_seconds: float = 1800, on_status: Callable[[dict], None] | None = None) -> dict[str, Any]:
        return self.wait_result(ticket, timeout_seconds=timeout_seconds, on_status=on_status).status

    def cancel(self, ticket: str) -> dict[str, Any]:
        return self._request("DELETE", "/v2/requests/" + urllib.parse.quote(ticket, safe=""))

    def onboarding_protocol(self) -> dict[str, Any]:
        return self._request("GET", "/v2/catalog/onboarding")

    def catalog_models(self) -> dict[str, Any]:
        return self._request("GET", "/v2/catalog/models")


class OwnerControl:
    def __init__(self, token: str, *, endpoint: str = "http://127.0.0.1:43110"):
        self.token = token
        self.endpoint = _loopback_http_endpoint(endpoint)
        self.http = _HTTP(timeout_seconds=30.0)

    def _request(self, method: str, route: str, body: dict | None = None) -> dict[str, Any]:
        headers = {"Content-Type": "application/json", "X-AI-Owner-Control": "local-owner", "Authorization": "Bearer " + self.token}
        return self.http.request(method, self.endpoint + route, headers, body)

    def status(self) -> dict[str, Any]:
        return self._request("GET", "/v2/admin/status")

    def approve(self, ticket: str) -> dict[str, Any]:
        return self._request("POST", "/v2/admin/requests/" + urllib.parse.quote(ticket, safe="") + "/approve")

    def deny(self, ticket: str) -> dict[str, Any]:
        return self._request("POST", "/v2/admin/requests/" + urllib.parse.quote(ticket, safe="") + "/deny")

    def force_eject(self, ticket: str) -> dict[str, Any]:
        return self._request("POST", "/v2/admin/requests/" + urllib.parse.quote(ticket, safe="") + "/force-eject")

    def reconcile(self, ticket: str) -> dict[str, Any]:
        return self._request("POST", "/v2/admin/requests/" + urllib.parse.quote(ticket, safe="") + "/reconcile")
