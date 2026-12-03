"""Loopback-only HTTP service for LocalAIArbiter."""
from __future__ import annotations

import ctypes
import hashlib
import json
import logging
import os
import re
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from .coordinator import PROTOCOL, VERSION, Coordinator, CoordinatorError
from .paths import AppPaths

LOG = logging.getLogger("local_ai_arbiter")
MAX_BODY_BYTES = 2 * 1024 * 1024
DEFAULT_SOCKET_TIMEOUT_SECONDS = 10.0
DEFAULT_MAX_CONCURRENT_REQUESTS = 32
TICKET = re.compile(r"[0-9a-f]{32}\Z")


class SingleInstance:
    def __init__(self, home: Path):
        self.handle = None
        self.lock_file = None
        digest = hashlib.sha256(str(home).casefold().encode("utf-8")).hexdigest()[:24]
        if os.name == "nt":
            api = ctypes.WinDLL("kernel32", use_last_error=True)
            api.CreateMutexW.restype = ctypes.c_void_p
            api.CreateMutexW.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_wchar_p]
            api.CloseHandle.restype = ctypes.c_int
            api.CloseHandle.argtypes = [ctypes.c_void_p]
            self._api = api
            self.handle = api.CreateMutexW(None, False, "Local\\LocalAIArbiter-" + digest)
            if not self.handle:
                raise RuntimeError("single_instance_mutex_create_failed")
            if ctypes.get_last_error() == 183:
                self.close()
                raise RuntimeError("local_ai_arbiter_already_running")
        else:
            import fcntl
            path = home / "state" / "instance.lock"
            path.parent.mkdir(parents=True, exist_ok=True)
            self.lock_file = path.open("a+b")
            try:
                fcntl.flock(self.lock_file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                self.close()
                raise RuntimeError("local_ai_arbiter_already_running") from None

    def close(self) -> None:
        if self.handle:
            self._api.CloseHandle(self.handle)
            self.handle = None
        if self.lock_file is not None:
            try:
                self.lock_file.close()
            finally:
                self.lock_file = None


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False
    request_queue_size = 64

    def __init__(
        self,
        address: tuple[str, int],
        coordinator: Coordinator,
        *,
        role: str,
        socket_timeout_seconds: float = DEFAULT_SOCKET_TIMEOUT_SECONDS,
        max_concurrent_requests: int = DEFAULT_MAX_CONCURRENT_REQUESTS,
    ):
        if not 0.1 <= float(socket_timeout_seconds) <= 300.0:
            raise ValueError("invalid_socket_timeout")
        if type(max_concurrent_requests) is not int or not 1 <= max_concurrent_requests <= 256:
            raise ValueError("invalid_max_concurrent_requests")
        self.coordinator = coordinator
        self.role = role
        self.socket_timeout_seconds = float(socket_timeout_seconds)
        self.max_concurrent_requests = max_concurrent_requests
        self._request_slots = threading.BoundedSemaphore(max_concurrent_requests)
        super().__init__(address, Handler)

    def get_request(self):
        request, client_address = super().get_request()
        request.settimeout(self.socket_timeout_seconds)
        return request, client_address

    @staticmethod
    def _reject_busy(request) -> None:
        body = b'{"ok":false,"reason_code":"server_busy"}'
        response = (
            b"HTTP/1.1 503 Service Unavailable\r\n"
            b"Content-Type: application/json; charset=utf-8\r\n"
            + f"Content-Length: {len(body)}\r\n".encode("ascii")
            + b"Connection: close\r\nCache-Control: no-store\r\n\r\n"
            + body
        )
        try:
            request.sendall(response)
        except OSError:
            pass
        finally:
            try:
                request.close()
            except OSError:
                pass

    def process_request(self, request, client_address) -> None:
        if not self._request_slots.acquire(blocking=False):
            self._reject_busy(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._request_slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._request_slots.release()


class Handler(BaseHTTPRequestHandler):
    server_version = "LocalAIArbiter/" + VERSION
    sys_version = ""

    @property
    def coordinator(self) -> Coordinator:
        return self.server.coordinator  # type: ignore[attr-defined]

    @property
    def role(self) -> str:
        return self.server.role  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: object) -> None:
        LOG.info("%s - %s", self.address_string(), fmt % args)

    def _write(self, status: int, value: dict[str, Any], *, extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if extra_headers:
            for key, item in extra_headers.items():
                self.send_header(key, item)
        self.end_headers()
        self.wfile.write(raw)

    def _error(self, status: int, code: str) -> None:
        self._write(status, {"ok": False, "reason_code": code})

    def _body(self) -> dict[str, Any]:
        transfer = self.headers.get("Transfer-Encoding")
        if transfer:
            raise CoordinatorError("transfer_encoding_not_supported", status=400)
        length_value = self.headers.get("Content-Length")
        if length_value is None:
            raise CoordinatorError("content_length_required", status=411)
        try:
            length = int(length_value)
        except ValueError:
            raise CoordinatorError("content_length_invalid") from None
        if not 0 <= length <= MAX_BODY_BYTES:
            raise CoordinatorError("request_body_too_large", status=413)
        raw = self.rfile.read(length)
        if len(raw) != length:
            raise CoordinatorError("request_body_incomplete")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            raise CoordinatorError("request_json_invalid") from None
        if not isinstance(value, dict):
            raise CoordinatorError("request_body_must_be_object")
        return value

    def _bearer(self) -> str | None:
        value = self.headers.get("Authorization")
        if not isinstance(value, str) or not value.startswith("Bearer "):
            return None
        token = value[7:]
        return token if token and " " not in token else None

    def _client(self) -> str:
        if self.role != "public":
            raise CoordinatorError("route_not_found", status=404)
        if self.headers.get("X-AI-Protocol") != PROTOCOL:
            raise CoordinatorError("protocol_negotiation_required", status=400)
        client_id = self.headers.get("X-AI-Client")
        if not self.coordinator.authenticate_client(client_id, self._bearer()):
            raise CoordinatorError("unauthorized", status=401)
        return str(client_id)

    def _owner(self) -> None:
        if self.role != "owner":
            raise CoordinatorError("route_not_found", status=404)
        if self.headers.get("X-AI-Owner-Control") != "local-owner" or not self.coordinator.authenticate_owner(self._bearer()):
            raise CoordinatorError("unauthorized", status=401)

    def _route(self) -> tuple[str, dict[str, list[str]]]:
        parsed = urllib.parse.urlsplit(self.path)
        return parsed.path, urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

    def _dispatch(self, method: str) -> None:
        path, query = self._route()
        if path == "/health" and method == "GET":
            self._write(200, self.coordinator.service_liveness())
            return
        if path == "/readyz" and method == "GET":
            value = self.coordinator.dispatcher_readiness()
            self._write(200 if value["ok"] else 503, value)
            return
        if self.role == "public":
            client_id = self._client()
            if path == "/v2/catalog/onboarding" and method == "GET":
                self._write(200, self.coordinator.onboarding_protocol())
                return
            if path == "/v2/catalog/models" and method == "GET":
                self._write(200, self.coordinator.model_catalog())
                return
            if path == "/v2/requests" and method == "POST":
                value = self.coordinator.submit(client_id, self._body())
                self._write(202 if not value["terminal"] else 200, value)
                return
            if path.startswith("/v2/requests/by-id/") and method == "GET":
                request_id = urllib.parse.unquote(path.removeprefix("/v2/requests/by-id/"))
                self._write(200, self.coordinator.lookup(client_id, request_id))
                return
            match = re.fullmatch(r"/v2/requests/([0-9a-f]{32})/wait", path)
            if match and method == "GET":
                try:
                    after = int(query.get("after_revision", ["0"])[0])
                    timeout = float(query.get("timeout_seconds", ["5"])[0])
                except ValueError:
                    raise CoordinatorError("wait_query_invalid") from None
                if after < 0 or not 0 <= timeout <= 5:
                    raise CoordinatorError("wait_query_invalid")
                self._write(200, self.coordinator.wait_status(client_id, match.group(1), after_revision=after, timeout_seconds=timeout))
                return
            match = re.fullmatch(r"/v2/requests/([0-9a-f]{32})", path)
            if match and method == "GET":
                self._write(200, self.coordinator.status(client_id, match.group(1)))
                return
            if match and method == "DELETE":
                self._write(200, self.coordinator.cancel(client_id, match.group(1)))
                return
            raise CoordinatorError("route_not_found", status=404)
        self._owner()
        if path == "/v2/admin/status" and method == "GET":
            self._write(200, self.coordinator.owner_status())
            return
        match = re.fullmatch(r"/v2/admin/requests/([0-9a-f]{32})/(approve|deny|force-eject|reconcile)", path)
        if match and method == "POST":
            ticket, action = match.groups()
            if action == "approve":
                value = self.coordinator.approve(ticket, True)
            elif action == "deny":
                value = self.coordinator.approve(ticket, False)
            elif action == "force-eject":
                value = self.coordinator.force_eject(ticket)
            else:
                value = self.coordinator.reconcile(ticket)
            self._write(200 if value.get("ok") else 409, value)
            return
        raise CoordinatorError("route_not_found", status=404)

    def _handle(self, method: str) -> None:
        try:
            self._dispatch(method)
        except CoordinatorError as exc:
            self._error(exc.status, exc.code)
        except BrokenPipeError:
            return
        except TimeoutError:
            try:
                self._error(408, "request_timeout")
            except (BrokenPipeError, OSError):
                return
        except Exception:
            LOG.exception("Unhandled request failure")
            self._error(500, "internal_error")

    def do_GET(self) -> None:
        self._handle("GET")

    def do_POST(self) -> None:
        self._handle("POST")

    def do_DELETE(self) -> None:
        self._handle("DELETE")

    def do_PUT(self) -> None:
        self._error(405, "method_not_allowed")

    def do_PATCH(self) -> None:
        self._error(405, "method_not_allowed")


class ServerGroup:
    def __init__(self, coordinator: Coordinator):
        api = coordinator.config["api"]
        self.coordinator = coordinator
        self.owner = _Server((api["host"], api["owner_port"]), coordinator, role="owner")
        self.public = _Server((api["host"], api["public_port"]), coordinator, role="public")
        self.owner_thread = threading.Thread(target=self.owner.serve_forever, kwargs={"poll_interval": 0.2}, name="LocalAIArbiterOwnerHTTP", daemon=True)
        self.public_thread = threading.Thread(target=self.public.serve_forever, kwargs={"poll_interval": 0.2}, name="LocalAIArbiterPublicHTTP", daemon=True)

    def start(self) -> None:
        self.coordinator.start()
        self.owner_thread.start()
        self.public_thread.start()

    def close(self) -> None:
        for server in (self.owner, self.public):
            server.shutdown()
        for thread in (self.owner_thread, self.public_thread):
            thread.join(timeout=10)
        for server in (self.owner, self.public):
            server.server_close()
        self.coordinator.close()


def serve(paths: AppPaths) -> None:
    lock = SingleInstance(paths.home)
    group = ServerGroup(Coordinator(paths))
    try:
        group.start()
        LOG.info("LocalAIArbiter %s listening on %s", VERSION, paths.home)
        while group.public_thread.is_alive() and group.owner_thread.is_alive():
            group.public_thread.join(timeout=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        group.close()
        lock.close()
