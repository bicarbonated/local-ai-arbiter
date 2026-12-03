"""Collision-free dispatcher for registered local worker processes."""
from __future__ import annotations

import copy
import hashlib
import logging
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .configuration import (
    ConfigurationError,
    canonical_json,
    governance_for_snapshot,
    load_installation,
    preflight_model,
)
from .paths import AppPaths
from .process import WorkerTree
from .queue import TERMINAL, Queue, QueueError
from .recovery import (
    ExpectedWorkerSpec,
    ProcessIdentity,
    RecoveryController,
    RecoveryTermination,
    capture_process_identity,
    default_recovery_controller,
)
from .resources import ResourceError, check_resource_availability, probe_resource_snapshot

VERSION = "0.1.1"
PROTOCOL = "client-queue/1"
JOB_PREFIX = "Local\\LocalAIArbiter-"
LOG = logging.getLogger("local_ai_arbiter.coordinator")
_DISPATCH_EXCEPTION_LOG_INTERVAL_SECONDS = 5.0


def _capacity_wait_reason(code: str | None) -> str:
    if code in {
        "waiting_for_ram_capacity",
        "waiting_for_vram_capacity",
        "waiting_for_resource_probe",
        "waiting_for_resource_policy",
    }:
        return str(code)
    if code == "insufficient_free_ram":
        return "waiting_for_ram_capacity"
    if code == "insufficient_free_vram":
        return "waiting_for_vram_capacity"
    if isinstance(code, str) and "probe" in code:
        return "waiting_for_resource_probe"
    return "waiting_for_resource_policy"


class CoordinatorError(RuntimeError):
    def __init__(self, code: str, *, status: int = 400):
        self.code = code
        self.status = status
        super().__init__(code)


@dataclass
class _ResultEntry:
    value: dict[str, Any]
    stored_at: float


class Coordinator:
    def __init__(
        self,
        paths: AppPaths,
        *,
        recovery_controller: RecoveryController | None = None,
        recovery_interval_seconds: float = 1.0,
        recovery_empty_confirmations: int = 3,
    ):
        if not 0.01 <= float(recovery_interval_seconds) <= 60.0:
            raise ValueError("invalid_recovery_interval")
        if type(recovery_empty_confirmations) is not int or not 2 <= recovery_empty_confirmations <= 10:
            raise ValueError("invalid_recovery_empty_confirmations")
        self.paths = paths
        self.config, self.secrets = load_installation(paths)
        queue_cfg = self.config["queue"]
        self.queue = Queue(
            paths.state / "queue.sqlite3",
            max_pending=queue_cfg["max_pending"],
            per_client=queue_cfg["max_pending_per_client"],
            queue_timeout=queue_cfg["max_wait_seconds"],
            approval_timeout=queue_cfg["approval_timeout_seconds"],
        )
        self.queue.recover_after_exclusive_lock()
        self.queue.invalidate_cached_results_after_restart()
        self.worker = WorkerTree(Path(__file__).resolve().parent / "worker_bootstrap.py")
        self.contract_digest = hashlib.sha256(canonical_json(self.config)).hexdigest()
        self.payloads: dict[str, dict[str, Any]] = {}
        self.results: dict[str, _ResultEntry] = {}
        self.pending_nonces: dict[str, str] = {}
        self.stop_event = threading.Event()
        self.wake = threading.Event()
        self.thread: threading.Thread | None = None
        self._lock = threading.RLock()
        self._last_dispatch_exception_log = 0.0
        self.recovery_controller = recovery_controller or default_recovery_controller()
        self.recovery_interval_seconds = float(recovery_interval_seconds)
        self.recovery_empty_confirmations = recovery_empty_confirmations
        self.recovery_evidence: dict[str, dict[str, Any]] = {}
        self._recovery_absence_counts: dict[str, int] = {}
        self._last_recovery_check: dict[str, float] = {}

    def start(self) -> None:
        if self.thread is not None and self.thread.is_alive():
            return
        self.stop_event.clear()
        self.thread = threading.Thread(target=self._dispatch_loop, name="LocalAIArbiterDispatcher", daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.stop_event.set()
        self.wake.set()
        self.worker.force_eject()
        if self.thread is not None:
            self.thread.join(timeout=15)

    def authenticate_client(self, client_id: str | None, token: str | None) -> bool:
        if not isinstance(client_id, str) or not isinstance(token, str):
            return False
        record = self.config["clients"].get(client_id)
        if not isinstance(record, dict) or record.get("active") is not True:
            return False
        secret = self.secrets["client_credentials"].get(record["credential_ref"])
        return isinstance(secret, dict) and secret.get("client_id") == client_id and secrets.compare_digest(str(secret.get("token", "")), token)

    def authenticate_owner(self, token: str | None) -> bool:
        return isinstance(token, str) and secrets.compare_digest(self.secrets["owner_token"], token)

    def _client_policy(self, client_id: str) -> dict[str, Any]:
        record = self.config["clients"].get(client_id)
        if not isinstance(record, dict) or record.get("active") is not True:
            raise CoordinatorError("client_not_authorized", status=403)
        return record

    @staticmethod
    def _bounded_payload(payload: Any) -> dict[str, Any]:
        if not isinstance(payload, dict):
            raise CoordinatorError("payload_must_be_object")
        try:
            raw = canonical_json(payload)
        except (TypeError, ValueError):
            raise CoordinatorError("payload_not_json_serializable") from None
        if len(raw) > 2 * 1024 * 1024:
            raise CoordinatorError("payload_too_large", status=413)
        return payload

    def submit(self, client_id: str, body: dict[str, Any]) -> dict[str, Any]:
        policy = self._client_policy(client_id)
        if not isinstance(body, dict) or set(body) != {"request_id", "model_id", "operation", "payload", "admission_mode"}:
            raise CoordinatorError("request_shape_invalid")
        if body["admission_mode"] != "queue":
            raise CoordinatorError("unsupported_admission_mode")
        model_id = body["model_id"]
        operation = body["operation"]
        request_id = body["request_id"]
        if model_id not in policy["allowed_models"] or operation not in policy["allowed_operations"]:
            raise CoordinatorError("request_not_authorized", status=403)
        model = self.config["models"].get(model_id)
        if not isinstance(model, dict) or operation not in model["operations"]:
            raise CoordinatorError("model_or_operation_not_found", status=404)
        payload = self._bounded_payload(body["payload"])
        payload_digest = hashlib.sha256(canonical_json(payload)).hexdigest()
        fingerprint = hashlib.sha256(canonical_json({"model_id": model_id, "operation": operation, "admission_mode": "queue", "payload": payload})).hexdigest()
        binding_digest = hashlib.sha256(canonical_json({"client_id": client_id, "model_id": model_id, "operation": operation})).hexdigest()
        try:
            row, created = self.queue.enqueue(
                client_id=client_id,
                request_id=request_id,
                model_id=model_id,
                operation=operation,
                payload_digest=payload_digest,
                contract_digest=self.contract_digest,
                admission_mode="queue",
                idempotency_protocol=PROTOCOL,
                request_fingerprint=fingerprint,
                execution_binding_digest=binding_digest,
                tuple_authorization_revision=hashlib.sha256(canonical_json(policy)).hexdigest(),
                registry_revision=0,
            )
        except QueueError as exc:
            status = 409 if exc.code == "idempotency_conflict" else 429 if exc.code in {"queue_full", "client_queue_full"} else 400
            raise CoordinatorError(exc.code, status=status) from None
        if created:
            with self._lock:
                self.payloads[row["ticket"]] = copy.deepcopy(payload)
            self.wake.set()
        self._sweep_terminal_transients()
        return self.status(client_id, row["ticket"])

    def lookup(self, client_id: str, request_id: str) -> dict[str, Any]:
        try:
            row = self.queue.get_by_request_id(client_id, request_id)
        except QueueError as exc:
            raise CoordinatorError(exc.code, status=404 if exc.code == "not_found" else 400) from None
        return self._decorate(row)

    def status(self, client_id: str, ticket: str) -> dict[str, Any]:
        try:
            row = self.queue.get(ticket, client_id)
        except QueueError as exc:
            raise CoordinatorError(exc.code, status=404 if exc.code == "not_found" else 400) from None
        return self._decorate(row)

    def wait_status(self, client_id: str, ticket: str, *, after_revision: int, timeout_seconds: float) -> dict[str, Any]:
        current = self.status(client_id, ticket)
        if current.get("status_revision", 0) > after_revision or current["terminal"]:
            return current
        generation = self.queue.change_generation()
        self.queue.wait_for_change(generation, min(5.0, max(0.0, float(timeout_seconds))))
        current = self.status(client_id, ticket)
        current["wait_timed_out"] = current.get("status_revision", 0) <= after_revision and not current["terminal"]
        return current

    def _drop_transient(self, tickets: str | list[str] | tuple[str, ...]) -> None:
        values = [tickets] if isinstance(tickets, str) else list(tickets)
        with self._lock:
            for value in values:
                self.payloads.pop(value, None)
                self.pending_nonces.pop(value, None)

    def _sweep_terminal_transients(self) -> None:
        with self._lock:
            tickets = set(self.payloads) | set(self.pending_nonces)
        terminal: list[str] = []
        for ticket in tickets:
            try:
                row = self.queue.get_internal(ticket)
            except QueueError:
                terminal.append(ticket)
                continue
            if row.get("state") in TERMINAL:
                terminal.append(ticket)
        if terminal:
            self._drop_transient(terminal)

    def cancel(self, client_id: str, ticket: str) -> dict[str, Any]:
        try:
            row = self.queue.cancel(client_id, ticket)
        except QueueError as exc:
            raise CoordinatorError(exc.code, status=404 if exc.code == "not_found" else 400) from None
        if row.get("state") in TERMINAL:
            self._drop_transient(ticket)
        self.wake.set()
        return self.status(client_id, ticket)

    def approve(self, ticket: str, approved: bool) -> dict[str, Any]:
        with self._lock:
            nonce = self.pending_nonces.get(ticket)
        if nonce is None:
            raise CoordinatorError("approval_not_pending", status=409)
        try:
            launching = self.queue.decide_from_owner_ui(ticket, nonce, approved)
        except QueueError as exc:
            raise CoordinatorError(exc.code, status=409) from None
        with self._lock:
            self.pending_nonces.pop(ticket, None)
            if not launching:
                self.payloads.pop(ticket, None)
        self.wake.set()
        return {"ok": True, "ticket": ticket, "decision": "approved" if launching else "denied"}

    def force_eject(self, ticket: str) -> dict[str, Any]:
        try:
            row = self.queue.request_force_eject(ticket)
        except QueueError as exc:
            raise CoordinatorError(exc.code, status=409) from None
        stopped = self.worker.force_eject(expected_job_name=row.get("job_name"))
        self.wake.set()
        if stopped:
            return {
                "ok": True,
                "ticket": ticket,
                "released": False,
                "reason_code": "force_eject_requested",
                "termination": None,
            }
        if row.get("state") != "blocked_recovery":
            return {
                "ok": False,
                "ticket": ticket,
                "released": False,
                "reason_code": "worker_not_active",
                "termination": None,
            }
        internal = self.queue.get_internal(ticket)
        identity = ProcessIdentity.from_value(internal.get("worker_identity"))
        termination: RecoveryTermination = self.recovery_controller.terminate(
            internal.get("job_name"), identity
        )
        result = self._reconcile_blocked(ticket, source="owner")
        if termination.terminated and not result["released"]:
            for _ in range(self.recovery_empty_confirmations - 1):
                expected = result["recovery"].get("expected_worker_observation")
                if not isinstance(expected, dict) or expected.get("state") != "empty":
                    break
                time.sleep(0.05)
                result = self._reconcile_blocked(ticket, source="owner")
                if result["released"]:
                    break
        termination_value = termination.to_dict()
        result["termination"] = termination_value
        result["ok"] = bool(result["released"])
        result["reason_code"] = (
            result["recovery"].get("release_reason")
            if result["released"]
            else termination.reason_code
        )
        with self._lock:
            evidence = self.recovery_evidence.get(ticket)
            if isinstance(evidence, dict):
                evidence["termination"] = copy.deepcopy(termination_value)
        return result

    def _decorate(self, row: dict[str, Any]) -> dict[str, Any]:
        result = copy.deepcopy(row)
        result["terminal"] = result.get("state") in TERMINAL
        self._expire_results()
        entry = self.results.get(result.get("ticket"))
        if entry is not None and result.get("state") == "completed":
            result["result_available"] = True
            result["result"] = copy.deepcopy(entry.value)
        else:
            result["result_available"] = False
            result.pop("result", None)
        return result

    def _expire_results(self) -> None:
        ttl = self.config["queue"]["result_ttl_seconds"]
        maximum = self.config["queue"]["max_cached_results"]
        now = time.monotonic()
        with self._lock:
            expired = [ticket for ticket, entry in self.results.items() if now - entry.stored_at >= ttl]
            for ticket in expired:
                self.results.pop(ticket, None)
                try:
                    self.queue.set_result_available(ticket, False, reason="result_cache_expired")
                except Exception:
                    pass
            while len(self.results) > maximum:
                oldest = min(self.results, key=lambda key: self.results[key].stored_at)
                self.results.pop(oldest, None)
                try:
                    self.queue.set_result_available(oldest, False, reason="result_cache_evicted")
                except Exception:
                    pass

    def service_liveness(self) -> dict[str, Any]:
        return {"ok": True, "service": "local-ai-arbiter", "version": VERSION, "dimension": "service_liveness", "model_loaded_by_health": False}

    def dispatcher_readiness(self) -> dict[str, Any]:
        active = self.queue.active()
        blocked = active is not None and active.get("state") == "blocked_recovery"
        alive = self.thread is not None and self.thread.is_alive()
        return {"ok": bool(alive and not blocked), "service": "local-ai-arbiter", "version": VERSION, "dimension": "dispatcher_readiness", "dispatcher_thread_alive": alive, "lifecycle_holder": self.queue.lifecycle_holder(), "blocked_recovery": blocked, "model_loaded_by_check": False}

    def onboarding_protocol(self) -> dict[str, Any]:
        return {"ok": True, "service": "local-ai-arbiter", "version": VERSION, "registration": "local_owner_cli", "request_api": {"supported_protocols": [PROTOCOL], "capabilities": ["request_lookup_v1", "request_fingerprint_v1", "status_revision_v1", "observational_wait_v1"]}}

    def model_catalog(self) -> dict[str, Any]:
        models = []
        for model_id, model in sorted(self.config["models"].items()):
            models.append({"model_id": model_id, "display_name": model["display_name"], "operations": list(model["operations"]), "device": model["device"], "adapter": model["adapter"]})
        return {"ok": True, "models": models}

    def owner_status(self) -> dict[str, Any]:
        with self._lock:
            recovery = copy.deepcopy(self.recovery_evidence)
        return {
            "ok": True,
            "service": self.service_liveness(),
            "readiness": self.dispatcher_readiness(),
            "queue": self.queue.snapshot(),
            "models": len(self.config["models"]),
            "clients": len(self.config["clients"]),
            "approval_mode": self.config["approval"]["mode"],
            "recovery": recovery,
        }

    @staticmethod
    def _bounded_recovery_reason(value: Any, fallback: str) -> str:
        if isinstance(value, str) and re.fullmatch(r"[a-z0-9_]{1,96}", value):
            return value
        return fallback

    def _expected_worker_spec(self, python: str) -> ExpectedWorkerSpec:
        parent = capture_process_identity(os.getpid())
        return ExpectedWorkerSpec.create(
            parent,
            str(Path(python).resolve(strict=True)),
            ("-I", "-S", "-B", str(self.worker.bootstrap)),
        )

    def _store_recovery_evidence(self, ticket: str, evidence: dict[str, Any]) -> None:
        with self._lock:
            self.recovery_evidence[ticket] = copy.deepcopy(evidence)

    def _reconcile_blocked(self, ticket: str, *, source: str) -> dict[str, Any]:
        if source not in {"automatic", "owner"}:
            raise ValueError("invalid_recovery_source")
        try:
            row = self.queue.get_internal(ticket)
        except QueueError as exc:
            raise CoordinatorError(exc.code, status=404 if exc.code == "not_found" else 409) from None
        if row.get("state") != "blocked_recovery":
            raise CoordinatorError("blocked_recovery_not_active", status=409)
        identity = ProcessIdentity.from_value(row.get("worker_identity"))
        spec = ExpectedWorkerSpec.from_value(row.get("expected_worker_spec"))
        observation = self.recovery_controller.observe(row.get("job_name"), identity)
        evidence: dict[str, Any] = {
            "source": source,
            "observed_at_unix": time.time(),
            "observation": observation.to_dict(),
            "expected_worker_observation": None,
            "absence_confirmations": 0,
            "required_absence_confirmations": self.recovery_empty_confirmations,
            "released": False,
        }
        release_reason = None
        retain_reason = self._bounded_recovery_reason(
            observation.reason_code, "recovery_observation_unknown"
        )
        if observation.tree_empty_verified:
            release_reason = f"{source}_recovery_verified_empty"
        elif identity is None and spec is not None and observation.state == "unknown":
            expected = self.recovery_controller.observe_expected_workers(spec)
            evidence["expected_worker_observation"] = expected.to_dict()
            if expected.state == "empty":
                count = self._recovery_absence_counts.get(ticket, 0) + 1
                self._recovery_absence_counts[ticket] = count
                evidence["absence_confirmations"] = count
                if count >= self.recovery_empty_confirmations:
                    release_reason = f"{source}_expected_worker_absent_verified"
                else:
                    retain_reason = "expected_worker_absence_confirmation_pending"
            else:
                self._recovery_absence_counts.pop(ticket, None)
                retain_reason = self._bounded_recovery_reason(
                    expected.reason_code, "expected_worker_observation_unknown"
                )
        else:
            self._recovery_absence_counts.pop(ticket, None)
        if release_reason is not None:
            updated = self.queue.reconcile_blocked_recovery(
                ticket,
                process_tree_empty=True,
                reason_code=release_reason,
            )
            self._recovery_absence_counts.pop(ticket, None)
            evidence["released"] = True
            evidence["release_reason"] = release_reason
        else:
            updated = self.queue.reconcile_blocked_recovery(
                ticket,
                process_tree_empty=False,
                reason_code=retain_reason,
            )
            evidence["retain_reason"] = retain_reason
        self._store_recovery_evidence(ticket, evidence)
        self.wake.set()
        return {
            "ok": True,
            "ticket": ticket,
            "state": updated["state"],
            "released": bool(evidence["released"]),
            "recovery": copy.deepcopy(evidence),
        }

    def reconcile(self, ticket: str) -> dict[str, Any]:
        return self._reconcile_blocked(ticket, source="owner")

    def _capacity_ready(self, model: dict[str, Any]) -> tuple[bool, str | None]:
        try:
            snapshot = probe_resource_snapshot()
            check_resource_availability(
                model, governance_for_snapshot(snapshot), snapshot
            )
        except ResourceError as exc:
            return False, _capacity_wait_reason(str(exc))
        profile = model["resource_profile"]
        if profile.get("minimum_free_ram_enforcement") == "queue_until_minimum_free_ram" and snapshot.available_ram_bytes < profile["minimum_free_ram_bytes"]:
            return False, "waiting_for_ram_capacity"
        if profile["gpu_required"] and profile["vram_enforcement"] == "queue_until_minimum_free_vram":
            if snapshot.free_vram_bytes is None or snapshot.free_vram_bytes < profile["minimum_free_vram_bytes"]:
                return False, "waiting_for_vram_capacity"
        return True, None

    def _dispatch_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                self._expire_results()
                self._sweep_terminal_transients()
                expired_queued = self.queue.expire_queued()
                if expired_queued:
                    self._drop_transient(expired_queued)
                active = self.queue.active()
                if active is not None:
                    if active["state"] == "blocked_recovery":
                        ticket = active["ticket"]
                        now = time.monotonic()
                        last = self._last_recovery_check.get(ticket, 0.0)
                        if now - last >= self.recovery_interval_seconds:
                            self._last_recovery_check[ticket] = now
                            result = self._reconcile_blocked(ticket, source="automatic")
                            if result["released"]:
                                continue
                        self.wake.wait(min(0.25, self.recovery_interval_seconds))
                        self.wake.clear()
                        continue
                    if active["state"] == "awaiting_approval":
                        expired = self.queue.expire_awaiting_approval()
                        if expired:
                            self._drop_transient(expired)
                        if active["ticket"] in expired:
                            continue
                    if active["state"] == "launching":
                        self._run_active(active)
                        continue
                    self.wake.wait(0.25)
                    self.wake.clear()
                    continue
                head = self.queue.peek_next()
                if head is None:
                    self.wake.wait(0.5)
                    self.wake.clear()
                    continue
                model = self.config["models"].get(head["model_id"])
                if not isinstance(model, dict):
                    claimed = self.queue.claim_next(frozenset({head["ticket"]}), expected_head_ticket=head["ticket"], require_expected_head=True)
                    if claimed is not None:
                        self.queue.finish(claimed["ticket"], state="failed", reason="model_configuration_missing", process_tree_empty=True)
                    continue
                ready, reason = self._capacity_ready(model)
                if not ready:
                    self.queue.mark_queued_wait(
                        head["ticket"],
                        reason=_capacity_wait_reason(reason),
                    )
                    self.wake.wait(1.0)
                    self.wake.clear()
                    continue
                if self.config["approval"]["mode"] == "automatic":
                    self.queue.claim_next(frozenset({head["ticket"]}), expected_head_ticket=head["ticket"], require_expected_head=True)
                else:
                    claimed = self.queue.claim_next(expected_head_ticket=head["ticket"], require_expected_head=True)
                    if claimed is not None and isinstance(claimed.get("prompt_nonce"), str):
                        with self._lock:
                            self.pending_nonces[claimed["ticket"]] = claimed["prompt_nonce"]
                self.wake.set()
            except Exception:
                now = time.monotonic()
                if now - self._last_dispatch_exception_log >= _DISPATCH_EXCEPTION_LOG_INTERVAL_SECONDS:
                    self._last_dispatch_exception_log = now
                    LOG.exception("Dispatcher iteration failed")
                self.wake.wait(0.5)
                self.wake.clear()

    def _run_active(self, row: dict[str, Any]) -> None:
        ticket = row["ticket"]
        with self._lock:
            payload = self.payloads.get(ticket)
        if payload is None:
            self.queue.finish(ticket, state="failed", reason="payload_unavailable", process_tree_empty=True)
            return
        source_model = copy.deepcopy(self.config["models"][row["model_id"]])
        try:
            model = preflight_model(source_model)
        except ConfigurationError as exc:
            reason = (
                exc.code
                if re.fullmatch(r"[a-z0-9_]{1,96}", exc.code)
                else "artifact_preflight_failed"
            )
            self.queue.finish(
                ticket,
                state="failed",
                reason=reason,
                process_tree_empty=True,
                release_evidence_status="never_acquired",
            )
            self._drop_transient(ticket)
            return
        job_name = JOB_PREFIX + ticket
        try:
            expected_worker_spec = self._expected_worker_spec(model["python"])
            self.queue.prepare_launch(
                ticket,
                job_name,
                expected_worker_spec=expected_worker_spec.to_dict(),
            )
            envelope = {
                "model": model,
                "operation": row["operation"],
                "payload": copy.deepcopy(payload),
                "adapter_sha256": hashlib.sha256((Path(__file__).resolve().parent / "adapters.py").read_bytes()).hexdigest(),
                "diagnostic_context": {"enabled": False},
            }
            outcome = self.worker.run(
                python=model["python"],
                job_name=job_name,
                envelope=envelope,
                timeout=float(model["resource_profile"]["execution_timeout_seconds"]),
                cancel=lambda: bool(self.queue.get_internal(ticket).get("cancel_requested")),
                on_created=lambda pid, name, identity: self.queue.record_worker_identity(ticket, name, pid, identity),
                on_bound=lambda pid, name, identity, start_go: (self.queue.running(ticket, name, pid, identity), start_go()),
            )
            if outcome.reason == "completed" and isinstance(outcome.result, dict) and outcome.tree_empty:
                with self._lock:
                    self.results[ticket] = _ResultEntry(copy.deepcopy(outcome.result), time.monotonic())
                self.queue.finish(ticket, state="completed", reason="completed", process_tree_empty=True, diagnostic=outcome.diagnostic, result_available=True)
            else:
                state = "cancelled" if outcome.reason == "client_cancelled" else "ejected" if outcome.reason == "force_ejected_by_owner" else "failed"
                reason = outcome.reason if outcome.reason and len(outcome.reason) <= 96 else "worker_failed"
                self.queue.finish(ticket, state=state, reason=reason, process_tree_empty=outcome.tree_empty, diagnostic=outcome.diagnostic)
        except Exception:
            try:
                current = self.queue.get_internal(ticket)
                if current["state"] in {"launching", "running", "stopping"}:
                    self.queue.finish(ticket, state="failed", reason="dispatcher_execution_failed", process_tree_empty=self.worker.wait_idle(10))
            except Exception:
                pass
        finally:
            with self._lock:
                self.payloads.pop(ticket, None)
                self.pending_nonces.pop(ticket, None)
