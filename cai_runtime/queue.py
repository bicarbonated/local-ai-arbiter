"""Durable FIFO metadata; payloads and model outputs never enter this database."""

from __future__ import annotations

import hashlib
import json
import re
import secrets
import sqlite3
import threading
import time
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Any

from .recovery import ExpectedWorkerSpec
from .worker_diagnostics import (
    CONTEXT_SCHEMA,
    diagnostic_sha256,
    minimal_diagnostic,
    validate_final_diagnostic,
)

SLOT_OCCUPYING_STATES = (
    "awaiting_approval",
    "launching",
    "running",
    "stopping",
    "blocked_recovery",
)
ACTIVE = SLOT_OCCUPYING_STATES
NON_SLOT_PENDING_STATES = ("queued", "approval_pending")
REQUEST_KINDS = ("provider_worker", "client_owned_lease")
CANONICAL_ADMISSION_MODES = ("queue",)
LEGACY_ADMISSION_MODE_ALIASES = {}
ACCEPTED_ADMISSION_MODES = CANONICAL_ADMISSION_MODES + tuple(LEGACY_ADMISSION_MODE_ALIASES)
ADMISSION_MODES = CANONICAL_ADMISSION_MODES
APPROVAL_EVENTS = frozenset({
    "owner_approval_prompted", "approval_ui_shown", "approval_ui_failed",
    "owner_approved", "owner_denied", "owner_auto_approved", "approval_timeout",
})
TERMINAL = (
    "completed",
    "failed",
    "denied",
    "cancelled",
    "ejected",
    "expired",
    "interrupted",
)
ALL_STATES = NON_SLOT_PENDING_STATES + SLOT_OCCUPYING_STATES + TERMINAL
STATE_TRANSITIONS = {
    "queued": (
        "awaiting_approval",
        "approval_pending",
        "launching",
        "completed",
        "failed",
        "cancelled",
        "expired",
        "interrupted",
    ),
    "approval_pending": (
        "queued",
        "failed",
        "denied",
        "cancelled",
        "expired",
        "interrupted",
    ),
    "awaiting_approval": ("launching", "failed", "denied", "cancelled", "interrupted"),
    "launching": (
        "queued",
        "running",
        "stopping",
        "failed",
        "cancelled",
        "ejected",
        "blocked_recovery",
    ),
    "running": (
        "stopping",
        "completed",
        "failed",
        "cancelled",
        "ejected",
        "blocked_recovery",
    ),
    "stopping": ("failed", "cancelled", "ejected", "blocked_recovery"),
    "blocked_recovery": ("ejected",),
}
ID = re.compile("[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\\Z")


def require_state_transition(current: str, target: str) -> None:
    if current not in ALL_STATES or target not in ALL_STATES:
        raise QueueError("unknown_state")
    if target not in STATE_TRANSITIONS.get(current, ()):
        raise QueueError("invalid_state_transition")


class QueueError(RuntimeError):
    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def normalize_admission_mode(value: Any) -> str:
    if value in CANONICAL_ADMISSION_MODES:
        return str(value)
    normalized = LEGACY_ADMISSION_MODE_ALIASES.get(value)
    if normalized is not None:
        return normalized
    raise QueueError("invalid_admission_mode")


def body_hash(body: dict[str, Any]) -> str:
    raw = json.dumps(
        body, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class Queue:
    def __init__(
        self,
        database: Path,
        *,
        max_pending: int = 32,
        per_client: int = 4,
        queue_timeout: float = 1800,
        approval_timeout: float = 120,
    ):
        if not 1 <= per_client <= max_pending <= 1024:
            raise ValueError("invalid queue bounds")
        if not (0 < approval_timeout <= 600 and 0 < queue_timeout <= 86400):
            raise ValueError("invalid timeout")
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True)
        self.max_pending, self.per_client = (max_pending, per_client)
        self.queue_timeout, self.approval_timeout = (queue_timeout, approval_timeout)
        self._change_condition = threading.Condition()
        self._change_generation = 0
        with closing(self._connect()) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript("""
            CREATE TABLE IF NOT EXISTS requests (
              seq INTEGER PRIMARY KEY AUTOINCREMENT,
              ticket TEXT NOT NULL UNIQUE,
              client_id TEXT NOT NULL, request_id TEXT NOT NULL,
              model_id TEXT NOT NULL, operation TEXT NOT NULL,
              request_kind TEXT NOT NULL DEFAULT 'provider_worker',
              request_metadata_json TEXT,
              linked_lease_id TEXT,
              payload_digest TEXT NOT NULL, contract_digest TEXT NOT NULL,
              admission_mode TEXT NOT NULL DEFAULT 'queue',
              idempotency_protocol TEXT,
              request_fingerprint TEXT,
              execution_binding_digest TEXT,
              tuple_authorization_revision TEXT,
              registry_revision INTEGER,
              state TEXT NOT NULL, submitted REAL NOT NULL, deadline REAL NOT NULL,
              queue_order INTEGER,
              approval_deadline REAL, nonce_hash TEXT,
              approval_ui_shown INTEGER NOT NULL DEFAULT 0, approval_ui_failure_code TEXT,
              cancel_requested INTEGER NOT NULL DEFAULT 0,
              force_eject_requested INTEGER NOT NULL DEFAULT 0,
              worker_pid INTEGER,
              job_name TEXT, worker_identity_json TEXT,
              expected_worker_spec_json TEXT,
              diagnostic_json TEXT, diagnostic_sha256 TEXT,
              recovery_protocol_version INTEGER NOT NULL DEFAULT 0,
              status_revision INTEGER NOT NULL DEFAULT 0,
              result_available INTEGER NOT NULL DEFAULT 0,
              resource_released INTEGER,
              release_evidence_status TEXT NOT NULL DEFAULT 'unavailable',
              reason TEXT NOT NULL DEFAULT '', finished REAL,
              UNIQUE(client_id, request_id)
            );
            CREATE UNIQUE INDEX IF NOT EXISTS one_occupied_slot ON requests((1))
              WHERE state IN ('awaiting_approval','launching','running','stopping','blocked_recovery');
            CREATE TABLE IF NOT EXISTS events (
              seq INTEGER PRIMARY KEY AUTOINCREMENT, ticket TEXT NOT NULL,
              time REAL NOT NULL, event TEXT NOT NULL, details_json TEXT
            );
            CREATE TABLE IF NOT EXISTS lifecycle_authority (
              slot INTEGER PRIMARY KEY CHECK(slot=1),
              holder_kind TEXT NOT NULL,
              holder_id TEXT NOT NULL,
              state TEXT NOT NULL,
              metadata_json TEXT NOT NULL,
              acquired REAL NOT NULL,
              updated REAL NOT NULL
            );
            """)
            columns = {row[1] for row in db.execute("PRAGMA table_info(requests)")}
            if "force_eject_requested" not in columns:
                db.execute(
                    "ALTER TABLE requests ADD COLUMN force_eject_requested INTEGER NOT NULL DEFAULT 0"
                )
            if "worker_pid" not in columns:
                db.execute("ALTER TABLE requests ADD COLUMN worker_pid INTEGER")
            if "admission_mode" not in columns:
                db.execute(
                    "ALTER TABLE requests ADD COLUMN admission_mode TEXT NOT NULL DEFAULT 'queue'"
                )
            if "request_kind" not in columns:
                db.execute(
                    "ALTER TABLE requests ADD COLUMN request_kind TEXT NOT NULL DEFAULT 'provider_worker'"
                )
            if "request_metadata_json" not in columns:
                db.execute("ALTER TABLE requests ADD COLUMN request_metadata_json TEXT")
            if "linked_lease_id" not in columns:
                db.execute("ALTER TABLE requests ADD COLUMN linked_lease_id TEXT")
            if "worker_identity_json" not in columns:
                db.execute("ALTER TABLE requests ADD COLUMN worker_identity_json TEXT")
            if "expected_worker_spec_json" not in columns:
                db.execute("ALTER TABLE requests ADD COLUMN expected_worker_spec_json TEXT")
            if "diagnostic_json" not in columns:
                db.execute("ALTER TABLE requests ADD COLUMN diagnostic_json TEXT")
            if "diagnostic_sha256" not in columns:
                db.execute("ALTER TABLE requests ADD COLUMN diagnostic_sha256 TEXT")
            if "recovery_protocol_version" not in columns:
                db.execute(
                    "ALTER TABLE requests ADD COLUMN recovery_protocol_version INTEGER NOT NULL DEFAULT 0"
                )
            if "queue_order" not in columns:
                db.execute("ALTER TABLE requests ADD COLUMN queue_order INTEGER")
            if "approval_ui_shown" not in columns:
                db.execute("ALTER TABLE requests ADD COLUMN approval_ui_shown INTEGER NOT NULL DEFAULT 0")
            if "approval_ui_failure_code" not in columns:
                db.execute("ALTER TABLE requests ADD COLUMN approval_ui_failure_code TEXT")
            # Negotiated request identity is additive. Existing rows stay NULL and
            # retain the legacy contract-digest comparison semantics.
            for name, column_type in (
                ("idempotency_protocol", "TEXT"),
                ("request_fingerprint", "TEXT"),
                ("execution_binding_digest", "TEXT"),
                ("tuple_authorization_revision", "TEXT"),
                ("registry_revision", "INTEGER"),
                ("status_revision", "INTEGER NOT NULL DEFAULT 0"),
                ("result_available", "INTEGER NOT NULL DEFAULT 0"),
                ("resource_released", "INTEGER"),
                ("release_evidence_status", "TEXT NOT NULL DEFAULT 'unavailable'"),
            ):
                if name not in columns:
                    db.execute(f"ALTER TABLE requests ADD COLUMN {name} {column_type}")
            event_columns = {row[1] for row in db.execute("PRAGMA table_info(events)")}
            if "details_json" not in event_columns:
                db.execute("ALTER TABLE events ADD COLUMN details_json TEXT")
            # Preserve FIFO only for active rows created before queue_order existed.
            # Terminal rows are historical evidence and must not be rewritten at startup.
            db.execute(
                "UPDATE requests SET queue_order=seq WHERE queue_order IS NULL "
                "AND state IN ('approval_pending','queued','running','cancel_requested','ejecting')"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS requests_state_queue_order "
                "ON requests(state,queue_order,seq)"
            )
            db.execute(
                "CREATE INDEX IF NOT EXISTS requests_kind_state_queue_order "
                "ON requests(request_kind,state,queue_order,seq)"
            )
            db.execute("BEGIN IMMEDIATE")
            try:
                unobserved = db.execute(
                    "SELECT ticket,state FROM requests "
                    "WHERE resource_released IS NULL "
                    "AND release_evidence_status='unavailable'"
                ).fetchall()
                for row in unobserved:
                    if row["state"] in ("queued", "approval_pending"):
                        db.execute(
                            "UPDATE requests SET resource_released=1,"
                            "release_evidence_status='never_acquired' WHERE ticket=?",
                            (row["ticket"],),
                        )
                        self._event(db, row["ticket"], "resource_evidence_initialized")
                    elif row["state"] in SLOT_OCCUPYING_STATES:
                        db.execute(
                            "UPDATE requests SET resource_released=0,"
                            "release_evidence_status='holder_retained' WHERE ticket=?",
                            (row["ticket"],),
                        )
                        self._event(db, row["ticket"], "resource_evidence_initialized")
                db.execute("COMMIT")
            except BaseException:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise
            self._initialize_lifecycle_authority(db)

    @staticmethod
    def _encode_lifecycle_metadata(metadata: dict[str, Any]) -> str:
        if not isinstance(metadata, dict):
            raise QueueError("invalid_lifecycle_metadata")
        try:
            raw = json.dumps(metadata, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise QueueError("invalid_lifecycle_metadata") from exc
        if len(raw.encode("utf-8")) > 131072:
            raise QueueError("lifecycle_metadata_too_large")
        return raw

    @staticmethod
    def _public_lifecycle(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        result = dict(row)
        try:
            metadata = json.loads(result.pop("metadata_json"))
        except (TypeError, ValueError) as exc:
            raise QueueError("lifecycle_authority_inconsistent") from exc
        if not isinstance(metadata, dict):
            raise QueueError("lifecycle_authority_inconsistent")
        result["metadata"] = metadata
        return result

    @staticmethod
    def _lifecycle_row(db: sqlite3.Connection) -> sqlite3.Row | None:
        return db.execute("SELECT * FROM lifecycle_authority WHERE slot=1").fetchone()

    @staticmethod
    def _encode_expected_worker_spec(value: Any) -> str:
        spec = ExpectedWorkerSpec.from_value(value)
        if spec is None:
            raise QueueError("expected_worker_spec_invalid")
        raw = json.dumps(
            spec.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
        if len(raw.encode("utf-8")) > 16384:
            raise QueueError("expected_worker_spec_too_large")
        return raw

    @staticmethod
    def _decode_expected_worker_spec(value: Any) -> dict[str, Any] | None:
        if not value:
            return None
        try:
            decoded = json.loads(value)
        except (TypeError, ValueError):
            return None
        spec = ExpectedWorkerSpec.from_value(decoded)
        return None if spec is None else spec.to_dict()

    @staticmethod
    def _ticket_lifecycle_metadata(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        return {
            "ticket": row["ticket"],
            "client_id": row["client_id"],
            "model_id": row["model_id"],
            "operation": row["operation"],
            "job_name": row["job_name"],
            "worker_pid": row["worker_pid"],
            "worker_identity": Queue._public_row(row).get("worker_identity"),
        }

    @staticmethod
    def _validate_lifecycle_identity(holder_kind: str, holder_id: str, state: str) -> None:
        if holder_kind not in {"v2_ticket", "legacy_lease"}:
            raise QueueError("invalid_lifecycle_holder_kind")
        if not isinstance(holder_id, str) or not ID.fullmatch(holder_id):
            raise QueueError("invalid_lifecycle_holder_id")
        if not isinstance(state, str) or not re.fullmatch("[a-z0-9_]{1,64}", state):
            raise QueueError("invalid_lifecycle_state")

    def _claim_lifecycle(
        self,
        db: sqlite3.Connection,
        *,
        holder_kind: str,
        holder_id: str,
        state: str,
        metadata: dict[str, Any],
    ) -> dict[str, Any]:
        self._validate_lifecycle_identity(holder_kind, holder_id, state)
        encoded = self._encode_lifecycle_metadata(metadata)
        existing = self._public_lifecycle(self._lifecycle_row(db))
        if existing is not None:
            if existing["holder_kind"] == holder_kind and existing["holder_id"] == holder_id:
                return existing
            raise QueueError("slot_busy")
        now = time.time()
        db.execute(
            "INSERT INTO lifecycle_authority(slot,holder_kind,holder_id,state,metadata_json,acquired,updated) VALUES(1,?,?,?,?,?,?)",
            (holder_kind, holder_id, state, encoded, now, now),
        )
        if holder_kind == "v2_ticket":
            changed = db.execute(
                "UPDATE requests SET resource_released=0,"
                "release_evidence_status='holder_retained' WHERE ticket=? "
                "AND (resource_released IS NULL OR resource_released!=0 "
                "OR release_evidence_status!='holder_retained')",
                (holder_id,),
            )
            if changed.rowcount:
                self._event(db, holder_id, "resource_holder_retained")
        return self._public_lifecycle(self._lifecycle_row(db)) or {}

    def _require_lifecycle(
        self, db: sqlite3.Connection, holder_kind: str, holder_id: str
    ) -> dict[str, Any]:
        holder = self._public_lifecycle(self._lifecycle_row(db))
        if holder is None:
            raise QueueError("lifecycle_holder_not_found")
        if holder["holder_kind"] != holder_kind or holder["holder_id"] != holder_id:
            raise QueueError("lifecycle_holder_changed")
        return holder

    def _update_lifecycle(
        self,
        db: sqlite3.Connection,
        *,
        holder_kind: str,
        holder_id: str,
        state: str,
        metadata: dict[str, Any],
    ) -> dict[str, Any]:
        self._validate_lifecycle_identity(holder_kind, holder_id, state)
        self._require_lifecycle(db, holder_kind, holder_id)
        db.execute(
            "UPDATE lifecycle_authority SET state=?,metadata_json=?,updated=? WHERE slot=1",
            (state, self._encode_lifecycle_metadata(metadata), time.time()),
        )
        if holder_kind == "v2_ticket":
            changed = db.execute(
                "UPDATE requests SET resource_released=0,"
                "release_evidence_status='holder_retained' WHERE ticket=? "
                "AND (resource_released IS NULL OR resource_released!=0 "
                "OR release_evidence_status!='holder_retained')",
                (holder_id,),
            )
            if changed.rowcount:
                self._event(db, holder_id, "resource_holder_retained")
        return self._public_lifecycle(self._lifecycle_row(db)) or {}

    def _release_lifecycle(
        self,
        db: sqlite3.Connection,
        *,
        holder_kind: str,
        holder_id: str,
        process_tree_empty: bool,
        release_evidence_status: str | None = "verified_tree_empty",
    ) -> None:
        if process_tree_empty is not True:
            raise QueueError("process_tree_not_empty")
        if release_evidence_status not in (
            None,
            "never_acquired",
            "verified_tree_empty",
            "unavailable",
        ):
            raise QueueError("invalid_release_evidence_status")
        self._require_lifecycle(db, holder_kind, holder_id)
        if holder_kind == "v2_ticket" and release_evidence_status is not None:
            if release_evidence_status == "unavailable":
                db.execute(
                    "UPDATE requests SET resource_released=NULL,"
                    "release_evidence_status='unavailable' WHERE ticket=? "
                    "AND release_evidence_status NOT IN "
                    "('never_acquired','verified_tree_empty')",
                    (holder_id,),
                )
            else:
                db.execute(
                    "UPDATE requests SET resource_released=1,"
                    "release_evidence_status=? WHERE ticket=?",
                    (release_evidence_status, holder_id),
                )
        db.execute("DELETE FROM lifecycle_authority WHERE slot=1")

    def _initialize_lifecycle_authority(self, db: sqlite3.Connection) -> None:
        db.execute("BEGIN IMMEDIATE")
        try:
            placeholders = ",".join("?" for _ in SLOT_OCCUPYING_STATES)
            active_rows = db.execute(
                f"SELECT * FROM requests WHERE state IN ({placeholders}) ORDER BY seq",
                SLOT_OCCUPYING_STATES,
            ).fetchall()
            if len(active_rows) > 1:
                raise QueueError("multiple_active_slots")
            holder = self._public_lifecycle(self._lifecycle_row(db))
            if holder is None and active_rows:
                row = active_rows[0]
                self._claim_lifecycle(
                    db,
                    holder_kind="v2_ticket",
                    holder_id=row["ticket"],
                    state=row["state"],
                    metadata=self._ticket_lifecycle_metadata(row),
                )
            elif holder is not None:
                if holder["holder_kind"] == "v2_ticket":
                    if not active_rows or active_rows[0]["ticket"] != holder["holder_id"]:
                        raise QueueError("lifecycle_authority_inconsistent")
                    row = active_rows[0]
                    self._update_lifecycle(
                        db,
                        holder_kind="v2_ticket",
                        holder_id=row["ticket"],
                        state=row["state"],
                        metadata=self._ticket_lifecycle_metadata(row),
                    )
                elif active_rows:
                    raise QueueError("lifecycle_authority_inconsistent")
            db.execute("COMMIT")
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise

    def lifecycle_holder(self) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            return self._public_lifecycle(self._lifecycle_row(db))

    def claim_legacy_slot(
        self, lease_id: str, *, state: str, metadata: dict[str, Any]
    ) -> dict[str, Any]:
        with self._write() as db:
            return self._claim_lifecycle(
                db,
                holder_kind="legacy_lease",
                holder_id=lease_id,
                state=state,
                metadata=metadata,
            )

    def update_legacy_slot(
        self, lease_id: str, *, state: str, metadata: dict[str, Any]
    ) -> dict[str, Any]:
        with self._write() as db:
            return self._update_lifecycle(
                db,
                holder_kind="legacy_lease",
                holder_id=lease_id,
                state=state,
                metadata=metadata,
            )

    def release_legacy_slot(
        self, lease_id: str, *, process_tree_empty: bool
    ) -> None:
        with self._write() as db:
            self._release_lifecycle(
                db,
                holder_kind="legacy_lease",
                holder_id=lease_id,
                process_tree_empty=process_tree_empty,
            )

    def change_generation(self) -> int:
        with self._change_condition:
            return self._change_generation

    def wait_for_change(self, expected_generation: int, timeout_seconds: float) -> int:
        if type(expected_generation) is not int or expected_generation < 0:
            raise ValueError("invalid_change_generation")
        timeout = float(timeout_seconds)
        if not 0.0 <= timeout <= 5.0:
            raise ValueError("invalid_change_wait_timeout")
        with self._change_condition:
            if self._change_generation == expected_generation and timeout > 0:
                self._change_condition.wait(timeout)
            return self._change_generation

    def _notify_change(self) -> None:
        with self._change_condition:
            self._change_generation += 1
            self._change_condition.notify_all()

    def _connect(self) -> sqlite3.Connection:
        db = sqlite3.connect(str(self.database), timeout=10, isolation_level=None)
        db.row_factory = sqlite3.Row
        db.execute("PRAGMA synchronous=FULL")
        db.execute("PRAGMA busy_timeout=10000")
        return db

    @contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        db = self._connect()
        changed = False
        try:
            db.execute("BEGIN IMMEDIATE")
            before_changes = db.total_changes
            yield db
            db.execute("COMMIT")
            changed = db.total_changes > before_changes
        except BaseException:
            if db.in_transaction:
                db.execute("ROLLBACK")
            raise
        finally:
            db.close()
        if changed:
            self._notify_change()

    @staticmethod
    def _event_details_json(details: dict[str, Any] | None) -> str | None:
        if details is None:
            return None
        if not isinstance(details, dict):
            raise QueueError("invalid_event_details")

        def inspect(value: Any) -> None:
            if isinstance(value, dict):
                for key, item in value.items():
                    key_text = str(key).lower()
                    if any(marker in key_text for marker in ("nonce", "secret", "credential", "token", "payload", "prompt")):
                        raise QueueError("approval_event_contains_sensitive_data")
                    inspect(item)
            elif isinstance(value, list):
                for item in value:
                    inspect(item)
            elif value is not None and not isinstance(value, (str, int, float, bool)):
                raise QueueError("invalid_event_details")

        inspect(details)
        try:
            raw = json.dumps(details, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise QueueError("invalid_event_details") from exc
        if len(raw.encode("utf-8")) > 8192:
            raise QueueError("event_details_too_large")
        return raw

    @staticmethod
    def _event(
        db: sqlite3.Connection,
        ticket: str,
        event: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        if not re.fullmatch("[a-z0-9_]{1,96}", event):
            raise QueueError("invalid_event_name")
        db.execute(
            "UPDATE requests SET status_revision=status_revision+1 WHERE ticket=?",
            (ticket,),
        )
        db.execute(
            "INSERT INTO events(ticket,time,event,details_json) VALUES(?,?,?,?)",
            (ticket, time.time(), event, Queue._event_details_json(details)),
        )

    @staticmethod
    def _next_queue_order(db: sqlite3.Connection) -> int:
        return int(
            db.execute(
                "SELECT COALESCE(MAX(queue_order),0)+1 FROM requests"
            ).fetchone()[0]
        )

    @staticmethod
    def _encode_request_metadata(metadata: dict[str, Any] | None) -> str | None:
        if metadata is None:
            return None
        if not isinstance(metadata, dict):
            raise QueueError("invalid_request_metadata")
        try:
            raw = json.dumps(
                metadata,
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False,
            )
        except (TypeError, ValueError) as exc:
            raise QueueError("invalid_request_metadata") from exc
        if len(raw.encode("utf-8")) > 131072:
            raise QueueError("request_metadata_too_large")
        return raw

    @staticmethod
    def _decode_request_metadata(raw: Any) -> dict[str, Any] | None:
        if raw is None:
            return None
        if not isinstance(raw, str):
            raise QueueError("request_metadata_invalid")
        try:
            value = json.loads(raw)
        except (TypeError, ValueError) as exc:
            raise QueueError("request_metadata_invalid") from exc
        if not isinstance(value, dict):
            raise QueueError("request_metadata_invalid")
        return value

    @staticmethod
    def _diagnostic_context_from_row(
        row: sqlite3.Row | dict[str, Any]
    ) -> dict[str, Any]:
        value = dict(row)
        return {
            "schema_version": CONTEXT_SCHEMA,
            "enabled": True,
            "request_id": value.get("request_id"),
            "ticket": value.get("ticket"),
            "operation_id": None,
            "model_id": value.get("model_id"),
            "operation": value.get("operation"),
            "runtime_generation": {},
        }

    @staticmethod
    def _diagnostic_persistence_evidence(
        raw: Any,
        stored_digest: Any,
        *,
        status: str,
        reason: str,
    ) -> dict[str, Any]:
        observed_bytes: bytes | None
        if isinstance(raw, str):
            observed_bytes = raw.encode("utf-8", errors="replace")
        elif isinstance(raw, bytes):
            observed_bytes = bytes(raw)
        else:
            observed_bytes = None
        safe_stored = (
            stored_digest
            if isinstance(stored_digest, str)
            and re.fullmatch(r"[0-9a-f]{64}", stored_digest)
            else None
        )
        return {
            "schema_version": "local-ai-arbiter-diagnostic-persistence-evidence-v1",
            "status": status,
            "reason": reason,
            "stored_sha256": safe_stored,
            "observed_sha256": (
                hashlib.sha256(observed_bytes).hexdigest()
                if observed_bytes is not None
                else None
            ),
            "observed_bytes": (
                len(observed_bytes) if observed_bytes is not None else None
            ),
            "stored_digest_valid": safe_stored is not None,
            "content_retained": False,
            "content_reason": "persisted_diagnostic_content_not_forwarded",
        }

    @staticmethod
    def _approval_evidence(
        db: sqlite3.Connection,
        row: sqlite3.Row | dict[str, Any],
    ) -> dict[str, Any] | None:
        request = dict(row)
        ticket = request.get("ticket")
        if not isinstance(ticket, str):
            return None
        relevant_events = tuple(sorted(APPROVAL_EVENTS)) + (
            "approval_ui_failure_terminalized",
            "launch_prepared",
            "worker_identity_recorded",
            "running",
        )
        placeholders = ",".join("?" for _ in relevant_events)
        event_rows = db.execute(
            f"SELECT event,details_json FROM events WHERE ticket=? "
            f"AND event IN ({placeholders}) ORDER BY seq",
            (ticket, *relevant_events),
        ).fetchall()
        if (
            not event_rows
            and not request.get("approval_ui_shown")
            and not request.get("approval_ui_failure_code")
        ):
            return None

        decision_source: str | None = None
        auto_approve: bool | None = None
        helper_exit_classification: str | None = None
        helper_exit_code: int | None = None
        decision_recorded_at_unix_ms: int | None = None
        sequence: list[str] = []
        launch_created = request.get("job_name") is not None
        worker_created = request.get("worker_pid") is not None

        for event_row in event_rows:
            event = str(event_row["event"])
            sequence.append(event)
            if event == "launch_prepared":
                launch_created = True
            if event in {"worker_identity_recorded", "running"}:
                worker_created = True
            details: dict[str, Any] = {}
            raw = event_row["details_json"]
            if isinstance(raw, str) and raw:
                try:
                    value = json.loads(raw)
                except (TypeError, ValueError):
                    value = None
                if isinstance(value, dict):
                    details = value
            source = details.get("decision_source")
            if isinstance(source, str) and re.fullmatch("[a-z0-9_]{1,96}", source):
                decision_source = source
            observed_auto = details.get("auto_approve")
            if isinstance(observed_auto, bool):
                auto_approve = observed_auto
            helper_class = details.get("helper_exit_classification")
            if isinstance(helper_class, str) and re.fullmatch(
                "[a-z0-9_]{1,96}", helper_class
            ):
                helper_exit_classification = helper_class
            exit_code = details.get("helper_exit_code")
            if type(exit_code) is int and -65536 <= exit_code <= 65536:
                helper_exit_code = exit_code
            decision_time = details.get("decision_recorded_at_unix_ms")
            if type(decision_time) is int and decision_time > 0:
                decision_recorded_at_unix_ms = decision_time

        failure_code = request.get("approval_ui_failure_code")
        if not (
            isinstance(failure_code, str)
            and re.fullmatch("[a-z0-9_]{1,96}", failure_code)
        ):
            failure_code = None
        if helper_exit_classification is None and failure_code is not None:
            helper_exit_classification = failure_code
        return {
            "schema_version": "local-ai-arbiter-approval-evidence-v1",
            "approval_ui_shown": bool(request.get("approval_ui_shown")),
            "approval_ui_failure_code": failure_code,
            "decision_source": decision_source,
            "auto_approve": auto_approve,
            "helper_exit_classification": helper_exit_classification,
            "helper_exit_code": helper_exit_code,
            "decision_recorded_at_unix_ms": decision_recorded_at_unix_ms,
            "launch_created": bool(launch_created),
            "worker_created": bool(worker_created),
            "event_sequence": sequence,
            "restricted_content_retained": False,
        }

    @staticmethod
    def _public_row(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
        result = dict(row)
        result.pop("queue_order", None)
        result.pop("request_metadata_json", None)
        result.pop("linked_lease_id", None)
        result.pop("expected_worker_spec_json", None)
        raw = result.pop("worker_identity_json", None)
        if raw:
            try:
                value = json.loads(raw)
            except (TypeError, ValueError):
                value = None
            if isinstance(value, dict):
                result["worker_identity"] = value
        diagnostic_raw = result.pop("diagnostic_json", None)
        diagnostic_digest = result.get("diagnostic_sha256")
        if diagnostic_raw:
            persistence_status = "valid"
            persistence_reason = "persisted_diagnostic_validated"
            try:
                diagnostic = json.loads(diagnostic_raw)
                canonical = validate_final_diagnostic(diagnostic)
                observed_digest = hashlib.sha256(canonical).hexdigest()
                if not isinstance(diagnostic_digest, str):
                    persistence_status = "invalid"
                    persistence_reason = "persisted_diagnostic_digest_missing_or_invalid"
                    raise ValueError(persistence_reason)
                if observed_digest != diagnostic_digest:
                    persistence_status = "invalid"
                    persistence_reason = "persisted_diagnostic_digest_mismatch"
                    raise ValueError(persistence_reason)
            except json.JSONDecodeError:
                persistence_status = "invalid"
                persistence_reason = "persisted_diagnostic_json_invalid"
                diagnostic = minimal_diagnostic(
                    reason="persisted_diagnostic_invalid",
                    terminal_reason=str(result.get("reason") or "worker_failed"),
                    stderr=b"",
                    context=Queue._diagnostic_context_from_row(result),
                )
                result["diagnostic_sha256"] = diagnostic_sha256(diagnostic)
            except (TypeError, ValueError):
                if persistence_status == "valid":
                    persistence_status = "invalid"
                    persistence_reason = "persisted_diagnostic_schema_invalid"
                diagnostic = minimal_diagnostic(
                    reason="persisted_diagnostic_invalid",
                    terminal_reason=str(result.get("reason") or "worker_failed"),
                    stderr=b"",
                    context=Queue._diagnostic_context_from_row(result),
                )
                result["diagnostic_sha256"] = diagnostic_sha256(diagnostic)
            result["diagnostic"] = diagnostic
            result["diagnostic_persistence_evidence"] = (
                Queue._diagnostic_persistence_evidence(
                    diagnostic_raw,
                    diagnostic_digest,
                    status=persistence_status,
                    reason=persistence_reason,
                )
            )
        elif diagnostic_digest is not None:
            diagnostic = minimal_diagnostic(
                reason="persisted_diagnostic_missing",
                terminal_reason=str(result.get("reason") or "worker_failed"),
                stderr=b"",
                context=Queue._diagnostic_context_from_row(result),
            )
            result["diagnostic"] = diagnostic
            result["diagnostic_sha256"] = diagnostic_sha256(diagnostic)
            result["diagnostic_persistence_evidence"] = (
                Queue._diagnostic_persistence_evidence(
                    None,
                    diagnostic_digest,
                    status="missing",
                    reason="persisted_diagnostic_content_missing",
                )
            )
        return result

    @staticmethod
    def _diagnostic_storage(
        diagnostic: dict[str, Any] | None,
        terminal_reason: str,
        row: sqlite3.Row | dict[str, Any] | None = None,
    ) -> tuple[str | None, str | None, dict[str, Any] | None]:
        if diagnostic is None:
            return None, None, None
        try:
            canonical = validate_final_diagnostic(diagnostic)
            normalized = json.loads(canonical.decode("ascii"))
        except Exception as exc:
            normalized = minimal_diagnostic(
                reason="runtime_diagnostic_validation_failed",
                terminal_reason=terminal_reason,
                stderr=b"",
                builder_error=exc,
                context=(
                    Queue._diagnostic_context_from_row(row)
                    if row is not None
                    else None
                ),
            )
            canonical = validate_final_diagnostic(normalized)
        digest = hashlib.sha256(canonical).hexdigest()
        return canonical.decode("ascii"), digest, normalized

    @staticmethod
    def _diagnostic_event_summary(
        diagnostic: dict[str, Any] | None, digest: str | None
    ) -> dict[str, Any] | None:
        if diagnostic is None or digest is None:
            return None
        capture = diagnostic.get("capture") if isinstance(diagnostic, dict) else None
        failure = diagnostic.get("failure") if isinstance(diagnostic, dict) else None
        execution = diagnostic.get("execution") if isinstance(diagnostic, dict) else None
        category = (failure or {}).get("category") if isinstance(failure, dict) else None
        stage = (execution or {}).get("failure_stage") if isinstance(execution, dict) else None
        return {
            "diagnostic_sha256": digest,
            "diagnostic_capture_status": (capture or {}).get("status")
            if isinstance(capture, dict)
            else "unavailable",
            "diagnostic_failure_category": category.get("value")
            if isinstance(category, dict)
            else None,
            "diagnostic_failure_stage": stage.get("value")
            if isinstance(stage, dict)
            else None,
        }

    @staticmethod
    def _identity_json(worker_pid: int, identity: dict[str, Any]) -> str:
        if set(identity) != {"pid", "creation_time_100ns", "image_path"}:
            raise QueueError("invalid_worker_identity")
        if (
            identity.get("pid") != worker_pid
            or type(identity.get("creation_time_100ns")) is not int
            or identity["creation_time_100ns"] <= 0
            or not isinstance(identity.get("image_path"), str)
            or not identity["image_path"]
        ):
            raise QueueError("invalid_worker_identity")
        return json.dumps(identity, sort_keys=True, separators=(",", ":"))

    def enqueue(
        self,
        *,
        client_id: str,
        request_id: str,
        model_id: str,
        operation: str,
        payload_digest: str,
        contract_digest: str,
        admission_mode: str = "queue",
        initial_state: str = "queued",
        request_kind: str = "provider_worker",
        request_metadata: dict[str, Any] | None = None,
        idempotency_protocol: str | None = None,
        request_fingerprint: str | None = None,
        execution_binding_digest: str | None = None,
        tuple_authorization_revision: str | None = None,
        registry_revision: int | None = None,
    ) -> tuple[dict[str, Any], bool]:
        for value in (client_id, request_id, model_id, operation):
            if not isinstance(value, str) or not ID.fullmatch(value):
                raise QueueError("invalid_identity")
        for value in (payload_digest, contract_digest):
            if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
                raise QueueError("invalid_digest")
        if idempotency_protocol is not None:
            if idempotency_protocol != "client-queue/1":
                raise QueueError("unsupported_protocol")
            for value in (
                request_fingerprint,
                execution_binding_digest,
                tuple_authorization_revision,
            ):
                if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{64}", value):
                    raise QueueError("invalid_digest")
            if registry_revision is not None and (
                type(registry_revision) is not int or registry_revision < 0
            ):
                raise QueueError("invalid_registry_revision")
        elif any(
            value is not None
            for value in (
                request_fingerprint,
                execution_binding_digest,
                tuple_authorization_revision,
                registry_revision,
            )
        ):
            raise QueueError("invalid_request_metadata")
        admission_mode = normalize_admission_mode(admission_mode)
        if initial_state not in ("queued", "approval_pending"):
            raise QueueError("invalid_initial_state")
        if request_kind not in REQUEST_KINDS:
            raise QueueError("invalid_request_kind")
        if request_kind == "provider_worker" and request_metadata is not None:
            raise QueueError("provider_request_metadata_forbidden")
        if request_kind == "client_owned_lease" and request_metadata is None:
            raise QueueError("client_owned_lease_metadata_required")
        request_metadata_json = self._encode_request_metadata(request_metadata)
        with self._write() as db:
            previous = db.execute(
                "SELECT * FROM requests WHERE client_id=? AND request_id=?",
                (client_id, request_id),
            ).fetchone()
            if previous is not None:
                if idempotency_protocol is not None and previous["idempotency_protocol"]:
                    if (
                        previous["idempotency_protocol"] != idempotency_protocol
                        or previous["request_fingerprint"] != request_fingerprint
                    ):
                        raise QueueError("idempotency_conflict")
                    return (dict(previous), False)
                expected = {
                    "model_id": model_id,
                    "operation": operation,
                    "payload_digest": payload_digest,
                    "contract_digest": contract_digest,
                    "admission_mode": admission_mode,
                    "request_kind": request_kind,
                    "request_metadata_json": request_metadata_json,
                }
                if any(previous[key] != value for key, value in expected.items()):
                    raise QueueError("idempotency_conflict")
                return (dict(previous), False)
            self._expire_queued(db)
            self._expire_approval_pending(db)
            pending = db.execute(
                "SELECT count(*) FROM requests WHERE state IN "
                "('queued','approval_pending')"
            ).fetchone()[0]
            own = db.execute(
                "SELECT count(*) FROM requests WHERE state IN "
                "('queued','approval_pending') AND client_id=?",
                (client_id,),
            ).fetchone()[0]
            if pending >= self.max_pending:
                raise QueueError("queue_full")
            if own >= self.per_client:
                raise QueueError("client_queue_full")
            ticket, now = (secrets.token_hex(16), time.time())
            queue_order = (
                self._next_queue_order(db)
                if initial_state == "queued"
                else None
            )
            db.execute(
                "INSERT INTO requests(ticket,client_id,request_id,model_id,operation,request_kind,request_metadata_json,linked_lease_id,payload_digest,contract_digest,admission_mode,idempotency_protocol,request_fingerprint,execution_binding_digest,tuple_authorization_revision,registry_revision,state,submitted,deadline,queue_order,resource_released,release_evidence_status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    ticket,
                    client_id,
                    request_id,
                    model_id,
                    operation,
                    request_kind,
                    request_metadata_json,
                    None,
                    payload_digest,
                    contract_digest,
                    admission_mode,
                    idempotency_protocol,
                    request_fingerprint,
                    execution_binding_digest,
                    tuple_authorization_revision,
                    registry_revision,
                    initial_state,
                    now,
                    now + self.queue_timeout,
                    queue_order,
                    1,
                    "never_acquired",
                ),
            )
            self._event(db, ticket, f"{initial_state}_{admission_mode}")
            return (
                dict(
                    db.execute(
                        "SELECT * FROM requests WHERE ticket=?", (ticket,)
                    ).fetchone()
                ),
                True,
            )

    def get_by_request_id(
        self, client_id: str, request_id: str
    ) -> dict[str, Any]:
        if not isinstance(client_id, str) or not ID.fullmatch(client_id):
            raise QueueError("invalid_identity")
        if not isinstance(request_id, str) or not ID.fullmatch(request_id):
            raise QueueError("invalid_request_id")
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT * FROM requests WHERE client_id=? AND request_id=?",
                (client_id, request_id),
            ).fetchone()
            if row is None:
                raise QueueError("not_found")
            result = self._public_row(row)
            result.pop("nonce_hash", None)
            approval_evidence = self._approval_evidence(db, row)
            if approval_evidence is not None:
                result["approval_evidence"] = approval_evidence
            return result

    def get_internal(self, ticket: str) -> dict[str, Any]:
        if not isinstance(ticket, str) or not ID.fullmatch(ticket):
            raise QueueError("invalid_ticket")
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT * FROM requests WHERE ticket=?", (ticket,)
            ).fetchone()
            if row is None:
                raise QueueError("not_found")
            result = dict(row)
            result["request_metadata"] = self._decode_request_metadata(
                result.pop("request_metadata_json", None)
            )
            identity_raw = result.pop("worker_identity_json", None)
            if identity_raw:
                try:
                    identity = json.loads(identity_raw)
                except (TypeError, ValueError):
                    identity = None
                if isinstance(identity, dict):
                    result["worker_identity"] = identity
            spec = self._decode_expected_worker_spec(
                result.pop("expected_worker_spec_json", None)
            )
            if spec is not None:
                result["expected_worker_spec"] = spec
            return result

    def _expire_queued(self, db: sqlite3.Connection) -> list[str]:
        now = time.time()
        rows = db.execute(
            "SELECT ticket FROM requests WHERE state='queued' AND deadline<=?", (now,)
        ).fetchall()
        expired: list[str] = []
        for row in rows:
            require_state_transition("queued", "expired")
            db.execute(
                "UPDATE requests SET state='expired',reason='queue_timeout',finished=?,"
                "resource_released=1,release_evidence_status='never_acquired' WHERE ticket=?",
                (now, row[0]),
            )
            self._event(db, row[0], "queue_expired")
            expired.append(str(row[0]))
        return expired

    def expire_queued(self) -> list[str]:
        with self._write() as db:
            return self._expire_queued(db)

    def _expire_approval_pending(self, db: sqlite3.Connection) -> None:
        now = time.time()
        rows = db.execute(
            "SELECT ticket,deadline,approval_deadline,approval_ui_shown,approval_ui_failure_code FROM requests "
            "WHERE state='approval_pending' AND "
            "(deadline<=? OR (approval_deadline IS NOT NULL AND approval_deadline<=?))",
            (now, now),
        ).fetchall()
        for row in rows:
            details = None
            if row["deadline"] <= now:
                state, reason, event = ("expired", "queue_timeout", "queue_timeout")
            elif row["approval_ui_failure_code"]:
                state = "failed"
                reason = str(row["approval_ui_failure_code"])
                event = "approval_ui_failure_terminalized"
                details = {"classification": reason}
            elif row["approval_ui_shown"]:
                state, reason, event = ("denied", "approval_timeout", "approval_timeout")
                details = {"classification": "visible_ui_unanswered"}
            else:
                state, reason, event = ("failed", "approval_ui_failed", "approval_ui_failed")
                details = {"classification": "visible_delivery_not_proven_before_deadline"}
            require_state_transition("approval_pending", state)
            db.execute(
                "UPDATE requests SET state=?,reason=?,nonce_hash=NULL,"
                "approval_deadline=NULL,finished=?,resource_released=1,"
                "release_evidence_status='never_acquired' WHERE ticket=?",
                (state, reason, now, row["ticket"]),
            )
            self._event(db, row["ticket"], event, details)

    def peek_next(self) -> dict[str, Any] | None:
        """Return the FIFO queued head without claiming the lifecycle slot."""
        with self._write() as db:
            self._expire_queued(db)
            self._expire_approval_pending(db)
            row = db.execute(
                "SELECT * FROM requests WHERE state='queued' "
                "ORDER BY queue_order,seq LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            result = dict(row)
            result["request_metadata"] = self._decode_request_metadata(
                result.pop("request_metadata_json", None)
            )
            return result

    def claim_next(
        self,
        preapproved_tickets: frozenset[str] = frozenset(),
        *,
        expected_head_ticket: str | None = None,
        require_expected_head: bool = False,
    ) -> dict[str, Any] | None:
        with self._write() as db:
            self._expire_queued(db)
            self._expire_approval_pending(db)
            if self._lifecycle_row(db) is not None:
                return None
            placeholders = ",".join("?" for _ in SLOT_OCCUPYING_STATES)
            if db.execute(
                f"SELECT 1 FROM requests WHERE state IN ({placeholders}) LIMIT 1",
                SLOT_OCCUPYING_STATES,
            ).fetchone():
                raise QueueError("lifecycle_authority_inconsistent")
            row = db.execute(
                "SELECT * FROM requests WHERE state='queued' "
                "ORDER BY queue_order,seq LIMIT 1"
            ).fetchone()
            if require_expected_head and (
                row is None or row["ticket"] != expected_head_ticket
            ):
                return None
            if row is None:
                return None
            if row["ticket"] in preapproved_tickets:
                state, reason = ("launching", "owner_approved")
                require_state_transition("queued", state)
                self._claim_lifecycle(
                    db,
                    holder_kind="v2_ticket",
                    holder_id=row["ticket"],
                    state=state,
                    metadata=self._ticket_lifecycle_metadata(row),
                )
                db.execute(
                    "UPDATE requests SET state='launching',reason=?,"
                    "approval_deadline=NULL,nonce_hash=NULL,"
                    "recovery_protocol_version=1 WHERE ticket=?",
                    (reason, row["ticket"]),
                )
                updated = db.execute(
                    "SELECT * FROM requests WHERE ticket=?", (row["ticket"],)
                ).fetchone()
                self._update_lifecycle(
                    db,
                    holder_kind="v2_ticket",
                    holder_id=row["ticket"],
                    state=state,
                    metadata=self._ticket_lifecycle_metadata(updated),
                )
                self._event(db, row["ticket"], "launching_owner_approved")
                result = dict(updated)
                result["preapproved"] = True
                return result
            nonce = secrets.token_hex(32)
            require_state_transition("queued", "awaiting_approval")
            self._claim_lifecycle(
                db,
                holder_kind="v2_ticket",
                holder_id=row["ticket"],
                state="awaiting_approval",
                metadata=self._ticket_lifecycle_metadata(row),
            )
            db.execute(
                "UPDATE requests SET state='awaiting_approval',approval_deadline=?,nonce_hash=? WHERE ticket=?",
                (time.time() + self.approval_timeout, hashlib.sha256(nonce.encode()).hexdigest(), row["ticket"]),
            )
            updated = db.execute("SELECT * FROM requests WHERE ticket=?", (row["ticket"],)).fetchone()
            self._update_lifecycle(
                db,
                holder_kind="v2_ticket",
                holder_id=row["ticket"],
                state="awaiting_approval",
                metadata=self._ticket_lifecycle_metadata(updated),
            )
            self._event(db, row["ticket"], "awaiting_approval")
            result = dict(updated)
            result["prompt_nonce"] = nonce
            result["preapproved"] = False
            return result

    def claim_client_owned_lease_head(
        self,
        *,
        ticket: str,
        lease_id: str,
        lifecycle_metadata: dict[str, Any],
    ) -> dict[str, Any] | None:
        if not isinstance(ticket, str) or not ID.fullmatch(ticket):
            raise QueueError("invalid_ticket")
        if not isinstance(lease_id, str) or not ID.fullmatch(lease_id):
            raise QueueError("invalid_lifecycle_holder_id")
        with self._write() as db:
            self._expire_queued(db)
            self._expire_approval_pending(db)
            if self._lifecycle_row(db) is not None:
                return None
            placeholders = ",".join("?" for _ in SLOT_OCCUPYING_STATES)
            if db.execute(
                f"SELECT 1 FROM requests WHERE state IN ({placeholders}) LIMIT 1",
                SLOT_OCCUPYING_STATES,
            ).fetchone():
                raise QueueError("lifecycle_authority_inconsistent")
            row = db.execute(
                "SELECT * FROM requests WHERE state='queued' "
                "ORDER BY queue_order,seq LIMIT 1"
            ).fetchone()
            if row is None or row["ticket"] != ticket:
                return None
            if row["request_kind"] != "client_owned_lease":
                return None
            if row["linked_lease_id"] is not None:
                raise QueueError("client_owned_lease_link_already_present")
            self._claim_lifecycle(
                db,
                holder_kind="legacy_lease",
                holder_id=lease_id,
                state="granted_unbound",
                metadata=lifecycle_metadata,
            )
            require_state_transition("queued", "completed")
            db.execute(
                "UPDATE requests SET state='completed',reason='legacy_lease_granted',"
                "finished=?,linked_lease_id=?,resource_released=0,"
                "release_evidence_status='holder_retained' WHERE ticket=?",
                (time.time(), lease_id, ticket),
            )
            self._event(db, ticket, "legacy_lease_granted")
            updated = db.execute(
                "SELECT * FROM requests WHERE ticket=?", (ticket,)
            ).fetchone()
            result = dict(updated)
            result["request_metadata"] = self._decode_request_metadata(
                result.pop("request_metadata_json", None)
            )
            return result

    def fail_queued_client_owned_lease(
        self, ticket: str, *, reason: str
    ) -> dict[str, Any]:
        if not isinstance(reason, str) or re.fullmatch("[a-z0-9_]{1,96}", reason) is None:
            raise ValueError("reason must be a bounded code")
        with self._write() as db:
            row = db.execute(
                "SELECT * FROM requests WHERE ticket=?", (ticket,)
            ).fetchone()
            if row is None:
                raise QueueError("not_found")
            if row["request_kind"] != "client_owned_lease":
                raise QueueError("request_kind_mismatch")
            if row["state"] in TERMINAL:
                return self._public_row(row)
            if row["state"] != "queued":
                raise QueueError("client_owned_lease_not_queued")
            require_state_transition("queued", "failed")
            db.execute(
                "UPDATE requests SET state='failed',reason=?,finished=?,"
                "resource_released=1,release_evidence_status='never_acquired' "
                "WHERE ticket=?",
                (reason, time.time(), ticket),
            )
            self._event(db, ticket, reason)
            return self._public_row(
                db.execute(
                    "SELECT * FROM requests WHERE ticket=?", (ticket,)
                ).fetchone()
            )

    def release_client_owned_lease(
        self,
        lease_id: str,
        *,
        queue_ticket: str | None,
        process_tree_empty: bool,
    ) -> None:
        with self._write() as db:
            linked = None
            if queue_ticket is not None:
                linked = db.execute(
                    "SELECT * FROM requests WHERE ticket=? AND request_kind='client_owned_lease'",
                    (queue_ticket,),
                ).fetchone()
                if (
                    linked is None
                    or linked["linked_lease_id"] != lease_id
                    or linked["state"] != "completed"
                ):
                    raise QueueError("client_owned_lease_link_mismatch")
            self._release_lifecycle(
                db,
                holder_kind="legacy_lease",
                holder_id=lease_id,
                process_tree_empty=process_tree_empty,
            )
            if linked is not None:
                db.execute(
                    "UPDATE requests SET reason='legacy_lease_released',"
                    "resource_released=1,release_evidence_status='verified_tree_empty' "
                    "WHERE ticket=?",
                    (queue_ticket,),
                )
                self._event(db, queue_ticket, "legacy_lease_released")

    def claim_approval_pending(self) -> dict[str, Any] | None:
        """Reserve one non-slot approval prompt and return its one-use nonce."""
        with self._write() as db:
            self._expire_approval_pending(db)
            # The owner prompt is modal. Never issue a second live prompt while
            # a prior request still has an approval deadline.
            if db.execute(
                "SELECT 1 FROM requests WHERE state='approval_pending' "
                "AND approval_deadline IS NOT NULL LIMIT 1"
            ).fetchone():
                return None
            row = db.execute(
                "SELECT * FROM requests WHERE state='approval_pending' "
                "AND approval_deadline IS NULL ORDER BY seq LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            now = time.time()
            deadline = min(row["deadline"], now + self.approval_timeout)
            if deadline <= now:
                self._expire_approval_pending(db)
                return None
            nonce = secrets.token_hex(32)
            db.execute(
                "UPDATE requests SET approval_deadline=?,nonce_hash=?,"
                "approval_ui_shown=0,approval_ui_failure_code=NULL "
                "WHERE ticket=? AND state='approval_pending' "
                "AND approval_deadline IS NULL",
                (
                    deadline,
                    hashlib.sha256(nonce.encode()).hexdigest(),
                    row["ticket"],
                ),
            )
            updated = db.execute(
                "SELECT * FROM requests WHERE ticket=?", (row["ticket"],)
            ).fetchone()
            result = dict(updated)
            result["prompt_nonce"] = nonce
            result["approval_deadline"] = deadline
            return result

    def record_approval_event(
        self,
        ticket: str,
        nonce: str,
        event: str,
        details: dict[str, Any] | None = None,
    ) -> None:
        if event not in APPROVAL_EVENTS:
            raise QueueError("approval_event_not_allowed")
        if not isinstance(nonce, str) or not nonce:
            raise QueueError("approval_binding_mismatch")
        with self._write() as db:
            row = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            if row is None or row["state"] not in {
                "approval_pending",
                "awaiting_approval",
            }:
                raise QueueError("approval_not_pending")
            digest = hashlib.sha256(nonce.encode()).hexdigest()
            if not secrets.compare_digest(digest, row["nonce_hash"] or ""):
                raise QueueError("approval_binding_mismatch")
            if row["approval_deadline"] is None:
                raise QueueError("approval_not_claimed")
            if event == "approval_ui_shown":
                db.execute(
                    "UPDATE requests SET approval_ui_shown=1,approval_ui_failure_code=NULL WHERE ticket=?",
                    (ticket,),
                )
            elif event == "approval_ui_failed":
                classification = str((details or {}).get("classification") or "approval_ui_failed")
                if not re.fullmatch("[a-z0-9_]{1,96}", classification):
                    raise QueueError("invalid_approval_ui_failure_code")
                db.execute(
                    "UPDATE requests SET approval_ui_failure_code=? WHERE ticket=?",
                    (classification, ticket),
                )
            self._event(db, ticket, event, details)

    def promote_approval_pending(
        self,
        ticket: str,
        nonce: str,
        approved: bool,
        *,
        failure_reason: str | None = None,
    ) -> bool:
        """Validate a native decision and atomically queue or terminalize it."""
        if failure_reason is not None and not re.fullmatch(
            "[a-z0-9_]{1,96}", failure_reason
        ):
            raise ValueError("invalid_failure_reason")
        if not isinstance(nonce, str) or not nonce:
            raise QueueError("approval_binding_mismatch")
        with self._write() as db:
            row = db.execute(
                "SELECT * FROM requests WHERE ticket=?", (ticket,)
            ).fetchone()
            if row is None or row["state"] != "approval_pending":
                raise QueueError("approval_not_pending")
            digest = hashlib.sha256(nonce.encode()).hexdigest()
            if not secrets.compare_digest(digest, row["nonce_hash"] or ""):
                raise QueueError("approval_binding_mismatch")
            if row["approval_deadline"] is None:
                raise QueueError("approval_not_claimed")

            now = time.time()
            if row["cancel_requested"]:
                state, reason = ("cancelled", "client_cancelled")
            elif row["deadline"] <= now:
                state, reason = ("expired", "queue_timeout")
            elif failure_reason == "approval_timeout":
                state, reason = ("denied", "approval_timeout")
            elif failure_reason is not None:
                state, reason = ("failed", failure_reason)
            elif row["approval_deadline"] <= now:
                state, reason = ("denied", "approval_timeout")
            elif approved is not True:
                state, reason = ("denied", "owner_denied")
            else:
                state, reason = ("queued", "owner_approved")

            require_state_transition("approval_pending", state)
            if state == "queued":
                queue_order = (
                    row["queue_order"]
                    if row["queue_order"] is not None
                    else self._next_queue_order(db)
                )
                finished = None
            else:
                queue_order = row["queue_order"]
                finished = now
            db.execute(
                "UPDATE requests SET state=?,reason=?,nonce_hash=NULL,"
                "approval_deadline=NULL,finished=?,queue_order=? WHERE ticket=?",
                (state, reason, finished, queue_order, ticket),
            )
            self._event(
                db,
                ticket,
                "owner_approved_queued" if state == "queued" else reason,
            )
            return state == "queued"

    def expire_awaiting_approval(self) -> list[str]:
        """Terminalize expired slot-owning approvals and release the never-started slot."""
        expired: list[str] = []
        with self._write() as db:
            now = time.time()
            rows = db.execute(
                "SELECT * FROM requests WHERE state='awaiting_approval' AND "
                "(deadline<=? OR (approval_deadline IS NOT NULL AND approval_deadline<=?))",
                (now, now),
            ).fetchall()
            for row in rows:
                if row["cancel_requested"]:
                    state, reason = ("cancelled", "client_cancelled")
                elif row["deadline"] <= now:
                    state, reason = ("expired", "queue_timeout")
                else:
                    state, reason = ("denied", "approval_timeout")
                require_state_transition("awaiting_approval", state)
                db.execute(
                    "UPDATE requests SET state=?,reason=?,nonce_hash=NULL,approval_deadline=NULL,"
                    "finished=?,resource_released=1,release_evidence_status='never_acquired' "
                    "WHERE ticket=?",
                    (state, reason, now, row["ticket"]),
                )
                self._release_lifecycle(
                    db,
                    holder_kind="v2_ticket",
                    holder_id=row["ticket"],
                    process_tree_empty=True,
                    release_evidence_status="never_acquired",
                )
                self._event(db, row["ticket"], reason)
                expired.append(row["ticket"])
        return expired

    def decide_from_owner_ui(
        self,
        ticket: str,
        nonce: str,
        approved: bool,
        *,
        failure_reason: str | None = None,
    ) -> bool:
        """Internal dispatcher call only. Deliberately not exposed by the HTTP service."""
        if failure_reason is not None and not re.fullmatch("[a-z0-9_]{1,96}", failure_reason):
            raise ValueError("invalid_failure_reason")
        with self._write() as db:
            row = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            if row is None or row["state"] != "awaiting_approval":
                raise QueueError("approval_not_pending")
            digest = hashlib.sha256(nonce.encode()).hexdigest()
            if not secrets.compare_digest(digest, row["nonce_hash"] or ""):
                raise QueueError("approval_binding_mismatch")
            state, reason = ("launching", "owner_approved")
            if row["cancel_requested"]:
                state, reason = ("cancelled", "client_cancelled")
            elif time.time() >= row["approval_deadline"]:
                state, reason = ("denied", "approval_timeout")
            elif approved is not True:
                state, reason = (("failed", failure_reason) if failure_reason else ("denied", "owner_denied"))
            require_state_transition(row["state"], state)
            protocol = 1 if state == "launching" else row["recovery_protocol_version"]
            db.execute(
                "UPDATE requests SET state=?,reason=?,nonce_hash=NULL,finished=?,recovery_protocol_version=? WHERE ticket=?",
                (state, reason, None if state == "launching" else time.time(), protocol, ticket),
            )
            updated = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            if state == "launching":
                self._update_lifecycle(
                    db,
                    holder_kind="v2_ticket",
                    holder_id=ticket,
                    state=state,
                    metadata=self._ticket_lifecycle_metadata(updated),
                )
            else:
                self._release_lifecycle(
                    db,
                    holder_kind="v2_ticket",
                    holder_id=ticket,
                    process_tree_empty=True,
                    release_evidence_status="never_acquired",
                )
            self._event(db, ticket, reason)
            return state == "launching"

    def prepare_launch(
        self,
        ticket: str,
        job_name: str,
        *,
        expected_worker_spec: dict[str, Any],
    ) -> None:
        if job_name != "Local\\LocalAIArbiter-" + ticket:
            raise QueueError("invalid_job_identity")
        encoded_spec = self._encode_expected_worker_spec(expected_worker_spec)
        with self._write() as db:
            row = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            if (
                row is None
                or row["state"] != "launching"
                or row["recovery_protocol_version"] != 1
                or row["cancel_requested"]
                or row["force_eject_requested"]
            ):
                raise QueueError("launch_cancelled_or_not_approved")
            db.execute(
                "UPDATE requests SET job_name=?,expected_worker_spec_json=?,"
                "reason='launch_prepared' WHERE ticket=?",
                (job_name, encoded_spec, ticket),
            )
            updated = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            self._update_lifecycle(
                db,
                holder_kind="v2_ticket",
                holder_id=ticket,
                state="launching",
                metadata=self._ticket_lifecycle_metadata(updated),
            )
            self._event(db, ticket, "launch_prepared")

    def record_worker_identity(
        self,
        ticket: str,
        job_name: str,
        worker_pid: int,
        identity: dict[str, Any],
    ) -> None:
        encoded = self._identity_json(worker_pid, identity)
        with self._write() as db:
            row = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            if (
                row is None
                or row["state"] != "launching"
                or row["job_name"] != job_name
                or row["cancel_requested"]
                or row["force_eject_requested"]
            ):
                raise QueueError("launch_cancelled_or_not_approved")
            db.execute(
                "UPDATE requests SET worker_pid=?,worker_identity_json=?,reason='worker_identity_recorded' WHERE ticket=?",
                (worker_pid, encoded, ticket),
            )
            updated = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            self._update_lifecycle(
                db,
                holder_kind="v2_ticket",
                holder_id=ticket,
                state="launching",
                metadata=self._ticket_lifecycle_metadata(updated),
            )
            self._event(db, ticket, "worker_identity_recorded")

    def running(
        self,
        ticket: str,
        job_name: str,
        worker_pid: int | None = None,
        worker_identity: dict[str, Any] | None = None,
    ) -> None:
        encoded = None
        if worker_identity is not None:
            if worker_pid is None:
                raise QueueError("invalid_worker_identity")
            encoded = self._identity_json(worker_pid, worker_identity)
        with self._write() as db:
            row = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            if row is None or row["state"] != "launching" or row["cancel_requested"] or row["force_eject_requested"]:
                raise QueueError("launch_cancelled_or_not_approved")
            if worker_identity is not None and (
                row["job_name"] != job_name
                or row["worker_pid"] != worker_pid
                or row["worker_identity_json"] != encoded
            ):
                raise QueueError("worker_identity_changed")
            if row["job_name"] not in (None, job_name):
                raise QueueError("job_identity_changed")
            require_state_transition(row["state"], "running")
            db.execute(
                "UPDATE requests SET state='running',job_name=?,worker_pid=?,worker_identity_json=COALESCE(?,worker_identity_json) WHERE ticket=?",
                (job_name, worker_pid, encoded, ticket),
            )
            updated = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            self._update_lifecycle(
                db,
                holder_kind="v2_ticket",
                holder_id=ticket,
                state="running",
                metadata=self._ticket_lifecycle_metadata(updated),
            )
            self._event(db, ticket, "running")

    def cancel(self, client_id: str, ticket: str) -> dict[str, Any]:
        with self._write() as db:
            row = db.execute(
                "SELECT * FROM requests WHERE ticket=? AND client_id=?",
                (ticket, client_id),
            ).fetchone()
            if row is None:
                raise QueueError("not_found")
            if row["state"] in TERMINAL:
                return dict(row)
            if row["state"] == "awaiting_approval":
                require_state_transition(row["state"], "cancelled")
                db.execute(
                    "UPDATE requests SET state='cancelled',cancel_requested=1,"
                    "reason='client_cancelled',nonce_hash=NULL,"
                    "approval_deadline=NULL,finished=?,resource_released=1,"
                    "release_evidence_status='never_acquired' WHERE ticket=?",
                    (time.time(), ticket),
                )
                self._release_lifecycle(
                    db,
                    holder_kind="v2_ticket",
                    holder_id=ticket,
                    process_tree_empty=True,
                    release_evidence_status="never_acquired",
                )
            elif row["state"] == "approval_pending":
                require_state_transition(row["state"], "cancelled")
                db.execute(
                    "UPDATE requests SET state='cancelled',cancel_requested=1,"
                    "reason='client_cancelled',nonce_hash=NULL,"
                    "approval_deadline=NULL,finished=?,resource_released=1,"
                    "release_evidence_status='never_acquired' WHERE ticket=?",
                    (time.time(), ticket),
                )
            elif row["state"] == "queued":
                require_state_transition(row["state"], "cancelled")
                db.execute(
                    "UPDATE requests SET state='cancelled',cancel_requested=1,"
                    "reason='client_cancelled',finished=?,resource_released=1,"
                    "release_evidence_status='never_acquired' WHERE ticket=?",
                    (time.time(), ticket),
                )
            else:
                db.execute(
                    "UPDATE requests SET cancel_requested=1 WHERE ticket=?", (ticket,)
                )
            self._event(db, ticket, "cancel_requested")
            return dict(
                db.execute(
                    "SELECT * FROM requests WHERE ticket=?", (ticket,)
                ).fetchone()
            )

    def active(self) -> dict[str, Any] | None:
        with closing(self._connect()) as db:
            holder = self._public_lifecycle(self._lifecycle_row(db))
            placeholders = ",".join("?" for _ in SLOT_OCCUPYING_STATES)
            rows = db.execute(
                f"SELECT * FROM requests WHERE state IN ({placeholders}) ORDER BY seq",
                SLOT_OCCUPYING_STATES,
            ).fetchall()
            if len(rows) > 1:
                raise QueueError("multiple_active_slots")
            if holder is None:
                if rows:
                    raise QueueError("lifecycle_authority_inconsistent")
                return None
            if holder["holder_kind"] == "legacy_lease":
                if rows:
                    raise QueueError("lifecycle_authority_inconsistent")
                return None
            if not rows or rows[0]["ticket"] != holder["holder_id"]:
                raise QueueError("lifecycle_authority_inconsistent")
            result = self._public_row(rows[0])
            result.pop("nonce_hash", None)
            return result

    def request_force_eject(self, ticket: str) -> dict[str, Any]:
        with self._write() as db:
            row = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            if row is None:
                raise QueueError("not_found")
            if row["state"] not in ("launching", "running", "stopping", "blocked_recovery"):
                raise QueueError("no_loaded_model_to_eject")
            if row["state"] == "blocked_recovery":
                db.execute(
                    "UPDATE requests SET force_eject_requested=1,reason='owner_force_eject_requested' WHERE ticket=?",
                    (ticket,),
                )
                target = "blocked_recovery"
            else:
                target = "stopping"
                if row["state"] != "stopping":
                    require_state_transition(row["state"], target)
                db.execute(
                    "UPDATE requests SET state='stopping',force_eject_requested=1,cancel_requested=1,reason='owner_force_eject_requested' WHERE ticket=?",
                    (ticket,),
                )
            updated = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            self._update_lifecycle(
                db,
                holder_kind="v2_ticket",
                holder_id=ticket,
                state=target,
                metadata=self._ticket_lifecycle_metadata(updated),
            )
            self._event(db, ticket, "owner_force_eject_requested")
            return dict(updated)

    def force_eject_requested(self, ticket: str) -> bool:
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT force_eject_requested FROM requests WHERE ticket=?", (ticket,)
            ).fetchone()
            if row is None:
                raise QueueError("not_found")
            return bool(row[0])

    def finish(
        self,
        ticket: str,
        *,
        state: str,
        reason: str,
        process_tree_empty: bool,
        diagnostic: dict[str, Any] | None = None,
        result_available: bool = False,
        release_evidence_status: str | None = None,
    ) -> None:
        if state not in ("completed", "failed", "cancelled", "ejected"):
            raise ValueError("invalid finish state")
        if not re.fullmatch("[a-z0-9_]{1,96}", reason):
            raise ValueError("reason must be a bounded code")
        if type(result_available) is not bool or (
            result_available and state != "completed"
        ):
            raise ValueError("invalid_result_availability")
        if release_evidence_status not in (
            None,
            "never_acquired",
            "verified_tree_empty",
            "unavailable",
        ):
            raise ValueError("invalid_release_evidence_status")
        with self._write() as db:
            row = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            if row is None or row["state"] not in ("launching", "running", "stopping"):
                raise QueueError("no_active_execution")
            diagnostic_raw, diagnostic_digest, normalized_diagnostic = (
                self._diagnostic_storage(diagnostic, reason, row)
            )
            if process_tree_empty is not True:
                state, reason = ("blocked_recovery", "process_tree_not_empty")
            require_state_transition(row["state"], state)
            if state == "blocked_recovery":
                db.execute(
                    "UPDATE requests SET state=?,reason=?,finished=NULL,"
                    "diagnostic_json=?,diagnostic_sha256=?,result_available=0,"
                    "resource_released=0,release_evidence_status='holder_retained' "
                    "WHERE ticket=?",
                    (state, reason, diagnostic_raw, diagnostic_digest, ticket),
                )
                updated = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
                self._update_lifecycle(
                    db,
                    holder_kind="v2_ticket",
                    holder_id=ticket,
                    state=state,
                    metadata=self._ticket_lifecycle_metadata(updated),
                )
            else:
                db.execute(
                    "UPDATE requests SET state=?,reason=?,finished=?,worker_pid=NULL,"
                    "job_name=NULL,worker_identity_json=NULL,expected_worker_spec_json=NULL,"
                    "diagnostic_json=?,"
                    "diagnostic_sha256=?,result_available=? WHERE ticket=?",
                    (
                        state,
                        reason,
                        time.time(),
                        diagnostic_raw,
                        diagnostic_digest,
                        int(result_available),
                        ticket,
                    ),
                )
                self._release_lifecycle(
                    db,
                    holder_kind="v2_ticket",
                    holder_id=ticket,
                    process_tree_empty=True,
                    release_evidence_status=(
                        release_evidence_status or "verified_tree_empty"
                    ),
                )
            self._event(
                db,
                ticket,
                reason,
                self._diagnostic_event_summary(
                    normalized_diagnostic, diagnostic_digest
                ),
            )

    def defer_launching_for_capacity(self, ticket: str) -> dict[str, Any]:
        """Return a never-started launching request to its original FIFO slot."""
        with self._write() as db:
            row = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            if row is None or row["state"] != "launching":
                raise QueueError("capacity_defer_not_launching")
            if (
                row["job_name"] is not None
                or row["worker_pid"] is not None
                or row["worker_identity_json"] is not None
            ):
                raise QueueError("capacity_defer_after_worker_identity")

            if row["force_eject_requested"]:
                state, reason = "ejected", "owner_force_eject_before_worker_start"
            elif row["cancel_requested"]:
                state, reason = "cancelled", "client_cancelled"
            else:
                state, reason = "queued", "waiting_for_vram_capacity"
            require_state_transition("launching", state)
            if state == "queued":
                db.execute(
                    "UPDATE requests SET state='queued',reason=?,"
                    "approval_deadline=NULL,nonce_hash=NULL,finished=NULL "
                    "WHERE ticket=?",
                    (reason, ticket),
                )
            else:
                db.execute(
                    "UPDATE requests SET state=?,reason=?,finished=?,"
                    "approval_deadline=NULL,nonce_hash=NULL WHERE ticket=?",
                    (state, reason, time.time(), ticket),
                )
            self._release_lifecycle(
                db,
                holder_kind="v2_ticket",
                holder_id=ticket,
                process_tree_empty=True,
                release_evidence_status="never_acquired",
            )
            self._event(
                db,
                ticket,
                "waiting_for_vram_capacity" if state == "queued" else reason,
            )
            updated = db.execute(
                "SELECT * FROM requests WHERE ticket=?", (ticket,)
            ).fetchone()
            return self._public_row(updated)

    def mark_queued_wait(self, ticket: str, *, reason: str) -> dict[str, Any]:
        """Publish one bounded wait reason without moving the FIFO position."""
        allowed = {
            "waiting_for_lifecycle_slot",
            "waiting_for_queue_turn",
            "waiting_for_ram_capacity",
            "waiting_for_ram_and_vram_capacity",
            "waiting_for_resource_policy",
            "waiting_for_resource_probe",
            "waiting_for_vram_capacity",
        }
        if reason not in allowed:
            raise ValueError("invalid_queue_wait_reason")
        with self._write() as db:
            self._expire_queued(db)
            row = db.execute(
                "SELECT * FROM requests WHERE ticket=?", (ticket,)
            ).fetchone()
            if row is None or row["state"] != "queued":
                raise QueueError("queue_wait_not_queued")
            if type(row["queue_order"]) is not int or row["queue_order"] < 1:
                raise QueueError("queue_wait_order_missing")
            if (
                row["job_name"] is not None
                or row["worker_pid"] is not None
                or row["worker_identity_json"] is not None
            ):
                raise QueueError("queue_wait_after_worker_identity")
            if row["reason"] != reason:
                db.execute(
                    "UPDATE requests SET reason=? WHERE ticket=?",
                    (reason, ticket),
                )
                self._event(db, ticket, reason)
            updated = db.execute(
                "SELECT * FROM requests WHERE ticket=?", (ticket,)
            ).fetchone()
            return dict(updated)

    def require_fresh_approval(
        self, ticket: str, *, reason: str = "approval_authorization_expired"
    ) -> dict[str, Any]:
        """Return a never-started FIFO request to owner approval in place."""
        if reason not in {
            "approval_authorization_expired",
            "approval_authorization_missing",
        }:
            raise ValueError("invalid_approval_refresh_reason")
        with self._write() as db:
            self._expire_queued(db)
            row = db.execute(
                "SELECT * FROM requests WHERE ticket=?", (ticket,)
            ).fetchone()
            if row is None or row["state"] != "queued":
                raise QueueError("approval_refresh_not_queued")
            if type(row["queue_order"]) is not int or row["queue_order"] < 1:
                raise QueueError("approval_refresh_queue_order_missing")
            if (
                row["job_name"] is not None
                or row["worker_pid"] is not None
                or row["worker_identity_json"] is not None
            ):
                raise QueueError("approval_refresh_after_worker_identity")
            holder = self._lifecycle_row(db)
            if (
                holder is not None
                and holder["holder_kind"] == "v2_ticket"
                and holder["holder_id"] == ticket
            ):
                raise QueueError("approval_refresh_lifecycle_active")

            now = time.time()
            if row["cancel_requested"]:
                state, result_reason = "cancelled", "client_cancelled"
            elif row["deadline"] <= now:
                state, result_reason = "expired", "queue_timeout"
            else:
                state, result_reason = "approval_pending", reason
            require_state_transition("queued", state)
            db.execute(
                "UPDATE requests SET state=?,reason=?,"
                "approval_deadline=NULL,nonce_hash=NULL,finished=? "
                "WHERE ticket=?",
                (
                    state,
                    result_reason,
                    None if state == "approval_pending" else now,
                    ticket,
                ),
            )
            self._event(
                db,
                ticket,
                "fresh_owner_approval_required"
                if state == "approval_pending"
                else result_reason,
            )
            updated = db.execute(
                "SELECT * FROM requests WHERE ticket=?", (ticket,)
            ).fetchone()
            return dict(updated)

    def reconcile_blocked_recovery(
        self,
        ticket: str,
        *,
        process_tree_empty: bool,
        reason_code: str,
    ) -> dict[str, Any]:
        if not re.fullmatch("[a-z0-9_]{1,96}", reason_code):
            raise ValueError("invalid_recovery_reason")
        with self._write() as db:
            row = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
            if row is None or row["state"] != "blocked_recovery":
                raise QueueError("blocked_recovery_not_active")
            if process_tree_empty is not True:
                db.execute("UPDATE requests SET reason=? WHERE ticket=?", (reason_code, ticket))
                updated = db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone()
                self._update_lifecycle(
                    db,
                    holder_kind="v2_ticket",
                    holder_id=ticket,
                    state="blocked_recovery",
                    metadata=self._ticket_lifecycle_metadata(updated),
                )
                self._event(db, ticket, reason_code)
                return self._public_row(updated)
            require_state_transition(row["state"], "ejected")
            db.execute(
                "UPDATE requests SET state='ejected',reason=?,finished=?,worker_pid=NULL,"
                "job_name=NULL,worker_identity_json=NULL,expected_worker_spec_json=NULL WHERE ticket=?",
                (reason_code, time.time(), ticket),
            )
            self._release_lifecycle(
                db,
                holder_kind="v2_ticket",
                holder_id=ticket,
                process_tree_empty=True,
            )
            self._event(db, ticket, reason_code)
            return self._public_row(db.execute("SELECT * FROM requests WHERE ticket=?", (ticket,)).fetchone())

    def reconcile_blocked_eject(
        self, ticket: str, *, process_tree_empty: bool
    ) -> dict[str, Any]:
        row = self.get(ticket)
        if row["state"] != "blocked_recovery" or not row["force_eject_requested"]:
            raise QueueError("blocked_recovery_not_ejectable")
        return self.reconcile_blocked_recovery(
            ticket,
            process_tree_empty=process_tree_empty,
            reason_code="owner_force_eject_verified"
            if process_tree_empty
            else "force_eject_unverified",
        )

    def recover_after_exclusive_lock(self) -> None:
        """Invalidate transient work and retain one fail-closed lifecycle holder."""
        with self._write() as db:
            holder = self._public_lifecycle(self._lifecycle_row(db))
            require_state_transition("queued", "interrupted")
            require_state_transition("approval_pending", "interrupted")
            require_state_transition("awaiting_approval", "interrupted")
            for state in ("launching", "running", "stopping"):
                require_state_transition(state, "blocked_recovery")
            for row in db.execute(
                "SELECT ticket,state,request_kind FROM requests WHERE state IN "
                "('queued','approval_pending','awaiting_approval')"
            ).fetchall():
                if (
                    row["state"] == "queued"
                    and row["request_kind"] == "client_owned_lease"
                ):
                    self._event(
                        db,
                        row["ticket"],
                        "queued_client_owned_lease_preserved_after_restart",
                    )
                    continue
                reason = (
                    "restart_payload_discarded"
                    if row["state"] == "queued"
                    else "restart_approval_invalidated"
                )
                db.execute(
                    "UPDATE requests SET state='interrupted',reason=?,"
                    "nonce_hash=NULL,approval_deadline=NULL,finished=?,"
                    "resource_released=1,release_evidence_status='never_acquired' "
                    "WHERE ticket=?",
                    (reason, time.time(), row["ticket"]),
                )
                self._event(db, row["ticket"], reason)
            safe_rows = db.execute(
                "SELECT ticket FROM requests WHERE state='launching' AND recovery_protocol_version=1 AND job_name IS NULL AND worker_pid IS NULL AND worker_identity_json IS NULL"
            ).fetchall()
            for row in safe_rows:
                require_state_transition("launching", "ejected")
                db.execute(
                    "UPDATE requests SET state='ejected',"
                    "reason='restart_before_launch_prepared_verified_empty',"
                    "finished=?,resource_released=1,"
                    "release_evidence_status='never_acquired' WHERE ticket=?",
                    (time.time(), row["ticket"]),
                )
                self._event(db, row["ticket"], "restart_before_launch_prepared_verified_empty")
            for row in db.execute(
                "SELECT ticket,state FROM requests WHERE state IN "
                "('launching','running','stopping')"
            ).fetchall():
                db.execute(
                    "UPDATE requests SET state='blocked_recovery',"
                    "reason='restart_requires_process_reconciliation',"
                    "nonce_hash=NULL,resource_released=0,"
                    "release_evidence_status='holder_retained' WHERE ticket=?",
                    (row["ticket"],),
                )
                self._event(
                    db, row["ticket"], "restart_requires_process_reconciliation"
                )
            if holder is None:
                return
            if holder["holder_kind"] == "legacy_lease":
                metadata = dict(holder["metadata"])
                metadata["restart_ambiguity"] = True
                metadata["pre_restart_state"] = holder["state"]
                self._update_lifecycle(
                    db,
                    holder_kind="legacy_lease",
                    holder_id=holder["holder_id"],
                    state="blocked_recovery",
                    metadata=metadata,
                )
                return
            row = db.execute("SELECT * FROM requests WHERE ticket=?", (holder["holder_id"],)).fetchone()
            if row is None:
                raise QueueError("lifecycle_authority_inconsistent")
            if row["state"] in TERMINAL:
                self._release_lifecycle(
                    db,
                    holder_kind="v2_ticket",
                    holder_id=row["ticket"],
                    process_tree_empty=True,
                    release_evidence_status=None,
                )
            elif row["state"] == "blocked_recovery":
                self._update_lifecycle(
                    db,
                    holder_kind="v2_ticket",
                    holder_id=row["ticket"],
                    state="blocked_recovery",
                    metadata=self._ticket_lifecycle_metadata(row),
                )
            else:
                raise QueueError("lifecycle_authority_inconsistent")

    def set_result_available(
        self, ticket: str, available: bool, *, reason: str
    ) -> None:
        if type(available) is not bool:
            raise ValueError("invalid_result_availability")
        if not re.fullmatch("[a-z0-9_]{1,96}", reason):
            raise ValueError("invalid_result_availability_reason")
        with self._write() as db:
            row = db.execute(
                "SELECT state,result_available FROM requests WHERE ticket=?",
                (ticket,),
            ).fetchone()
            if row is None:
                raise QueueError("not_found")
            if available and row["state"] != "completed":
                raise QueueError("result_available_for_noncompleted_request")
            if bool(row["result_available"]) == available:
                return
            db.execute(
                "UPDATE requests SET result_available=? WHERE ticket=?",
                (int(available), ticket),
            )
            self._event(db, ticket, reason)

    def invalidate_cached_results_after_restart(self) -> None:
        """Mark volatile results unavailable without changing terminal identity."""
        with self._write() as db:
            rows = db.execute(
                "SELECT ticket FROM requests WHERE result_available=1"
            ).fetchall()
            for row in rows:
                db.execute(
                    "UPDATE requests SET result_available=0 WHERE ticket=?",
                    (row["ticket"],),
                )
                self._event(db, row["ticket"], "result_cache_lost_after_restart")

    def get(self, ticket: str, client_id: str | None = None) -> dict[str, Any]:
        with closing(self._connect()) as db:
            db.execute("BEGIN")
            row = db.execute(
                "SELECT * FROM requests WHERE ticket=?", (ticket,)
            ).fetchone()
            if row is None or (client_id is not None and row["client_id"] != client_id):
                raise QueueError("not_found")
            result = self._public_row(row)
            result.pop("nonce_hash", None)
            approval_evidence = self._approval_evidence(db, row)
            if approval_evidence is not None:
                result["approval_evidence"] = approval_evidence
            if result["state"] == "queued":
                result["position"] = (
                    1
                    + db.execute(
                        "SELECT count(*) FROM requests WHERE state='queued' AND "
                        "(queue_order<? OR (queue_order=? AND seq<?))",
                        (row["queue_order"], row["queue_order"], row["seq"]),
                    ).fetchone()[0]
                )
            db.execute("COMMIT")
            return result

    def snapshot(self) -> list[dict[str, Any]]:
        with closing(self._connect()) as db:
            return [
                self._public_row(row)
                for row in db.execute(
                    "SELECT ticket,client_id,model_id,operation,request_kind,admission_mode,state,reason,seq,worker_pid,job_name,worker_identity_json,recovery_protocol_version,force_eject_requested FROM requests WHERE state NOT IN ('completed','failed','denied','cancelled','ejected','expired','interrupted') ORDER BY queue_order,seq"
                )
            ]
