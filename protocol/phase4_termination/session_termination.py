
"""
SAR-Sec FANET
Phase 4: Session Termination Management

Coordinates controlled session termination.

Responsibilities:
    - Validate session termination requests.
    - Transition sessions into terminal states.
    - Close associated secure channels.
    - Optionally revoke session keys.
    - Archive session metadata.
    - Maintain termination statistics.

Security:
    - Terminated sessions cannot be reactivated.
    - Termination is idempotent for the same session.
    - Cryptographic keys are never included in audit records.
    - Failed cleanup operations are reported explicitly.
"""

from __future__ import annotations

import threading
import time
import uuid

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional


# ============================================================
# ENUMERATIONS
# ============================================================

class TerminationReason(str, Enum):

    NORMAL = "NORMAL"

    EXPIRED = "EXPIRED"

    REVOKED = "REVOKED"

    SECURITY_VIOLATION = "SECURITY_VIOLATION"

    CONNECTION_LOST = "CONNECTION_LOST"

    ADMINISTRATIVE = "ADMINISTRATIVE"


class TerminationStatus(str, Enum):

    PENDING = "PENDING"

    COMPLETED = "COMPLETED"

    PARTIALLY_COMPLETED = "PARTIALLY_COMPLETED"

    FAILED = "FAILED"


# ============================================================
# EXCEPTIONS
# ============================================================

class SessionTerminationError(Exception):
    """Base exception for session termination."""


class SessionTerminationValidationError(SessionTerminationError):
    """Invalid termination request."""


class SessionTerminationStateError(SessionTerminationError):
    """Invalid session state for termination."""


class SessionTerminationOperationError(SessionTerminationError):
    """Termination operation failed."""


# ============================================================
# CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class SessionTerminationConfig:

    archive_sessions: bool = True

    revoke_key_on_security_violation: bool = True

    require_termination_reason: bool = True

    def __post_init__(self):

        for name in (
            "archive_sessions",
            "revoke_key_on_security_violation",
            "require_termination_reason",
        ):
            if not isinstance(getattr(self, name), bool):
                raise SessionTerminationValidationError(
                    f"{name} must be boolean."
                )


# ============================================================
# TERMINATION RECORD
# ============================================================

@dataclass
class TerminationRecord:

    termination_id: str

    session_id: str

    initiator_id: str

    responder_id: str

    reason: TerminationReason

    requested_at: float

    status: TerminationStatus = TerminationStatus.PENDING

    completed_at: Optional[float] = None

    channel_closed: bool = False

    key_revoked: bool = False

    archived: bool = False

    failure_reasons: Optional[list] = None

    def to_dict(self) -> Dict[str, Any]:

        return {
            "termination_id": self.termination_id,
            "session_id": self.session_id,
            "initiator_id": self.initiator_id,
            "responder_id": self.responder_id,
            "reason": self.reason.value,
            "requested_at": self.requested_at,
            "status": self.status.value,
            "completed_at": self.completed_at,
            "channel_closed": self.channel_closed,
            "key_revoked": self.key_revoked,
            "archived": self.archived,
            "failure_reasons": list(
                self.failure_reasons or []
            ),
        }


# ============================================================
# SESSION TERMINATION MANAGER
# ============================================================

class SessionTerminationManager:

    TERMINAL_STATES = {
        "TERMINATED",
        "EXPIRED",
        "REVOKED",
        "FAILED",
    }

    def __init__(
        self,
        session_archive=None,
        key_revocation_manager=None,
        config: Optional[SessionTerminationConfig] = None,
    ):

        self.session_archive = session_archive

        self.key_revocation_manager = key_revocation_manager

        self.config = config or SessionTerminationConfig()

        self._records: Dict[str, TerminationRecord] = {}

        self._terminated_sessions = set()

        self._lock = threading.RLock()

        self._statistics = {
            "termination_requests": 0,
            "successful_terminations": 0,
            "partial_terminations": 0,
            "failed_terminations": 0,
            "channels_closed": 0,
            "keys_revoked": 0,
            "sessions_archived": 0,
        }

    # ========================================================
    # SESSION NORMALIZATION
    # ========================================================

    @staticmethod
    def _normalize_session(session) -> Dict[str, Any]:

        if isinstance(session, dict):
            data = dict(session)

        elif hasattr(session, "to_dict"):
            data = session.to_dict()

        elif hasattr(session, "__dataclass_fields__"):
            from dataclasses import asdict
            data = asdict(session)

        else:
            try:
                data = vars(session)
            except TypeError as exc:
                raise SessionTerminationValidationError(
                    "Invalid session object."
                ) from exc

        if not isinstance(data, dict):
            raise SessionTerminationValidationError(
                "Invalid session metadata."
            )

        return data

    # ========================================================
    # VALIDATION
    # ========================================================

    @staticmethod
    def _validate_reason(reason) -> TerminationReason:

        if isinstance(reason, str):
            try:
                reason = TerminationReason(reason.upper())
            except ValueError as exc:
                raise SessionTerminationValidationError(
                    "Unsupported termination reason."
                ) from exc

        if not isinstance(reason, TerminationReason):
            raise SessionTerminationValidationError(
                "Invalid termination reason."
            )

        return reason

    @staticmethod
    def _validate_identity(value, field_name):

        if not isinstance(value, str) or not value.strip():
            raise SessionTerminationValidationError(
                f"{field_name} is required."
            )

        return value.strip()

    # ========================================================
    # TERMINATE SESSION
    # ========================================================

    def terminate_session(
        self,
        session,
        reason: TerminationReason = TerminationReason.NORMAL,
        secure_channel=None,
        session_key_id: Optional[str] = None,
        certificate_data=None,
    ) -> TerminationRecord:

        session_data = self._normalize_session(session)

        session_id = self._validate_identity(
            session_data.get("session_id"),
            "Session ID",
        )

        initiator_id = self._validate_identity(
            session_data.get("initiator_id"),
            "Initiator ID",
        )

        responder_id = self._validate_identity(
            session_data.get("responder_id"),
            "Responder ID",
        )

        reason = self._validate_reason(reason)

        current_state = session_data.get("state", "ACTIVE")

        if hasattr(current_state, "value"):
            current_state = current_state.value

        if not isinstance(current_state, str):
            raise SessionTerminationValidationError(
                "Invalid session state."
            )

        current_state = current_state.upper()

        with self._lock:

            self._statistics["termination_requests"] += 1

            # Idempotency: return the original record if the
            # session has already been processed.
            if session_id in self._terminated_sessions:

                existing_id = self._terminated_sessions[session_id]

                return self._records[existing_id]

            if current_state not in (
                "PENDING",
                "ESTABLISHED",
                "ACTIVE",
                "REKEYING",
                "EXPIRED",
                "REVOKED",
                "FAILED",
                "TERMINATED",
            ):
                raise SessionTerminationStateError(
                    f"Cannot terminate session in state {current_state}."
                )

            record = TerminationRecord(
                termination_id=str(uuid.uuid4()),
                session_id=session_id,
                initiator_id=initiator_id,
                responder_id=responder_id,
                reason=reason,
                requested_at=time.time(),
            )

            self._records[record.termination_id] = record

            failures = []

            # ------------------------------------------------
            # 1. Close secure channel
            # ------------------------------------------------

            if secure_channel is not None:

                try:

                    if hasattr(secure_channel, "close"):
                        secure_channel.close()

                    record.channel_closed = True

                    self._statistics["channels_closed"] += 1

                except Exception as exc:

                    failures.append(
                        f"Secure channel closure failed: {exc}"
                    )

            else:
                # No channel was supplied to this operation.
                record.channel_closed = True

            # ------------------------------------------------
            # 2. Revoke key when required
            # ------------------------------------------------

            should_revoke_key = (
                reason in (
                    TerminationReason.REVOKED,
                    TerminationReason.SECURITY_VIOLATION,
                )
                and self.config.revoke_key_on_security_violation
            )

            if should_revoke_key and session_key_id:

                if self.key_revocation_manager is None:

                    failures.append(
                        "Key revocation manager is unavailable."
                    )

                else:

                    try:

                        from protocol.phase4_termination.key_revocation import (
                            RevocationReason,
                            RevocationTarget,
                        )

                        self.key_revocation_manager.revoke(
                            identity_id=initiator_id,
                            reason=(
                                RevocationReason.SECURITY_POLICY_VIOLATION
                                if reason == TerminationReason.SECURITY_VIOLATION
                                else RevocationReason.SESSION_TERMINATED
                            ),
                            target=RevocationTarget.SESSION_KEY,
                            session_key_id=session_key_id,
                        )

                        record.key_revoked = True

                        self._statistics["keys_revoked"] += 1

                    except Exception as exc:

                        failures.append(
                            f"Session key revocation failed: {exc}"
                        )

            elif should_revoke_key and not session_key_id:

                failures.append(
                    "Session key ID is required for key revocation."
                )

            # ------------------------------------------------
            # 3. Archive session metadata
            # ------------------------------------------------

            if self.config.archive_sessions:

                if self.session_archive is None:

                    failures.append(
                        "Session archive is unavailable."
                    )

                else:

                    archive_status = self._get_archive_status(reason)

                    try:

                        self.session_archive.archive_session(
                            session=session_data,
                            termination_reason=reason.value,
                            final_status=archive_status,
                        )

                        record.archived = True

                        self._statistics["sessions_archived"] += 1

                    except Exception as exc:

                        failures.append(
                            f"Session archival failed: {exc}"
                        )

            else:
                record.archived = True

            # ------------------------------------------------
            # 4. Determine final termination status
            # ------------------------------------------------

            record.completed_at = time.time()

            record.failure_reasons = failures

            if not failures:

                record.status = TerminationStatus.COMPLETED

                self._statistics["successful_terminations"] += 1

            elif (
                record.channel_closed
                or record.key_revoked
                or record.archived
            ):

                record.status = TerminationStatus.PARTIALLY_COMPLETED

                self._statistics["partial_terminations"] += 1

            else:

                record.status = TerminationStatus.FAILED

                self._statistics["failed_terminations"] += 1

            # The channel must remain unusable even if an audit
            # or revocation operation fails.
            self._terminated_sessions[session_id] = (
                record.termination_id
            )

            if record.status != TerminationStatus.COMPLETED:

                raise SessionTerminationOperationError(
                    f"Termination incomplete: {failures}. "
                    f"Record ID: {record.termination_id}"
                )

            return record

    # ========================================================
    # ARCHIVE STATUS MAPPING
    # ========================================================

    @staticmethod
    def _get_archive_status(reason):

        from protocol.phase4_termination.session_archive import (
            ArchiveStatus,
        )

        mapping = {
            TerminationReason.NORMAL: ArchiveStatus.TERMINATED,
            TerminationReason.EXPIRED: ArchiveStatus.EXPIRED,
            TerminationReason.REVOKED: ArchiveStatus.REVOKED,
            TerminationReason.SECURITY_VIOLATION: ArchiveStatus.REVOKED,
            TerminationReason.CONNECTION_LOST: ArchiveStatus.FAILED,
            TerminationReason.ADMINISTRATIVE: ArchiveStatus.TERMINATED,
        }

        return mapping[reason]

    # ========================================================
    # TERMINATION STATUS
    # ========================================================

    def is_terminated(self, session_id: str) -> bool:

        if not isinstance(session_id, str) or not session_id.strip():
            raise SessionTerminationValidationError(
                "Session ID is required."
            )

        with self._lock:
            return session_id in self._terminated_sessions

    def get_termination(
        self,
        termination_id: str,
    ) -> Optional[Dict[str, Any]]:

        with self._lock:

            record = self._records.get(termination_id)

            return record.to_dict() if record else None

    def get_termination_by_session(
        self,
        session_id: str,
    ) -> Optional[Dict[str, Any]]:

        with self._lock:

            termination_id = self._terminated_sessions.get(session_id)

            if termination_id is None:
                return None

            return self._records[termination_id].to_dict()

    # ========================================================
    # RECORD MANAGEMENT
    # ========================================================

    def list_terminations(
        self,
        identity_id: Optional[str] = None,
    ):

        with self._lock:

            records = list(self._records.values())

            if identity_id is not None:

                records = [
                    record
                    for record in records
                    if identity_id in (
                        record.initiator_id,
                        record.responder_id,
                    )
                ]

            return [
                record.to_dict()
                for record in records
            ]

    # ========================================================
    # STATISTICS
    # ========================================================

    def get_statistics(self) -> Dict[str, int]:

        with self._lock:
            return dict(self._statistics)
