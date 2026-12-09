
"""
SAR-Sec FANET
Phase 4: Session Archive

Maintains an audit archive of completed session metadata.

Security:
    - Does not archive session keys or private keys.
    - Does not archive raw cryptographic credentials.
    - Supports optional encrypted persistence through SecureStore.
    - Preserves historical session records.
    - Prevents duplicate session archives.

The archive is intended for protocol auditing and research analysis.
"""

from __future__ import annotations

import threading
import time
import uuid

from dataclasses import asdict, dataclass
from enum import Enum
from typing import Any, Dict, List, Optional


# ============================================================
# EXCEPTIONS
# ============================================================

class SessionArchiveError(Exception):
    """Base exception for session archive operations."""


class SessionArchiveValidationError(SessionArchiveError):
    """Invalid session archive data."""


class SessionArchiveNotFoundError(SessionArchiveError):
    """Requested archive record was not found."""


class SessionArchiveStorageError(SessionArchiveError):
    """Archive persistence operation failed."""


# ============================================================
# ENUMERATIONS
# ============================================================

class ArchiveStatus(str, Enum):

    TERMINATED = "TERMINATED"

    EXPIRED = "EXPIRED"

    REVOKED = "REVOKED"

    FAILED = "FAILED"


# ============================================================
# CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class SessionArchiveConfig:

    namespace: str = "sar_sec_session_archive"

    preserve_history: bool = True

    def __post_init__(self):

        if not isinstance(self.namespace, str) or not self.namespace.strip():
            raise SessionArchiveValidationError(
                "Archive namespace is required."
            )

        if not isinstance(self.preserve_history, bool):
            raise SessionArchiveValidationError(
                "preserve_history must be boolean."
            )


# ============================================================
# ARCHIVE RECORD
# ============================================================

@dataclass
class SessionArchiveRecord:

    archive_id: str

    session_id: str

    initiator_id: str

    responder_id: str

    final_status: ArchiveStatus

    archived_at: float

    termination_reason: str

    session_metadata: Dict[str, Any]

    def to_dict(self) -> Dict[str, Any]:

        return {
            "archive_id": self.archive_id,
            "session_id": self.session_id,
            "initiator_id": self.initiator_id,
            "responder_id": self.responder_id,
            "final_status": self.final_status.value,
            "archived_at": self.archived_at,
            "termination_reason": self.termination_reason,
            "session_metadata": dict(self.session_metadata),
        }


# ============================================================
# SESSION ARCHIVE MANAGER
# ============================================================

class SessionArchive:

    # Only explicitly approved metadata fields are archived.
    # Cryptographic material is deliberately excluded.

    SAFE_METADATA_FIELDS = {
        "session_id",
        "initiator_id",
        "responder_id",
        "state",
        "role",
        "created_at",
        "established_at",
        "expires_at",
        "terminated_at",
        "protocol_version",
        "key_generation",
        "rekey_count",
    }

    TERMINAL_STATES = {
        ArchiveStatus.TERMINATED,
        ArchiveStatus.EXPIRED,
        ArchiveStatus.REVOKED,
        ArchiveStatus.FAILED,
    }

    def __init__(
        self,
        secure_store=None,
        config: Optional[SessionArchiveConfig] = None,
    ):

        self.secure_store = secure_store

        self.config = config or SessionArchiveConfig()

        self._archives: Dict[str, SessionArchiveRecord] = {}

        self._session_index: Dict[str, str] = {}

        self._lock = threading.RLock()

        self._statistics = {
            "sessions_archived": 0,
            "duplicate_archives_rejected": 0,
            "archive_retrievals": 0,
            "storage_failures": 0,
        }

    # ========================================================
    # SESSION NORMALIZATION
    # ========================================================

    @staticmethod
    def _normalize_session(session) -> Dict[str, Any]:

        if session is None:
            raise SessionArchiveValidationError(
                "Session record is required."
            )

        if isinstance(session, dict):
            data = dict(session)

        elif hasattr(session, "to_dict"):
            data = session.to_dict()

        elif hasattr(session, "__dataclass_fields__"):
            data = asdict(session)

        else:
            data = vars(session)

        if not isinstance(data, dict):
            raise SessionArchiveValidationError(
                "Invalid session record."
            )

        return data

    @classmethod
    def _extract_safe_metadata(
        cls,
        session_data: Dict[str, Any],
    ) -> Dict[str, Any]:

        metadata = {}

        for field in cls.SAFE_METADATA_FIELDS:

            if field not in session_data:
                continue

            value = session_data[field]

            if isinstance(value, Enum):
                value = value.value

            if isinstance(value, (str, int, float, bool)) or value is None:
                metadata[field] = value

        return metadata

    # ========================================================
    # VALIDATION
    # ========================================================

    @staticmethod
    def _validate_identity(value: Any, field_name: str) -> str:

        if not isinstance(value, str) or not value.strip():
            raise SessionArchiveValidationError(
                f"{field_name} is required."
            )

        return value.strip()

    @staticmethod
    def _validate_status(status) -> ArchiveStatus:

        if isinstance(status, str):
            try:
                status = ArchiveStatus(status.upper())
            except ValueError as exc:
                raise SessionArchiveValidationError(
                    "Unsupported terminal session status."
                ) from exc

        if not isinstance(status, ArchiveStatus):
            raise SessionArchiveValidationError(
                "Invalid archive status."
            )

        return status

    # ========================================================
    # ARCHIVE SESSION
    # ========================================================

    def archive_session(
        self,
        session,
        termination_reason: str,
        final_status: ArchiveStatus = ArchiveStatus.TERMINATED,
    ) -> SessionArchiveRecord:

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

        if not isinstance(termination_reason, str):
            raise SessionArchiveValidationError(
                "Termination reason must be a string."
            )

        termination_reason = termination_reason.strip()

        if not termination_reason:
            raise SessionArchiveValidationError(
                "Termination reason is required."
            )

        if len(termination_reason) > 500:
            raise SessionArchiveValidationError(
                "Termination reason exceeds 500 characters."
            )

        final_status = self._validate_status(final_status)

        metadata = self._extract_safe_metadata(session_data)

        record = SessionArchiveRecord(
            archive_id=str(uuid.uuid4()),
            session_id=session_id,
            initiator_id=initiator_id,
            responder_id=responder_id,
            final_status=final_status,
            archived_at=time.time(),
            termination_reason=termination_reason,
            session_metadata=metadata,
        )

        with self._lock:

            if session_id in self._session_index:
                self._statistics[
                    "duplicate_archives_rejected"
                ] += 1

                raise SessionArchiveValidationError(
                    "This session has already been archived."
                )

            # Persist before reporting successful archival.
            if self.secure_store is not None:

                try:
                    self.secure_store.put_record(
                        record.archive_id,
                        record.to_dict(),
                        namespace=self.config.namespace,
                    )

                except Exception as exc:

                    self._statistics["storage_failures"] += 1

                    raise SessionArchiveStorageError(
                        "Unable to persist session archive."
                    ) from exc

            self._archives[record.archive_id] = record

            self._session_index[session_id] = record.archive_id

            self._statistics["sessions_archived"] += 1

            return record

    # ========================================================
    # RETRIEVE ARCHIVE
    # ========================================================

    def get_archive(
        self,
        archive_id: str,
    ) -> Optional[Dict[str, Any]]:

        if not isinstance(archive_id, str) or not archive_id.strip():
            raise SessionArchiveValidationError(
                "Archive ID is required."
            )

        with self._lock:

            record = self._archives.get(archive_id)

            if record is not None:

                self._statistics["archive_retrievals"] += 1

                return record.to_dict()

            if self.secure_store is not None:

                try:
                    stored_record = self.secure_store.get_record(
                        archive_id,
                        namespace=self.config.namespace,
                    )

                except Exception as exc:

                    raise SessionArchiveStorageError(
                        "Unable to retrieve archived session."
                    ) from exc

                if stored_record is not None:
                    self._statistics["archive_retrievals"] += 1
                    return stored_record

            return None

    # ========================================================
    # LOOKUP BY SESSION ID
    # ========================================================

    def get_archive_by_session(
        self,
        session_id: str,
    ) -> Optional[Dict[str, Any]]:

        if not isinstance(session_id, str) or not session_id.strip():
            raise SessionArchiveValidationError(
                "Session ID is required."
            )

        with self._lock:

            archive_id = self._session_index.get(session_id)

            if archive_id is None:
                return None

            return self.get_archive(archive_id)

    # ========================================================
    # LIST ARCHIVES
    # ========================================================

    def list_archives(
        self,
        identity_id: Optional[str] = None,
        final_status: Optional[ArchiveStatus] = None,
    ) -> List[Dict[str, Any]]:

        if identity_id is not None:
            identity_id = self._validate_identity(
                identity_id,
                "Identity ID",
            )

        if final_status is not None:
            final_status = self._validate_status(final_status)

        with self._lock:

            records = [
                record.to_dict()
                for record in self._archives.values()
            ]

            if identity_id is not None:

                records = [
                    record
                    for record in records
                    if identity_id in (
                        record["initiator_id"],
                        record["responder_id"],
                    )
                ]

            if final_status is not None:

                records = [
                    record
                    for record in records
                    if record["final_status"] == final_status.value
                ]

            return sorted(
                records,
                key=lambda item: item["archived_at"],
                reverse=True,
            )

    # ========================================================
    # SESSION ARCHIVE STATUS
    # ========================================================

    def is_archived(self, session_id: str) -> bool:

        if not isinstance(session_id, str) or not session_id.strip():
            raise SessionArchiveValidationError(
                "Session ID is required."
            )

        with self._lock:
            return session_id in self._session_index

    # ========================================================
    # STATISTICS
    # ========================================================

    def get_statistics(self) -> Dict[str, int]:

        with self._lock:
            return dict(self._statistics)

    # ========================================================
    # HEALTH STATUS
    # ========================================================

    def get_status(self) -> Dict[str, Any]:

        with self._lock:

            return {
                "component": "SessionArchive",
                "status": "OPERATIONAL",
                "storage_enabled": self.secure_store is not None,
                "preserve_history": self.config.preserve_history,
                "archive_count": len(self._archives),
                "statistics": self.get_statistics(),
            }
