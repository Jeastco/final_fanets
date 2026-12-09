"""
SAR-Sec Phase 4 - Key and Credential Revocation
================================================

Coordinates credential and session revocation.

Responsibilities:
- Revoke CA-issued certificates
- Revoke KMS-managed credentials
- Revoke associated session tickets
- Request termination of affected secure sessions
- Preserve revocation audit records
- Report partial failures accurately

The KMS does not manage active peer session keys.
Those keys are owned by Phase 3 secure channels.

This module operates only within the SAR-Sec simulator.
"""

from __future__ import annotations

import threading
import time
import uuid

from dataclasses import dataclass
from enum import Enum
from typing import Any, Callable, Dict, List, Optional

from core.certificate_authority import (
    CertificateAuthority,
    CertificateRevocationError,
)

from core.key_management_server import KeyManagementServer


# ============================================================
# ENUMERATIONS
# ============================================================

class RevocationReason(str, Enum):
    KEY_COMPROMISE = "KEY_COMPROMISE"
    IDENTITY_COMPROMISE = "IDENTITY_COMPROMISE"
    CERTIFICATE_EXPIRED = "CERTIFICATE_EXPIRED"
    DEVICE_LOST = "DEVICE_LOST"
    ADMINISTRATIVE = "ADMINISTRATIVE"
    SESSION_TERMINATED = "SESSION_TERMINATED"
    SECURITY_POLICY_VIOLATION = "SECURITY_POLICY_VIOLATION"


class RevocationStatus(str, Enum):
    PENDING = "PENDING"
    REVOKED = "REVOKED"
    FAILED = "FAILED"


class RevocationTarget(str, Enum):
    CERTIFICATE = "CERTIFICATE"
    CREDENTIAL = "CREDENTIAL"
    SESSION = "SESSION"
    BOTH = "BOTH"


# ============================================================
# EXCEPTIONS
# ============================================================

class KeyRevocationError(Exception):
    """Base exception for revocation operations."""


class KeyRevocationValidationError(KeyRevocationError):
    """Raised when revocation input is invalid."""


class KeyRevocationOperationError(KeyRevocationError):
    """Raised when a revocation operation fails."""

class KeyRevocationAuthorizationError(KeyRevocationError):
    """Raised when revocation authorization fails."""
# ============================================================
# CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class KeyRevocationConfig:
    require_reason: bool = True
    preserve_audit_records: bool = True

    def __post_init__(self) -> None:

        if not isinstance(self.require_reason, bool):
            raise KeyRevocationValidationError(
                "require_reason must be boolean."
            )

        if not isinstance(self.preserve_audit_records, bool):
            raise KeyRevocationValidationError(
                "preserve_audit_records must be boolean."
            )


# ============================================================
# REVOCATION RECORD
# ============================================================

@dataclass
class RevocationRecord:

    revocation_id: str
    identity_id: str

    target: RevocationTarget
    reason: RevocationReason

    requested_at: float

    status: RevocationStatus = RevocationStatus.PENDING

    certificate_id: Optional[str] = None
    credential_id: Optional[str] = None

    tickets_revoked: int = 0
    sessions_terminated: int = 0

    completed_at: Optional[float] = None
    failure_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:

        return {
            "revocation_id": self.revocation_id,
            "identity_id": self.identity_id,
            "target": self.target.value,
            "reason": self.reason.value,
            "requested_at": self.requested_at,
            "status": self.status.value,
            "certificate_id": self.certificate_id,
            "credential_id": self.credential_id,
            "tickets_revoked": self.tickets_revoked,
            "sessions_terminated": self.sessions_terminated,
            "completed_at": self.completed_at,
            "failure_reason": self.failure_reason,
        }


# ============================================================
# REVOCATION MANAGER
# ============================================================

class KeyRevocationManager:
    """
    Coordinates revocation across SAR-Sec components.

    session_terminator callback contract:

        session_terminator(identity_id) -> int

    The callback must terminate affected sessions and return
    the number of sessions terminated.
    """

    def __init__(
        self,
        certificate_authority: Optional[
            CertificateAuthority
        ] = None,
        key_management_server: Optional[
            KeyManagementServer
        ] = None,
        ticket_authority: Optional[Any] = None,
        session_terminator: Optional[
            Callable[[str], int]
        ] = None,
        config: Optional[KeyRevocationConfig] = None,
    ) -> None:

        if (
            certificate_authority is None
            and key_management_server is None
        ):
            raise KeyRevocationValidationError(
                "At least one revocation authority is required."
            )

        self.ca = certificate_authority
        self.kms = key_management_server
        self.ta = ticket_authority

        if (
            session_terminator is not None
            and not callable(session_terminator)
        ):
            raise KeyRevocationValidationError(
                "session_terminator must be callable."
            )

        self.session_terminator = session_terminator

        self.config = (
            config if config is not None
            else KeyRevocationConfig()
        )

        self._records: Dict[
            str,
            RevocationRecord,
        ] = {}

        self._lock = threading.RLock()

        self._statistics = {
            "revocation_requests": 0,
            "successful_revocations": 0,
            "failed_revocations": 0,
            "certificate_revocations": 0,
            "credential_revocations": 0,
            "tickets_revoked": 0,
            "sessions_terminated": 0,
        }

    # ========================================================
    # VALIDATION
    # ========================================================

    def _validate_request(
        self,
        identity_id: str,
        reason: RevocationReason,
        target: RevocationTarget,
    ) -> None:

        if (
            not isinstance(identity_id, str)
            or not identity_id.strip()
        ):
            raise KeyRevocationValidationError(
                "identity_id must be non-empty."
            )

        if not isinstance(reason, RevocationReason):
            raise KeyRevocationValidationError(
                "Invalid revocation reason."
            )

        if not isinstance(target, RevocationTarget):
            raise KeyRevocationValidationError(
                "Invalid revocation target."
            )

        if target in (
            RevocationTarget.CERTIFICATE,
            RevocationTarget.BOTH,
        ) and self.ca is None:

            raise KeyRevocationValidationError(
                "Certificate Authority is unavailable."
            )

        if target in (
            RevocationTarget.CREDENTIAL,
            RevocationTarget.BOTH,
        ) and self.kms is None:

            raise KeyRevocationValidationError(
                "Key Management Server is unavailable."
            )

        if target == RevocationTarget.SESSION:
            if self.session_terminator is None:
                raise KeyRevocationValidationError(
                    "Session terminator is unavailable."
                )

    # ========================================================
    # REVOKE
    # ========================================================

    def revoke(
        self,
        identity_id: str,
        reason: RevocationReason = RevocationReason.ADMINISTRATIVE,
        target: RevocationTarget = RevocationTarget.BOTH,
        certificate_id: Optional[str] = None,
        credential_id: Optional[str] = None,
    ) -> RevocationRecord:
        """
        Revoke a UAV's credentials and associated authorisations.

        For BOTH:
        - Revoke certificate
        - Revoke KMS credential
        - Revoke associated tickets
        - Terminate affected sessions

        A failure is recorded and raised.
        """

        self._validate_request(
            identity_id,
            reason,
            target,
        )

        with self._lock:

            self._statistics["revocation_requests"] += 1

            record = RevocationRecord(
                revocation_id=(
                    "REV_" + uuid.uuid4().hex.upper()
                ),
                identity_id=identity_id,
                target=target,
                reason=reason,
                requested_at=time.time(),
            )

            self._records[
                record.revocation_id
            ] = record

            try:

                # --------------------------------------------
                # Certificate revocation
                # --------------------------------------------

                if target in (
                    RevocationTarget.CERTIFICATE,
                    RevocationTarget.BOTH,
                ):

                    if certificate_id is None:

                        certificate = (
                            self.ca.get_certificate_for_subject(
                                identity_id
                            )
                        )

                        certificate_id = (
                            certificate.certificate_id
                        )

                    certificate = self.ca.get_certificate(
                        certificate_id
                    )

                    if certificate.subject_id != identity_id:
                        raise KeyRevocationOperationError(
                            "Certificate does not belong to UAV."
                        )

                    self.ca.revoke_certificate(
                        certificate_data=certificate_data,
                        reason=reason.value,
                    )

                    record.certificate_id = certificate_id

                    self._statistics[
                        "certificate_revocations"
                    ] += 1

                # --------------------------------------------
                # KMS credential revocation
                # --------------------------------------------

                if target in (
                    RevocationTarget.CREDENTIAL,
                    RevocationTarget.BOTH,
                ):

                    if credential_id is None:

                        credential = (
                            self.kms.get_active_credential_for_entity(
                                identity_id
                            )
                        )

                        if credential is None:
                            raise KeyRevocationOperationError(
                                "No active credential found for UAV."
                            )

                        credential_id = (
                            credential.credential_id
                        )

                    credential = self.kms.get_credential(
                        credential_id
                    )

                    if credential.entity_id != identity_id:
                        raise KeyRevocationOperationError(
                            "Credential does not belong to UAV."
                        )

                    self.kms.revoke_credential(
                        credential_id,
                        reason=reason.value,
                    )

                    record.credential_id = credential_id

                    self._statistics[
                        "credential_revocations"
                    ] += 1

                # --------------------------------------------
                # Ticket revocation
                # --------------------------------------------

                if (
                    self.ta is not None
                    and target != RevocationTarget.SESSION
                ):

                    record.tickets_revoked = (
                        self.ta.revoke_uav_tickets(
                            identity_id,
                            reason=reason.value,
                        )
                    )

                    self._statistics[
                        "tickets_revoked"
                    ] += record.tickets_revoked

                # --------------------------------------------
                # Session termination
                # --------------------------------------------

                if self.session_terminator is not None:

                    record.sessions_terminated = (
                        self.session_terminator(
                            identity_id
                        )
                    )

                    self._statistics[
                        "sessions_terminated"
                    ] += record.sessions_terminated

                record.status = RevocationStatus.REVOKED
                record.completed_at = time.time()

                self._statistics[
                    "successful_revocations"
                ] += 1

                return record

            except Exception as exc:

                record.status = RevocationStatus.FAILED
                record.failure_reason = str(exc)
                record.completed_at = time.time()

                self._statistics[
                    "failed_revocations"
                ] += 1

                raise KeyRevocationOperationError(
                    f"Revocation failed: {exc}"
                ) from exc

    # ========================================================
    # REVOCATION CHECKS
    # ========================================================

    def is_certificate_revoked(
        self,
        certificate_id: str,
    ) -> bool:

        if self.ca is None:
            raise KeyRevocationValidationError(
                "Certificate Authority is unavailable."
            )

        return self.ca.is_revoked(
            certificate_id
        )

    def is_credential_revoked(
        self,
        credential_id: str,
    ) -> bool:

        if self.kms is None:
            raise KeyRevocationValidationError(
                "Key Management Server is unavailable."
            )

        return self.kms.is_revoked(
            credential_id
        )

    def is_identity_revoked(
        self,
        identity_id: str,
    ) -> bool:

        with self._lock:

            return any(
                record.identity_id == identity_id
                and record.status == RevocationStatus.REVOKED
                and record.target in (
                    RevocationTarget.CERTIFICATE,
                    RevocationTarget.CREDENTIAL,
                    RevocationTarget.BOTH,
                )
                for record in self._records.values()
            )

    # ========================================================
    # RECORDS
    # ========================================================

    def get_revocation(
        self,
        revocation_id: str,
    ) -> Optional[Dict[str, Any]]:

        with self._lock:

            record = self._records.get(
                revocation_id
            )

            return (
                record.to_dict()
                if record is not None
                else None
            )

    def list_revocations(
        self,
        identity_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:

        with self._lock:

            records = list(
                self._records.values()
            )

            if identity_id is not None:

                records = [
                    record
                    for record in records
                    if record.identity_id == identity_id
                ]

            return [
                record.to_dict()
                for record in records
            ]

    # ========================================================
    # STATISTICS
    # ========================================================

    def get_statistics(self) -> Dict[str, Any]:

        with self._lock:
            return dict(self._statistics)


# ============================================================
# END OF MODULE
# ============================================================