"""
SAR-Sec FANET
Phase 2: Ticket Authority

Issues and validates ECDSA-signed authorization tickets
for authenticated UAV-to-UAV communication.

Cryptography:
    ECDSA - SECP256R1 - SHA256

Certificate format:
    X.509 PEM

Responsibilities:
    - Validate authenticated UAV registration
    - Validate X.509 certificates
    - Issue signed authorization tickets
    - Bind tickets to UAV identities and sessions
    - Validate signatures and expiration
    - Prevent ticket replay
    - Revoke and renew tickets
    - Maintain ticket statistics

The Ticket Authority does not generate AES session keys.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import math
import threading
import time
import uuid

from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from core.certificate_authority import CertificateAuthority


# ============================================================
# EXCEPTIONS
# ============================================================

class TicketAuthorityError(Exception):
    """Base exception for Ticket Authority operations."""


class TicketAuthenticationError(TicketAuthorityError):
    """Raised when a UAV is not authenticated."""


class TicketValidationError(TicketAuthorityError):
    """Raised when ticket validation fails."""


class TicketExpiredError(TicketValidationError):
    """Raised when a ticket has expired."""


class TicketRevokedError(TicketValidationError):
    """Raised when a ticket has been revoked."""


class TicketReplayError(TicketValidationError):
    """Raised when a ticket is reused."""


# ============================================================
# CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class TicketAuthorityConfig:

    authority_id: str = "SAR-SEC-TA-001"

    ticket_validity_seconds: int = 300

    maximum_clock_skew_seconds: int = 30

    maximum_active_tickets_per_uav: int = 5

    require_registered_uav: bool = True

    require_valid_certificate: bool = True

    def __post_init__(self):

        if (
            not isinstance(self.authority_id, str)
            or not self.authority_id.strip()
        ):
            raise ValueError(
                "authority_id must be a non-empty string."
            )

        for name in (
            "ticket_validity_seconds",
            "maximum_clock_skew_seconds",
            "maximum_active_tickets_per_uav",
        ):
            value = getattr(self, name)

            if type(value) is not int:
                raise ValueError(
                    f"{name} must be an integer."
                )

        if self.ticket_validity_seconds <= 0:
            raise ValueError(
                "Ticket validity must be positive."
            )

        if self.maximum_clock_skew_seconds < 0:
            raise ValueError(
                "Clock skew cannot be negative."
            )

        if self.maximum_active_tickets_per_uav <= 0:
            raise ValueError(
                "Maximum active tickets must be positive."
            )

        if not isinstance(self.require_registered_uav, bool):
            raise ValueError(
                "require_registered_uav must be boolean."
            )

        if not isinstance(self.require_valid_certificate, bool):
            raise ValueError(
                "require_valid_certificate must be boolean."
            )


# ============================================================
# TICKET AUTHORITY
# ============================================================

class TicketAuthority:
    """
    SAR-Sec authorization ticket issuer.

    Tickets are signed using ECDSA P-256 with SHA-256.

    Each ticket contains:
        - Ticket identifier
        - Session identifier
        - Initiator UAV
        - Optional responder UAV
        - Issuance timestamp
        - Expiration timestamp
        - Permissions
        - Certificate fingerprint
        - Authority signature

    Session encryption keys are never included.
    """

    def __init__(
        self,
        certificate_authority: CertificateAuthority,
        authentication_server: Any = None,
        config: Optional[TicketAuthorityConfig] = None,
    ):

        if not isinstance(
            certificate_authority,
            CertificateAuthority,
        ):
            raise TicketAuthorityError(
                "A valid CertificateAuthority is required."
            )

        self.ca = certificate_authority

        self.authentication_server = authentication_server

        self.config = config or TicketAuthorityConfig()

        self._signing_private_key = ec.generate_private_key(
            ec.SECP256R1()
        )

        self._signing_public_key = (
            self._signing_private_key.public_key()
        )

        self._tickets: Dict[str, Dict[str, Any]] = {}

        self._revoked_tickets: Dict[str, str] = {}

        self._ticket_sessions: Dict[str, set[str]] = {}

        self._lock = threading.RLock()

        self._statistics = {
            "requests_received": 0,
            "tickets_issued": 0,
            "tickets_validated": 0,
            "tickets_rejected": 0,
            "tickets_revoked": 0,
            "tickets_renewed": 0,
            "expired_tickets": 0,
            "replay_rejections": 0,
        }

    # ========================================================
    # PUBLIC KEY
    # ========================================================

    def get_public_key(self) -> bytes:

        return self._signing_public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    def get_public_key_base64(self) -> str:

        return base64.b64encode(
            self.get_public_key()
        ).decode("ascii")

    # ========================================================
    # CERTIFICATE FINGERPRINT
    # ========================================================

    @staticmethod
    def _certificate_fingerprint(
        certificate_data: bytes | str,
    ) -> str:

        if isinstance(certificate_data, str):
            certificate_data = certificate_data.encode("utf-8")

        if not isinstance(certificate_data, bytes):
            raise TicketAuthenticationError(
                "Certificate must be PEM bytes or text."
            )

        return hashlib.sha256(
            certificate_data
        ).hexdigest()

    # ========================================================
    # UAV VALIDATION
    # ========================================================

    def _validate_uav(
        self,
        identity_id: str,
    ) -> Dict[str, Any]:
        """
        Verify registration, authentication and certificate
        validity before issuing a ticket.
        """

        if (
            not isinstance(identity_id, str)
            or not identity_id.strip()
        ):
            raise TicketAuthenticationError(
                "Invalid UAV identity."
            )

        if self.authentication_server is None:
            raise TicketAuthenticationError(
                "Authentication Server is required."
            )

        record = self.authentication_server.get_registered_uav(
            identity_id
        )

        if (
            not isinstance(record, dict)
            or record.get("status") != "APPROVED"
        ):
            raise TicketAuthenticationError(
                "UAV does not have an approved registration."
            )

        authentication = record.get("authentication")

        if not isinstance(authentication, dict):
            raise TicketAuthenticationError(
                "Authentication record is invalid."
            )

        authenticated = any(
            authentication.get(field) is True
            for field in (
                "authenticated",
                "success",
                "is_authenticated",
            )
        )

        if not authenticated:
            raise TicketAuthenticationError(
                "UAV authentication has not been verified."
            )

        certificate_data = record.get("certificate")

        if isinstance(certificate_data, str):
            certificate_data = certificate_data.encode("utf-8")

        if (
            not isinstance(certificate_data, bytes)
            or not certificate_data
        ):
            raise TicketAuthenticationError(
                "Registered UAV certificate is missing."
            )

        try:
            self.ca.validate_certificate_or_raise(
                certificate_data=certificate_data,
                expected_identity=identity_id,
            )

        except Exception as exc:
            raise TicketAuthenticationError(
                f"Certificate validation failed: {exc}"
            ) from exc

        return record

    # ========================================================
    # CANONICAL TICKET SERIALIZATION
    # ========================================================

    @staticmethod
    def _canonical_ticket_bytes(
        ticket_data: Dict[str, Any],
    ) -> bytes:

        try:
            return json.dumps(
                ticket_data,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")

        except (TypeError, ValueError) as exc:
            raise TicketAuthorityError(
                "Unable to serialize ticket data."
            ) from exc

    # ========================================================
    # SIGN TICKET
    # ========================================================

    def _sign_ticket(
        self,
        ticket_data: Dict[str, Any],
    ) -> str:

        signature = self._signing_private_key.sign(
            self._canonical_ticket_bytes(ticket_data),
            ec.ECDSA(hashes.SHA256()),
        )

        return base64.b64encode(
            signature
        ).decode("ascii")

    # ========================================================
    # ISSUE TICKET
    # ========================================================

    def issue_ticket(
        self,
        identity_id: str,
        certificate_data: Optional[bytes | str] = None,
        permissions: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
        responder_id: Optional[str] = None,
        session_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        Issue a signed authorization ticket.

        A general ticket has no responder.

        A peer-bound ticket identifies both communicating UAVs.
        """

        with self._lock:

            self._statistics["requests_received"] += 1

            try:
                registration = self._validate_uav(
                    identity_id
                )

                if certificate_data is not None:

                    supplied_fingerprint = (
                        self._certificate_fingerprint(
                            certificate_data
                        )
                    )

                    registered_fingerprint = (
                        self._certificate_fingerprint(
                            registration["certificate"]
                        )
                    )

                    if supplied_fingerprint != registered_fingerprint:
                        raise TicketAuthenticationError(
                            "Certificate does not match registration."
                        )

                if responder_id is not None:

                    if responder_id == identity_id:
                        raise TicketAuthenticationError(
                            "Initiator and responder must differ."
                        )

                    self._validate_uav(responder_id)

                now = time.time()

                active_count = sum(
                    1
                    for ticket_id, ticket in self._tickets.items()
                    if (
                        ticket["identity_id"] == identity_id
                        and ticket["expires_at"] > now
                        and ticket_id not in self._revoked_tickets
                    )
                )

                if (
                    active_count
                    >= self.config.maximum_active_tickets_per_uav
                ):
                    raise TicketAuthorityError(
                        "Maximum active ticket limit reached."
                    )

                if permissions is None:
                    permissions = ["COMMUNICATE"]

                if (
                    not isinstance(permissions, list)
                    or not permissions
                    or any(
                        not isinstance(permission, str)
                        or not permission.strip()
                        for permission in permissions
                    )
                ):
                    raise TicketAuthorityError(
                        "Permissions must be a non-empty list of strings."
                    )

                if metadata is None:
                    metadata = {}

                if not isinstance(metadata, dict):
                    raise TicketAuthorityError(
                        "Metadata must be a dictionary."
                    )

                if session_id is None:
                    session_id = (
                        "SES_" + uuid.uuid4().hex.upper()
                    )

                if (
                    not isinstance(session_id, str)
                    or not session_id.strip()
                ):
                    raise TicketAuthorityError(
                        "Invalid session identifier."
                    )

                ticket_id = str(uuid.uuid4())

                ticket_data = {
                    "ticket_id": ticket_id,
                    "session_id": session_id,
                    "authority_id": self.config.authority_id,
                    "identity_id": identity_id,
                    "initiator_id": identity_id,
                    "responder_id": responder_id,
                    "issued_at": now,
                    "expires_at": (
                        now + self.config.ticket_validity_seconds
                    ),
                    "permissions": sorted(set(permissions)),
                    "certificate_fingerprint": (
                        self._certificate_fingerprint(
                            registration["certificate"]
                        )
                    ),
                    "metadata": copy.deepcopy(metadata),
                }

                signature = self._sign_ticket(
                    ticket_data
                )

                ticket = {
                    **ticket_data,
                    "signature": signature,
                }

                self._tickets[ticket_id] = copy.deepcopy(
                    ticket
                )

                self._ticket_sessions[ticket_id] = set()

                self._statistics["tickets_issued"] += 1

                return copy.deepcopy(ticket)

            except Exception:

                self._statistics["tickets_rejected"] += 1
                raise

    # ========================================================
    # VERIFY TICKET SIGNATURE
    # ========================================================

    def _verify_ticket_signature(
        self,
        ticket: Dict[str, Any],
    ) -> None:

        if not isinstance(ticket, dict):
            raise TicketValidationError(
                "Ticket must be a dictionary."
            )

        signature = ticket.get("signature")

        if not isinstance(signature, str) or not signature:
            raise TicketValidationError(
                "Ticket signature is missing."
            )

        unsigned_ticket = {
            key: value
            for key, value in ticket.items()
            if key != "signature"
        }

        try:
            signature_bytes = base64.b64decode(
                signature,
                validate=True,
            )

            self._signing_public_key.verify(
                signature_bytes,
                self._canonical_ticket_bytes(
                    unsigned_ticket
                ),
                ec.ECDSA(hashes.SHA256()),
            )

        except InvalidSignature as exc:
            raise TicketValidationError(
                "Ticket signature verification failed."
            ) from exc

        except Exception as exc:
            raise TicketValidationError(
                f"Ticket signature verification failed: {exc}"
            ) from exc

    # ========================================================
    # VALIDATE TICKET
    # ========================================================

    def validate_ticket(
        self,
        ticket: Dict[str, Any],
        expected_identity: Optional[str] = None,
        expected_responder: Optional[str] = None,
        expected_session_id: Optional[str] = None,
    ) -> bool:

        with self._lock:

            try:
                self._verify_ticket_signature(ticket)

                ticket_id = ticket.get("ticket_id")
                identity_id = ticket.get("identity_id")

                if not ticket_id or not identity_id:
                    raise TicketValidationError(
                        "Ticket identity fields are missing."
                    )

                if (
                    expected_identity is not None
                    and identity_id != expected_identity
                ):
                    raise TicketValidationError(
                        "Ticket initiator identity mismatch."
                    )

                if (
                    expected_responder is not None
                    and ticket.get("responder_id")
                    != expected_responder
                ):
                    raise TicketValidationError(
                        "Ticket responder identity mismatch."
                    )

                if (
                    expected_session_id is not None
                    and ticket.get("session_id")
                    != expected_session_id
                ):
                    raise TicketValidationError(
                        "Ticket session identifier mismatch."
                    )

                stored_ticket = self._tickets.get(
                    ticket_id
                )

                if (
                    stored_ticket is None
                    or stored_ticket != ticket
                ):
                    raise TicketValidationError(
                        "Ticket is not recognized by the authority."
                    )

                if ticket_id in self._revoked_tickets:
                    raise TicketRevokedError(
                        "Ticket has been revoked."
                    )

                now = time.time()

                issued_at = ticket.get("issued_at")
                expires_at = ticket.get("expires_at")

                for value in (issued_at, expires_at):

                    if (
                        type(value) not in (int, float)
                        or not math.isfinite(value)
                    ):
                        raise TicketValidationError(
                            "Invalid ticket timestamps."
                        )

                if (
                    issued_at
                    > now + self.config.maximum_clock_skew_seconds
                ):
                    raise TicketValidationError(
                        "Ticket issuance time is invalid."
                    )

                if expires_at <= issued_at:
                    raise TicketValidationError(
                        "Invalid ticket validity interval."
                    )

                if expires_at <= now:

                    self._statistics["expired_tickets"] += 1

                    raise TicketExpiredError(
                        "Ticket has expired."
                    )

                registration = self._validate_uav(
                    identity_id
                )

                current_fingerprint = (
                    self._certificate_fingerprint(
                        registration["certificate"]
                    )
                )

                if (
                    current_fingerprint
                    != ticket.get("certificate_fingerprint")
                ):
                    raise TicketValidationError(
                        "Certificate fingerprint mismatch."
                    )

                responder_id = ticket.get("responder_id")

                if responder_id is not None:
                    self._validate_uav(responder_id)

                self._statistics["tickets_validated"] += 1

                return True

            except TicketValidationError:

                self._statistics["tickets_rejected"] += 1
                raise

            except Exception as exc:

                self._statistics["tickets_rejected"] += 1

                raise TicketValidationError(
                    f"Ticket validation failed: {exc}"
                ) from exc

    # ========================================================
    # RECORD TICKET USE
    # ========================================================

    def record_ticket_use(
        self,
        ticket_id: str,
        session_id: str,
    ) -> None:
        """
        Prevent a ticket from being consumed more than once
        during session establishment.
        """

        with self._lock:

            ticket = self._tickets.get(ticket_id)

            if ticket is None:
                raise TicketValidationError(
                    "Unknown ticket."
                )

            self.validate_ticket(
                ticket,
                expected_session_id=session_id,
            )

            used_sessions = self._ticket_sessions.setdefault(
                ticket_id,
                set(),
            )

            if used_sessions:

                self._statistics["replay_rejections"] += 1

                raise TicketReplayError(
                    "Ticket has already been consumed."
                )

            used_sessions.add(session_id)

    # ========================================================
    # REVOKE TICKET
    # ========================================================

    def revoke_ticket(
        self,
        ticket_id: str,
        reason: str = "Administrative revocation",
    ) -> bool:

        with self._lock:

            if ticket_id not in self._tickets:
                return False

            if ticket_id in self._revoked_tickets:
                return False

            self._revoked_tickets[ticket_id] = reason

            self._statistics["tickets_revoked"] += 1

            return True

    def is_ticket_revoked(
        self,
        ticket_id: str,
    ) -> bool:

        with self._lock:
            return ticket_id in self._revoked_tickets

    def is_revoked(
        self,
        ticket_id: str,
    ) -> bool:
        """Compatibility alias."""

        return self.is_ticket_revoked(ticket_id)

    # ========================================================
    # REVOKE ALL UAV TICKETS
    # ========================================================

    def revoke_uav_tickets(
        self,
        identity_id: str,
        reason: str = "UAV credential revoked",
    ) -> int:

        revoked_count = 0

        with self._lock:

            for ticket in list(self._tickets.values()):

                if identity_id in (
                    ticket["identity_id"],
                    ticket.get("responder_id"),
                ):

                    if self.revoke_ticket(
                        ticket["ticket_id"],
                        reason,
                    ):
                        revoked_count += 1

        return revoked_count

    # ========================================================
    # RENEW TICKET
    # ========================================================

    def renew_ticket(
        self,
        ticket_id: str,
    ) -> Dict[str, Any]:

        with self._lock:

            old_ticket = self.get_ticket(ticket_id)

            if old_ticket is None:
                raise TicketValidationError(
                    "Ticket not found."
                )

            self.validate_ticket(old_ticket)

            replacement = self.issue_ticket(
                identity_id=old_ticket["identity_id"],
                responder_id=old_ticket.get("responder_id"),
                permissions=list(
                    old_ticket.get("permissions", [])
                ),
                metadata={
                    **old_ticket.get("metadata", {}),
                    "renewed_from": ticket_id,
                },
            )

            if not self.revoke_ticket(
                ticket_id,
                reason="RENEWED",
            ):

                self.revoke_ticket(
                    replacement["ticket_id"],
                    reason="RENEWAL_ROLLBACK",
                )

                raise TicketAuthorityError(
                    "Unable to revoke the old ticket."
                )

            self._statistics["tickets_renewed"] += 1

            return replacement

    # ========================================================
    # TICKET RETRIEVAL
    # ========================================================

    def get_ticket(
        self,
        ticket_id: str,
    ) -> Optional[Dict[str, Any]]:

        with self._lock:

            ticket = self._tickets.get(ticket_id)

            return (
                copy.deepcopy(ticket)
                if ticket is not None
                else None
            )

    def get_uav_tickets(
        self,
        identity_id: str,
    ) -> List[Dict[str, Any]]:

        with self._lock:

            return [
                copy.deepcopy(ticket)
                for ticket in self._tickets.values()
                if identity_id in (
                    ticket["identity_id"],
                    ticket.get("responder_id"),
                )
            ]

    # ========================================================
    # STATISTICS
    # ========================================================

    def get_statistics(self) -> Dict[str, Any]:

        with self._lock:

            now = time.time()

            active_tickets = sum(
                1
                for ticket_id, ticket in self._tickets.items()
                if (
                    ticket["expires_at"] > now
                    and ticket_id not in self._revoked_tickets
                )
            )

            return {
                "authority_id": self.config.authority_id,
                "active_tickets": active_tickets,
                "total_tickets": len(self._tickets),
                "revoked_tickets": len(self._revoked_tickets),
                **self._statistics,
                "status": "operational",
            }

    # ========================================================
    # CLEANUP
    # ========================================================

    def cleanup_expired_tickets(self) -> int:

        with self._lock:

            now = time.time()

            expired_ids = [
                ticket_id
                for ticket_id, ticket in self._tickets.items()
                if ticket["expires_at"] <= now
            ]

            for ticket_id in expired_ids:

                del self._tickets[ticket_id]

                self._ticket_sessions.pop(
                    ticket_id,
                    None,
                )

            return len(expired_ids)


# ============================================================
# END OF MODULE
# ============================================================