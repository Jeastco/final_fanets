
"""
SAR-Sec FANET
Phase 4: Ticket Renewal

Responsible for:
    - Validating existing authorization tickets.
    - Checking ticket expiration.
    - Enforcing renewal policy.
    - Requesting replacement tickets from TicketAuthority.
    - Tracking ticket renewal operations.

Ticket signatures and cryptographic issuance remain the
responsibility of the Phase 2 TicketAuthority.
"""

from __future__ import annotations

import threading
import time
import uuid

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional


# ============================================================
# EXCEPTIONS
# ============================================================

class TicketRenewalError(Exception):
    """Base exception for ticket renewal errors."""


class TicketRenewalValidationError(TicketRenewalError):
    """Invalid ticket renewal request."""


class TicketRenewalAuthorizationError(TicketRenewalError):
    """Ticket renewal authorization failed."""


class TicketRenewalStateError(TicketRenewalError):
    """Invalid ticket renewal state."""


# ============================================================
# ENUMERATIONS
# ============================================================

class RenewalStatus(str, Enum):

    PENDING = "PENDING"

    APPROVED = "APPROVED"

    REJECTED = "REJECTED"

    COMPLETED = "COMPLETED"

    FAILED = "FAILED"


# ============================================================
# CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class TicketRenewalConfig:

    renewal_window_seconds: int = 300

    maximum_ticket_lifetime_seconds: int = 3600

    allow_early_renewal: bool = True

    def __post_init__(self):

        if self.renewal_window_seconds <= 0:
            raise TicketRenewalValidationError(
                "Renewal window must be positive."
            )

        if self.maximum_ticket_lifetime_seconds <= 0:
            raise TicketRenewalValidationError(
                "Maximum ticket lifetime must be positive."
            )


# ============================================================
# RENEWAL RECORD
# ============================================================

@dataclass
class TicketRenewalRecord:

    renewal_id: str

    identity_id: str

    previous_ticket_id: str

    requested_at: float

    status: RenewalStatus = RenewalStatus.PENDING

    replacement_ticket_id: Optional[str] = None

    completed_at: Optional[float] = None

    failure_reason: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:

        return {
            "renewal_id": self.renewal_id,
            "identity_id": self.identity_id,
            "previous_ticket_id": self.previous_ticket_id,
            "requested_at": self.requested_at,
            "status": self.status.value,
            "replacement_ticket_id": self.replacement_ticket_id,
            "completed_at": self.completed_at,
            "failure_reason": self.failure_reason,
        }


# ============================================================
# TICKET RENEWAL MANAGER
# ============================================================

class TicketRenewalManager:

    def __init__(
        self,
        ticket_authority,
        config: Optional[TicketRenewalConfig] = None,
    ):

        if ticket_authority is None:
            raise TicketRenewalValidationError(
                "TicketAuthority is required."
            )

        self.ticket_authority = ticket_authority

        self.config = config or TicketRenewalConfig()

        self._records: Dict[str, TicketRenewalRecord] = {}

        self._lock = threading.RLock()

        self._statistics = {
            "renewal_requests": 0,
            "successful_renewals": 0,
            "rejected_renewals": 0,
            "failed_renewals": 0,
        }

    # ========================================================
    # TICKET NORMALIZATION
    # ========================================================

    @staticmethod
    def _normalize_ticket(ticket):

        if hasattr(ticket, "to_dict"):
            ticket = ticket.to_dict()

        if not isinstance(ticket, dict):
            raise TicketRenewalValidationError(
                "Ticket must be a dictionary or serializable ticket model."
            )

        return ticket

    # ========================================================
    # REQUEST RENEWAL
    # ========================================================

    def request_renewal(
        self,
        ticket,
        identity_id: str,
    ) -> TicketRenewalRecord:

        if not isinstance(identity_id, str) or not identity_id.strip():
            raise TicketRenewalValidationError(
                "Identity ID is required."
            )

        ticket_data = self._normalize_ticket(ticket)

        with self._lock:

            self._statistics["renewal_requests"] += 1

            ticket_identity = ticket_data.get("identity_id")

            ticket_id = ticket_data.get("ticket_id")

            if ticket_identity != identity_id:
                self._statistics["rejected_renewals"] += 1

                raise TicketRenewalAuthorizationError(
                    "Ticket identity does not match requester."
                )

            if not ticket_id:
                raise TicketRenewalValidationError(
                    "Ticket ID is missing."
                )

            # Validate ticket using the authoritative Phase 2 service.
            try:
                valid = self.ticket_authority.validate_ticket(
                    ticket,
                    expected_identity=identity_id,
                )

            except Exception as exc:
                self._statistics["rejected_renewals"] += 1

                raise TicketRenewalAuthorizationError(
                    "Ticket validation failed."
                ) from exc

            if not valid:
                self._statistics["rejected_renewals"] += 1

                raise TicketRenewalAuthorizationError(
                    "Ticket is invalid or revoked."
                )

            expires_at = ticket_data.get("expires_at")

            if expires_at is None:
                self._statistics["rejected_renewals"] += 1

                raise TicketRenewalValidationError(
                    "Ticket expiration is missing."
                )

            try:
                expires_at = float(expires_at)
            except (TypeError, ValueError) as exc:
                raise TicketRenewalValidationError(
                    "Invalid ticket expiration."
                ) from exc

            remaining = expires_at - time.time()

            if remaining <= 0:
                self._statistics["rejected_renewals"] += 1

                raise TicketRenewalAuthorizationError(
                    "Expired tickets cannot be renewed through this operation."
                )

            if (
                remaining > self.config.renewal_window_seconds
                and not self.config.allow_early_renewal
            ):
                self._statistics["rejected_renewals"] += 1

                raise TicketRenewalAuthorizationError(
                    "Ticket is outside the renewal window."
                )

            record = TicketRenewalRecord(
                renewal_id=str(uuid.uuid4()),
                identity_id=identity_id,
                previous_ticket_id=ticket_id,
                requested_at=time.time(),
                status=RenewalStatus.APPROVED,
            )

            self._records[record.renewal_id] = record

            return record

    # ========================================================
    # ISSUE REPLACEMENT TICKET
    # ========================================================

    def complete_renewal(
        self,
        renewal_id: str,
        certificate_data=None,
    ):

        with self._lock:

            record = self._records.get(renewal_id)

            if record is None:
                raise TicketRenewalValidationError(
                    "Unknown renewal request."
                )

            if record.status != RenewalStatus.APPROVED:
                raise TicketRenewalStateError(
                    "Renewal request is not approved."
                )

            try:

                replacement_ticket = (
                    self.ticket_authority.issue_ticket(
                        identity_id=record.identity_id,
                        certificate_data=certificate_data,
                    )
                )

                if not replacement_ticket:
                    raise TicketRenewalError(
                        "TicketAuthority did not issue a replacement ticket."
                    )

                if hasattr(replacement_ticket, "to_dict"):
                    replacement_data = replacement_ticket.to_dict()
                else:
                    replacement_data = replacement_ticket

                if not isinstance(replacement_data, dict):
                    raise TicketRenewalError(
                        "Invalid replacement ticket returned by TicketAuthority."
                    )

                replacement_id = replacement_data.get("ticket_id")

                if not replacement_id:
                    raise TicketRenewalError(
                        "Replacement ticket has no ticket ID."
                    )

                if replacement_id == record.previous_ticket_id:
                    raise TicketRenewalError(
                        "TicketAuthority returned the original ticket."
                    )

                if replacement_data.get("identity_id") != record.identity_id:
                    raise TicketRenewalError(
                        "Replacement ticket identity mismatch."
                    )

                record.replacement_ticket_id = replacement_id

                record.completed_at = time.time()

                record.status = RenewalStatus.COMPLETED

                self._statistics["successful_renewals"] += 1

                return replacement_ticket

            except Exception as exc:

                record.status = RenewalStatus.FAILED

                record.failure_reason = str(exc)

                self._statistics["failed_renewals"] += 1

                if isinstance(exc, TicketRenewalError):
                    raise

                raise TicketRenewalError(
                    "Unable to complete ticket renewal."
                ) from exc

    # ========================================================
    # RECORD MANAGEMENT
    # ========================================================

    def get_renewal(self, renewal_id: str):

        with self._lock:

            record = self._records.get(renewal_id)

            return record.to_dict() if record else None

    def list_renewals(self, identity_id=None):

        with self._lock:

            records = list(self._records.values())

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

    def get_statistics(self):

        with self._lock:
            return dict(self._statistics)
