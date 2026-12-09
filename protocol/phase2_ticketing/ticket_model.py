
"""
SAR-Sec FANET
Phase 2: Authorization Ticket Model

Defines the authorization ticket exchanged between UAVs,
the Ground Control Station and the Ticket Authority.

Cryptographic signing and signature verification are performed
by the Ticket Authority, not by this data model.
"""

from __future__ import annotations

import base64
import json
import math
import time
import uuid

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


# ============================================================
# ENUMERATIONS
# ============================================================

class TicketStatus(str, Enum):
    ACTIVE = "ACTIVE"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    SUSPENDED = "SUSPENDED"
    INVALID = "INVALID"


class TicketPermission(str, Enum):
    COMMUNICATE = "COMMUNICATE"
    SEND_DATA = "SEND_DATA"
    RECEIVE_DATA = "RECEIVE_DATA"
    JOIN_NETWORK = "JOIN_NETWORK"
    ACCESS_GCS = "ACCESS_GCS"
    EXCHANGE_KEYS = "EXCHANGE_KEYS"


# ============================================================
# EXCEPTIONS
# ============================================================

class TicketModelError(Exception):
    """Base exception for ticket model errors."""


class TicketModelValidationError(TicketModelError):
    """Raised when ticket data fails validation."""


class TicketModelSerializationError(TicketModelError):
    """Raised when ticket serialization fails."""


# ============================================================
# VALIDATION HELPERS
# ============================================================

def _require_string(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise TicketModelValidationError(
            f"{field_name} must be a non-empty string."
        )

    return value.strip()


def _require_timestamp(value: Any, field_name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
    ):
        raise TicketModelValidationError(
            f"{field_name} must be numeric."
        )

    result = float(value)

    if not math.isfinite(result) or result <= 0:
        raise TicketModelValidationError(
            f"{field_name} must be a finite positive timestamp."
        )

    return result


def _validate_signature(value: Optional[str]) -> None:
    if value is None:
        return

    if not isinstance(value, str) or not value:
        raise TicketModelValidationError(
            "Signature must be a non-empty Base64 string."
        )

    try:
        decoded = base64.b64decode(value, validate=True)

        if not decoded:
            raise ValueError("Empty signature.")

    except Exception as exc:
        raise TicketModelValidationError(
            "Ticket signature is not valid Base64."
        ) from exc


# ============================================================
# AUTHORIZATION TICKET
# ============================================================

@dataclass
class AuthorizationTicket:
    """
    Represents a signed SAR-Sec authorization ticket.

    The ticket is bound to:
    - A UAV identity.
    - A Ticket Authority.
    - A validity interval.
    - An explicit permission set.

    The signature covers all ticket fields except the signature.
    """

    identity_id: str

    authority_id: str

    issued_at: float

    expires_at: float

    permissions: List[str] = field(
        default_factory=lambda: [
            TicketPermission.COMMUNICATE.value
        ]
    )

    ticket_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    certificate_fingerprint: Optional[str] = None

    status: TicketStatus = TicketStatus.ACTIVE

    metadata: Dict[str, Any] = field(default_factory=dict)

    signature: Optional[str] = None

    version: str = "1.0"

    def __post_init__(self) -> None:

        self.identity_id = _require_string(
            self.identity_id,
            "identity_id"
        )

        self.authority_id = _require_string(
            self.authority_id,
            "authority_id"
        )

        self.ticket_id = _require_string(
            self.ticket_id,
            "ticket_id"
        )

        self.issued_at = _require_timestamp(
            self.issued_at,
            "issued_at"
        )

        self.expires_at = _require_timestamp(
            self.expires_at,
            "expires_at"
        )

        if self.expires_at <= self.issued_at:
            raise TicketModelValidationError(
                "Ticket expiry must be later than issue time."
            )

        if isinstance(self.status, str):
            try:
                self.status = TicketStatus(self.status)
            except ValueError as exc:
                raise TicketModelValidationError(
                    "Invalid ticket status."
                ) from exc

        if not isinstance(self.permissions, list):
            raise TicketModelValidationError(
                "permissions must be a list."
            )

        normalized_permissions = []

        for permission in self.permissions:
            if not isinstance(permission, str) or not permission.strip():
                raise TicketModelValidationError(
                    "Ticket permissions must be non-empty strings."
                )

            normalized_permissions.append(permission.strip().upper())

        if not normalized_permissions:
            raise TicketModelValidationError(
                "At least one permission is required."
            )

        if len(normalized_permissions) != len(set(normalized_permissions)):
            raise TicketModelValidationError(
                "Duplicate ticket permissions are not allowed."
            )

        self.permissions = sorted(normalized_permissions)

        if self.certificate_fingerprint is not None:
            self.certificate_fingerprint = _require_string(
                self.certificate_fingerprint,
                "certificate_fingerprint"
            )

        if not isinstance(self.metadata, dict):
            raise TicketModelValidationError(
                "metadata must be a dictionary."
            )

        self.version = _require_string(
            self.version,
            "version"
        )

        _validate_signature(self.signature)

    # ========================================================
    # TIME AND STATUS
    # ========================================================

    def is_expired(self, current_time: Optional[float] = None) -> bool:
        now = time.time() if current_time is None else current_time

        return now >= self.expires_at

    def is_active(self, current_time: Optional[float] = None) -> bool:
        now = time.time() if current_time is None else current_time

        return (
            self.status == TicketStatus.ACTIVE
            and self.issued_at <= now
            and now < self.expires_at
        )

    def has_permission(self, permission: str) -> bool:
        if not isinstance(permission, str):
            return False

        return permission.strip().upper() in self.permissions

    def get_remaining_validity(
        self,
        current_time: Optional[float] = None,
    ) -> float:

        now = time.time() if current_time is None else current_time

        return max(0.0, self.expires_at - now)

    # ========================================================
    # SIGNING DATA
    # ========================================================

    def unsigned_dict(self) -> Dict[str, Any]:
        """
        Return canonical ticket fields excluding the signature.

        The Ticket Authority must sign this exact representation.
        """

        return {
            "ticket_id": self.ticket_id,
            "authority_id": self.authority_id,
            "identity_id": self.identity_id,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "permissions": self.permissions,
            "certificate_fingerprint": self.certificate_fingerprint,
            "status": self.status.value,
            "metadata": self.metadata,
            "version": self.version,
        }

    def signing_bytes(self) -> bytes:
        try:
            return json.dumps(
                self.unsigned_dict(),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")

        except (TypeError, ValueError) as exc:
            raise TicketModelSerializationError(
                "Unable to serialize ticket signing data."
            ) from exc

    # ========================================================
    # SERIALIZATION
    # ========================================================

    def to_dict(self) -> Dict[str, Any]:
        data = self.unsigned_dict()
        data["signature"] = self.signature

        return data

    def to_json(self) -> str:
        try:
            return json.dumps(
                self.to_dict(),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )

        except (TypeError, ValueError) as exc:
            raise TicketModelSerializationError(
                "Unable to serialize authorization ticket."
            ) from exc

    @classmethod
    def from_dict(
        cls,
        data: Dict[str, Any],
    ) -> "AuthorizationTicket":

        if not isinstance(data, dict):
            raise TicketModelValidationError(
                "Ticket data must be a dictionary."
            )

        try:
            return cls(
                identity_id=data["identity_id"],
                authority_id=data["authority_id"],
                issued_at=data["issued_at"],
                expires_at=data["expires_at"],
                permissions=data.get(
                    "permissions",
                    [TicketPermission.COMMUNICATE.value]
                ),
                ticket_id=data["ticket_id"],
                certificate_fingerprint=data.get(
                    "certificate_fingerprint"
                ),
                status=data.get(
                    "status",
                    TicketStatus.ACTIVE
                ),
                metadata=data.get("metadata", {}),
                signature=data.get("signature"),
                version=data.get("version", "1.0"),
            )

        except KeyError as exc:
            raise TicketModelValidationError(
                f"Missing ticket field: {exc.args[0]}"
            ) from exc

    @classmethod
    def from_json(cls, raw_json: str) -> "AuthorizationTicket":

        if not isinstance(raw_json, str):
            raise TicketModelSerializationError(
                "JSON input must be a string."
            )

        try:
            data = json.loads(raw_json)

        except json.JSONDecodeError as exc:
            raise TicketModelSerializationError(
                "Invalid ticket JSON."
            ) from exc

        return cls.from_dict(data)

    # ========================================================
    # STATUS MANAGEMENT
    # ========================================================

    def mark_revoked(self) -> None:
        self.status = TicketStatus.REVOKED

    def mark_suspended(self) -> None:
        self.status = TicketStatus.SUSPENDED

    def mark_invalid(self) -> None:
        self.status = TicketStatus.INVALID

    def get_summary(self) -> Dict[str, Any]:
        return {
            "ticket_id": self.ticket_id,
            "identity_id": self.identity_id,
            "authority_id": self.authority_id,
            "status": self.status.value,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "remaining_validity": self.get_remaining_validity(),
            "permissions": list(self.permissions),
            "is_expired": self.is_expired(),
        }
