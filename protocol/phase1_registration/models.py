
"""
SAR-Sec FANET — Phase 1: Registration Models

Defines the data structures, validation rules, and serialization
methods used during UAV registration.

Cryptographic operations are delegated to core.crypto_utils.
Certificate issuance and validation are delegated to the CA.
"""

from __future__ import annotations

import base64
import json
import math
import time
import uuid

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional


# ============================================================
# ENUMERATIONS
# ============================================================

class RegistrationMessageType(str, Enum):
    REGISTER_REQ = "REGISTER_REQ"
    REGISTER_ACK = "REGISTER_ACK"
    REGISTER_REJECT = "REGISTER_REJECT"


class RegistrationStatus(str, Enum):
    PENDING = "PENDING"
    APPROVED = "APPROVED"
    REJECTED = "REJECTED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"


# ============================================================
# EXCEPTIONS
# ============================================================

class RegistrationModelError(Exception):
    """Base exception for registration model errors."""


class RegistrationValidationError(RegistrationModelError):
    """Raised when registration data fails validation."""


class RegistrationSerializationError(RegistrationModelError):
    """Raised when registration data cannot be serialized."""


# ============================================================
# VALIDATION HELPERS
# ============================================================

def _require_non_empty_string(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RegistrationValidationError(
            f"{field_name} must be a non-empty string."
        )

    return value.strip()


def _require_timestamp(value: Any, field_name: str = "timestamp") -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RegistrationValidationError(
            f"{field_name} must be numeric."
        )

    timestamp = float(value)

    if not math.isfinite(timestamp) or timestamp <= 0:
        raise RegistrationValidationError(
            f"{field_name} must be a finite positive timestamp."
        )

    return timestamp


def _require_base64(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value:
        raise RegistrationValidationError(
            f"{field_name} must be a non-empty Base64 string."
        )

    try:
        decoded = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise RegistrationValidationError(
            f"{field_name} is not valid Base64."
        ) from exc

    if not decoded:
        raise RegistrationValidationError(
            f"{field_name} cannot be empty."
        )

    return value


# ============================================================
# UAV REGISTRATION MODEL
# ============================================================

@dataclass
class UAVRegistration:
    """
    Represents the registration record of a UAV.

    Public keys are stored in PEM format, Base64-encoded
    for transport and JSON serialization.
    """

    identity_id: str
    signing_public_key: str
    ecdh_public_key: str

    certificate: Optional[str] = None

    status: RegistrationStatus = RegistrationStatus.PENDING

    registration_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    registered_at: Optional[float] = None
    expires_at: Optional[float] = None

    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.identity_id = _require_non_empty_string(
            self.identity_id,
            "identity_id"
        )

        self.signing_public_key = _require_base64(
            self.signing_public_key,
            "signing_public_key"
        )

        self.ecdh_public_key = _require_base64(
            self.ecdh_public_key,
            "ecdh_public_key"
        )

        self.registration_id = _require_non_empty_string(
            self.registration_id,
            "registration_id"
        )

        if isinstance(self.status, str):
            try:
                self.status = RegistrationStatus(self.status)
            except ValueError as exc:
                raise RegistrationValidationError(
                    "Invalid registration status."
                ) from exc

        if self.certificate is not None:
            if not isinstance(self.certificate, str) or not self.certificate:
                raise RegistrationValidationError(
                    "certificate must be a non-empty string or None."
                )

        if self.registered_at is not None:
            self.registered_at = _require_timestamp(
                self.registered_at,
                "registered_at"
            )

        if self.expires_at is not None:
            self.expires_at = _require_timestamp(
                self.expires_at,
                "expires_at"
            )

        if (
            self.registered_at is not None
            and self.expires_at is not None
            and self.expires_at <= self.registered_at
        ):
            raise RegistrationValidationError(
                "expires_at must be later than registered_at."
            )

        if not isinstance(self.metadata, dict):
            raise RegistrationValidationError(
                "metadata must be a dictionary."
            )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "identity_id": self.identity_id,
            "signing_public_key": self.signing_public_key,
            "ecdh_public_key": self.ecdh_public_key,
            "certificate": self.certificate,
            "status": self.status.value,
            "registration_id": self.registration_id,
            "registered_at": self.registered_at,
            "expires_at": self.expires_at,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "UAVRegistration":
        if not isinstance(data, dict):
            raise RegistrationValidationError(
                "Registration data must be a dictionary."
            )

        try:
            return cls(
                identity_id=data["identity_id"],
                signing_public_key=data["signing_public_key"],
                ecdh_public_key=data["ecdh_public_key"],
                certificate=data.get("certificate"),
                status=data.get(
                    "status",
                    RegistrationStatus.PENDING
                ),
                registration_id=data.get(
                    "registration_id",
                    str(uuid.uuid4())
                ),
                registered_at=data.get("registered_at"),
                expires_at=data.get("expires_at"),
                metadata=data.get("metadata", {}),
            )

        except KeyError as exc:
            raise RegistrationValidationError(
                f"Missing registration field: {exc.args[0]}"
            ) from exc


# ============================================================
# REGISTRATION REQUEST
# ============================================================

@dataclass
class RegistrationRequest:
    """
    Represents a signed UAV registration request.

    The signature covers all request fields except signature.
    """

    identity_id: str
    signing_public_key: str
    ecdh_public_key: str

    request_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    timestamp: float = field(default_factory=time.time)

    nonce: str = field(
        default_factory=lambda: base64.b64encode(
            __import__("secrets").token_bytes(32)
        ).decode("ascii")
    )

    message_type: RegistrationMessageType = (
        RegistrationMessageType.REGISTER_REQ
    )

    signature: Optional[str] = None

    version: str = "1.0"

    def __post_init__(self) -> None:
        self.identity_id = _require_non_empty_string(
            self.identity_id,
            "identity_id"
        )

        self.signing_public_key = _require_base64(
            self.signing_public_key,
            "signing_public_key"
        )

        self.ecdh_public_key = _require_base64(
            self.ecdh_public_key,
            "ecdh_public_key"
        )

        self.request_id = _require_non_empty_string(
            self.request_id,
            "request_id"
        )

        self.timestamp = _require_timestamp(self.timestamp)

        self.nonce = _require_base64(
            self.nonce,
            "nonce"
        )

        if len(base64.b64decode(self.nonce)) != 32:
            raise RegistrationValidationError(
                "Registration nonce must contain 32 bytes."
            )

        if isinstance(self.message_type, str):
            try:
                self.message_type = RegistrationMessageType(
                    self.message_type
                )
            except ValueError as exc:
                raise RegistrationValidationError(
                    "Invalid registration message type."
                ) from exc

        if self.message_type != RegistrationMessageType.REGISTER_REQ:
            raise RegistrationValidationError(
                "Registration request must use REGISTER_REQ."
            )

        if self.signature is not None:
            self.signature = _require_base64(
                self.signature,
                "signature"
            )

        self.version = _require_non_empty_string(
            self.version,
            "version"
        )

    def unsigned_dict(self) -> Dict[str, Any]:
        """Return fields that must be covered by the signature."""

        return {
            "message_type": self.message_type.value,
            "request_id": self.request_id,
            "identity_id": self.identity_id,
            "signing_public_key": self.signing_public_key,
            "ecdh_public_key": self.ecdh_public_key,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "version": self.version,
        }

    def signing_bytes(self) -> bytes:
        """Return deterministic JSON bytes for signature generation."""

        try:
            return json.dumps(
                self.unsigned_dict(),
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")

        except (TypeError, ValueError) as exc:
            raise RegistrationSerializationError(
                "Unable to serialize registration signing data."
            ) from exc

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
            raise RegistrationSerializationError(
                "Unable to serialize registration request."
            ) from exc

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RegistrationRequest":
        if not isinstance(data, dict):
            raise RegistrationValidationError(
                "Registration request must be a dictionary."
            )

        try:
            return cls(
                identity_id=data["identity_id"],
                signing_public_key=data["signing_public_key"],
                ecdh_public_key=data["ecdh_public_key"],
                request_id=data["request_id"],
                timestamp=data["timestamp"],
                nonce=data["nonce"],
                message_type=data.get(
                    "message_type",
                    RegistrationMessageType.REGISTER_REQ
                ),
                signature=data.get("signature"),
                version=data.get("version", "1.0"),
            )

        except KeyError as exc:
            raise RegistrationValidationError(
                f"Missing request field: {exc.args[0]}"
            ) from exc

    @classmethod
    def from_json(cls, raw_json: str) -> "RegistrationRequest":
        if not isinstance(raw_json, str):
            raise RegistrationSerializationError(
                "JSON input must be a string."
            )

        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise RegistrationSerializationError(
                "Invalid registration request JSON."
            ) from exc

        return cls.from_dict(data)


# ============================================================
# REGISTRATION RESPONSE
# ============================================================

@dataclass
class RegistrationResponse:
    """
    Represents the response to a UAV registration request.

    An approved response contains the CA-issued UAV certificate.
    """

    request_id: str
    identity_id: str

    status: RegistrationStatus

    message: str

    certificate: Optional[str] = None

    response_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    timestamp: float = field(default_factory=time.time)

    message_type: RegistrationMessageType = (
        RegistrationMessageType.REGISTER_ACK
    )

    def __post_init__(self) -> None:
        self.request_id = _require_non_empty_string(
            self.request_id,
            "request_id"
        )

        self.identity_id = _require_non_empty_string(
            self.identity_id,
            "identity_id"
        )

        self.response_id = _require_non_empty_string(
            self.response_id,
            "response_id"
        )

        self.message = _require_non_empty_string(
            self.message,
            "message"
        )

        self.timestamp = _require_timestamp(self.timestamp)

        if isinstance(self.status, str):
            try:
                self.status = RegistrationStatus(self.status)
            except ValueError as exc:
                raise RegistrationValidationError(
                    "Invalid response status."
                ) from exc

        if isinstance(self.message_type, str):
            try:
                self.message_type = RegistrationMessageType(
                    self.message_type
                )
            except ValueError as exc:
                raise RegistrationValidationError(
                    "Invalid response message type."
                ) from exc

        if self.status == RegistrationStatus.APPROVED:
            if not self.certificate:
                raise RegistrationValidationError(
                    "Approved registration response requires a certificate."
                )

            if self.message_type != RegistrationMessageType.REGISTER_ACK:
                raise RegistrationValidationError(
                    "Approved response must use REGISTER_ACK."
                )

        elif self.message_type == RegistrationMessageType.REGISTER_ACK:
            raise RegistrationValidationError(
                "Rejected or pending responses cannot use REGISTER_ACK."
            )

        if self.certificate is not None:
            if not isinstance(self.certificate, str):
                raise RegistrationValidationError(
                    "Certificate must be a string."
                )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "message_type": self.message_type.value,
            "response_id": self.response_id,
            "request_id": self.request_id,
            "identity_id": self.identity_id,
            "status": self.status.value,
            "message": self.message,
            "certificate": self.certificate,
            "timestamp": self.timestamp,
        }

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
            raise RegistrationSerializationError(
                "Unable to serialize registration response."
            ) from exc

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "RegistrationResponse":
        if not isinstance(data, dict):
            raise RegistrationValidationError(
                "Registration response must be a dictionary."
            )

        try:
            return cls(
                request_id=data["request_id"],
                identity_id=data["identity_id"],
                status=data["status"],
                message=data["message"],
                certificate=data.get("certificate"),
                response_id=data.get(
                    "response_id",
                    str(uuid.uuid4())
                ),
                timestamp=data.get("timestamp", time.time()),
                message_type=data["message_type"],
            )

        except KeyError as exc:
            raise RegistrationValidationError(
                f"Missing response field: {exc.args[0]}"
            ) from exc

    @classmethod
    def from_json(cls, raw_json: str) -> "RegistrationResponse":
        if not isinstance(raw_json, str):
            raise RegistrationSerializationError(
                "JSON input must be a string."
            )

        try:
            data = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            raise RegistrationSerializationError(
                "Invalid registration response JSON."
            ) from exc

        return cls.from_dict(data)
