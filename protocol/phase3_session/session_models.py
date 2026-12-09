
"""
SAR-Sec FANET
Phase 3: Session Models

Defines the data structures used for:
- Secure session establishment
- ECDH key exchange
- Session state management
- Session lifecycle tracking
- Secure communication metadata

Cryptographic operations are handled by key_exchange.py
and secure_channel.py.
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

class SessionState(str, Enum):
    PENDING = "PENDING"
    ESTABLISHED = "ESTABLISHED"
    ACTIVE = "ACTIVE"
    REKEYING = "REKEYING"
    TERMINATED = "TERMINATED"
    EXPIRED = "EXPIRED"
    REVOKED = "REVOKED"
    FAILED = "FAILED"


class SessionRole(str, Enum):
    INITIATOR = "INITIATOR"
    RESPONDER = "RESPONDER"


class SessionMessageType(str, Enum):
    SESSION_INIT = "SESSION_INIT"
    SESSION_RESPONSE = "SESSION_RESPONSE"
    KEY_CONFIRMATION = "KEY_CONFIRMATION"
    SESSION_ESTABLISHED = "SESSION_ESTABLISHED"
    SESSION_TERMINATE = "SESSION_TERMINATE"
    SESSION_REKEY = "SESSION_REKEY"


# ============================================================
# EXCEPTIONS
# ============================================================

class SessionModelError(Exception):
    """Base exception for session model errors."""


class SessionValidationError(SessionModelError):
    """Raised when session data is invalid."""


class SessionSerializationError(SessionModelError):
    """Raised when session serialization fails."""


# ============================================================
# VALIDATION HELPERS
# ============================================================

def _require_string(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise SessionValidationError(
            f"{field_name} must be a non-empty string."
        )

    return value.strip()


def _require_timestamp(value: Any, field_name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SessionValidationError(
            f"{field_name} must be numeric."
        )

    result = float(value)

    if not math.isfinite(result) or result <= 0:
        raise SessionValidationError(
            f"{field_name} must be a finite positive timestamp."
        )

    return result


def _validate_base64(
    value: str,
    field_name: str,
    minimum_length: int = 1,
) -> None:
    if not isinstance(value, str) or not value:
        raise SessionValidationError(
            f"{field_name} must be a non-empty Base64 string."
        )

    try:
        decoded = base64.b64decode(value, validate=True)

        if len(decoded) < minimum_length:
            raise ValueError("Decoded value is too short.")

    except Exception as exc:
        raise SessionValidationError(
            f"{field_name} must contain valid Base64 data."
        ) from exc


# ============================================================
# SESSION PARAMETERS
# ============================================================

@dataclass
class SessionParameters:
    """
    Negotiated session parameters.

    These parameters describe the cryptographic algorithms
    and protocol version selected for a session.
    """

    key_exchange: str = "ECDH-SECP256R1"

    key_derivation: str = "HKDF-SHA256"

    encryption: str = "AES-256-GCM"

    authentication: str = "HMAC-SHA256"

    protocol_version: str = "1.0"

    key_length: int = 32

    def __post_init__(self) -> None:
        self.key_exchange = _require_string(
            self.key_exchange, "key_exchange"
        )

        self.key_derivation = _require_string(
            self.key_derivation, "key_derivation"
        )

        self.encryption = _require_string(
            self.encryption, "encryption"
        )

        self.authentication = _require_string(
            self.authentication, "authentication"
        )

        self.protocol_version = _require_string(
            self.protocol_version, "protocol_version"
        )

        if (
            isinstance(self.key_length, bool)
            or not isinstance(self.key_length, int)
            or self.key_length != 32
        ):
            raise SessionValidationError(
                "SAR-Sec AES-256-GCM requires a 32-byte key."
            )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "key_exchange": self.key_exchange,
            "key_derivation": self.key_derivation,
            "encryption": self.encryption,
            "authentication": self.authentication,
            "protocol_version": self.protocol_version,
            "key_length": self.key_length,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SessionParameters":
        if not isinstance(data, dict):
            raise SessionValidationError(
                "Session parameters must be a dictionary."
            )

        return cls(**data)


# ============================================================
# SESSION INITIATION REQUEST
# ============================================================

@dataclass
class SessionInitRequest:
    """
    Request sent by a session initiator.

    The ephemeral_public_key contains the serialized public
    component of the initiator's ECDH key pair.

    The private ECDH key must never be included in this model
    or transmitted over the network.
    """

    initiator_id: str

    responder_id: str

    ticket_id: str

    ephemeral_public_key: str

    nonce: str

    timestamp: float = field(default_factory=time.time)

    session_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    request_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    parameters: SessionParameters = field(
        default_factory=SessionParameters
    )

    signature: Optional[str] = None

    message_type: SessionMessageType = (
        SessionMessageType.SESSION_INIT
    )

    def __post_init__(self) -> None:
        self.initiator_id = _require_string(
            self.initiator_id, "initiator_id"
        )

        self.responder_id = _require_string(
            self.responder_id, "responder_id"
        )

        self.ticket_id = _require_string(
            self.ticket_id, "ticket_id"
        )

        self.session_id = _require_string(
            self.session_id, "session_id"
        )

        self.request_id = _require_string(
            self.request_id, "request_id"
        )

        _validate_base64(
            self.ephemeral_public_key,
            "ephemeral_public_key"
        )

        _validate_base64(
            self.nonce,
            "nonce",
            minimum_length=32
        )

        self.timestamp = _require_timestamp(
            self.timestamp, "timestamp"
        )

        if not isinstance(self.parameters, SessionParameters):
            if isinstance(self.parameters, dict):
                self.parameters = SessionParameters.from_dict(
                    self.parameters
                )
            else:
                raise SessionValidationError(
                    "parameters must be SessionParameters."
                )

        if self.signature is not None:
            _validate_base64(self.signature, "signature")

        if isinstance(self.message_type, str):
            self.message_type = SessionMessageType(
                self.message_type
            )

    def unsigned_dict(self) -> Dict[str, Any]:
        return {
            "message_type": self.message_type.value,
            "session_id": self.session_id,
            "request_id": self.request_id,
            "initiator_id": self.initiator_id,
            "responder_id": self.responder_id,
            "ticket_id": self.ticket_id,
            "ephemeral_public_key": self.ephemeral_public_key,
            "nonce": self.nonce,
            "timestamp": self.timestamp,
            "parameters": self.parameters.to_dict(),
        }

    def signing_bytes(self) -> bytes:
        return json.dumps(
            self.unsigned_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")

    def to_dict(self) -> Dict[str, Any]:
        data = self.unsigned_dict()
        data["signature"] = self.signature
        return data

    def to_json(self) -> str:
        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SessionInitRequest":
        if not isinstance(data, dict):
            raise SessionValidationError(
                "Session request must be a dictionary."
            )

        try:
            values = dict(data)

            values["parameters"] = SessionParameters.from_dict(
                values["parameters"]
            )

            return cls(**values)

        except KeyError as exc:
            raise SessionValidationError(
                f"Missing session request field: {exc.args[0]}"
            ) from exc

    @classmethod
    def from_json(cls, raw_json: str) -> "SessionInitRequest":
        try:
            data = json.loads(raw_json)
        except (TypeError, json.JSONDecodeError) as exc:
            raise SessionSerializationError(
                "Invalid session request JSON."
            ) from exc

        return cls.from_dict(data)


# ============================================================
# SESSION INITIATION RESPONSE
# ============================================================

@dataclass
class SessionInitResponse:
    """
    Response sent by the session responder.

    Includes the responder's ephemeral ECDH public key
    and a fresh nonce.
    """

    session_id: str

    responder_id: str

    initiator_id: str

    ephemeral_public_key: str

    nonce: str

    accepted: bool

    timestamp: float = field(default_factory=time.time)

    response_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    message: str = "Session request processed."

    signature: Optional[str] = None

    message_type: SessionMessageType = (
        SessionMessageType.SESSION_RESPONSE
    )

    def __post_init__(self) -> None:
        self.session_id = _require_string(
            self.session_id, "session_id"
        )

        self.responder_id = _require_string(
            self.responder_id, "responder_id"
        )

        self.initiator_id = _require_string(
            self.initiator_id, "initiator_id"
        )

        self.response_id = _require_string(
            self.response_id, "response_id"
        )

        _validate_base64(
            self.ephemeral_public_key,
            "ephemeral_public_key"
        )

        _validate_base64(
            self.nonce,
            "nonce",
            minimum_length=32
        )

        self.timestamp = _require_timestamp(
            self.timestamp, "timestamp"
        )

        if not isinstance(self.accepted, bool):
            raise SessionValidationError(
                "accepted must be a boolean."
            )

        self.message = _require_string(
            self.message, "message"
        )

        if self.signature is not None:
            _validate_base64(self.signature, "signature")

        if isinstance(self.message_type, str):
            self.message_type = SessionMessageType(
                self.message_type
            )

    def unsigned_dict(self) -> Dict[str, Any]:
        return {
            "message_type": self.message_type.value,
            "session_id": self.session_id,
            "response_id": self.response_id,
            "responder_id": self.responder_id,
            "initiator_id": self.initiator_id,
            "ephemeral_public_key": self.ephemeral_public_key,
            "nonce": self.nonce,
            "accepted": self.accepted,
            "timestamp": self.timestamp,
            "message": self.message,
        }

    def signing_bytes(self) -> bytes:
        return json.dumps(
            self.unsigned_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")

    def to_dict(self) -> Dict[str, Any]:
        data = self.unsigned_dict()
        data["signature"] = self.signature
        return data

    def to_json(self) -> str:
        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )


# ============================================================
# SESSION RECORD
# ============================================================

@dataclass
class SessionRecord:
    """
    Local session metadata maintained by a UAV or GCS.

    Session keys are deliberately excluded. Store key material
    separately using the secure storage component.
    """

    session_id: str

    initiator_id: str

    responder_id: str

    ticket_id: str

    created_at: float = field(default_factory=time.time)

    expires_at: Optional[float] = None

    state: SessionState = SessionState.PENDING

    role: SessionRole = SessionRole.INITIATOR

    parameters: SessionParameters = field(
        default_factory=SessionParameters
    )

    key_generation: int = 1

    terminated_at: Optional[float] = None

    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.session_id = _require_string(
            self.session_id, "session_id"
        )

        self.initiator_id = _require_string(
            self.initiator_id, "initiator_id"
        )

        self.responder_id = _require_string(
            self.responder_id, "responder_id"
        )

        self.ticket_id = _require_string(
            self.ticket_id, "ticket_id"
        )

        self.created_at = _require_timestamp(
            self.created_at, "created_at"
        )

        if self.expires_at is not None:
            self.expires_at = _require_timestamp(
                self.expires_at, "expires_at"
            )

            if self.expires_at <= self.created_at:
                raise SessionValidationError(
                    "Session expiry must be later than creation."
                )

        if isinstance(self.state, str):
            self.state = SessionState(self.state)

        if isinstance(self.role, str):
            self.role = SessionRole(self.role)

        if not isinstance(self.parameters, SessionParameters):
            if isinstance(self.parameters, dict):
                self.parameters = SessionParameters.from_dict(
                    self.parameters
                )
            else:
                raise SessionValidationError(
                    "Invalid session parameters."
                )

        if (
            isinstance(self.key_generation, bool)
            or not isinstance(self.key_generation, int)
            or self.key_generation < 1
        ):
            raise SessionValidationError(
                "key_generation must be a positive integer."
            )

        if self.terminated_at is not None:
            self.terminated_at = _require_timestamp(
                self.terminated_at, "terminated_at"
            )

        if not isinstance(self.metadata, dict):
            raise SessionValidationError(
                "metadata must be a dictionary."
            )

    def is_expired(self, current_time: Optional[float] = None) -> bool:
        if self.expires_at is None:
            return False

        now = time.time() if current_time is None else current_time
        return now >= self.expires_at

    def is_active(self) -> bool:
        return self.state in (
            SessionState.ESTABLISHED,
            SessionState.ACTIVE,
            SessionState.REKEYING,
        )

    def mark_established(self) -> None:
        if self.state != SessionState.PENDING:
            raise SessionModelError(
                "Only pending sessions can be established."
            )

        self.state = SessionState.ESTABLISHED

    def mark_active(self) -> None:
        if self.state not in (
            SessionState.ESTABLISHED,
            SessionState.REKEYING,
        ):
            raise SessionModelError(
                "Session cannot transition to ACTIVE."
            )

        self.state = SessionState.ACTIVE

    def mark_rekeying(self) -> None:
        if self.state not in (
            SessionState.ESTABLISHED,
            SessionState.ACTIVE,
        ):
            raise SessionModelError(
                "Session cannot enter REKEYING state."
            )

        self.state = SessionState.REKEYING

    def terminate(self) -> None:
        if self.state in (
            SessionState.TERMINATED,
            SessionState.REVOKED,
        ):
            return

        self.state = SessionState.TERMINATED
        self.terminated_at = time.time()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "initiator_id": self.initiator_id,
            "responder_id": self.responder_id,
            "ticket_id": self.ticket_id,
            "created_at": self.created_at,
            "expires_at": self.expires_at,
            "state": self.state.value,
            "role": self.role.value,
            "parameters": self.parameters.to_dict(),
            "key_generation": self.key_generation,
            "terminated_at": self.terminated_at,
            "metadata": self.metadata,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SessionRecord":
        if not isinstance(data, dict):
            raise SessionValidationError(
                "Session record must be a dictionary."
            )

        values = dict(data)

        try:
            values["parameters"] = SessionParameters.from_dict(
                values["parameters"]
            )

            return cls(**values)

        except KeyError as exc:
            raise SessionValidationError(
                f"Missing session record field: {exc.args[0]}"
            ) from exc
