
"""
====================================================================
SAR-Sec FANET
Core Protocol Message Definitions
====================================================================

Research:
An Efficient Security Protocol for Search and Rescue
Flying Ad Hoc Networks Applications.

Purpose:
Provides standardized message structures for communication
between SAR-Sec FANET entities.

Responsibilities:
    - Define protocol message types
    - Create unique message identifiers
    - Maintain sender and recipient information
    - Generate message timestamps and nonces
    - Maintain sequence numbers
    - Serialize and deserialize protocol messages
    - Validate message structure and metadata

Security:
    - Message freshness metadata
    - Unique message identifiers
    - Input validation
    - JSON-safe serialization

Cryptographic signing and encryption are handled separately
by core/crypto_utils.py and protocol/phase3_session/secure_channel.py.

====================================================================
"""

import base64
import json
import math
import secrets
import uuid

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, Optional


# ================================================================
# CONSTANTS
# ================================================================

MESSAGE_VERSION = "1.0"

DEFAULT_NONCE_LENGTH = 32

MAX_MESSAGE_SIZE_BYTES = 1_048_576  # 1 MB


# ================================================================
# MESSAGE TYPES
# ================================================================

class MessageType(str, Enum):
    """Supported SAR-Sec FANET protocol message types."""

    # Phase 1: Registration
    REGISTER_REQUEST = "REGISTER_REQUEST"
    REGISTER_ACK = "REGISTER_ACK"
    AUTH_REQUEST = "AUTH_REQUEST"
    AUTH_RESPONSE = "AUTH_RESPONSE"
    AUTH_FAILURE = "AUTH_FAILURE"

    # Phase 2: Ticketing
    TICKET_REQUEST = "TICKET_REQUEST"
    TICKET_RESPONSE = "TICKET_RESPONSE"
    TICKET_VALIDATION = "TICKET_VALIDATION"
    TICKET_RENEWAL = "TICKET_RENEWAL"

    # Phase 3: Session establishment
    SESSION_INIT = "SESSION_INIT"
    SESSION_RESPONSE = "SESSION_RESPONSE"
    KEY_EXCHANGE = "KEY_EXCHANGE"
    SESSION_ESTABLISHED = "SESSION_ESTABLISHED"
    SECURE_DATA = "SECURE_DATA"
    SESSION_REKEY = "SESSION_REKEY"

    # Phase 4: Termination
    SESSION_TERMINATION = "SESSION_TERMINATION"
    KEY_REVOCATION = "KEY_REVOCATION"
    SESSION_CLOSED = "SESSION_CLOSED"

    # General protocol messages
    HEARTBEAT = "HEARTBEAT"
    ERROR = "ERROR"


# ================================================================
# MESSAGE STATUS
# ================================================================

class MessageStatus(str, Enum):
    """Message processing status."""

    CREATED = "CREATED"
    PENDING = "PENDING"
    ACCEPTED = "ACCEPTED"
    REJECTED = "REJECTED"
    PROCESSED = "PROCESSED"
    EXPIRED = "EXPIRED"


# ================================================================
# MESSAGE EXCEPTIONS
# ================================================================

class MessageError(Exception):
    """Base exception for message-related errors."""


class MessageValidationError(MessageError):
    """Raised when a message fails validation."""


class MessageSerializationError(MessageError):
    """Raised when a message cannot be serialized."""


# ================================================================
# TIMESTAMP UTILITIES
# ================================================================

def current_timestamp() -> float:
    """Return the current UTC Unix timestamp."""

    return datetime.now(timezone.utc).timestamp()


def timestamp_to_iso(timestamp: float) -> str:
    """Convert a Unix timestamp into ISO-8601 UTC format."""

    return datetime.fromtimestamp(
        timestamp,
        tz=timezone.utc
    ).isoformat()


# ================================================================
# NONCE GENERATION
# ================================================================

def generate_nonce(length: int = DEFAULT_NONCE_LENGTH) -> str:
    """
    Generate a cryptographically random nonce.

    Returns:
        URL-safe Base64 encoded random bytes.
    """

    if length < 16:
        raise ValueError(
            "Nonce length must be at least 16 bytes."
        )

    random_bytes = secrets.token_bytes(length)

    return base64.urlsafe_b64encode(
        random_bytes
    ).decode("ascii")


# ================================================================
# PROTOCOL MESSAGE
# ================================================================

@dataclass(frozen=True)
class ProtocolMessage:
    """
    Standard SAR-Sec FANET protocol message.

    Attributes:
        message_type: Type of protocol message.
        sender_id: Identity of the sending entity.
        recipient_id: Identity of the receiving entity.
        payload: Message data.
        sequence_number: Sender's message sequence number.
        message_id: Unique message identifier.
        timestamp: Message creation time in Unix seconds.
        nonce: Random freshness value.
        version: Protocol message format version.
    """

    message_type: MessageType

    sender_id: str

    recipient_id: str

    payload: Dict[str, Any] = field(default_factory=dict)

    sequence_number: int = 0

    message_id: str = field(
        default_factory=lambda: str(uuid.uuid4())
    )

    timestamp: float = field(
        default_factory=current_timestamp
    )

    nonce: str = field(
        default_factory=generate_nonce
    )

    version: str = MESSAGE_VERSION

    # ------------------------------------------------------------
    # VALIDATION
    # ------------------------------------------------------------

    def __post_init__(self):
        """Validate message fields after construction."""

        if not isinstance(self.message_type, MessageType):
            raise MessageValidationError(
                "Invalid protocol message type."
            )

        if not isinstance(self.sender_id, str) or not self.sender_id.strip():
            raise MessageValidationError(
                "Sender identity cannot be empty."
            )

        if not isinstance(self.recipient_id, str) or not self.recipient_id.strip():
            raise MessageValidationError(
                "Recipient identity cannot be empty."
            )

        if self.sender_id == self.recipient_id:
            raise MessageValidationError(
                "Sender and recipient cannot be identical."
            )

        if not isinstance(self.payload, dict):
            raise MessageValidationError(
                "Message payload must be a dictionary."
            )

        if (
            isinstance(self.sequence_number, bool)
            or not isinstance(self.sequence_number, int)
            or self.sequence_number < 0
        ):
            raise MessageValidationError(
                "Sequence number must be a non-negative integer."
            )

        if (
            isinstance(self.timestamp, bool)
            or not isinstance(self.timestamp, (int, float))
            or not math.isfinite(self.timestamp)
            or self.timestamp <= 0
        ):
            raise MessageValidationError(
                "Invalid message timestamp."
            )

        if not isinstance(self.message_id, str) or not self.message_id.strip():
            raise MessageValidationError(
                "Message identifier cannot be empty."
            )

        if not isinstance(self.nonce, str) or not self.nonce.strip():
            raise MessageValidationError(
                "Message nonce cannot be empty."
            )

        if not isinstance(self.version, str) or not self.version.strip():
            raise MessageValidationError(
                "Message version cannot be empty."
            )

        self._validate_payload()

    # ------------------------------------------------------------
    # PAYLOAD VALIDATION
    # ------------------------------------------------------------

    def _validate_payload(self) -> None:
        """
        Ensure that the payload contains JSON-serializable data.
        """

        try:
            encoded = json.dumps(
                self.payload,
                separators=(",", ":"),
                allow_nan=False
            ).encode("utf-8")

        except (TypeError, ValueError) as exc:
            raise MessageValidationError(
                "Payload contains unsupported data."
            ) from exc

        if len(encoded) > MAX_MESSAGE_SIZE_BYTES:
            raise MessageValidationError(
                "Message payload exceeds the maximum allowed size."
            )

    # ------------------------------------------------------------
    # MESSAGE CONVERSION
    # ------------------------------------------------------------

    def to_dict(self) -> Dict[str, Any]:
        """Convert the protocol message into a dictionary."""

        return {
            "version": self.version,
            "message_id": self.message_id,
            "message_type": self.message_type.value,
            "sender_id": self.sender_id,
            "recipient_id": self.recipient_id,
            "timestamp": self.timestamp,
            "timestamp_iso": timestamp_to_iso(self.timestamp),
            "sequence_number": self.sequence_number,
            "nonce": self.nonce,
            "payload": self.payload
        }

    # ------------------------------------------------------------
    # JSON SERIALIZATION
    # ------------------------------------------------------------

    def to_json(self) -> str:
        """
        Serialize the protocol message into JSON.

        Sorted keys and compact separators provide a deterministic
        representation for consistent message handling.
        """

        try:
            serialized = json.dumps(
                self.to_dict(),
                sort_keys=True,
                separators=(",", ":"),
                allow_nan=False
            )

            if len(serialized.encode("utf-8")) > MAX_MESSAGE_SIZE_BYTES:
                raise MessageSerializationError(
                    "Serialized message exceeds maximum size."
                )

            return serialized

        except (TypeError, ValueError) as exc:
            raise MessageSerializationError(
                "Unable to serialize protocol message."
            ) from exc

    # ------------------------------------------------------------
    # JSON DESERIALIZATION
    # ------------------------------------------------------------

    @classmethod
    def from_dict(
        cls,
        data: Dict[str, Any]
    ) -> "ProtocolMessage":
        """
        Reconstruct a ProtocolMessage from a dictionary.
        """

        if not isinstance(data, dict):
            raise MessageSerializationError(
                "Message data must be a dictionary."
            )

        try:
            message_type = MessageType(
                data["message_type"]
            )

            return cls(
                message_type=message_type,
                sender_id=data["sender_id"],
                recipient_id=data["recipient_id"],
                payload=data.get("payload", {}),
                sequence_number=data.get("sequence_number", 0),
                message_id=data["message_id"],
                timestamp=data["timestamp"],
                nonce=data["nonce"],
                version=data.get("version", MESSAGE_VERSION)
            )

        except (KeyError, TypeError, ValueError) as exc:
            raise MessageSerializationError(
                "Invalid protocol message structure."
            ) from exc

    @classmethod
    def from_json(
        cls,
        serialized: str
    ) -> "ProtocolMessage":
        """
        Deserialize a JSON message.

        The input size is checked before parsing.
        """

        if not isinstance(serialized, str):
            raise MessageSerializationError(
                "Serialized message must be a string."
            )

        if len(serialized.encode("utf-8")) > MAX_MESSAGE_SIZE_BYTES:
            raise MessageSerializationError(
                "Serialized message exceeds maximum size."
            )

        try:
            data = json.loads(serialized)

        except (json.JSONDecodeError, UnicodeError) as exc:
            raise MessageSerializationError(
                "Invalid JSON message."
            ) from exc

        return cls.from_dict(data)


# ================================================================
# MESSAGE FACTORY
# ================================================================

class MessageFactory:
    """
    Factory for constructing standardized protocol messages.
    """

    @staticmethod
    def create(
        message_type: MessageType,
        sender_id: str,
        recipient_id: str,
        payload: Optional[Dict[str, Any]] = None,
        sequence_number: int = 0
    ) -> ProtocolMessage:
        """Create a new protocol message."""

        return ProtocolMessage(
            message_type=message_type,
            sender_id=sender_id,
            recipient_id=recipient_id,
            payload=payload or {},
            sequence_number=sequence_number
        )


# ================================================================
# MESSAGE VALIDATION HELPER
# ================================================================

def validate_message(
    message: ProtocolMessage
) -> bool:
    """
    Validate an existing protocol message.

    Returns:
        True when the message structure is valid.
    """

    if not isinstance(message, ProtocolMessage):
        raise MessageValidationError(
            "Object is not a ProtocolMessage."
        )

    message._validate_payload()

    return True
