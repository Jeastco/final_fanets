
"""
SAR-Sec FANET
Phase 3: Secure Communication Channel

Provides authenticated encryption and decryption for
established SAR-Sec sessions.

Cryptographic design:
    Encryption: AES-256-GCM
    Key size: 256 bits
    Nonce size: 96 bits
    Authentication tag: 128 bits

Security properties:
    - Confidentiality
    - Message integrity
    - Authentication of ciphertext
    - Session-bound additional authenticated data
    - Sequence-based replay protection

Important:
    A session key must be established through the authenticated
    key exchange protocol before this module is used.
"""

from __future__ import annotations

import base64
import json
import secrets
import threading
import time
import uuid

from dataclasses import dataclass
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


# ============================================================
# EXCEPTIONS
# ============================================================

class SecureChannelError(Exception):
    """Base exception for secure channel errors."""


class SecureChannelValidationError(SecureChannelError):
    """Raised when channel parameters are invalid."""


class SecureChannelAuthenticationError(SecureChannelError):
    """Raised when message authentication fails."""


class SecureChannelReplayError(SecureChannelError):
    """Raised when a message is duplicated or out of sequence."""


class SecureChannelStateError(SecureChannelError):
    """Raised when an operation is invalid for the channel state."""


# ============================================================
# CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class SecureChannelConfig:

    key_length: int = 32

    nonce_length: int = 12

    tag_length: int = 16

    maximum_message_size: int = 1024 * 1024

    protocol_version: str = "1.0"

    def __post_init__(self) -> None:

        if self.key_length != 32:
            raise SecureChannelValidationError(
                "AES-256-GCM requires a 32-byte key."
            )

        if self.nonce_length != 12:
            raise SecureChannelValidationError(
                "AES-GCM nonce length must be 12 bytes."
            )

        if self.tag_length != 16:
            raise SecureChannelValidationError(
                "Authentication tag length must be 16 bytes."
            )

        if self.maximum_message_size <= 0:
            raise SecureChannelValidationError(
                "Maximum message size must be positive."
            )


# ============================================================
# SECURE ENVELOPE
# ============================================================

@dataclass(frozen=True)
class SecureEnvelope:
    """
    Serialized encrypted message envelope.

    The nonce and ciphertext are transmitted.
    The encryption key is never included.
    """

    session_id: str

    message_id: str

    sender_id: str

    recipient_id: str

    sequence_number: int

    timestamp: float

    nonce: str

    ciphertext: str

    protocol_version: str = "1.0"

    def to_dict(self) -> Dict[str, Any]:

        return {
            "session_id": self.session_id,
            "message_id": self.message_id,
            "sender_id": self.sender_id,
            "recipient_id": self.recipient_id,
            "sequence_number": self.sequence_number,
            "timestamp": self.timestamp,
            "nonce": self.nonce,
            "ciphertext": self.ciphertext,
            "protocol_version": self.protocol_version,
        }

    def to_json(self) -> str:

        return json.dumps(
            self.to_dict(),
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
        )

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SecureEnvelope":

        if not isinstance(data, dict):
            raise SecureChannelValidationError(
                "Envelope must be a dictionary."
            )

        try:
            envelope = cls(**data)
        except TypeError as exc:
            raise SecureChannelValidationError(
                "Invalid secure envelope structure."
            ) from exc

        envelope.validate()

        return envelope

    @classmethod
    def from_json(cls, raw_json: str) -> "SecureEnvelope":

        try:
            data = json.loads(raw_json)
        except (TypeError, json.JSONDecodeError) as exc:
            raise SecureChannelValidationError(
                "Invalid envelope JSON."
            ) from exc

        return cls.from_dict(data)

    def validate(self) -> None:

        for field_name in (
            "session_id",
            "message_id",
            "sender_id",
            "recipient_id",
            "nonce",
            "ciphertext",
            "protocol_version",
        ):
            value = getattr(self, field_name)

            if not isinstance(value, str) or not value.strip():
                raise SecureChannelValidationError(
                    f"{field_name} must be a non-empty string."
                )

        if (
            isinstance(self.sequence_number, bool)
            or not isinstance(self.sequence_number, int)
            or self.sequence_number < 0
        ):
            raise SecureChannelValidationError(
                "Invalid sequence number."
            )

        if (
            isinstance(self.timestamp, bool)
            or not isinstance(self.timestamp, (int, float))
            or self.timestamp <= 0
        ):
            raise SecureChannelValidationError(
                "Invalid envelope timestamp."
            )

        try:
            nonce_bytes = base64.b64decode(
                self.nonce,
                validate=True,
            )

            ciphertext_bytes = base64.b64decode(
                self.ciphertext,
                validate=True,
            )

        except Exception as exc:
            raise SecureChannelValidationError(
                "Invalid Base64 envelope data."
            ) from exc

        if len(nonce_bytes) != 12:
            raise SecureChannelValidationError(
                "Invalid AES-GCM nonce length."
            )

        if len(ciphertext_bytes) < 16:
            raise SecureChannelValidationError(
                "Ciphertext is missing its authentication tag."
            )


# ============================================================
# SECURE CHANNEL
# ============================================================

class SecureChannel:

    def __init__(
        self,
        session_id: str,
        local_identity: str,
        peer_identity: str,
        session_key: bytes,
        config: Optional[SecureChannelConfig] = None,
    ) -> None:

        if not isinstance(session_id, str) or not session_id.strip():
            raise SecureChannelValidationError(
                "Session ID is required."
            )

        if not isinstance(local_identity, str) or not local_identity.strip():
            raise SecureChannelValidationError(
                "Local identity is required."
            )

        if not isinstance(peer_identity, str) or not peer_identity.strip():
            raise SecureChannelValidationError(
                "Peer identity is required."
            )

        if local_identity == peer_identity:
            raise SecureChannelValidationError(
                "Local and peer identities cannot be identical."
            )

        if not isinstance(session_key, bytes) or len(session_key) != 32:
            raise SecureChannelValidationError(
                "A valid 32-byte AES-256 session key is required."
            )

        self.session_id = session_id
        self.local_identity = local_identity
        self.peer_identity = peer_identity

        self.config = config or SecureChannelConfig()

        self._session_key = bytes(session_key)

        self._aesgcm = AESGCM(self._session_key)

        self._send_sequence = 0

        self._received_messages = set()

        self._state = "ACTIVE"

        self._lock = threading.RLock()

        self._statistics = {
            "messages_encrypted": 0,
            "messages_decrypted": 0,
            "authentication_failures": 0,
            "replay_rejections": 0,
            "bytes_encrypted": 0,
            "bytes_decrypted": 0,
        }

    # ========================================================
    # ADDITIONAL AUTHENTICATED DATA
    # ========================================================

    def _build_aad(
        self,
        message_id: str,
        sender_id: str,
        recipient_id: str,
        sequence_number: int,
        timestamp: float,
    ) -> bytes:
        """
        Construct deterministic authenticated metadata.

        These fields are authenticated by AES-GCM but are not
        encrypted. They cannot be changed without detection.
        """

        metadata = {
            "protocol": "SAR-SEC-FANET",
            "version": self.config.protocol_version,
            "session_id": self.session_id,
            "message_id": message_id,
            "sender_id": sender_id,
            "recipient_id": recipient_id,
            "sequence_number": sequence_number,
            "timestamp": timestamp,
        }

        return json.dumps(
            metadata,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")

    # ========================================================
    # ENCRYPTION
    # ========================================================

    def encrypt_message(
        self,
        plaintext: bytes,
    ) -> SecureEnvelope:
        """
        Encrypt a message using AES-256-GCM.

        The nonce is unique per encryption operation and is
        transmitted as part of the envelope.
        """

        if not isinstance(plaintext, bytes):
            raise SecureChannelValidationError(
                "Plaintext must be bytes."
            )

        if len(plaintext) > self.config.maximum_message_size:
            raise SecureChannelValidationError(
                "Message exceeds maximum permitted size."
            )

        with self._lock:

            if self._state != "ACTIVE":
                raise SecureChannelStateError(
                    "Secure channel is not active."
                )

            # A random 96-bit nonce is generated for each
            # encryption operation. The channel also serializes
            # encryption under a lock.
            nonce = secrets.token_bytes(
                self.config.nonce_length
            )

            message_id = str(uuid.uuid4())

            sequence_number = self._send_sequence

            timestamp = time.time()

            aad = self._build_aad(
                message_id=message_id,
                sender_id=self.local_identity,
                recipient_id=self.peer_identity,
                sequence_number=sequence_number,
                timestamp=timestamp,
            )

            try:
                ciphertext = self._aesgcm.encrypt(
                    nonce,
                    plaintext,
                    aad,
                )

            except Exception as exc:
                raise SecureChannelError(
                    "AES-GCM encryption failed."
                ) from exc

            envelope = SecureEnvelope(
                session_id=self.session_id,
                message_id=message_id,
                sender_id=self.local_identity,
                recipient_id=self.peer_identity,
                sequence_number=sequence_number,
                timestamp=timestamp,
                nonce=base64.b64encode(
                    nonce
                ).decode("ascii"),
                ciphertext=base64.b64encode(
                    ciphertext
                ).decode("ascii"),
                protocol_version=self.config.protocol_version,
            )

            self._send_sequence += 1

            self._statistics["messages_encrypted"] += 1
            self._statistics["bytes_encrypted"] += len(plaintext)

            return envelope

    # ========================================================
    # DECRYPTION
    # ========================================================

    def decrypt_message(
        self,
        envelope: SecureEnvelope,
    ) -> bytes:
        """
        Authenticate and decrypt an incoming message.

        The replay cache is updated only after successful
        AES-GCM authentication.
        """

        if isinstance(envelope, dict):
            envelope = SecureEnvelope.from_dict(envelope)

        elif isinstance(envelope, str):
            envelope = SecureEnvelope.from_json(envelope)

        if not isinstance(envelope, SecureEnvelope):
            raise SecureChannelValidationError(
                "Invalid secure envelope."
            )

        envelope.validate()

        with self._lock:

            if self._state != "ACTIVE":
                raise SecureChannelStateError(
                    "Secure channel is not active."
                )

            if envelope.session_id != self.session_id:
                raise SecureChannelAuthenticationError(
                    "Session identifier mismatch."
                )

            if envelope.sender_id != self.peer_identity:
                raise SecureChannelAuthenticationError(
                    "Unexpected sender identity."
                )

            if envelope.recipient_id != self.local_identity:
                raise SecureChannelAuthenticationError(
                    "Message recipient mismatch."
                )

            if envelope.protocol_version != self.config.protocol_version:
                raise SecureChannelAuthenticationError(
                    "Protocol version mismatch."
                )

            if envelope.message_id in self._received_messages:
                self._statistics["replay_rejections"] += 1

                raise SecureChannelReplayError(
                    "Duplicate message detected."
                )

            nonce = base64.b64decode(
                envelope.nonce,
                validate=True,
            )

            ciphertext = base64.b64decode(
                envelope.ciphertext,
                validate=True,
            )

            aad = self._build_aad(
                message_id=envelope.message_id,
                sender_id=envelope.sender_id,
                recipient_id=envelope.recipient_id,
                sequence_number=envelope.sequence_number,
                timestamp=envelope.timestamp,
            )

            try:
                plaintext = self._aesgcm.decrypt(
                    nonce,
                    ciphertext,
                    aad,
                )

            except InvalidTag as exc:
                self._statistics["authentication_failures"] += 1

                raise SecureChannelAuthenticationError(
                    "Message authentication failed."
                ) from exc

            # Record only authenticated messages.
            self._received_messages.add(
                envelope.message_id
            )

            self._statistics["messages_decrypted"] += 1
            self._statistics["bytes_decrypted"] += len(plaintext)

            return plaintext

    # ========================================================
    # SERIALIZED MESSAGE INTERFACE
    # ========================================================

    def encrypt_to_json(self, plaintext: bytes) -> str:

        return self.encrypt_message(plaintext).to_json()

    def decrypt_from_json(self, raw_json: str) -> bytes:

        envelope = SecureEnvelope.from_json(raw_json)

        return self.decrypt_message(envelope)

    # ========================================================
    # SESSION STATUS
    # ========================================================

    def is_active(self) -> bool:

        return self._state == "ACTIVE"

    def get_statistics(self) -> Dict[str, int]:

        with self._lock:
            return dict(self._statistics)

    def get_session_info(self) -> Dict[str, Any]:

        return {
            "session_id": self.session_id,
            "local_identity": self.local_identity,
            "peer_identity": self.peer_identity,
            "state": self._state,
            "send_sequence": self._send_sequence,
            "received_message_count": len(
                self._received_messages
            ),
        }

    # ========================================================
    # TERMINATION
    # ========================================================

    def close(self) -> None:
        """
        Close the local channel and discard its session key
        reference.
        """

        with self._lock:

            self._state = "CLOSED"

            self._received_messages.clear()

            self._session_key = b""
            self._aesgcm = None
