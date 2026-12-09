"""
SAR-Sec FANET
Phase 3: Session Responder

Implements the responder side of secure session establishment.

Cryptographic components:
    ECDSA: Message authentication
    ECDH: Ephemeral shared-secret agreement
    HKDF-SHA256: Session key derivation

Dependencies:
    protocol.phase3_session.session_models
    protocol.phase3_session.key_exchange

Security requirements:
    - Authenticate the initiator before accepting its ECDH key.
    - Validate the authorization ticket.
    - Enforce timestamp freshness and replay protection.
    - Generate fresh responder ephemeral key material.
    - Sign the complete session response.
    - Keep private and derived keys out of transmitted messages.
"""

from __future__ import annotations

import base64
import time

from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from protocol.phase3_session.session_models import (
    SessionInitRequest,
    SessionInitResponse,
    SessionRecord,
    SessionRole,
    SessionState,
)

from protocol.phase3_session.key_exchange import (
    KeyExchange,
    KeyExchangeConfig,
    KeyExchangeResult,
)

from core.replay_protection import (
    ReplayProtection,
    ReplayProtectionError,
)


# ============================================================
# EXCEPTIONS
# ============================================================

class SessionResponderError(Exception):
    """Base exception for session responder failures."""


class SessionResponderValidationError(SessionResponderError):
    """Raised when incoming session data is invalid."""


class SessionResponderAuthenticationError(SessionResponderError):
    """Raised when initiator authentication fails."""


class SessionResponderStateError(SessionResponderError):
    """Raised when a session state operation is invalid."""


# ============================================================
# REPLAY MESSAGE ADAPTER
# ============================================================

@dataclass(frozen=True)
class _ReplayMessage:
    """
    Minimal message adapter matching the ReplayProtection API.

    ReplayProtection.validate_message() expects an object exposing
    sender_id, timestamp, sequence_number, nonce, and message_id.

    SessionInitRequest has no sequence number. Session requests are
    therefore validated on timestamp freshness, nonce uniqueness,
    and message-ID uniqueness. Sequence-window enforcement is not
    applicable to this one-shot handshake message.
    """

    sender_id: str
    timestamp: float
    sequence_number: int
    nonce: str
    message_id: str


# ============================================================
# CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class SessionResponderConfig:

    maximum_clock_skew: int = 60

    session_lifetime: int = 3600

    protocol_version: str = "1.0"

    def __post_init__(self) -> None:

        if self.maximum_clock_skew <= 0:
            raise ValueError(
                "maximum_clock_skew must be positive."
            )

        if self.session_lifetime <= 0:
            raise ValueError(
                "session_lifetime must be positive."
            )


# ============================================================
# SESSION RESPONDER
# ============================================================

class SessionResponder:

    def __init__(
        self,
        local_node,
        certificate_authority=None,
        ticket_authority=None,
        replay_protection=None,
        key_exchange: Optional[KeyExchange] = None,
        config: Optional[SessionResponderConfig] = None,
    ) -> None:

        if local_node is None:
            raise SessionResponderValidationError(
                "A valid local UAV or GCS node is required."
            )

        self.local_node = local_node

        self.certificate_authority = certificate_authority

        self.ticket_authority = ticket_authority

        self.replay_protection = (
            replay_protection or ReplayProtection()
        )

        self.key_exchange = key_exchange or KeyExchange(
            KeyExchangeConfig()
        )

        self.config = config or SessionResponderConfig()

        self._sessions: Dict[str, SessionRecord] = {}

        self._session_keys: Dict[str, bytes] = {}

        self._statistics = {
            "requests_received": 0,
            "requests_accepted": 0,
            "requests_rejected": 0,
            "authentication_failures": 0,
            "replay_attempts": 0,
            "key_derivation_failures": 0,
        }

    # ========================================================
    # IDENTITY
    # ========================================================

    def _get_identity(self) -> str:

        identity = self.local_node.get_identity()

        if not isinstance(identity, str) or not identity.strip():
            raise SessionResponderValidationError(
                "Local node identity is unavailable."
            )

        return identity

    # ========================================================
    # PUBLIC KEY HANDLING
    # ========================================================

    @staticmethod
    def _load_public_key(public_key_data):

        if isinstance(
            public_key_data,
            ec.EllipticCurvePublicKey
        ):
            public_key = public_key_data

        elif isinstance(public_key_data, str):
            public_key = serialization.load_pem_public_key(
                public_key_data.encode("utf-8")
            )

        elif isinstance(public_key_data, bytes):
            public_key = serialization.load_pem_public_key(
                public_key_data
            )

        else:
            raise SessionResponderAuthenticationError(
                "Unsupported public key representation."
            )

        if not isinstance(
            public_key,
            ec.EllipticCurvePublicKey
        ):
            raise SessionResponderAuthenticationError(
                "Expected an elliptic curve public key."
            )

        if not isinstance(public_key.curve, ec.SECP256R1):
            raise SessionResponderAuthenticationError(
                "Public key must use SECP256R1."
            )

        return public_key

    @staticmethod
    def _encode_public_key(public_key: bytes) -> str:

        return base64.b64encode(public_key).decode("ascii")

    # ========================================================
    # SIGNATURE VERIFICATION
    # ========================================================

    @staticmethod
    def _verify_signature(
        public_key,
        message: bytes,
        signature: bytes,
    ) -> bool:

        try:
            public_key.verify(
                signature,
                message,
                ec.ECDSA(hashes.SHA256()),
            )

            return True

        except InvalidSignature:
            return False

    def _get_initiator_signing_key(
        self,
        initiator_id: str,
        certificate_data: Optional[bytes],
    ):

        if self.certificate_authority is None:
            raise SessionResponderAuthenticationError(
                "Certificate Authority is required."
            )

        if certificate_data is None:
            raise SessionResponderAuthenticationError(
                "Initiator certificate is required."
            )

        try:
            certificate = self.certificate_authority.load_certificate(
                certificate_data
            )

            self.certificate_authority.validate_certificate_or_raise(
                certificate_data=certificate_data,
                expected_identity=initiator_id,
            )

            return self._load_public_key(
                certificate.public_key()
            )

        except Exception as exc:
            raise SessionResponderAuthenticationError(
                "Initiator certificate validation failed."
            ) from exc

    # ========================================================
    # TICKET VALIDATION
    # ========================================================

    def _validate_ticket(
        self,
        ticket: Any,
        initiator_id: str,
    ) -> str:

        if self.ticket_authority is None:
            raise SessionResponderValidationError(
                "Ticket Authority is required."
            )

        if hasattr(ticket, "to_dict"):
            ticket = ticket.to_dict()

        if not isinstance(ticket, dict):
            raise SessionResponderValidationError(
                "Invalid authorization ticket."
            )

        ticket_id = ticket.get("ticket_id")

        if not ticket_id:
            raise SessionResponderValidationError(
                "Ticket ID is missing."
            )

        if ticket.get("identity_id") != initiator_id:
            raise SessionResponderAuthenticationError(
                "Ticket identity does not match initiator."
            )

        if ticket.get("expires_at", 0) <= time.time():
            raise SessionResponderAuthenticationError(
                "Authorization ticket has expired."
            )

        if ticket.get("status", "ACTIVE") != "ACTIVE":
            raise SessionResponderAuthenticationError(
                "Authorization ticket is not active."
            )

        if not self.ticket_authority.validate_ticket(
            ticket,
            expected_identity=initiator_id,
        ):
            raise SessionResponderAuthenticationError(
                "Ticket Authority rejected the ticket."
            )

        permissions = set(ticket.get("permissions", []))

        required_permissions = {
            "COMMUNICATE",
            "EXCHANGE_KEYS",
        }

        if not required_permissions.issubset(permissions):
            raise SessionResponderAuthenticationError(
                "Ticket lacks required session permissions."
            )

        return ticket_id

    # ========================================================
    # REQUEST VALIDATION
    # ========================================================

    def _validate_request(
        self,
        request: SessionInitRequest,
    ) -> None:

        if request.responder_id != self._get_identity():
            raise SessionResponderAuthenticationError(
                "Session request targets another responder."
            )

        if request.initiator_id == request.responder_id:
            raise SessionResponderValidationError(
                "Initiator and responder cannot be identical."
            )

        if abs(time.time() - request.timestamp) > (
            self.config.maximum_clock_skew
        ):
            raise SessionResponderValidationError(
                "Session request timestamp is outside allowed skew."
            )

        if request.parameters.protocol_version != (
            self.config.protocol_version
        ):
            raise SessionResponderValidationError(
                "Unsupported session protocol version."
            )

        if request.session_id in self._sessions:
            raise SessionResponderValidationError(
                "Session identifier has already been processed."
            )

    # ========================================================
    # REPLAY PROTECTION
    # ========================================================

    def _check_replay_protection(
        self,
        request: SessionInitRequest,
    ) -> None:
        """
        Apply replay protection against the actual
        ReplayProtection.validate_message() API.

        Constructs a minimal message adapter matching the API
        rather than calling validate_message() with keyword args.
        """

        try:
            nonce_bytes = base64.b64decode(
                request.nonce,
                validate=True,
            )

        except Exception as exc:

            raise SessionResponderValidationError(
                "Session request nonce is not valid Base64."
            ) from exc

        replay_message = _ReplayMessage(
            sender_id=request.initiator_id,
            timestamp=float(request.timestamp),
            sequence_number=0,
            nonce=nonce_bytes.hex(),
            message_id=request.request_id,
        )

        try:
            self.replay_protection.validate_message(
                replay_message
            )

        except ReplayProtectionError as exc:

            self._statistics["replay_attempts"] += 1

            raise SessionResponderAuthenticationError(
                "Session request rejected by replay protection."
            ) from exc

        except Exception as exc:

            self._statistics["replay_attempts"] += 1

            raise SessionResponderValidationError(
                "Unexpected replay protection failure."
            ) from exc

    # ========================================================
    # PROCESS SESSION REQUEST
    # ========================================================

    def process_session_request(
        self,
        request: SessionInitRequest,
        initiator_certificate: bytes,
        authorization_ticket: Any,
    ) -> Tuple[SessionInitResponse, KeyExchangeResult]:
        """
        Authenticate the initiator and establish the local
        shared session key.

        The caller is responsible for delivering the response
        to the initiator through the protocol transport layer.
        """

        self._statistics["requests_received"] += 1

        if isinstance(request, dict):
            request = SessionInitRequest.from_dict(request)

        if not isinstance(request, SessionInitRequest):
            raise SessionResponderValidationError(
                "Invalid session initiation request."
            )

        self._validate_request(request)

        # 1. Verify initiator's certificate and signing key.
        initiator_signing_key = self._get_initiator_signing_key(
            request.initiator_id,
            initiator_certificate,
        )

        if request.signature is None:
            self._statistics["authentication_failures"] += 1

            raise SessionResponderAuthenticationError(
                "Initiator signature is missing."
            )

        try:
            signature = base64.b64decode(
                request.signature,
                validate=True,
            )

        except Exception as exc:

            self._statistics["authentication_failures"] += 1

            raise SessionResponderAuthenticationError(
                "Initiator signature is not valid Base64."
            ) from exc

        if not self._verify_signature(
            initiator_signing_key,
            request.signing_bytes(),
            signature,
        ):
            self._statistics["authentication_failures"] += 1

            raise SessionResponderAuthenticationError(
                "Initiator signature verification failed."
            )

        # 2. Validate authorization ticket.
        ticket_id = self._validate_ticket(
            authorization_ticket,
            request.initiator_id,
        )

        if ticket_id != request.ticket_id:
            raise SessionResponderAuthenticationError(
                "Request ticket ID does not match supplied ticket."
            )

        # 3. Enforce replay protection after identity and signature
        #    verification, so unauthenticated input cannot poison
        #    the replay cache.
        self._check_replay_protection(request)

        # 4. Generate fresh responder ephemeral key material.
        private_key, public_key = (
            self.key_exchange.generate_ephemeral_key_pair()
        )

        responder_nonce = self.key_exchange.generate_nonce()

        responder_public_encoded = self._encode_public_key(
            public_key
        )

        responder_nonce_encoded = base64.b64encode(
            responder_nonce
        ).decode("ascii")

        response = SessionInitResponse(
            session_id=request.session_id,
            responder_id=self._get_identity(),
            initiator_id=request.initiator_id,
            ephemeral_public_key=responder_public_encoded,
            nonce=responder_nonce_encoded,
            accepted=True,
        )

        # Sign the exact canonical response representation.
        response_signature = self.local_node.sign_data(
            response.signing_bytes()
        )

        if not isinstance(response_signature, bytes):
            raise SessionResponderError(
                "Local node signing operation returned an invalid signature."
            )

        response.signature = base64.b64encode(
            response_signature
        ).decode("ascii")

        # Verify local signature before accepting the response.
        local_public_key = self._load_public_key(
            self.local_node.get_signing_public_key()
        )

        if not self._verify_signature(
            local_public_key,
            response.signing_bytes(),
            response_signature,
        ):
            raise SessionResponderAuthenticationError(
                "Unable to verify locally generated response signature."
            )

        # 5. Derive session key from ECDH + HKDF.
        initiator_public_key = base64.b64decode(
            request.ephemeral_public_key,
            validate=True,
        )

        try:
            result = self.key_exchange.establish_local_key(
                private_key=private_key,
                peer_public_key_data=initiator_public_key,
                local_identity=request.responder_id,
                peer_identity=request.initiator_id,
                session_id=request.session_id,
                initiator_id=request.initiator_id,
                responder_id=request.responder_id,
                initiator_nonce=base64.b64decode(
                    request.nonce,
                    validate=True,
                ),
                responder_nonce=responder_nonce,
                initiator_public_key=initiator_public_key,
                responder_public_key=public_key,
            )

        except Exception:
            self._statistics["key_derivation_failures"] += 1
            raise

        # 6. Store local session metadata and derived key.
        record = SessionRecord(
            session_id=request.session_id,
            initiator_id=request.initiator_id,
            responder_id=request.responder_id,
            ticket_id=ticket_id,
            created_at=time.time(),
            expires_at=time.time() + self.config.session_lifetime,
            state=SessionState.ESTABLISHED,
            role=SessionRole.RESPONDER,
            parameters=request.parameters,
        )

        self._sessions[request.session_id] = record

        self._session_keys[request.session_id] = (
            result.shared_session_key
        )

        self._statistics["requests_accepted"] += 1

        return response, result

    # ========================================================
    # SESSION ACCESS
    # ========================================================

    def get_session(
        self,
        session_id: str,
    ) -> Optional[SessionRecord]:

        return self._sessions.get(session_id)

    def get_session_key(
        self,
        session_id: str,
    ) -> Optional[bytes]:

        record = self._sessions.get(session_id)

        if record is None or not record.is_active():
            return None

        return self._session_keys.get(session_id)

    def activate_session(self, session_id: str) -> bool:

        record = self._sessions.get(session_id)

        if record is None:
            return False

        if record.state != SessionState.ESTABLISHED:
            return False

        record.mark_active()

        return True

    # ========================================================
    # TERMINATION
    # ========================================================

    def terminate_session(self, session_id: str) -> bool:

        record = self._sessions.get(session_id)

        if record is None:
            return False

        record.terminate()

        self._session_keys.pop(session_id, None)

        return True

    # ========================================================
    # STATISTICS
    # ========================================================

    def get_statistics(self) -> Dict[str, int]:

        return dict(self._statistics)