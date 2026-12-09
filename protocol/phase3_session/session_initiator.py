
"""
SAR-Sec FANET
Phase 3: Session Initiator

Implements the initiator side of secure session establishment.

Cryptographic components:
    ECDSA: Message authentication
    ECDH: Ephemeral shared-secret agreement
    HKDF-SHA256: Session key derivation

Dependencies:
    protocol.phase3_session.session_models
    protocol.phase3_session.key_exchange

Security:
    - Requires an active authorization ticket.
    - Uses fresh ephemeral ECDH keys.
    - Signs session initiation messages.
    - Verifies responder signatures before accepting a response.
    - Does not transmit private keys.
"""

from __future__ import annotations

import base64
import time

from dataclasses import dataclass
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from protocol.phase3_session.session_models import (
    SessionInitRequest,
    SessionInitResponse,
    SessionRecord,
    SessionRole,
    SessionState,
    SessionParameters,
)

from protocol.phase3_session.key_exchange import (
    KeyExchange,
    KeyExchangeConfig,
    KeyExchangeResult,
)


# ============================================================
# EXCEPTIONS
# ============================================================

class SessionInitiatorError(Exception):
    """Base exception for session initiator failures."""


class SessionInitiatorValidationError(SessionInitiatorError):
    """Raised when session initiation data is invalid."""


class SessionInitiatorAuthenticationError(SessionInitiatorError):
    """Raised when peer authentication fails."""


class SessionInitiatorStateError(SessionInitiatorError):
    """Raised when an operation is invalid for the session state."""


# ============================================================
# CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class SessionInitiatorConfig:

    response_timeout: int = 30

    maximum_clock_skew: int = 60

    session_lifetime: int = 3600

    protocol_version: str = "1.0"

    def __post_init__(self) -> None:

        if self.response_timeout <= 0:
            raise ValueError(
                "response_timeout must be positive."
            )

        if self.maximum_clock_skew <= 0:
            raise ValueError(
                "maximum_clock_skew must be positive."
            )

        if self.session_lifetime <= 0:
            raise ValueError(
                "session_lifetime must be positive."
            )


# ============================================================
# SESSION INITIATOR
# ============================================================

class SessionInitiator:

    def __init__(
        self,
        uav,
        certificate_authority=None,
        ticket_authority=None,
        key_exchange: Optional[KeyExchange] = None,
        config: Optional[SessionInitiatorConfig] = None,
    ) -> None:

        if uav is None:
            raise SessionInitiatorValidationError(
                "A valid UAV node is required."
            )

        self.uav = uav

        self.certificate_authority = certificate_authority

        self.ticket_authority = ticket_authority

        self.key_exchange = key_exchange or KeyExchange(
            KeyExchangeConfig()
        )

        self.config = config or SessionInitiatorConfig()

        self._pending_sessions: Dict[str, Dict[str, Any]] = {}

        self._sessions: Dict[str, SessionRecord] = {}

        self._session_keys: Dict[str, bytes] = {}

        self._statistics = {
            "sessions_initiated": 0,
            "sessions_established": 0,
            "sessions_rejected": 0,
            "authentication_failures": 0,
            "key_derivation_failures": 0,
        }

    # ========================================================
    # IDENTITY
    # ========================================================

    def _get_identity(self) -> str:

        identity = self.uav.get_identity()

        if not isinstance(identity, str) or not identity.strip():
            raise SessionInitiatorValidationError(
                "UAV identity is unavailable."
            )

        return identity

    # ========================================================
    # PUBLIC KEY HELPERS
    # ========================================================

    @staticmethod
    def _load_public_key(public_key_data):
        """
        Load a PEM-encoded ECDSA public key.
        """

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
            raise SessionInitiatorAuthenticationError(
                "Unsupported public key representation."
            )

        if not isinstance(
            public_key,
            ec.EllipticCurvePublicKey
        ):
            raise SessionInitiatorAuthenticationError(
                "Peer key is not an elliptic curve key."
            )

        if not isinstance(public_key.curve, ec.SECP256R1):
            raise SessionInitiatorAuthenticationError(
                "Peer key must use SECP256R1."
            )

        return public_key

    @staticmethod
    def _encode_public_key(public_key: bytes) -> str:

        if not isinstance(public_key, bytes):
            raise SessionInitiatorValidationError(
                "Public key must be bytes."
            )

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

    def _get_peer_signing_key(
        self,
        peer_identity: str,
        certificate_data: Optional[bytes] = None,
    ):
        """
        Retrieve and validate the peer's certificate.

        A certificate must be validated against the configured CA
        before its public key is trusted.
        """

        if self.certificate_authority is None:
            raise SessionInitiatorAuthenticationError(
                "Certificate Authority is required."
            )

        if certificate_data is None:
            raise SessionInitiatorAuthenticationError(
                "Peer certificate data is required."
            )

        try:
            certificate = self.certificate_authority.load_certificate(
                certificate_data
            )

            self.certificate_authority.validate_certificate_or_raise(
                certificate_data=certificate_data,
                expected_identity=peer_identity,
            )

            public_key = certificate.public_key()

            return self._load_public_key(public_key)

        except Exception as exc:
            raise SessionInitiatorAuthenticationError(
                "Peer certificate validation failed."
            ) from exc

    # ========================================================
    # TICKET VALIDATION
    # ========================================================

    def _validate_ticket(
        self,
        ticket: Any,
        responder_id: str,
    ) -> str:
        """
        Validate the UAV's authorization ticket.

        Ticket validation must be performed by the configured
        Ticket Authority.
        """

        if self.ticket_authority is None:
            raise SessionInitiatorValidationError(
                "Ticket Authority is required."
            )

        if not isinstance(ticket, dict):
            if hasattr(ticket, "to_dict"):
                ticket = ticket.to_dict()
            else:
                raise SessionInitiatorValidationError(
                    "Invalid authorization ticket."
                )

        ticket_id = ticket.get("ticket_id")

        if not ticket_id:
            raise SessionInitiatorValidationError(
                "Ticket ID is missing."
            )

        if ticket.get("identity_id") != self._get_identity():
            raise SessionInitiatorAuthenticationError(
                "Authorization ticket identity mismatch."
            )

        if ticket.get("expires_at", 0) <= time.time():
            raise SessionInitiatorAuthenticationError(
                "Authorization ticket has expired."
            )

        if ticket.get("status", "ACTIVE") != "ACTIVE":
            raise SessionInitiatorAuthenticationError(
                "Authorization ticket is not active."
            )

        if hasattr(self.ticket_authority, "validate_ticket"):

            valid = self.ticket_authority.validate_ticket(
                ticket,
                expected_identity=self._get_identity(),
            )

            if not valid:
                raise SessionInitiatorAuthenticationError(
                    "Ticket Authority rejected the ticket."
                )

        else:
            raise SessionInitiatorValidationError(
                "Ticket Authority does not expose validate_ticket."
            )

        permissions = ticket.get("permissions", [])

        required_permissions = {
            "COMMUNICATE",
            "EXCHANGE_KEYS",
        }

        if not required_permissions.issubset(set(permissions)):
            raise SessionInitiatorAuthenticationError(
                "Ticket lacks required session permissions."
            )

        return ticket_id

    # ========================================================
    # INITIATE SESSION
    # ========================================================

    def initiate_session(
        self,
        responder_id: str,
        ticket: Any,
        responder_certificate: Optional[bytes] = None,
    ) -> SessionInitRequest:
        """
        Create a signed session initiation request.

        Returns a request object for delivery to the responder.
        """

        responder_id = str(responder_id).strip()

        if not responder_id:
            raise SessionInitiatorValidationError(
                "Responder identity is required."
            )

        initiator_id = self._get_identity()

        if responder_id == initiator_id:
            raise SessionInitiatorValidationError(
                "A participant cannot initiate a session with itself."
            )

        ticket_id = self._validate_ticket(
            ticket,
            responder_id,
        )

        # Generate fresh ephemeral ECDH material.
        private_key, public_key = (
            self.key_exchange.generate_ephemeral_key_pair()
        )

        nonce = self.key_exchange.generate_nonce()

        session_parameters = SessionParameters(
            protocol_version=self.config.protocol_version
        )

        request = SessionInitRequest(
            initiator_id=initiator_id,
            responder_id=responder_id,
            ticket_id=ticket_id,
            ephemeral_public_key=self._encode_public_key(
                public_key
            ),
            nonce=base64.b64encode(nonce).decode("ascii"),
            parameters=session_parameters,
        )

        # Sign the exact canonical request representation.
        signature = self.uav.sign_data(
            request.signing_bytes()
        )

        if not isinstance(signature, bytes):
            raise SessionInitiatorError(
                "UAV signing operation returned an invalid signature."
            )

        request.signature = base64.b64encode(
            signature
        ).decode("ascii")

        # Verify that the request signature matches the UAV key.
        local_public_key = self._load_public_key(
            self.uav.get_signing_public_key()
        )

        if not self._verify_signature(
            local_public_key,
            request.signing_bytes(),
            signature,
        ):
            raise SessionInitiatorAuthenticationError(
                "Unable to verify locally generated request signature."
            )

        record = SessionRecord(
            session_id=request.session_id,
            initiator_id=initiator_id,
            responder_id=responder_id,
            ticket_id=ticket_id,
            created_at=time.time(),
            expires_at=time.time() + self.config.session_lifetime,
            state=SessionState.PENDING,
            role=SessionRole.INITIATOR,
            parameters=session_parameters,
        )

        self._pending_sessions[request.session_id] = {
            "request": request,
            "private_key": private_key,
            "public_key": public_key,
            "nonce": nonce,
            "ticket": ticket,
            "responder_certificate": responder_certificate,
            "record": record,
            "created_at": time.time(),
        }

        self._sessions[request.session_id] = record

        self._statistics["sessions_initiated"] += 1

        return request

    # ========================================================
    # PROCESS RESPONSE
    # ========================================================

    def process_response(
        self,
        response: SessionInitResponse,
        responder_certificate: Optional[bytes] = None,
    ) -> KeyExchangeResult:
        """
        Verify the responder's signed response and derive
        the shared session key.
        """

        if isinstance(response, dict):
            response = SessionInitResponse(**response)

        if not isinstance(response, SessionInitResponse):
            raise SessionInitiatorValidationError(
                "Invalid session response."
            )

        pending = self._pending_sessions.get(
            response.session_id
        )

        if pending is None:
            raise SessionInitiatorStateError(
                "No pending session matches this response."
            )

        request = pending["request"]

        if response.initiator_id != request.initiator_id:
            raise SessionInitiatorAuthenticationError(
                "Response initiator identity mismatch."
            )

        if response.responder_id != request.responder_id:
            raise SessionInitiatorAuthenticationError(
                "Response responder identity mismatch."
            )

        if not response.accepted:
            self._statistics["sessions_rejected"] += 1
            self._pending_sessions.pop(response.session_id, None)

            raise SessionInitiatorError(
                "Responder rejected the session request."
            )

        if abs(time.time() - response.timestamp) > (
            self.config.maximum_clock_skew
        ):
            raise SessionInitiatorAuthenticationError(
                "Responder response timestamp is outside allowed skew."
            )

        if time.time() - pending["created_at"] > (
            self.config.response_timeout
        ):
            raise SessionInitiatorStateError(
                "Session response timeout exceeded."
            )

        certificate_data = (
            responder_certificate
            or pending["responder_certificate"]
        )

        peer_signing_key = self._get_peer_signing_key(
            response.responder_id,
            certificate_data,
        )

        if response.signature is None:
            raise SessionInitiatorAuthenticationError(
                "Responder signature is missing."
            )

        signature = base64.b64decode(
            response.signature,
            validate=True,
        )

        if not self._verify_signature(
            peer_signing_key,
            response.signing_bytes(),
            signature,
        ):
            self._statistics["authentication_failures"] += 1

            raise SessionInitiatorAuthenticationError(
                "Responder signature verification failed."
            )

        # Decode the responder's ECDH public key.
        responder_public_key = base64.b64decode(
            response.ephemeral_public_key,
            validate=True,
        )

        initiator_public_key = pending["public_key"]

        initiator_nonce = pending["nonce"]

        responder_nonce = base64.b64decode(
            response.nonce,
            validate=True,
        )

        try:
            result = self.key_exchange.establish_local_key(
                private_key=pending["private_key"],
                peer_public_key_data=responder_public_key,
                local_identity=request.initiator_id,
                peer_identity=response.responder_id,
                session_id=response.session_id,
                initiator_id=request.initiator_id,
                responder_id=response.responder_id,
                initiator_nonce=initiator_nonce,
                responder_nonce=responder_nonce,
                initiator_public_key=initiator_public_key,
                responder_public_key=responder_public_key,
            )

        except Exception:
            self._statistics["key_derivation_failures"] += 1
            raise

        self._session_keys[response.session_id] = (
            result.shared_session_key
        )

        record = self._sessions[response.session_id]

        record.mark_established()

        self._statistics["sessions_established"] += 1

        # Remove the temporary private key from pending state.
        self._pending_sessions.pop(response.session_id, None)

        return result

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
        self._pending_sessions.pop(session_id, None)

        return True

    # ========================================================
    # STATISTICS
    # ========================================================

    def get_statistics(self) -> Dict[str, int]:

        return dict(self._statistics)
