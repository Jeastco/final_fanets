"""
====================================================================
SAR-Sec FANET
UAV Node
====================================================================

Purpose:
    Implements the UAV endpoint participating in the SAR-Sec
    authentication and secure communication protocol.

Protocol phases:
    Phase 1: Registration and certificate authentication
    Phase 2: Ticket acquisition and validation
    Phase 3: Session establishment and secure communication
    Phase 4: Session termination and key cleanup

Cryptographic mechanisms:
    ECDSA SECP256R1 + SHA-256
    ECDH SECP256R1
    HKDF-SHA256
    AES-256-GCM
    HMAC-SHA256

Security controls:
    - Separate signing and key-agreement key pairs
    - Certificate validation against trusted CA
    - Private-key protection (no private-key getters)
    - Ticket expiry and signature checks
    - Session key derivation (ECDH + HKDF)
    - Authenticated encryption (AES-GCM AAD covers metadata)
    - Sequence-number and timestamp replay checks
    - Session termination and key cleanup

Research implementation:
    SAR-Sec FANET

====================================================================
"""

from __future__ import annotations

import base64
import hashlib
import logging
import secrets
import threading
import time
import uuid

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from core.crypto_utils import CryptoUtils
from core.certificate_authority import (
    CertificateAuthority,
    CertificateValidationError
)


logger = logging.getLogger(__name__)


# ================================================================
# EXCEPTIONS
# ================================================================

class UAVError(Exception):
    """Base exception for UAV operations."""


class UAVInitializationError(UAVError):
    """Raised when UAV initialization fails."""


class UAVRegistrationError(UAVError):
    """Raised when UAV registration fails."""


class UAVAuthenticationError(UAVError):
    """Raised when UAV authentication fails."""


class UAVTicketError(UAVError):
    """Raised when UAV ticket operations fail."""


class UAVSessionError(UAVError):
    """Raised when UAV session operations fail."""


class UAVEncryptionError(UAVError):
    """Raised when secure message processing fails."""


# ================================================================
# UAV STATES
# ================================================================

class UAVState(Enum):
    """High-level UAV protocol states."""

    INITIALIZED = "initialized"

    KEY_GENERATED = "key_generated"

    REGISTRATION_PENDING = "registration_pending"

    REGISTERED = "registered"

    TICKET_PENDING = "ticket_pending"

    TICKETED = "ticketed"

    SESSION_PENDING = "session_pending"

    SESSION_ACTIVE = "session_active"

    TERMINATED = "terminated"

    REVOKED = "revoked"

    ERROR = "error"


# ================================================================
# SESSION MODEL
# ================================================================

@dataclass
class UAVSession:
    """
    Represents an established secure session.

    The session key is held in memory and must not be included
    in logs, status reports, or serialized session metadata.
    """

    session_id: str

    peer_id: str

    session_key: bytes

    created_at: float

    expires_at: float

    send_sequence: int = 0

    receive_sequence: int = 0

    active: bool = True

    # Last authenticated send timestamp, for auditing.
    last_send_at: Optional[float] = None

    last_receive_at: Optional[float] = None


# ================================================================
# REGISTRATION REQUEST TRACKING
# ================================================================

@dataclass
class _RegistrationRequestState:
    """Internal record of an outstanding registration request."""

    request_id: str

    timestamp: float

    nonce: str


# ================================================================
# UAV CONFIGURATION
# ================================================================

@dataclass
class UAVConfig:
    """Configuration for an individual UAV."""

    identity_id: str

    max_clock_skew: int = 30

    ticket_validity_seconds: int = 300

    session_validity_seconds: int = 600

    require_certificate_validation: bool = True

    require_ticket: bool = True

    # Cap the number of outstanding registration requests we
    # remember. Prevents unbounded growth during retries.
    max_pending_registration_requests: int = 8

    def __post_init__(self):

        if (
            not isinstance(self.identity_id, str)
            or not self.identity_id.strip()
        ):
            raise ValueError(
                "UAV identity cannot be empty."
            )

        for name in (
            "max_clock_skew",
            "ticket_validity_seconds",
            "session_validity_seconds",
            "max_pending_registration_requests",
        ):
            value = getattr(self, name)
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value <= 0
            ):
                raise ValueError(
                    f"{name} must be a positive integer."
                )

        for name in (
            "require_certificate_validation",
            "require_ticket",
        ):
            if not isinstance(getattr(self, name), bool):
                raise ValueError(
                    f"{name} must be boolean."
                )

        self.identity_id = self.identity_id.strip()


# ================================================================
# UAV NODE
# ================================================================

class UAVNode:
    """
    Represents an authenticated UAV participating in SAR-Sec FANET.

    The node is responsible for its own cryptographic identity,
    registration material, ticket state, and secure sessions.

    External services such as the Authentication Server,
    Ticket Authority, and Ground Control Station are injected
    through explicit method calls rather than silently trusted.
    """

    def __init__(
        self,
        identity_id: str,
        certificate_authority: Optional[CertificateAuthority] = None,
        config: Optional[UAVConfig] = None
    ):

        self.config = config or UAVConfig(
            identity_id=identity_id
        )

        if self.config.identity_id != identity_id:
            raise UAVInitializationError(
                "UAV identity does not match configuration."
            )

        self.identity_id = identity_id

        self.certificate_authority = certificate_authority

        self._lock = threading.RLock()

        # --- Independent cryptographic key pairs ---
        self.signing_private_key: Optional[
            ec.EllipticCurvePrivateKey
        ] = None
        self.signing_public_key: Optional[
            ec.EllipticCurvePublicKey
        ] = None

        self.ecdh_private_key: Optional[
            ec.EllipticCurvePrivateKey
        ] = None
        self.ecdh_public_key: Optional[
            ec.EllipticCurvePublicKey
        ] = None

        # --- Certificate state ---
        self.certificate: Optional[bytes] = None
        self.certificate_fingerprint: Optional[str] = None

        # --- Registration state ---
        # Outstanding registration requests, keyed by request_id.
        self._pending_registration_requests: Dict[
            str, _RegistrationRequestState
        ] = {}

        # --- Ticket state ---
        self.ticket: Optional[Dict[str, Any]] = None
        self.ticket_id: Optional[str] = None
        self.ticket_expires_at: Optional[float] = None

        # --- Session state ---
        self.sessions: Dict[str, UAVSession] = {}
        self.active_session_id: Optional[str] = None

        # --- Protocol state ---
        self.state = UAVState.INITIALIZED
        self.created_at = time.time()

        # --- Counters for simulation and evaluation ---
        self.statistics = {
            "registration_requests": 0,
            "registration_successes": 0,
            "registration_failures": 0,
            "ticket_requests": 0,
            "ticket_successes": 0,
            "ticket_verifications": 0,
            "ticket_verification_failures": 0,
            "sessions_established": 0,
            "messages_encrypted": 0,
            "messages_decrypted": 0,
            "messages_rejected": 0,
            "authentication_failures": 0,
            "session_terminations": 0,
        }

        logger.info(
            "UAV node %s initialized.",
            self.identity_id
        )

    # ============================================================
    # IDENTITY AND STATE
    # ============================================================

    def get_identity(self) -> str:
        """Return the UAV identity."""

        return self.identity_id

    def get_state(self) -> UAVState:
        """Return the current protocol state."""

        return self.state

    def _set_state(self, new_state: UAVState) -> None:
        """Update the protocol state."""

        self.state = new_state

        logger.info(
            "UAV %s state changed to %s.",
            self.identity_id,
            new_state.value
        )

    def _ensure_not_revoked(self) -> None:
        """Prevent further operations after local revocation."""

        if self.state == UAVState.REVOKED:
            raise UAVAuthenticationError(
                "This UAV identity has been revoked."
            )

    # ============================================================
    # KEY GENERATION
    # ============================================================

    def generate_keys(self) -> Dict[str, bytes]:
        """
        Generate independent ECDSA and ECDH key pairs.

        ECDSA:
            Used for signing authentication messages.

        ECDH:
            Used for deriving session keys.

        Returns:
            Public keys in PEM format.
        """

        with self._lock:

            self._ensure_not_revoked()

            try:

                (
                    self.signing_private_key,
                    self.signing_public_key
                ) = CryptoUtils.generate_ecdsa_key_pair()

                (
                    self.ecdh_private_key,
                    self.ecdh_public_key
                ) = CryptoUtils.generate_ecdh_key_pair()

                self._set_state(UAVState.KEY_GENERATED)

                return {
                    "signing_public_key": (
                        CryptoUtils.serialize_public_key(
                            self.signing_public_key
                        )
                    ),
                    "ecdh_public_key": (
                        CryptoUtils.serialize_public_key(
                            self.ecdh_public_key
                        )
                    ),
                }

            except Exception as exc:

                self._set_state(UAVState.ERROR)

                raise UAVInitializationError(
                    "UAV cryptographic key generation failed."
                ) from exc

    # ============================================================
    # PUBLIC KEY EXPORT
    # ============================================================

    def get_signing_public_key(self) -> bytes:
        """Export the ECDSA public key as PEM bytes."""

        if self.signing_public_key is None:
            raise UAVInitializationError(
                "Signing key has not been generated."
            )

        return CryptoUtils.serialize_public_key(
            self.signing_public_key
        )

    def get_ecdh_public_key(self) -> bytes:
        """Export the ECDH public key as PEM bytes."""

        if self.ecdh_public_key is None:
            raise UAVInitializationError(
                "ECDH key has not been generated."
            )

        return CryptoUtils.serialize_public_key(
            self.ecdh_public_key
        )

    # ============================================================
    # CERTIFICATE ACCESS
    # ============================================================

    def get_certificate(self) -> Optional[bytes]:
        """
        Return the current CA-issued certificate as PEM bytes.

        Returns None if the UAV has not yet been registered or
        the certificate has not been installed.
        """

        return self.certificate

    def install_certificate(self, certificate_data: bytes) -> bool:
        """
        Install a pre-provisioned certificate.

        Intended for simulation harnesses and test fixtures where
        a certificate is issued out-of-band. Production UAVs should
        normally obtain certificates through process_registration_response().

        The certificate is validated against the trusted CA (if one
        is configured) and its public key is confirmed to match the
        UAV signing key.
        """

        with self._lock:

            self._ensure_not_revoked()

            if self.signing_public_key is None:
                raise UAVRegistrationError(
                    "Generate signing keys before installing a certificate."
                )

            if isinstance(certificate_data, str):
                certificate_data = certificate_data.encode("utf-8")

            if not isinstance(certificate_data, bytes):
                raise UAVRegistrationError(
                    "Certificate must be PEM bytes or text."
                )

            if self.certificate_authority is None:
                raise UAVRegistrationError(
                    "No trusted Certificate Authority is configured."
                )

            try:

                certificate = self.certificate_authority.load_certificate(
                    certificate_data
                )

                if self.config.require_certificate_validation:
                    self.certificate_authority.validate_certificate_or_raise(
                        certificate_data,
                        expected_identity=self.identity_id
                    )

                certificate_public_key = certificate.public_key()

                if (
                    certificate_public_key.public_numbers()
                    != self.signing_public_key.public_numbers()
                ):
                    raise UAVRegistrationError(
                        "Certificate public key does not match "
                        "the UAV signing key."
                    )

                self.certificate = certificate_data
                self.certificate_fingerprint = hashlib.sha256(
                    certificate_data
                ).hexdigest()

                if self.state in (
                    UAVState.KEY_GENERATED,
                    UAVState.REGISTRATION_PENDING,
                ):
                    self._set_state(UAVState.REGISTERED)

                return True

            except CertificateValidationError as exc:

                self.statistics["authentication_failures"] += 1

                raise UAVRegistrationError(
                    "Certificate validation failed during installation."
                ) from exc

    # ============================================================
    # SIGNING AND VERIFICATION
    # ============================================================

    def sign_data(self, data: bytes) -> bytes:
        """
        Sign data using the UAV's ECDSA private key.

        The caller is responsible for signing the exact
        canonical bytes that the recipient will verify.
        """

        self._ensure_not_revoked()

        if self.signing_private_key is None:
            raise UAVAuthenticationError(
                "Signing private key is unavailable."
            )

        if not isinstance(data, bytes):
            raise UAVAuthenticationError(
                "Data to sign must be bytes."
            )

        return CryptoUtils.sign_message(
            self.signing_private_key,
            data
        )

    def verify_peer_signature(
        self,
        peer_public_key,
        data: bytes,
        signature: bytes
    ) -> bool:
        """Verify a peer's ECDSA signature."""

        try:

            return CryptoUtils.verify_signature(
                peer_public_key,
                data,
                signature
            )

        except Exception:

            return False

    # ============================================================
    # REGISTRATION REQUEST
    # ============================================================

    def create_registration_request(self) -> Dict[str, Any]:
        """
        Construct a registration request.

        This method does not itself register the UAV.
        The Authentication Server must verify the request,
        validate proof of private-key possession, and authorize
        certificate issuance.
        """

        with self._lock:

            self._ensure_not_revoked()

            if (
                self.signing_private_key is None
                or self.ecdh_private_key is None
            ):
                raise UAVRegistrationError(
                    "Generate cryptographic keys before registration."
                )

            request_id = str(uuid.uuid4())

            timestamp = time.time()

            nonce_bytes = secrets.token_bytes(32)
            nonce_b64 = base64.b64encode(nonce_bytes).decode("ascii")

            request_data = {
                "message_type": "REGISTER_REQ",
                "request_id": request_id,
                "identity_id": self.identity_id,
                "signing_public_key": base64.b64encode(
                    self.get_signing_public_key()
                ).decode("ascii"),
                "ecdh_public_key": base64.b64encode(
                    self.get_ecdh_public_key()
                ).decode("ascii"),
                "timestamp": timestamp,
                "nonce": nonce_b64,
            }

            canonical_data = self._canonicalize(request_data)

            signature = self.sign_data(canonical_data)

            request_data["signature"] = base64.b64encode(
                signature
            ).decode("ascii")

            # Track this request so out-of-order responses work.
            self._record_pending_registration(
                request_id=request_id,
                timestamp=timestamp,
                nonce=nonce_b64,
            )

            self.statistics["registration_requests"] += 1

            self._set_state(UAVState.REGISTRATION_PENDING)

            return request_data

    def _record_pending_registration(
        self,
        request_id: str,
        timestamp: float,
        nonce: str,
    ) -> None:
        """Record an outstanding registration request."""

        self._pending_registration_requests[request_id] = (
            _RegistrationRequestState(
                request_id=request_id,
                timestamp=timestamp,
                nonce=nonce,
            )
        )

        # Bound memory. Drop the oldest entries.
        limit = self.config.max_pending_registration_requests
        while len(self._pending_registration_requests) > limit:
            oldest = min(
                self._pending_registration_requests.values(),
                key=lambda item: item.timestamp,
            )
            del self._pending_registration_requests[oldest.request_id]

    # ============================================================
    # REGISTRATION RESPONSE
    # ============================================================

    def process_registration_response(
        self,
        response: Dict[str, Any]
    ) -> bool:
        """
        Process a successful registration response.

        Expected fields:
            status
            request_id
            certificate

        The certificate must be validated against the trusted CA.
        """

        with self._lock:

            self._ensure_not_revoked()

            if self.state not in (
                UAVState.REGISTRATION_PENDING,
                UAVState.REGISTERED,
            ):
                raise UAVRegistrationError(
                    "No registration request is pending."
                )

            if not isinstance(response, dict):
                raise UAVRegistrationError(
                    "Invalid registration response."
                )

            if response.get("status") != "success":
                self.statistics["registration_failures"] += 1
                if not self._pending_registration_requests:
                    self._set_state(UAVState.ERROR)
                raise UAVRegistrationError(
                    "Registration was not approved."
                )

            request_id = response.get("request_id")

            if request_id not in self._pending_registration_requests:
                raise UAVRegistrationError(
                    "Registration request identifier mismatch."
                )

            certificate_data = response.get("certificate")

            if isinstance(certificate_data, str):
                certificate_data = certificate_data.encode("utf-8")

            if not isinstance(certificate_data, bytes):
                raise UAVRegistrationError(
                    "Registration response contains no valid certificate."
                )

            if self.certificate_authority is None:
                raise UAVRegistrationError(
                    "No trusted Certificate Authority is configured."
                )

            try:

                self.certificate_authority.validate_certificate_or_raise(
                    certificate_data,
                    expected_identity=self.identity_id
                )

                certificate = self.certificate_authority.load_certificate(
                    certificate_data
                )

                certificate_public_key = certificate.public_key()

                if (
                    certificate_public_key.public_numbers()
                    != self.signing_public_key.public_numbers()
                ):
                    raise UAVRegistrationError(
                        "Certificate public key does not match "
                        "the UAV signing key."
                    )

                self.certificate = certificate_data
                self.certificate_fingerprint = hashlib.sha256(
                    certificate_data
                ).hexdigest()

                # Consume the matched request.
                del self._pending_registration_requests[request_id]

                self.statistics["registration_successes"] += 1

                self._set_state(UAVState.REGISTERED)

                return True

            except CertificateValidationError as exc:

                self.statistics["authentication_failures"] += 1
                self.statistics["registration_failures"] += 1

                if not self._pending_registration_requests:
                    self._set_state(UAVState.ERROR)

                raise UAVRegistrationError(
                    "Registration certificate validation failed."
                ) from exc

    # ============================================================
    # TICKET REQUEST
    # ============================================================

    def create_ticket_request(
        self,
        gcs_id: str
    ) -> Dict[str, Any]:
        """
        Construct a ticket request for the Ticket Authority.

        A ticket request is signed using the UAV signing key.
        """

        with self._lock:

            self._ensure_not_revoked()

            if self.state != UAVState.REGISTERED:
                raise UAVTicketError(
                    "UAV must be registered before requesting a ticket."
                )

            if not gcs_id or not isinstance(gcs_id, str):
                raise UAVTicketError(
                    "A valid GCS identity is required."
                )

            request_id = str(uuid.uuid4())

            request = {
                "message_type": "TICKET_REQ",
                "request_id": request_id,
                "uav_id": self.identity_id,
                "gcs_id": gcs_id,
                "certificate_fingerprint": self.certificate_fingerprint,
                "timestamp": time.time(),
                "nonce": base64.b64encode(
                    secrets.token_bytes(32)
                ).decode("ascii"),
            }

            signature = self.sign_data(
                self._canonicalize(request)
            )

            request["signature"] = base64.b64encode(
                signature
            ).decode("ascii")

            self.statistics["ticket_requests"] += 1

            self._set_state(UAVState.TICKET_PENDING)

            return request

    # ============================================================
    # TICKET RESPONSE
    # ============================================================

    def process_ticket_response(
        self,
        response: Dict[str, Any],
        authority_public_key
    ) -> bool:
        """
        Verify and accept a signed ticket response.

        Expected response fields:
            ticket_id
            uav_id
            gcs_id
            issued_at
            expires_at
            signature

        The caller must obtain authority_public_key through
        a trusted provisioning mechanism.
        """

        with self._lock:

            self._ensure_not_revoked()

            if self.state != UAVState.TICKET_PENDING:
                raise UAVTicketError(
                    "No ticket request is pending."
                )

            if not isinstance(response, dict):
                raise UAVTicketError("Invalid ticket response.")

            required_fields = {
                "ticket_id",
                "uav_id",
                "gcs_id",
                "issued_at",
                "expires_at",
                "signature",
            }

            if not required_fields.issubset(response):
                raise UAVTicketError(
                    "Ticket response is missing required fields."
                )

            if response["uav_id"] != self.identity_id:
                raise UAVTicketError(
                    "Ticket belongs to another UAV."
                )

            ticket_data = {
                key: value
                for key, value in response.items()
                if key != "signature"
            }

            try:
                signature = base64.b64decode(
                    response["signature"], validate=True
                )
                valid_signature = CryptoUtils.verify_signature(
                    authority_public_key,
                    self._canonicalize(ticket_data),
                    signature,
                )
            except Exception as exc:
                raise UAVTicketError(
                    "Ticket signature verification failed."
                ) from exc

            if not valid_signature:
                raise UAVTicketError(
                    "Ticket Authority signature is invalid."
                )

            try:
                issued_at = float(response["issued_at"])
                expires_at = float(response["expires_at"])
            except (TypeError, ValueError) as exc:
                raise UAVTicketError(
                    "Invalid ticket timestamps."
                ) from exc

            now = time.time()

            if issued_at > now + self.config.max_clock_skew:
                raise UAVTicketError(
                    "Ticket issuance time is in the future."
                )

            if expires_at <= now:
                raise UAVTicketError("Ticket has expired.")

            if expires_at <= issued_at:
                raise UAVTicketError(
                    "Ticket expiry must follow issuance."
                )

            if (
                expires_at - issued_at
                > self.config.ticket_validity_seconds
            ):
                raise UAVTicketError(
                    "Ticket validity exceeds the configured limit."
                )

            self.ticket = ticket_data
            self.ticket_id = response["ticket_id"]
            self.ticket_expires_at = expires_at

            self.statistics["ticket_successes"] += 1

            self._set_state(UAVState.TICKETED)

            return True

    # ============================================================
    # TICKET VALIDATION
    # ============================================================

    def has_valid_ticket(self) -> bool:
        """
        Return True if a locally-held ticket is still within its
        validity interval.

        This is a LOCAL check only. It does NOT verify the Ticket
        Authority signature. Trust decisions must call
        verify_ticket() or defer to TicketAuthority.validate_ticket().
        """

        if self.ticket is None:
            return False

        if self.ticket_expires_at is None:
            return False

        return time.time() < self.ticket_expires_at

    def verify_ticket(self, authority_public_key) -> bool:
        """
        Verify the signature on the locally-held ticket against
        the supplied Ticket Authority public key.

        Returns True on success. Raises UAVTicketError on failure.
        """

        with self._lock:

            if self.ticket is None or self.ticket_expires_at is None:
                raise UAVTicketError(
                    "No ticket is held locally."
                )

            if not self.has_valid_ticket():
                raise UAVTicketError("Ticket has expired.")

            try:
                signature = base64.b64decode(
                    self.ticket["signature"], validate=True
                )
                valid = CryptoUtils.verify_signature(
                    authority_public_key,
                    self._canonicalize(self.ticket),
                    signature,
                )
            except Exception as exc:
                self.statistics["ticket_verification_failures"] += 1
                raise UAVTicketError(
                    "Ticket signature verification failed."
                ) from exc

            if not valid:
                self.statistics["ticket_verification_failures"] += 1
                raise UAVTicketError(
                    "Ticket Authority signature is invalid."
                )

            self.statistics["ticket_verifications"] += 1
            return True

    # ============================================================
    # SESSION KEY DERIVATION
    # ============================================================

    def derive_session_key(
        self,
        peer_public_key,
        salt: bytes,
        session_id: str
    ) -> bytes:
        """
        Derive a session key using ECDH and HKDF-SHA256.

        The peer public key must already have been authenticated
        through a trusted certificate and identity-validation flow.

        The same salt and session ID must be used by both peers.
        """

        self._ensure_not_revoked()

        if self.ecdh_private_key is None:
            raise UAVSessionError(
                "UAV ECDH private key is unavailable."
            )

        if isinstance(peer_public_key, bytes):
            try:
                peer_public_key = CryptoUtils.deserialize_public_key(
                    peer_public_key
                )
            except Exception as exc:
                raise UAVSessionError(
                    "Invalid peer public key."
                ) from exc

        if not isinstance(
            peer_public_key, ec.EllipticCurvePublicKey
        ):
            raise UAVSessionError(
                "Peer must provide an ECC public key."
            )

        if not isinstance(
            peer_public_key.curve, ec.SECP256R1
        ):
            raise UAVSessionError(
                "Peer uses an unsupported ECDH curve."
            )

        if not isinstance(salt, bytes) or len(salt) < 16:
            raise UAVSessionError(
                "Session salt must contain at least 16 bytes."
            )

        if not isinstance(session_id, str) or not session_id.strip():
            raise UAVSessionError(
                "Session identifier is required."
            )

        try:
            return CryptoUtils.derive_session_key(
                private_key=self.ecdh_private_key,
                peer_public_key=peer_public_key,
                salt=salt,
                session_id=session_id,
            )
        except Exception as exc:
            raise UAVSessionError(
                "Session key derivation failed."
            ) from exc

    # ============================================================
    # SESSION ESTABLISHMENT
    # ============================================================

    def establish_session(
        self,
        peer_id: str,
        peer_public_key,
        salt: bytes,
        session_id: Optional[str] = None,
        validity_seconds: Optional[int] = None
    ) -> str:
        """
        Establish a session using authenticated ECDH key agreement.

        Peer authentication must occur before this method is called.
        If ticket enforcement is enabled, a valid ticket is required.
        """

        with self._lock:

            self._ensure_not_revoked()

            if self.state not in (
                UAVState.TICKETED,
                UAVState.SESSION_ACTIVE,
            ):
                raise UAVSessionError(
                    "UAV is not in a state that permits session creation."
                )

            if (
                self.config.require_ticket
                and not self.has_valid_ticket()
            ):
                raise UAVSessionError(
                    "A valid ticket is required for session establishment."
                )

            if not isinstance(peer_id, str) or not peer_id.strip():
                raise UAVSessionError(
                    "A valid peer identity is required."
                )

            session_id = session_id or str(uuid.uuid4())

            if session_id in self.sessions:
                raise UAVSessionError(
                    "Session identifier already exists."
                )

            validity_seconds = (
                validity_seconds
                or self.config.session_validity_seconds
            )

            if (
                isinstance(validity_seconds, bool)
                or not isinstance(validity_seconds, int)
                or validity_seconds <= 0
            ):
                raise UAVSessionError(
                    "Invalid session validity period."
                )

            session_key = self.derive_session_key(
                peer_public_key=peer_public_key,
                salt=salt,
                session_id=session_id,
            )

            now = time.time()

            session = UAVSession(
                session_id=session_id,
                peer_id=peer_id,
                session_key=session_key,
                created_at=now,
                expires_at=now + validity_seconds,
            )

            self.sessions[session_id] = session
            self.active_session_id = session_id

            self.statistics["sessions_established"] += 1

            self._set_state(UAVState.SESSION_ACTIVE)

            logger.info(
                "Secure session established for UAV %s.",
                self.identity_id
            )

            return session_id

    # ============================================================
    # ACTIVE SESSION ACCESS
    # ============================================================

    def _get_active_session(
        self,
        session_id: Optional[str] = None
    ) -> UAVSession:
        """Retrieve and validate an active session."""

        session_id = session_id or self.active_session_id

        if session_id is None:
            raise UAVSessionError("No active session exists.")

        session = self.sessions.get(session_id)

        if session is None or not session.active:
            raise UAVSessionError("Session is not active.")

        if time.time() >= session.expires_at:
            self.terminate_session(
                session_id,
                reason="session_expired"
            )
            raise UAVSessionError("Session has expired.")

        return session

    # ============================================================
    # SECURE MESSAGE ENCRYPTION
    # ============================================================

    def encrypt_message(
        self,
        plaintext: bytes,
        session_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Encrypt an outgoing message using AES-256-GCM.

        The authenticated metadata is included as AES-GCM
        associated data. Sequence numbers are scoped to the session.
        """

        with self._lock:

            self._ensure_not_revoked()

            if not isinstance(plaintext, bytes):
                raise UAVEncryptionError(
                    "Plaintext must be bytes."
                )

            session = self._get_active_session(session_id)

            session.send_sequence += 1

            envelope = {
                "message_id": str(uuid.uuid4()),
                "session_id": session.session_id,
                "sender_id": self.identity_id,
                "recipient_id": session.peer_id,
                "sequence_number": session.send_sequence,
                "timestamp": time.time(),
            }

            associated_data = self._canonicalize(envelope)

            try:

                nonce, ciphertext = CryptoUtils.encrypt_aes_gcm(
                    key=session.session_key,
                    plaintext=plaintext,
                    associated_data=associated_data,
                )

                session.last_send_at = envelope["timestamp"]

                self.statistics["messages_encrypted"] += 1

                return {
                    **envelope,
                    "nonce": base64.b64encode(nonce).decode("ascii"),
                    "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
                }

            except Exception as exc:

                session.send_sequence -= 1

                raise UAVEncryptionError(
                    "Secure message encryption failed."
                ) from exc

    # ============================================================
    # SECURE MESSAGE DECRYPTION
    # ============================================================

    def decrypt_message(
        self,
        envelope: Dict[str, Any]
    ) -> bytes:
        """
        Decrypt an incoming AES-256-GCM message.

        Checks:
            - Session existence
            - Recipient identity
            - Peer identity
            - Sequence freshness
            - Timestamp freshness
            - GCM authentication tag

        The caller must also apply the protocol's replay-protection
        component at the network/message-processing boundary.
        """

        with self._lock:

            self._ensure_not_revoked()

            if not isinstance(envelope, dict):
                raise UAVEncryptionError(
                    "Invalid message envelope."
                )

            required = {
                "message_id",
                "session_id",
                "sender_id",
                "recipient_id",
                "sequence_number",
                "timestamp",
                "nonce",
                "ciphertext",
            }

            if not required.issubset(envelope):
                raise UAVEncryptionError(
                    "Message envelope is incomplete."
                )

            session = self._get_active_session(
                envelope["session_id"]
            )

            if envelope["recipient_id"] != self.identity_id:
                raise UAVEncryptionError(
                    "Message is addressed to another UAV."
                )

            if envelope["sender_id"] != session.peer_id:
                raise UAVEncryptionError(
                    "Message sender does not match session peer."
                )

            try:
                sequence_number = int(envelope["sequence_number"])
                timestamp = float(envelope["timestamp"])
            except (TypeError, ValueError) as exc:
                raise UAVEncryptionError(
                    "Invalid sequence number or timestamp."
                ) from exc

            if sequence_number <= session.receive_sequence:
                self.statistics["messages_rejected"] += 1
                raise UAVEncryptionError(
                    "Duplicate or out-of-order message rejected."
                )

            if abs(time.time() - timestamp) > self.config.max_clock_skew:
                self.statistics["messages_rejected"] += 1
                raise UAVEncryptionError(
                    "Message timestamp is outside the accepted window."
                )

            authenticated_fields = {
                key: envelope[key]
                for key in (
                    "message_id",
                    "session_id",
                    "sender_id",
                    "recipient_id",
                    "sequence_number",
                    "timestamp",
                )
            }

            associated_data = self._canonicalize(
                authenticated_fields
            )

            try:

                nonce = base64.b64decode(
                    envelope["nonce"], validate=True
                )

                ciphertext = base64.b64decode(
                    envelope["ciphertext"], validate=True
                )

                plaintext = CryptoUtils.decrypt_aes_gcm(
                    key=session.session_key,
                    nonce=nonce,
                    ciphertext=ciphertext,
                    associated_data=associated_data,
                )

                # Advance only after successful authentication.
                session.receive_sequence = sequence_number
                session.last_receive_at = timestamp

                self.statistics["messages_decrypted"] += 1

                return plaintext

            except Exception as exc:

                self.statistics["messages_rejected"] += 1

                raise UAVEncryptionError(
                    "Message authentication or decryption failed."
                ) from exc

    # ============================================================
    # SESSION TERMINATION
    # ============================================================

    def terminate_session(
        self,
        session_id: Optional[str] = None,
        reason: str = "normal_termination"
    ) -> bool:
        """
        Terminate a session and remove its session key from memory.

        This method performs local cleanup. A termination message
        must be sent through the protocol's termination component
        when coordinating with a remote peer.
        """

        with self._lock:

            session_id = session_id or self.active_session_id

            if session_id is None:
                return False

            session = self.sessions.get(session_id)

            if session is None:
                return False

            session.active = False

            # Best-effort overwrite before dropping the reference.
            session.session_key = secrets.token_bytes(
                len(session.session_key)
            )

            del self.sessions[session_id]

            if self.active_session_id == session_id:
                self.active_session_id = next(
                    iter(self.sessions), None
                )

            self.statistics["session_terminations"] += 1

            if not self.sessions and self.state != UAVState.REVOKED:
                self._set_state(UAVState.TERMINATED)

            logger.info(
                "Session %s terminated for UAV %s. Reason: %s",
                session_id,
                self.identity_id,
                reason,
            )

            return True

    # ============================================================
    # TICKET RENEWAL / CLEARING
    # ============================================================

    def clear_ticket(self) -> None:
        """Clear the locally held ticket."""

        with self._lock:

            self.ticket = None
            self.ticket_id = None
            self.ticket_expires_at = None

            if self.state == UAVState.TICKETED:
                self._set_state(UAVState.REGISTERED)

    # ============================================================
    # CERTIFICATE REVOCATION RESPONSE
    # ============================================================

    def mark_revoked(self) -> None:
        """
        Mark the UAV as revoked and terminate active sessions.

        This should only be called after receiving an authenticated
        revocation decision from a trusted authority.
        """

        with self._lock:

            for session_id in list(self.sessions.keys()):
                self.terminate_session(
                    session_id,
                    reason="uav_revoked"
                )

            self.clear_ticket()

            self._set_state(UAVState.REVOKED)

    # ============================================================
    # TERMINATION
    # ============================================================

    def terminate(self) -> None:
        """Perform local UAV protocol shutdown."""

        with self._lock:

            for session_id in list(self.sessions.keys()):
                self.terminate_session(
                    session_id,
                    reason="uav_shutdown"
                )

            self.clear_ticket()

            self.certificate = None
            self.certificate_fingerprint = None

            self._pending_registration_requests.clear()

            self._set_state(UAVState.TERMINATED)

            logger.info(
                "UAV %s terminated.",
                self.identity_id
            )

    # ============================================================
    # STATISTICS
    # ============================================================

    def get_statistics(self) -> Dict[str, Any]:
        """Return a copy of UAV operational statistics."""

        with self._lock:

            return {
                **self.statistics,
                "identity_id": self.identity_id,
                "state": self.state.value,
                "active_sessions": len(self.sessions),
                "has_certificate": self.certificate is not None,
                "has_ticket": self.has_valid_ticket(),
                "pending_registration_requests": len(
                    self._pending_registration_requests
                ),
            }

    def get_session_summary(self) -> List[Dict[str, Any]]:
        """
        Return a non-sensitive summary of active sessions.

        Never includes session keys or any cryptographic material.
        Safe for logging and dashboards.
        """

        with self._lock:

            return [
                {
                    "session_id": session.session_id,
                    "peer_id": session.peer_id,
                    "created_at": session.created_at,
                    "expires_at": session.expires_at,
                    "active": session.active,
                    "send_sequence": session.send_sequence,
                    "receive_sequence": session.receive_sequence,
                    "last_send_at": session.last_send_at,
                    "last_receive_at": session.last_receive_at,
                }
                for session in self.sessions.values()
            ]

    # ============================================================
    # CANONICAL SERIALIZATION
    # ============================================================

    @staticmethod
    def _canonicalize(data: Dict[str, Any]) -> bytes:
        """
        Serialize a dictionary deterministically for signatures
        and authenticated encryption metadata.
        """

        import json

        try:

            return json.dumps(
                data,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            ).encode("utf-8")

        except (TypeError, ValueError) as exc:

            raise UAVError(
                "Unable to serialize protocol data."
            ) from exc