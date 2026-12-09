
"""
====================================================================
SAR-Sec FANET
Ground Control Station (GCS)
====================================================================

Purpose:
    Implements the Ground Control Station endpoint for SAR-Sec.

Responsibilities:
    - Generate GCS cryptographic identity keys
    - Obtain and validate a GCS certificate
    - Authenticate UAV registration requests
    - Validate UAV certificates
    - Verify UAV proof of possession of its signing key
    - Validate ticket requests
    - Verify Ticket Authority-signed tickets
    - Establish ECDH/HKDF session keys
    - Exchange AES-256-GCM protected messages
    - Manage session termination
    - Maintain operational statistics

Cryptographic mechanisms:
    ECDSA SECP256R1 + SHA-256
    ECDH SECP256R1
    HKDF-SHA256
    AES-256-GCM

Security design:
    - Signing and ECDH keys are separate.
    - UAV identity certificates are validated by the CA.
    - Ticket Authority signing keys are independently trusted.
    - Peer ECDH public keys are authenticated through signed
      registration requests.
    - Session keys are derived independently by both endpoints.

IMPORTANT:
    This module does not replace the Authentication Server
    or Ticket Authority. It implements the GCS endpoint and
    the associated verification and session-management logic.

====================================================================
"""

import base64
import hashlib
import json
import logging
import secrets
import threading
import time
import uuid

from dataclasses import dataclass
from typing import Any, Dict, Optional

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

class GCSError(Exception):
    """Base exception for GCS operations."""


class GCSInitializationError(GCSError):
    """Raised when GCS initialization fails."""


class GCSAuthenticationError(GCSError):
    """Raised when UAV or peer authentication fails."""


class GCSRegistrationError(GCSError):
    """Raised when UAV registration processing fails."""


class GCSTicketError(GCSError):
    """Raised when ticket validation fails."""


class GCSSessionError(GCSError):
    """Raised when session management fails."""


class GCSEncryptionError(GCSError):
    """Raised when secure communication fails."""


# ================================================================
# GCS STATES
# ================================================================

class GCSState:
    INITIALIZED = "initialized"
    KEY_GENERATED = "key_generated"
    REGISTERED = "registered"
    OPERATIONAL = "operational"
    TERMINATED = "terminated"
    ERROR = "error"


# ================================================================
# CONFIGURATION
# ================================================================

@dataclass
class GCSConfig:
    """Configuration for the Ground Control Station."""

    identity_id: str = "GCS-001"

    max_clock_skew: int = 30

    ticket_validity_seconds: int = 300

    session_validity_seconds: int = 600

    require_certificate_validation: bool = True

    require_ticket: bool = True

    max_registered_uavs: int = 1000

    max_sessions: int = 1000

    def __post_init__(self):

        if (
            not isinstance(self.identity_id, str)
            or not self.identity_id.strip()
        ):
            raise ValueError("GCS identity cannot be empty.")

        for name in (
            "max_clock_skew",
            "ticket_validity_seconds",
            "session_validity_seconds",
            "max_registered_uavs",
            "max_sessions"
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

        self.identity_id = self.identity_id.strip()


# ================================================================
# SESSION MODEL
# ================================================================

@dataclass
class GCSSession:
    """Represents a secure session between GCS and a UAV."""

    session_id: str

    uav_id: str

    session_key: bytes

    created_at: float

    expires_at: float

    send_sequence: int = 0

    receive_sequence: int = 0

    active: bool = True


# ================================================================
# REGISTERED UAV MODEL
# ================================================================

@dataclass
class RegisteredUAV:
    """Stores authenticated public identity information for a UAV."""

    identity_id: str

    certificate: bytes

    certificate_fingerprint: str

    signing_public_key: Any

    ecdh_public_key: Any

    registered_at: float


# ================================================================
# GROUND CONTROL STATION
# ================================================================

class GroundControlStation:
    """
    SAR-Sec Ground Control Station.

    This class manages authenticated UAV endpoints and their
    secure communication sessions.

    Dependencies:
        CertificateAuthority:
            Validates certificates.

        Ticket Authority public key:
            Verifies signed tickets.

    The GCS does not receive or store UAV private keys.
    """

    def __init__(
        self,
        certificate_authority: CertificateAuthority,
        ticket_authority_public_key=None,
        config: Optional[GCSConfig] = None
    ):

        if not isinstance(
            certificate_authority,
            CertificateAuthority
        ):
            raise GCSInitializationError(
                "A trusted CertificateAuthority is required."
            )

        self.config = config or GCSConfig()

        self.identity_id = self.config.identity_id

        self.certificate_authority = certificate_authority

        self.ticket_authority_public_key = (
            ticket_authority_public_key
        )

        self._lock = threading.RLock()

        # GCS cryptographic identity.
        self.signing_private_key = None

        self.signing_public_key = None

        self.ecdh_private_key = None

        self.ecdh_public_key = None

        self.certificate = None

        self.certificate_fingerprint = None

        # Authenticated UAV registry.
        self.registered_uavs: Dict[str, RegisteredUAV] = {}

        # Validated tickets.
        self.tickets: Dict[str, Dict[str, Any]] = {}

        # Active sessions.
        self.sessions: Dict[str, GCSSession] = {}

        # Replay tracking for registration requests.
        self._registration_nonces = set()

        self._registration_request_ids = set()

        self._ticket_request_ids = set()

        self.state = GCSState.INITIALIZED

        self.created_at = time.time()

        self.statistics = {
            "registration_requests_received": 0,
            "registration_successes": 0,
            "registration_failures": 0,
            "ticket_requests_received": 0,
            "ticket_validations": 0,
            "ticket_validation_failures": 0,
            "sessions_established": 0,
            "messages_encrypted": 0,
            "messages_decrypted": 0,
            "messages_rejected": 0,
            "authentication_failures": 0,
            "session_terminations": 0
        }

        logger.info(
            "Ground Control Station %s initialized.",
            self.identity_id
        )

    # ============================================================
    # CANONICAL SERIALIZATION
    # ============================================================

    @staticmethod
    def _canonicalize(data: Dict[str, Any]) -> bytes:
        """Produce deterministic JSON bytes for signatures and AAD."""

        try:

            return json.dumps(
                data,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False
            ).encode("utf-8")

        except (TypeError, ValueError) as exc:

            raise GCSError(
                "Unable to serialize protocol data."
            ) from exc

    # ============================================================
    # TIME VALIDATION
    # ============================================================

    def _validate_timestamp(self, timestamp: Any) -> float:
        """Validate a timestamp against the configured clock skew."""

        try:

            timestamp = float(timestamp)

        except (TypeError, ValueError) as exc:

            raise GCSAuthenticationError(
                "Invalid message timestamp."
            ) from exc

        if not 0 < timestamp < float("inf"):

            raise GCSAuthenticationError(
                "Timestamp must be finite and positive."
            )

        if abs(time.time() - timestamp) > self.config.max_clock_skew:

            raise GCSAuthenticationError(
                "Message timestamp is outside the accepted window."
            )

        return timestamp

    # ============================================================
    # KEY GENERATION
    # ============================================================

    def generate_keys(self) -> Dict[str, bytes]:
        """
        Generate independent ECDSA and ECDH key pairs for GCS.
        """

        with self._lock:

            try:

                (
                    self.signing_private_key,
                    self.signing_public_key
                ) = CryptoUtils.generate_ecdsa_key_pair()

                (
                    self.ecdh_private_key,
                    self.ecdh_public_key
                ) = CryptoUtils.generate_ecdh_key_pair()

                self.state = GCSState.KEY_GENERATED

                logger.info(
                    "GCS cryptographic keys generated."
                )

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
                    )
                }

            except Exception as exc:

                self.state = GCSState.ERROR

                raise GCSInitializationError(
                    "GCS key generation failed."
                ) from exc

    # ============================================================
    # PUBLIC KEY ACCESS
    # ============================================================

    def get_signing_public_key(self) -> bytes:

        if self.signing_public_key is None:

            raise GCSInitializationError(
                "GCS signing key is unavailable."
            )

        return CryptoUtils.serialize_public_key(
            self.signing_public_key
        )

    def get_ecdh_public_key(self) -> bytes:

        if self.ecdh_public_key is None:

            raise GCSInitializationError(
                "GCS ECDH key is unavailable."
            )

        return CryptoUtils.serialize_public_key(
            self.ecdh_public_key
        )

    # ============================================================
    # GCS CERTIFICATE
    # ============================================================

    def install_certificate(self, certificate_data: bytes) -> bool:
        """
        Install a CA-signed GCS certificate.

        The certificate must contain the GCS signing public key.
        """

        with self._lock:

            if self.signing_public_key is None:

                raise GCSAuthenticationError(
                    "Generate GCS keys before installing a certificate."
                )

            if not isinstance(certificate_data, bytes):

                raise GCSAuthenticationError(
                    "Certificate must be supplied as PEM bytes."
                )

            try:

                self.certificate_authority.validate_certificate_or_raise(
                    certificate_data,
                    expected_identity=self.identity_id
                )

                certificate = (
                    self.certificate_authority.load_certificate(
                        certificate_data
                    )
                )

                certificate_public_key = certificate.public_key()

                if (
                    certificate_public_key.public_numbers()
                    != self.signing_public_key.public_numbers()
                ):

                    raise GCSAuthenticationError(
                        "GCS certificate does not match its signing key."
                    )

                self.certificate = certificate_data

                self.certificate_fingerprint = hashlib.sha256(
                    certificate_data
                ).hexdigest()

                self.state = GCSState.REGISTERED

                return True

            except CertificateValidationError as exc:

                self.statistics["authentication_failures"] += 1

                raise GCSAuthenticationError(
                    "GCS certificate validation failed."
                ) from exc

    # ============================================================
    # SIGNING
    # ============================================================

    def sign_data(self, data: bytes) -> bytes:
        """Sign protocol data using the GCS signing key."""

        if self.signing_private_key is None:

            raise GCSAuthenticationError(
                "GCS signing private key is unavailable."
            )

        if not isinstance(data, bytes):

            raise GCSAuthenticationError(
                "Signing data must be bytes."
            )

        return CryptoUtils.sign_message(
            self.signing_private_key,
            data
        )

    # ============================================================
    # TICKET AUTHORITY CONFIGURATION
    # ============================================================

    def set_ticket_authority_public_key(
        self,
        public_key
    ) -> None:
        """
        Configure the trusted Ticket Authority verification key.

        This key must be provisioned through a trusted channel.
        Never accept a verification key from an untrusted ticket.
        """

        if isinstance(public_key, bytes):

            try:

                public_key = CryptoUtils.deserialize_public_key(
                    public_key
                )

            except Exception as exc:

                raise GCSInitializationError(
                    "Invalid Ticket Authority public key."
                ) from exc

        if not isinstance(
            public_key,
            ec.EllipticCurvePublicKey
        ):

            raise GCSInitializationError(
                "Ticket Authority must use an ECC public key."
            )

        if not isinstance(
            public_key.curve,
            ec.SECP256R1
        ):

            raise GCSInitializationError(
                "Ticket Authority uses an unsupported curve."
            )

        self.ticket_authority_public_key = public_key

    # ============================================================
    # UAV REGISTRATION PROCESSING
    # ============================================================

    def process_registration_request(
        self,
        request: Dict[str, Any],
        certificate_data: bytes
    ) -> bool:
        """
        Authenticate a UAV registration request.

        Expected request fields:
            message_type
            request_id
            identity_id
            signing_public_key
            ecdh_public_key
            timestamp
            nonce
            signature

        The request signature proves possession of the UAV
        signing private key.

        The certificate binds the signing public key to the
        registered UAV identity.
        """

        with self._lock:

            self.statistics[
                "registration_requests_received"
            ] += 1

            try:

                if not isinstance(request, dict):

                    raise GCSRegistrationError(
                        "Registration request must be a dictionary."
                    )

                required = {
                    "message_type",
                    "request_id",
                    "identity_id",
                    "signing_public_key",
                    "ecdh_public_key",
                    "timestamp",
                    "nonce",
                    "signature"
                }

                if not required.issubset(request):

                    raise GCSRegistrationError(
                        "Registration request is incomplete."
                    )

                if request["message_type"] != "REGISTER_REQ":

                    raise GCSRegistrationError(
                        "Unexpected registration message type."
                    )

                identity_id = request["identity_id"]

                if (
                    not isinstance(identity_id, str)
                    or not identity_id.strip()
                ):

                    raise GCSRegistrationError(
                        "Invalid UAV identity."
                    )

                request_id = request["request_id"]

                if (
                    not isinstance(request_id, str)
                    or not request_id.strip()
                ):

                    raise GCSRegistrationError(
                        "Invalid registration request ID."
                    )

                if request_id in self._registration_request_ids:

                    raise GCSRegistrationError(
                        "Duplicate registration request."
                    )

                self._validate_timestamp(
                    request["timestamp"]
                )

                nonce = base64.b64decode(
                    request["nonce"],
                    validate=True
                )

                if len(nonce) != 32:

                    raise GCSRegistrationError(
                        "Registration nonce must be 32 bytes."
                    )

                nonce_key = (
                    identity_id,
                    request["nonce"]
                )

                if nonce_key in self._registration_nonces:

                    raise GCSRegistrationError(
                        "Duplicate registration nonce."
                    )

                certificate = (
                    self.certificate_authority.load_certificate(
                        certificate_data
                    )
                )

                self.certificate_authority.validate_certificate_or_raise(
                    certificate_data,
                    expected_identity=identity_id
                )

                signing_public_pem = base64.b64decode(
                    request["signing_public_key"],
                    validate=True
                )

                ecdh_public_pem = base64.b64decode(
                    request["ecdh_public_key"],
                    validate=True
                )

                signing_public_key = (
                    CryptoUtils.deserialize_public_key(
                        signing_public_pem
                    )
                )

                ecdh_public_key = (
                    CryptoUtils.deserialize_public_key(
                        ecdh_public_pem
                    )
                )

                if not isinstance(
                    signing_public_key,
                    ec.EllipticCurvePublicKey
                ) or not isinstance(
                    signing_public_key.curve,
                    ec.SECP256R1
                ):

                    raise GCSRegistrationError(
                        "Unsupported UAV signing public key."
                    )

                if not isinstance(
                    ecdh_public_key,
                    ec.EllipticCurvePublicKey
                ) or not isinstance(
                    ecdh_public_key.curve,
                    ec.SECP256R1
                ):

                    raise GCSRegistrationError(
                        "Unsupported UAV ECDH public key."
                    )

                if (
                    certificate.public_key().public_numbers()
                    != signing_public_key.public_numbers()
                ):

                    raise GCSRegistrationError(
                        "UAV signing key does not match its certificate."
                    )

                signature = base64.b64decode(
                    request["signature"],
                    validate=True
                )

                signed_fields = {
                    key: value
                    for key, value in request.items()
                    if key != "signature"
                }

                signature_valid = CryptoUtils.verify_signature(
                    signing_public_key,
                    self._canonicalize(signed_fields),
                    signature
                )

                if not signature_valid:

                    raise GCSRegistrationError(
                        "UAV registration signature is invalid."
                    )

                # Enforce the registry capacity.
                if (
                    identity_id not in self.registered_uavs
                    and len(self.registered_uavs)
                    >= self.config.max_registered_uavs
                ):

                    raise GCSRegistrationError(
                        "Maximum registered UAV capacity reached."
                    )

                fingerprint = hashlib.sha256(
                    certificate_data
                ).hexdigest()

                registered_uav = RegisteredUAV(
                    identity_id=identity_id,
                    certificate=certificate_data,
                    certificate_fingerprint=fingerprint,
                    signing_public_key=signing_public_key,
                    ecdh_public_key=ecdh_public_key,
                    registered_at=time.time()
                )

                self.registered_uavs[identity_id] = registered_uav

                self._registration_nonces.add(nonce_key)

                self._registration_request_ids.add(request_id)

                self.statistics["registration_successes"] += 1

                self.state = GCSState.OPERATIONAL

                logger.info(
                    "UAV %s authenticated and registered with GCS.",
                    identity_id
                )

                return True

            except Exception as exc:

                self.statistics["registration_failures"] += 1

                self.statistics["authentication_failures"] += 1

                if isinstance(exc, GCSRegistrationError):
                    raise

                if isinstance(exc, CertificateValidationError):

                    raise GCSRegistrationError(
                        "UAV certificate validation failed."
                    ) from exc

                raise GCSRegistrationError(
                    "UAV registration processing failed."
                ) from exc

    # ============================================================
    # REGISTERED UAV LOOKUP
    # ============================================================

    def get_registered_uav(
        self,
        uav_id: str
    ) -> RegisteredUAV:

        uav = self.registered_uavs.get(uav_id)

        if uav is None:

            raise GCSAuthenticationError(
                "UAV is not registered with this GCS."
            )

        # Recheck revocation and certificate validity.
        try:

            self.certificate_authority.validate_certificate_or_raise(
                uav.certificate,
                expected_identity=uav_id
            )

        except CertificateValidationError as exc:

            raise GCSAuthenticationError(
                "UAV certificate is no longer valid."
            ) from exc

        return uav

    # ============================================================
    # TICKET REQUEST VALIDATION
    # ============================================================

    def process_ticket_request(
        self,
        request: Dict[str, Any]
    ) -> bool:
        """
        Validate a UAV ticket request.

        The Ticket Authority remains responsible for issuing
        the ticket. This method authenticates the request before
        it is forwarded to that authority.
        """

        with self._lock:

            self.statistics[
                "ticket_requests_received"
            ] += 1

            try:

                if not isinstance(request, dict):

                    raise GCSTicketError(
                        "Invalid ticket request."
                    )

                required = {
                    "message_type",
                    "request_id",
                    "uav_id",
                    "gcs_id",
                    "certificate_fingerprint",
                    "timestamp",
                    "nonce",
                    "signature"
                }

                if not required.issubset(request):

                    raise GCSTicketError(
                        "Ticket request is incomplete."
                    )

                if request["message_type"] != "TICKET_REQ":

                    raise GCSTicketError(
                        "Unexpected ticket request type."
                    )

                if request["gcs_id"] != self.identity_id:

                    raise GCSTicketError(
                        "Ticket request targets another GCS."
                    )

                uav_id = request["uav_id"]

                uav = self.get_registered_uav(
                    uav_id
                )

                request_id = request["request_id"]

                if (
                    not isinstance(request_id, str)
                    or not request_id.strip()
                ):

                    raise GCSTicketError(
                        "Invalid ticket request ID."
                    )

                if request_id in self._ticket_request_ids:

                    raise GCSTicketError(
                        "Duplicate ticket request."
                    )

                self._validate_timestamp(
                    request["timestamp"]
                )

                nonce = base64.b64decode(
                    request["nonce"],
                    validate=True
                )

                if len(nonce) != 32:

                    raise GCSTicketError(
                        "Ticket request nonce must be 32 bytes."
                    )

                if (
                    request["certificate_fingerprint"]
                    != uav.certificate_fingerprint
                ):

                    raise GCSTicketError(
                        "Certificate fingerprint mismatch."
                    )

                signature = base64.b64decode(
                    request["signature"],
                    validate=True
                )

                signed_fields = {
                    key: value
                    for key, value in request.items()
                    if key != "signature"
                }

                if not CryptoUtils.verify_signature(
                    uav.signing_public_key,
                    self._canonicalize(signed_fields),
                    signature
                ):

                    raise GCSTicketError(
                        "Ticket request signature is invalid."
                    )

                self._ticket_request_ids.add(request_id)

                return True

            except Exception as exc:

                self.statistics[
                    "ticket_validation_failures"
                ] += 1

                if isinstance(exc, GCSTicketError):
                    raise

                raise GCSTicketError(
                    "Ticket request validation failed."
                ) from exc

    # ============================================================
    # TICKET RESPONSE VALIDATION
    # ============================================================

    def accept_ticket(
        self,
        ticket: Dict[str, Any]
    ) -> bool:
        """
        Validate a Ticket Authority-signed ticket.

        Expected fields:
            ticket_id
            uav_id
            gcs_id
            issued_at
            expires_at
            signature

        The trusted Ticket Authority public key must be configured
        before ticket verification.
        """

        with self._lock:

            if self.ticket_authority_public_key is None:

                raise GCSTicketError(
                    "Trusted Ticket Authority public key is missing."
                )

            if not isinstance(ticket, dict):

                raise GCSTicketError(
                    "Ticket must be a dictionary."
                )

            required = {
                "ticket_id",
                "uav_id",
                "gcs_id",
                "issued_at",
                "expires_at",
                "signature"
            }

            if not required.issubset(ticket):

                raise GCSTicketError(
                    "Ticket is incomplete."
                )

            uav_id = ticket["uav_id"]

            self.get_registered_uav(
                uav_id
            )

            if ticket["gcs_id"] != self.identity_id:

                raise GCSTicketError(
                    "Ticket is not intended for this GCS."
                )

            ticket_id = ticket["ticket_id"]

            if (
                not isinstance(ticket_id, str)
                or not ticket_id.strip()
            ):

                raise GCSTicketError(
                    "Invalid ticket identifier."
                )

            try:

                issued_at = float(ticket["issued_at"])

                expires_at = float(ticket["expires_at"])

            except (TypeError, ValueError) as exc:

                raise GCSTicketError(
                    "Invalid ticket timestamps."
                ) from exc

            now = time.time()

            if issued_at > now + self.config.max_clock_skew:

                raise GCSTicketError(
                    "Ticket issuance time is in the future."
                )

            if expires_at <= now:

                raise GCSTicketError(
                    "Ticket has expired."
                )

            if expires_at <= issued_at:

                raise GCSTicketError(
                    "Ticket expiry must follow issuance."
                )

            if (
                expires_at - issued_at
                > self.config.ticket_validity_seconds
            ):

                raise GCSTicketError(
                    "Ticket validity exceeds the configured limit."
                )

            signed_fields = {
                key: value
                for key, value in ticket.items()
                if key != "signature"
            }

            try:

                signature = base64.b64decode(
                    ticket["signature"],
                    validate=True
                )

                signature_valid = CryptoUtils.verify_signature(
                    self.ticket_authority_public_key,
                    self._canonicalize(signed_fields),
                    signature
                )

            except Exception as exc:

                raise GCSTicketError(
                    "Unable to verify ticket signature."
                ) from exc

            if not signature_valid:

                raise GCSTicketError(
                    "Ticket Authority signature is invalid."
                )

            self.tickets[ticket_id] = {
                **signed_fields,
                "signature": ticket["signature"],
                "validated_at": now
            }

            self.statistics["ticket_validations"] += 1

            return True

    # ============================================================
    # TICKET VALIDITY
    # ============================================================

    def has_valid_ticket(
        self,
        uav_id: str
    ) -> bool:

        now = time.time()

        for ticket in self.tickets.values():

            if (
                ticket["uav_id"] == uav_id
                and ticket["gcs_id"] == self.identity_id
                and ticket["expires_at"] > now
            ):

                return True

        return False

    # ============================================================
    # SESSION KEY DERIVATION
    # ============================================================

    def derive_session_key(
        self,
        peer_public_key,
        salt: bytes,
        session_id: str
    ) -> bytes:
        """Derive an AES-256-GCM session key using ECDH and HKDF."""

        if self.ecdh_private_key is None:

            raise GCSSessionError(
                "GCS ECDH private key is unavailable."
            )

        if isinstance(peer_public_key, bytes):

            try:

                peer_public_key = (
                    CryptoUtils.deserialize_public_key(
                        peer_public_key
                    )
                )

            except Exception as exc:

                raise GCSSessionError(
                    "Invalid peer ECDH public key."
                ) from exc

        if not isinstance(
            peer_public_key,
            ec.EllipticCurvePublicKey
        ) or not isinstance(
            peer_public_key.curve,
            ec.SECP256R1
        ):

            raise GCSSessionError(
                "Unsupported peer ECDH public key."
            )

        try:

            return CryptoUtils.derive_session_key(
                private_key=self.ecdh_private_key,
                peer_public_key=peer_public_key,
                salt=salt,
                session_id=session_id
            )

        except Exception as exc:

            raise GCSSessionError(
                "GCS session key derivation failed."
            ) from exc

    # ============================================================
    # SESSION ESTABLISHMENT
    # ============================================================

    def establish_session(
        self,
        uav_id: str,
        salt: bytes,
        session_id: Optional[str] = None,
        validity_seconds: Optional[int] = None
    ) -> str:
        """
        Establish a session with a registered UAV.

        The UAV ECDH public key comes from its authenticated
        registration record.

        A valid ticket is required when configured.
        """

        with self._lock:

            uav = self.get_registered_uav(
                uav_id
            )

            if (
                self.config.require_ticket
                and not self.has_valid_ticket(uav_id)
            ):

                raise GCSSessionError(
                    "A valid ticket is required for session establishment."
                )

            if len(self.sessions) >= self.config.max_sessions:

                raise GCSSessionError(
                    "Maximum active session capacity reached."
                )

            session_id = session_id or str(uuid.uuid4())

            if session_id in self.sessions:

                raise GCSSessionError(
                    "Session identifier already exists."
                )

            if (
                not isinstance(salt, bytes)
                or len(salt) < 16
            ):

                raise GCSSessionError(
                    "Session salt must contain at least 16 bytes."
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

                raise GCSSessionError(
                    "Invalid session validity."
                )

            session_key = self.derive_session_key(
                peer_public_key=uav.ecdh_public_key,
                salt=salt,
                session_id=session_id
            )

            now = time.time()

            self.sessions[session_id] = GCSSession(
                session_id=session_id,
                uav_id=uav_id,
                session_key=session_key,
                created_at=now,
                expires_at=now + validity_seconds
            )

            self.statistics["sessions_established"] += 1

            logger.info(
                "GCS established session with %s.",
                uav_id
            )

            return session_id

    # ============================================================
    # SESSION LOOKUP
    # ============================================================

    def _get_active_session(
        self,
        session_id: str
    ) -> GCSSession:

        session = self.sessions.get(
            session_id
        )

        if session is None or not session.active:

            raise GCSSessionError(
                "Session is not active."
            )

        if time.time() >= session.expires_at:

            self.terminate_session(
                session_id,
                reason="session_expired"
            )

            raise GCSSessionError(
                "Session has expired."
            )

        return session

    # ============================================================
    # MESSAGE ENCRYPTION
    # ============================================================

    def encrypt_message(
        self,
        session_id: str,
        plaintext: bytes
    ) -> Dict[str, Any]:
        """Encrypt an outgoing GCS message using AES-256-GCM."""

        with self._lock:

            if not isinstance(plaintext, bytes):

                raise GCSEncryptionError(
                    "Plaintext must be bytes."
                )

            session = self._get_active_session(
                session_id
            )

            session.send_sequence += 1

            envelope = {
                "message_id": str(uuid.uuid4()),
                "session_id": session.session_id,
                "sender_id": self.identity_id,
                "recipient_id": session.uav_id,
                "sequence_number": session.send_sequence,
                "timestamp": time.time()
            }

            associated_data = self._canonicalize(
                envelope
            )

            try:

                nonce, ciphertext = CryptoUtils.encrypt_aes_gcm(
                    key=session.session_key,
                    plaintext=plaintext,
                    associated_data=associated_data
                )

                self.statistics["messages_encrypted"] += 1

                return {
                    **envelope,
                    "nonce": base64.b64encode(
                        nonce
                    ).decode("ascii"),
                    "ciphertext": base64.b64encode(
                        ciphertext
                    ).decode("ascii")
                }

            except Exception as exc:

                session.send_sequence -= 1

                raise GCSEncryptionError(
                    "GCS message encryption failed."
                ) from exc

    # ============================================================
    # MESSAGE DECRYPTION
    # ============================================================

    def decrypt_message(
        self,
        envelope: Dict[str, Any]
    ) -> bytes:
        """Authenticate and decrypt an incoming UAV message."""

        with self._lock:

            if not isinstance(envelope, dict):

                raise GCSEncryptionError(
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
                "ciphertext"
            }

            if not required.issubset(envelope):

                raise GCSEncryptionError(
                    "Message envelope is incomplete."
                )

            session = self._get_active_session(
                envelope["session_id"]
            )

            if envelope["recipient_id"] != self.identity_id:

                raise GCSEncryptionError(
                    "Message is addressed to another entity."
                )

            if envelope["sender_id"] != session.uav_id:

                raise GCSEncryptionError(
                    "Message sender does not match the session UAV."
                )

            try:

                sequence_number = int(
                    envelope["sequence_number"]
                )

                timestamp = self._validate_timestamp(
                    envelope["timestamp"]
                )

            except Exception as exc:

                self.statistics["messages_rejected"] += 1

                raise GCSEncryptionError(
                    "Invalid message sequence or timestamp."
                ) from exc

            if sequence_number <= session.receive_sequence:

                self.statistics["messages_rejected"] += 1

                raise GCSEncryptionError(
                    "Duplicate or out-of-order message rejected."
                )

            authenticated_fields = {
                key: envelope[key]
                for key in (
                    "message_id",
                    "session_id",
                    "sender_id",
                    "recipient_id",
                    "sequence_number",
                    "timestamp"
                )
            }

            associated_data = self._canonicalize(
                authenticated_fields
            )

            try:

                nonce = base64.b64decode(
                    envelope["nonce"],
                    validate=True
                )

                ciphertext = base64.b64decode(
                    envelope["ciphertext"],
                    validate=True
                )

                plaintext = CryptoUtils.decrypt_aes_gcm(
                    key=session.session_key,
                    nonce=nonce,
                    ciphertext=ciphertext,
                    associated_data=associated_data
                )

                # Update only after successful GCM authentication.
                session.receive_sequence = sequence_number

                self.statistics["messages_decrypted"] += 1

                return plaintext

            except Exception as exc:

                self.statistics["messages_rejected"] += 1

                raise GCSEncryptionError(
                    "Message authentication or decryption failed."
                ) from exc

    # ============================================================
    # SESSION TERMINATION
    # ============================================================

    def terminate_session(
        self,
        session_id: str,
        reason: str = "normal_termination"
    ) -> bool:
        """Terminate a session and remove its key reference."""

        with self._lock:

            session = self.sessions.get(
                session_id
            )

            if session is None:

                return False

            session.active = False

            session.session_key = secrets.token_bytes(
                len(session.session_key)
            )

            del self.sessions[session_id]

            self.statistics["session_terminations"] += 1

            logger.info(
                "GCS session %s terminated. Reason: %s",
                session_id,
                reason
            )

            return True

    # ============================================================
    # UAV DEREGISTRATION
    # ============================================================

    def deregister_uav(
        self,
        uav_id: str
    ) -> bool:
        """Remove a UAV and terminate its active sessions."""

        with self._lock:

            if uav_id not in self.registered_uavs:

                return False

            active_ids = [
                session_id
                for session_id, session in self.sessions.items()
                if session.uav_id == uav_id
            ]

            for session_id in active_ids:

                self.terminate_session(
                    session_id,
                    reason="uav_deregistered"
                )

            self.registered_uavs.pop(
                uav_id,
                None
            )

            for ticket_id in list(self.tickets):

                if self.tickets[ticket_id]["uav_id"] == uav_id:

                    del self.tickets[ticket_id]

            return True

    # ============================================================
    # STATUS AND STATISTICS
    # ============================================================

    def get_uav_status(
        self,
        uav_id: str
    ) -> Dict[str, Any]:

        uav = self.get_registered_uav(
            uav_id
        )

        active_sessions = [
            session.session_id
            for session in self.sessions.values()
            if session.uav_id == uav_id and session.active
        ]

        return {
            "identity_id": uav.identity_id,
            "certificate_fingerprint": (
                uav.certificate_fingerprint
            ),
            "registered_at": uav.registered_at,
            "certificate_valid": True,
            "has_valid_ticket": self.has_valid_ticket(uav_id),
            "active_sessions": active_sessions
        }

    def get_statistics(self) -> Dict[str, Any]:
        """Return GCS operational statistics."""

        with self._lock:

            return {
                **self.statistics,
                "identity_id": self.identity_id,
                "state": self.state,
                "registered_uavs": len(
                    self.registered_uavs
                ),
                "active_sessions": len(
                    self.sessions
                ),
                "stored_tickets": len(
                    self.tickets
                )
            }

    # ============================================================
    # SHUTDOWN
    # ============================================================

    def shutdown(self) -> None:
        """Terminate sessions and stop GCS operations."""

        with self._lock:

            for session_id in list(self.sessions):

                self.terminate_session(
                    session_id,
                    reason="gcs_shutdown"
                )

            self.tickets.clear()

            self.registered_uavs.clear()

            self._registration_nonces.clear()

            self._registration_request_ids.clear()

            self._ticket_request_ids.clear()

            self.state = GCSState.TERMINATED

            logger.info(
                "Ground Control Station %s shut down.",
                self.identity_id
            )
