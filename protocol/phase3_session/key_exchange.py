
"""
SAR-Sec FANET
Phase 3: Key Exchange

Implements authenticated-participant ECDH key exchange
and HKDF-SHA256 session key derivation.

Cryptographic design:
    ECDH: SECP256R1
    KDF: HKDF-SHA256
    Session key: 256 bits

Important:
    - Private keys never leave the local process.
    - Public keys are exchanged as PEM-encoded data.
    - The caller must authenticate peer identities and
      verify protocol signatures before accepting a key.
    - The derived session key must be stored securely.
"""

from __future__ import annotations

import hashlib
import secrets
import time

from dataclasses import dataclass
from typing import Optional, Tuple

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


# ============================================================
# EXCEPTIONS
# ============================================================

class KeyExchangeError(Exception):
    """Base exception for key exchange failures."""


class KeyExchangeValidationError(KeyExchangeError):
    """Raised when key exchange input is invalid."""


class KeyDerivationError(KeyExchangeError):
    """Raised when session key derivation fails."""


# ============================================================
# CONFIGURATION
# ============================================================

@dataclass(frozen=True)
class KeyExchangeConfig:
    curve_name: str = "SECP256R1"
    hash_algorithm: str = "SHA256"
    key_length: int = 32
    nonce_length: int = 32
    protocol_name: str = "SAR-SEC-FANET"
    protocol_version: str = "1.0"

    def __post_init__(self) -> None:
        if self.curve_name != "SECP256R1":
            raise KeyExchangeValidationError(
                "Only SECP256R1 is supported."
            )

        if self.hash_algorithm != "SHA256":
            raise KeyExchangeValidationError(
                "Only SHA256 is supported."
            )

        if self.key_length != 32:
            raise KeyExchangeValidationError(
                "Session key length must be 32 bytes."
            )

        if self.nonce_length != 32:
            raise KeyExchangeValidationError(
                "Nonce length must be 32 bytes."
            )

        if not self.protocol_name or not self.protocol_version:
            raise KeyExchangeValidationError(
                "Protocol identification fields cannot be empty."
            )


# ============================================================
# KEY EXCHANGE RESULT
# ============================================================

@dataclass(frozen=True)
class KeyExchangeResult:
    """
    Result of a successful local key derivation.

    The shared secret is intentionally not exposed.
    """

    session_id: str
    local_identity: str
    peer_identity: str
    local_public_key: bytes
    shared_session_key: bytes
    transcript_hash: bytes
    created_at: float

    def __post_init__(self) -> None:
        if len(self.shared_session_key) != 32:
            raise KeyExchangeValidationError(
                "Derived session key must be 32 bytes."
            )

        if len(self.transcript_hash) != 32:
            raise KeyExchangeValidationError(
                "Transcript hash must be 32 bytes."
            )


# ============================================================
# KEY EXCHANGE MANAGER
# ============================================================

class KeyExchange:

    def __init__(
        self,
        config: Optional[KeyExchangeConfig] = None,
    ) -> None:

        self.config = config or KeyExchangeConfig()

    # --------------------------------------------------------
    # EPHEMERAL KEY GENERATION
    # --------------------------------------------------------

    def generate_ephemeral_key_pair(
        self,
    ) -> Tuple[ec.EllipticCurvePrivateKey, bytes]:
        """
        Generate a fresh ECDH key pair.

        Returns:
            (private_key, PEM-encoded public_key)

        Keep the private key local and short-lived.
        """

        try:
            private_key = ec.generate_private_key(
                ec.SECP256R1()
            )

            public_key = private_key.public_key()

            public_pem = public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )

            return private_key, public_pem

        except Exception as exc:
            raise KeyExchangeError(
                "Unable to generate ephemeral ECDH key pair."
            ) from exc

    # --------------------------------------------------------
    # PUBLIC KEY SERIALIZATION
    # --------------------------------------------------------

    @staticmethod
    def serialize_public_key(
        public_key: ec.EllipticCurvePublicKey,
    ) -> bytes:

        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            raise KeyExchangeValidationError(
                "Expected an elliptic curve public key."
            )

        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )

    @staticmethod
    def deserialize_public_key(
        public_key_data: bytes,
    ) -> ec.EllipticCurvePublicKey:

        if not isinstance(public_key_data, bytes):
            raise KeyExchangeValidationError(
                "Public key must be supplied as bytes."
            )

        try:
            public_key = serialization.load_pem_public_key(
                public_key_data
            )

        except (ValueError, TypeError) as exc:
            raise KeyExchangeValidationError(
                "Invalid PEM public key."
            ) from exc

        if not isinstance(public_key, ec.EllipticCurvePublicKey):
            raise KeyExchangeValidationError(
                "The supplied key is not an elliptic curve key."
            )

        if not isinstance(public_key.curve, ec.SECP256R1):
            raise KeyExchangeValidationError(
                "The supplied public key must use SECP256R1."
            )

        return public_key

    # --------------------------------------------------------
    # ECDH SHARED SECRET
    # --------------------------------------------------------

    def compute_shared_secret(
        self,
        private_key: ec.EllipticCurvePrivateKey,
        peer_public_key: ec.EllipticCurvePublicKey,
    ) -> bytes:
        """
        Compute the ECDH shared secret locally.

        This raw secret must not be used directly as an
        encryption key. Pass it to HKDF.
        """

        if not isinstance(
            private_key,
            ec.EllipticCurvePrivateKey
        ):
            raise KeyExchangeValidationError(
                "Invalid local ECDH private key."
            )

        if not isinstance(
            peer_public_key,
            ec.EllipticCurvePublicKey
        ):
            raise KeyExchangeValidationError(
                "Invalid peer ECDH public key."
            )

        if not isinstance(private_key.curve, ec.SECP256R1):
            raise KeyExchangeValidationError(
                "Local key must use SECP256R1."
            )

        if not isinstance(peer_public_key.curve, ec.SECP256R1):
            raise KeyExchangeValidationError(
                "Peer key must use SECP256R1."
            )

        try:
            return private_key.exchange(
                ec.ECDH(),
                peer_public_key,
            )

        except (ValueError, InvalidKey) as exc:
            raise KeyExchangeError(
                "ECDH shared-secret computation failed."
            ) from exc

    # --------------------------------------------------------
    # NONCE GENERATION
    # --------------------------------------------------------

    def generate_nonce(self) -> bytes:
        """Generate a cryptographically secure 32-byte nonce."""

        return secrets.token_bytes(
            self.config.nonce_length
        )

    # --------------------------------------------------------
    # HKDF KEY DERIVATION
    # --------------------------------------------------------

    def derive_session_key(
        self,
        shared_secret: bytes,
        initiator_nonce: bytes,
        responder_nonce: bytes,
        session_id: str,
        initiator_id: str,
        responder_id: str,
    ) -> bytes:
        """
        Derive a 256-bit session key from ECDH output.

        Both participants must supply identical:
            - Shared secret
            - Initiator nonce
            - Responder nonce
            - Session ID
            - Initiator identity
            - Responder identity
        """

        if not isinstance(shared_secret, bytes) or not shared_secret:
            raise KeyDerivationError(
                "Invalid ECDH shared secret."
            )

        for value, name in (
            (initiator_nonce, "initiator_nonce"),
            (responder_nonce, "responder_nonce"),
        ):
            if (
                not isinstance(value, bytes)
                or len(value) != self.config.nonce_length
            ):
                raise KeyDerivationError(
                    f"{name} must be 32 bytes."
                )

        for value, name in (
            (session_id, "session_id"),
            (initiator_id, "initiator_id"),
            (responder_id, "responder_id"),
        ):
            if not isinstance(value, str) or not value.strip():
                raise KeyDerivationError(
                    f"{name} must be a non-empty string."
                )

        try:
            context = (
                f"{self.config.protocol_name}|"
                f"{self.config.protocol_version}|"
                f"{session_id}|"
                f"{initiator_id}|"
                f"{responder_id}"
            ).encode("utf-8")

            salt = hashlib.sha256(
                initiator_nonce + responder_nonce
            ).digest()

            info = (
                b"SAR-SEC-SESSION-KEY|"
                + hashlib.sha256(context).digest()
            )

            return HKDF(
                algorithm=hashes.SHA256(),
                length=self.config.key_length,
                salt=salt,
                info=info,
            ).derive(shared_secret)

        except Exception as exc:
            raise KeyDerivationError(
                "HKDF session key derivation failed."
            ) from exc

    # --------------------------------------------------------
    # TRANSCRIPT HASH
    # --------------------------------------------------------

    @staticmethod
    def calculate_transcript_hash(
        session_id: str,
        initiator_id: str,
        responder_id: str,
        initiator_public_key: bytes,
        responder_public_key: bytes,
        initiator_nonce: bytes,
        responder_nonce: bytes,
    ) -> bytes:
        """
        Calculate a deterministic transcript hash.

        The transcript binds the session to both public keys,
        identities, and nonces.

        The caller must authenticate the transcript signatures
        before accepting the session.
        """

        values = (
            session_id,
            initiator_id,
            responder_id,
        )

        if any(
            not isinstance(value, str) or not value.strip()
            for value in values
        ):
            raise KeyExchangeValidationError(
                "Invalid transcript identity fields."
            )

        binary_values = (
            initiator_public_key,
            responder_public_key,
            initiator_nonce,
            responder_nonce,
        )

        if any(
            not isinstance(value, bytes) or not value
            for value in binary_values
        ):
            raise KeyExchangeValidationError(
                "Transcript key and nonce values must be bytes."
            )

        digest = hashlib.sha256()

        for value in (
            session_id.encode("utf-8"),
            initiator_id.encode("utf-8"),
            responder_id.encode("utf-8"),
            initiator_public_key,
            responder_public_key,
            initiator_nonce,
            responder_nonce,
        ):
            digest.update(len(value).to_bytes(4, "big"))
            digest.update(value)

        return digest.digest()

    # --------------------------------------------------------
    # COMPLETE LOCAL DERIVATION
    # --------------------------------------------------------

    def establish_local_key(
        self,
        private_key: ec.EllipticCurvePrivateKey,
        peer_public_key_data: bytes,
        local_identity: str,
        peer_identity: str,
        session_id: str,
        initiator_id: str,
        responder_id: str,
        initiator_nonce: bytes,
        responder_nonce: bytes,
        initiator_public_key: bytes,
        responder_public_key: bytes,
    ) -> KeyExchangeResult:
        """
        Perform local ECDH and HKDF derivation.

        This method does not perform network communication,
        certificate validation, or signature verification.
        Those operations belong to the protocol participants.
        """

        peer_public_key = self.deserialize_public_key(
            peer_public_key_data
        )

        shared_secret = self.compute_shared_secret(
            private_key,
            peer_public_key,
        )

        try:
            session_key = self.derive_session_key(
                shared_secret=shared_secret,
                initiator_nonce=initiator_nonce,
                responder_nonce=responder_nonce,
                session_id=session_id,
                initiator_id=initiator_id,
                responder_id=responder_id,
            )

            transcript_hash = self.calculate_transcript_hash(
                session_id=session_id,
                initiator_id=initiator_id,
                responder_id=responder_id,
                initiator_public_key=initiator_public_key,
                responder_public_key=responder_public_key,
                initiator_nonce=initiator_nonce,
                responder_nonce=responder_nonce,
            )

            local_public_key = self.serialize_public_key(
                private_key.public_key()
            )

            return KeyExchangeResult(
                session_id=session_id,
                local_identity=local_identity,
                peer_identity=peer_identity,
                local_public_key=local_public_key,
                shared_session_key=session_key,
                transcript_hash=transcript_hash,
                created_at=time.time(),
            )

        finally:
            # Python cannot guarantee memory zeroization.
            # Do not log or persist the raw shared secret.
            del shared_secret
