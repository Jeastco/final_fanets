
"""
====================================================================
SAR-Sec FANET
Core Cryptographic Utilities
====================================================================

Research:
An Efficient Security Protocol for Search and Rescue
Flying Ad Hoc Networks Applications.

Cryptographic algorithms:

1. Digital signatures:
   ECDSA - SECP256R1 - SHA-256

2. Key agreement:
   ECDH - SECP256R1

3. Key derivation:
   HKDF - SHA-256

4. Authenticated encryption:
   AES-256-GCM

5. Message authentication:
   HMAC-SHA256

6. Hashing:
   SHA-256

Security features:
    - Cryptographically secure key generation
    - ECDSA signing and verification
    - ECDH shared-secret establishment
    - HKDF session-key derivation
    - AES-GCM authenticated encryption
    - HMAC generation and verification
    - PEM key serialization
    - Encrypted private-key serialization
    - Public-key fingerprinting
    - Input validation
    - Explicit cryptographic exceptions

IMPORTANT:
    Never log private keys, shared secrets, session keys,
    encryption keys or plaintext credentials.

====================================================================
"""

import hashlib
import hmac
import logging
import secrets

from typing import Optional, Tuple

from cryptography.exceptions import (
    InvalidSignature,
    InvalidTag
)

from cryptography.hazmat.primitives import hashes, serialization

from cryptography.hazmat.primitives.asymmetric import (
    ec,
    utils
)

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from cryptography.hazmat.primitives.kdf.hkdf import HKDF


logger = logging.getLogger(__name__)


# ================================================================
# CRYPTOGRAPHIC CONSTANTS
# ================================================================

CURVE = ec.SECP256R1()

AES_KEY_SIZE = 32

AES_NONCE_SIZE = 12

AES_TAG_SIZE = 16

HMAC_KEY_SIZE = 32

SHA256_SIZE = 32

DEFAULT_SESSION_KEY_SIZE = 32


# ================================================================
# EXCEPTIONS
# ================================================================

class CryptoError(Exception):
    """Base exception for cryptographic operations."""


class KeyGenerationError(CryptoError):
    """Raised when cryptographic key generation fails."""


class KeySerializationError(CryptoError):
    """Raised when key serialization fails."""


class KeyDerivationError(CryptoError):
    """Raised when key derivation fails."""


class EncryptionError(CryptoError):
    """Raised when encryption fails."""


class DecryptionError(CryptoError):
    """Raised when decryption or authentication fails."""


class SignatureError(CryptoError):
    """Raised when digital signature processing fails."""


class AuthenticationError(CryptoError):
    """Raised when message authentication fails."""


# ================================================================
# CRYPTOGRAPHIC UTILITIES
# ================================================================

class CryptoUtils:
    """
    Central cryptographic utility class for SAR-Sec FANET.

    All cryptographic operations use the cryptography library.

    This class provides primitives only. Protocol-specific
    authentication, certificate validation, authorization and
    session lifecycle management are handled by other modules.
    """

    # ============================================================
    # INPUT VALIDATION
    # ============================================================

    @staticmethod
    def _require_bytes(
        value: bytes,
        field_name: str
    ) -> None:

        if not isinstance(value, bytes):

            raise ValueError(
                f"{field_name} must be bytes."
            )

    @staticmethod
    def _validate_aes_key(key: bytes) -> None:

        CryptoUtils._require_bytes(
            key,
            "AES key"
        )

        if len(key) != AES_KEY_SIZE:

            raise ValueError(
                "AES-256 requires a 32-byte key."
            )

    @staticmethod
    def _validate_hmac_key(key: bytes) -> None:

        CryptoUtils._require_bytes(
            key,
            "HMAC key"
        )

        if len(key) < HMAC_KEY_SIZE:

            raise ValueError(
                "HMAC key must contain at least 32 bytes."
            )

    @staticmethod
    def _validate_curve_key(key) -> None:

        if not isinstance(
            key,
            (
                ec.EllipticCurvePrivateKey,
                ec.EllipticCurvePublicKey
            )
        ):

            raise ValueError(
                "Expected an elliptic curve key."
            )

        if not isinstance(
            key.curve,
            ec.SECP256R1
        ):

            raise ValueError(
                "Only SECP256R1 keys are supported."
            )

    # ============================================================
    # ECC KEY GENERATION
    # ============================================================

    @staticmethod
    def generate_ecdsa_key_pair(
    ) -> Tuple[
        ec.EllipticCurvePrivateKey,
        ec.EllipticCurvePublicKey
    ]:
        """
        Generate an ECDSA signing key pair.

        Returns:
            private_key
            public_key
        """

        try:

            private_key = ec.generate_private_key(
                ec.SECP256R1()
            )

            public_key = private_key.public_key()

            return private_key, public_key

        except Exception as exc:

            raise KeyGenerationError(
                "ECDSA key generation failed."
            ) from exc

    @staticmethod
    def generate_ecdh_key_pair(
    ) -> Tuple[
        ec.EllipticCurvePrivateKey,
        ec.EllipticCurvePublicKey
    ]:
        """
        Generate an ECDH key pair.

        For forward secrecy, generate fresh ephemeral ECDH
        key pairs for each session establishment.
        """

        try:

            private_key = ec.generate_private_key(
                ec.SECP256R1()
            )

            public_key = private_key.public_key()

            return private_key, public_key

        except Exception as exc:

            raise KeyGenerationError(
                "ECDH key generation failed."
            ) from exc

    # ============================================================
    # ECDSA DIGITAL SIGNATURES
    # ============================================================

    @staticmethod
    def sign_message(
        private_key: ec.EllipticCurvePrivateKey,
        message: bytes
    ) -> bytes:
        """
        Sign message bytes using ECDSA with SHA-256.

        Signature format:
            ASN.1 DER encoded ECDSA signature.
        """

        CryptoUtils._validate_curve_key(
            private_key
        )

        if not isinstance(
            private_key,
            ec.EllipticCurvePrivateKey
        ):

            raise SignatureError(
                "An ECDSA private key is required."
            )

        CryptoUtils._require_bytes(
            message,
            "Message"
        )

        try:

            signature = private_key.sign(
                message,
                ec.ECDSA(hashes.SHA256())
            )

            return signature

        except Exception as exc:

            raise SignatureError(
                "Message signing failed."
            ) from exc

    @staticmethod
    def verify_signature(
        public_key: ec.EllipticCurvePublicKey,
        message: bytes,
        signature: bytes
    ) -> bool:
        """
        Verify an ECDSA signature.

        Returns:
            True  - signature is valid.
            False - signature is invalid.

        A valid signature establishes integrity and possession
        of the corresponding private key. It does not, by
        itself, establish the real-world identity of the signer.
        """

        CryptoUtils._validate_curve_key(
            public_key
        )

        if not isinstance(
            public_key,
            ec.EllipticCurvePublicKey
        ):

            raise SignatureError(
                "An ECDSA public key is required."
            )

        CryptoUtils._require_bytes(
            message,
            "Message"
        )

        CryptoUtils._require_bytes(
            signature,
            "Signature"
        )

        try:

            public_key.verify(
                signature,
                message,
                ec.ECDSA(hashes.SHA256())
            )

            return True

        except InvalidSignature:

            return False

        except Exception as exc:

            raise SignatureError(
                "Signature verification failed."
            ) from exc

    # ============================================================
    # ECDH KEY AGREEMENT
    # ============================================================

    @staticmethod
    def derive_shared_secret(
        private_key: ec.EllipticCurvePrivateKey,
        peer_public_key: ec.EllipticCurvePublicKey
    ) -> bytes:
        """
        Establish an ECDH shared secret.

        Both communicating parties independently derive
        the same shared secret using their private key and
        the other party's public key.

        The returned secret must not be used directly as an
        application encryption key. Apply HKDF first.
        """

        CryptoUtils._validate_curve_key(
            private_key
        )

        CryptoUtils._validate_curve_key(
            peer_public_key
        )

        if not isinstance(
            private_key,
            ec.EllipticCurvePrivateKey
        ):

            raise KeyDerivationError(
                "ECDH private key required."
            )

        if not isinstance(
            peer_public_key,
            ec.EllipticCurvePublicKey
        ):

            raise KeyDerivationError(
                "ECDH public key required."
            )

        try:

            shared_secret = private_key.exchange(
                ec.ECDH(),
                peer_public_key
            )

            return shared_secret

        except Exception as exc:

            raise KeyDerivationError(
                "ECDH shared-secret derivation failed."
            ) from exc

    # ============================================================
    # HKDF KEY DERIVATION
    # ============================================================

    @staticmethod
    def derive_key(
        shared_secret: bytes,
        salt: Optional[bytes] = None,
        info: bytes = b"SAR-SEC-FANET-SESSION",
        length: int = DEFAULT_SESSION_KEY_SIZE
    ) -> bytes:
        """
        Derive cryptographic key material using HKDF-SHA256.

        Arguments:
            shared_secret:
                Input keying material from ECDH.

            salt:
                Public random salt. It need not be secret.
                Both parties must use the same salt.

            info:
                Context-specific application identifier.

            length:
                Desired output length in bytes.

        Returns:
            Derived key material.
        """

        CryptoUtils._require_bytes(
            shared_secret,
            "Shared secret"
        )

        if not shared_secret:

            raise KeyDerivationError(
                "Shared secret cannot be empty."
            )

        if salt is not None:

            CryptoUtils._require_bytes(
                salt,
                "HKDF salt"
            )

        CryptoUtils._require_bytes(
            info,
            "HKDF info"
        )

        if not info:

            raise KeyDerivationError(
                "HKDF info cannot be empty."
            )

        if (
            isinstance(length, bool)
            or not isinstance(length, int)
            or length <= 0
            or length > 255 * SHA256_SIZE
        ):

            raise KeyDerivationError(
                "Invalid HKDF output length."
            )

        try:

            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=length,
                salt=salt,
                info=info
            )

            return hkdf.derive(
                shared_secret
            )

        except Exception as exc:

            raise KeyDerivationError(
                "HKDF key derivation failed."
            ) from exc

    @staticmethod
    def derive_session_key(
        private_key: ec.EllipticCurvePrivateKey,
        peer_public_key: ec.EllipticCurvePublicKey,
        salt: bytes,
        session_id: str
    ) -> bytes:
        """
        Combine ECDH and HKDF to derive a session key.

        Both communicating entities must use:
            - Corresponding ECDH key pairs
            - The same HKDF salt
            - The same session identifier

        Session identifiers provide cryptographic context
        separation. They must be authenticated as part of
        the session-establishment protocol.
        """

        if (
            not isinstance(session_id, str)
            or not session_id.strip()
            or len(session_id) > 128
        ):

            raise KeyDerivationError(
                "Invalid session identifier."
            )

        CryptoUtils._require_bytes(
            salt,
            "Session salt"
        )

        if len(salt) < 16:

            raise KeyDerivationError(
                "Session salt must contain at least 16 bytes."
            )

        shared_secret = CryptoUtils.derive_shared_secret(
            private_key,
            peer_public_key
        )

        info = (
            "SAR-SEC-FANET|AES-256-GCM|"
            + session_id
        ).encode("utf-8")

        return CryptoUtils.derive_key(
            shared_secret=shared_secret,
            salt=salt,
            info=info,
            length=AES_KEY_SIZE
        )

    # ============================================================
    # AES-256-GCM ENCRYPTION
    # ============================================================

    @staticmethod
    def encrypt_aes_gcm(
        key: bytes,
        plaintext: bytes,
        associated_data: Optional[bytes] = None
    ) -> Tuple[bytes, bytes]:
        """
        Encrypt data using AES-256-GCM.

        Returns:
            nonce, ciphertext

        The ciphertext returned by AESGCM includes the
        authentication tag.

        A fresh random nonce is generated for each call.
        """

        CryptoUtils._validate_aes_key(
            key
        )

        CryptoUtils._require_bytes(
            plaintext,
            "Plaintext"
        )

        if associated_data is not None:

            CryptoUtils._require_bytes(
                associated_data,
                "Associated data"
            )

        try:

            nonce = secrets.token_bytes(
                AES_NONCE_SIZE
            )

            aesgcm = AESGCM(key)

            ciphertext = aesgcm.encrypt(
                nonce,
                plaintext,
                associated_data
            )

            return nonce, ciphertext

        except Exception as exc:

            raise EncryptionError(
                "AES-256-GCM encryption failed."
            ) from exc

    # ============================================================
    # AES-256-GCM DECRYPTION
    # ============================================================

    @staticmethod
    def decrypt_aes_gcm(
        key: bytes,
        nonce: bytes,
        ciphertext: bytes,
        associated_data: Optional[bytes] = None
    ) -> bytes:
        """
        Decrypt and authenticate AES-256-GCM ciphertext.

        Decryption fails if:
            - The key is incorrect.
            - The nonce is incorrect.
            - The ciphertext has been modified.
            - The authentication tag is invalid.
            - Associated data does not match.
        """

        CryptoUtils._validate_aes_key(
            key
        )

        CryptoUtils._require_bytes(
            nonce,
            "Nonce"
        )

        CryptoUtils._require_bytes(
            ciphertext,
            "Ciphertext"
        )

        if len(nonce) != AES_NONCE_SIZE:

            raise DecryptionError(
                "AES-GCM nonce must be 12 bytes."
            )

        if len(ciphertext) < AES_TAG_SIZE:

            raise DecryptionError(
                "Ciphertext is missing a valid authentication tag."
            )

        if associated_data is not None:

            CryptoUtils._require_bytes(
                associated_data,
                "Associated data"
            )

        try:

            aesgcm = AESGCM(key)

            plaintext = aesgcm.decrypt(
                nonce,
                ciphertext,
                associated_data
            )

            return plaintext

        except InvalidTag as exc:

            raise DecryptionError(
                "AES-GCM authentication failed."
            ) from exc

        except Exception as exc:

            raise DecryptionError(
                "AES-GCM decryption failed."
            ) from exc

    # ============================================================
    # HMAC-SHA256
    # ============================================================

    @staticmethod
    def generate_hmac(
        key: bytes,
        message: bytes
    ) -> bytes:
        """Generate an HMAC-SHA256 authentication tag."""

        CryptoUtils._validate_hmac_key(
            key
        )

        CryptoUtils._require_bytes(
            message,
            "Message"
        )

        return hmac.new(
            key,
            message,
            hashlib.sha256
        ).digest()

    @staticmethod
    def verify_hmac(
        key: bytes,
        message: bytes,
        received_mac: bytes
    ) -> bool:
        """
        Verify an HMAC-SHA256 tag.

        Uses constant-time comparison to reduce timing leakage.
        """

        CryptoUtils._validate_hmac_key(
            key
        )

        CryptoUtils._require_bytes(
            message,
            "Message"
        )

        CryptoUtils._require_bytes(
            received_mac,
            "Received HMAC"
        )

        expected_mac = CryptoUtils.generate_hmac(
            key,
            message
        )

        return hmac.compare_digest(
            expected_mac,
            received_mac
        )

    # ============================================================
    # SHA-256 HASHING
    # ============================================================

    @staticmethod
    def sha256(data: bytes) -> bytes:
        """Return a SHA-256 digest."""

        CryptoUtils._require_bytes(
            data,
            "Data"
        )

        return hashlib.sha256(
            data
        ).digest()

    @staticmethod
    def sha256_hex(data: bytes) -> str:
        """Return a hexadecimal SHA-256 digest."""

        CryptoUtils._require_bytes(
            data,
            "Data"
        )

        return hashlib.sha256(
            data
        ).hexdigest()

    # ============================================================
    # PUBLIC KEY SERIALIZATION
    # ============================================================

    @staticmethod
    def serialize_public_key(
        public_key: ec.EllipticCurvePublicKey
    ) -> bytes:
        """Serialize an ECC public key in PEM format."""

        CryptoUtils._validate_curve_key(
            public_key
        )

        if not isinstance(
            public_key,
            ec.EllipticCurvePublicKey
        ):

            raise KeySerializationError(
                "Public key required."
            )

        try:

            return public_key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            )

        except Exception as exc:

            raise KeySerializationError(
                "Public key serialization failed."
            ) from exc

    @staticmethod
    def deserialize_public_key(
        pem_data: bytes
    ) -> ec.EllipticCurvePublicKey:
        """Load and validate an ECC public key from PEM."""

        CryptoUtils._require_bytes(
            pem_data,
            "PEM data"
        )

        try:

            public_key = serialization.load_pem_public_key(
                pem_data
            )

            CryptoUtils._validate_curve_key(
                public_key
            )

            if not isinstance(
                public_key,
                ec.EllipticCurvePublicKey
            ):

                raise KeySerializationError(
                    "PEM does not contain a public key."
                )

            return public_key

        except KeySerializationError:
            raise

        except Exception as exc:

            raise KeySerializationError(
                "Public key deserialization failed."
            ) from exc

    # ============================================================
    # PRIVATE KEY SERIALIZATION
    # ============================================================

    @staticmethod
    def serialize_private_key(
        private_key: ec.EllipticCurvePrivateKey,
        password: bytes
    ) -> bytes:
        """
        Serialize a private key using encrypted PEM.

        A non-empty password is mandatory.

        Password management remains the responsibility of
        the calling key-management component.
        """

        CryptoUtils._validate_curve_key(
            private_key
        )

        if not isinstance(
            private_key,
            ec.EllipticCurvePrivateKey
        ):

            raise KeySerializationError(
                "Private key required."
            )

        CryptoUtils._require_bytes(
            password,
            "Private key password"
        )

        if len(password) < 12:

            raise KeySerializationError(
                "Private key password must be at least 12 bytes."
            )

        try:

            return private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(
                    password
                )
            )

        except Exception as exc:

            raise KeySerializationError(
                "Private key serialization failed."
            ) from exc

    @staticmethod
    def deserialize_private_key(
        pem_data: bytes,
        password: bytes
    ) -> ec.EllipticCurvePrivateKey:
        """Load an encrypted ECC private key from PEM."""

        CryptoUtils._require_bytes(
            pem_data,
            "PEM data"
        )

        CryptoUtils._require_bytes(
            password,
            "Private key password"
        )

        try:

            private_key = serialization.load_pem_private_key(
                pem_data,
                password=password
            )

            CryptoUtils._validate_curve_key(
                private_key
            )

            if not isinstance(
                private_key,
                ec.EllipticCurvePrivateKey
            ):

                raise KeySerializationError(
                    "PEM does not contain a private key."
                )

            return private_key

        except KeySerializationError:
            raise

        except Exception as exc:

            raise KeySerializationError(
                "Private key deserialization failed."
            ) from exc

    # ============================================================
    # PUBLIC KEY FINGERPRINT
    # ============================================================

    @staticmethod
    def public_key_fingerprint(
        public_key: ec.EllipticCurvePublicKey
    ) -> str:
        """
        Generate a SHA-256 fingerprint of a public key.

        Useful for identifying and comparing public keys.
        """

        pem = CryptoUtils.serialize_public_key(
            public_key
        )

        der = public_key.public_bytes(
            encoding=serialization.Encoding.DER,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        return hashlib.sha256(
            der
        ).hexdigest()

    # ============================================================
    # RANDOM NONCE GENERATION
    # ============================================================

    @staticmethod
    def generate_nonce(
        length: int = 32
    ) -> bytes:
        """Generate cryptographically secure random nonce bytes."""

        if (
            isinstance(length, bool)
            or not isinstance(length, int)
            or length < 16
            or length > 128
        ):

            raise ValueError(
                "Nonce length must be between 16 and 128 bytes."
            )

        return secrets.token_bytes(
            length
        )

    # ============================================================
    # RANDOM SALT GENERATION
    # ============================================================

    @staticmethod
    def generate_salt(
        length: int = 32
    ) -> bytes:
        """Generate a cryptographically secure random salt."""

        if (
            isinstance(length, bool)
            or not isinstance(length, int)
            or length < 16
            or length > 128
        ):

            raise ValueError(
                "Salt length must be between 16 and 128 bytes."
            )

        return secrets.token_bytes(
            length
        )


# ================================================================
# MODULE-LEVEL CONVENIENCE FUNCTIONS
# ================================================================

def generate_ecdsa_key_pair():
    return CryptoUtils.generate_ecdsa_key_pair()


def generate_ecdh_key_pair():
    return CryptoUtils.generate_ecdh_key_pair()


def sha256(data: bytes) -> bytes:
    return CryptoUtils.sha256(data)

# ============================================================
# SAR-Sec Module-Level Compatibility Functions
# ============================================================

from dataclasses import dataclass


@dataclass(frozen=True)
class ECCKeyPair:
    private_key: ec.EllipticCurvePrivateKey
    public_key: ec.EllipticCurvePublicKey


def generate_ecc_keypair() -> ECCKeyPair:
    private_key, public_key = CryptoUtils.generate_ecdsa_key_pair()

    return ECCKeyPair(
        private_key=private_key,
        public_key=public_key,
    )


def generate_ephemeral_keypair() -> ECCKeyPair:
    private_key, public_key = CryptoUtils.generate_ecdh_key_pair()

    return ECCKeyPair(
        private_key=private_key,
        public_key=public_key,
    )


def derive_ecdh_shared_secret(
    private_key,
    peer_public_key,
) -> bytes:

    return CryptoUtils.derive_shared_secret(
        private_key,
        peer_public_key,
    )


def derive_session_key(
    shared_secret: bytes,
    *,
    salt: bytes = None,
    info: bytes = b"SAR-Sec Session Key",
    length: int = 32,
) -> bytes:

    return CryptoUtils.derive_key(
        shared_secret=shared_secret,
        salt=salt,
        info=info,
        length=length,
    )


def serialize_public_key(public_key) -> bytes:
    return CryptoUtils.serialize_public_key(public_key)


def deserialize_public_key(pem_data: bytes):
    return CryptoUtils.deserialize_public_key(pem_data)


def sign_message(private_key, message: bytes) -> bytes:
    return CryptoUtils.sign_message(private_key, message)


def verify_signature(
    public_key,
    message: bytes,
    signature: bytes,
) -> bool:

    return CryptoUtils.verify_signature(
        public_key,
        message,
        signature,
    )


def public_key_fingerprint(public_key) -> str:
    return CryptoUtils.public_key_fingerprint(public_key)


def generate_nonce(length: int = 32) -> bytes:
    return CryptoUtils.generate_nonce(length)
